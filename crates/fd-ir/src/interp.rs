//! The interpreter: the reference semantics of the IR, for tests and self-checks.
//!
//! It runs a function of either form on concrete register values and a [`Memory`], asks an
//! [`Oracle`] for everything the IR does not define (what calls, unknown effects and intrinsics
//! produce), and records the observable events in a [`Trace`]. Two versions of a function are
//! equivalent on an input when their traces are equal ([`Trace::first_difference`]).

use std::collections::HashMap;
use std::fmt::Write as _;
use std::hash::{BuildHasherDefault, Hasher};
use std::ops::Range;

use fd_core::{ListRef, Va};

use crate::eval::{eval, eval_small};
use crate::ops::{MemEffect, Op, Shape, TrapKind, UndefReason, UnknownReason};
use crate::{Block, Edge, Form, Function, Inst, IsaDesc, RegId, RegSet, Ty, Value};

/// SplitMix64 finaliser: a cheap, well-mixed 64-bit hash step.
#[inline]
fn mix(mut x: u64) -> u64 {
    x = (x ^ (x >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
    x = (x ^ (x >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
    x ^ (x >> 31)
}

#[inline]
fn combine(hash: u64, value: u64) -> u64 {
    mix(hash ^ value.wrapping_add(0x9e37_79b9_7f4a_7c15))
}

/// A value of type `ty` derived from `hash`.
fn hashed_value(ty: Ty, hash: u64) -> Value {
    let mut limbs = [0u64; 8];
    for (i, limb) in limbs.iter_mut().enumerate().take(ty.bits().div_ceil(64) as usize) {
        *limb = combine(hash, i as u64);
    }
    Value::from_limbs(ty, &limbs)
}

const PAGE: u64 = 4096;

#[derive(Default)]
struct PageHasher(u64);

impl Hasher for PageHasher {
    fn finish(&self) -> u64 {
        self.0
    }
    fn write(&mut self, bytes: &[u8]) {
        for &byte in bytes {
            self.0 = combine(self.0, u64::from(byte));
        }
    }
    fn write_u64(&mut self, value: u64) {
        self.0 = mix(value);
    }
}

/// One memory access, as recorded by [`Memory::record_accesses`].
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct Access {
    pub addr: u64,
    /// Number of bytes.
    pub len: u32,
    pub write: bool,
}

/// Sparse byte-granular memory over the whole 64-bit address space.
///
/// A byte that was never written reads as a pseudo-random byte that depends only on the seed and
/// the address, so two runs with the same seed see the same "unknown" memory. Ordinary accesses
/// do not fault; a harness can record them and check them against its own memory map. Only a
/// checked store consults write permissions at execution time.
pub struct Memory {
    seed: u64,
    pages: HashMap<u64, Box<Page>, BuildHasherDefault<PageHasher>>,
    log: Option<Vec<Access>>,
    write_ranges: Option<Vec<Range<u64>>>,
}

/// The bytes of one page that something wrote, by aligned 8-byte word: a word nobody wrote
/// still holds the background, which is computed when the word is first written (checks on
/// random states write through random pointers: one fresh page per store, of which they touch a
/// few words).
struct Page {
    bytes: [u8; PAGE as usize],
    /// Per word of `bytes`: it holds its background or what was written over it.
    filled: [u64; (PAGE / 8 / 64) as usize],
    /// One bit per byte; allocated only on pages with read-only bytes.
    read_only: Option<Box<[u64; (PAGE / 64) as usize]>>,
}

impl Page {
    /// Materializes the background for the words touched by `offset..offset + len`.
    fn fill(&mut self, seed: u64, number: u64, offset: usize, len: usize) {
        let base = number.wrapping_mul(PAGE);
        for word in offset / 8..(offset + len).div_ceil(8) {
            let (index, bit) = (word / 64, 1u64 << (word % 64));
            if self.filled[index] & bit == 0 {
                self.filled[index] |= bit;
                let addr = base.wrapping_add(word as u64 * 8);
                self.bytes[word * 8..word * 8 + 8].copy_from_slice(&mix(seed ^ mix(addr >> 3)).to_le_bytes());
            }
        }
    }
}

impl Memory {
    pub fn new(seed: u64) -> Memory {
        Memory { seed, pages: HashMap::default(), log: None, write_ranges: None }
    }

    /// Starts (`true`) or stops (`false`) recording every `read`/`write` (and so every load and
    /// store) in order. Starting clears the previous record.
    pub fn record_accesses(&mut self, on: bool) {
        self.log = on.then(Vec::new);
    }

    /// The accesses recorded since recording started; empty when it is off.
    pub fn accesses(&self) -> &[Access] {
        self.log.as_deref().unwrap_or(&[])
    }

    pub fn seed(&self) -> u64 {
        self.seed
    }

    /// Sets the writable ranges for checked stores. Bytes outside the supplied ranges are
    /// denied, as are bytes marked read-only. Without a map (after `new` or `reset`), only
    /// bytes explicitly marked read-only are denied. Ordinary reads and writes are unchanged.
    pub fn set_write_ranges(&mut self, ranges: impl IntoIterator<Item = Range<u64>>) {
        self.write_ranges = Some(ranges.into_iter().collect());
    }

    /// Forgets every write, recorded access, and permission, and sets the seed.
    pub fn reset(&mut self, seed: u64) {
        self.seed = seed;
        self.pages.clear();
        self.write_ranges = None;
        if let Some(log) = &mut self.log {
            log.clear();
        }
    }

    /// The content of the byte at `addr` before any write.
    pub fn background(seed: u64, addr: u64) -> u8 {
        (mix(seed ^ mix(addr >> 3)) >> (addr % 8 * 8)) as u8
    }

    /// The page with the given byte range filled, creating it if necessary.
    fn page(&mut self, number: u64, offset: usize, len: usize) -> &mut Page {
        let page = self.pages.entry(number).or_insert_with(|| {
            Box::new(Page {
                bytes: [0; PAGE as usize],
                filled: [0; (PAGE / 8 / 64) as usize],
                read_only: None,
            })
        });
        page.fill(self.seed, number, offset, len);
        page
    }

    /// Sets bytes that subsequent writes cannot change, until `reset`. Later calls may replace
    /// previous values. This is memory setup, not an access by the program under test.
    pub fn set_read_only(&mut self, addr: u64, bytes: &[u8]) {
        for (i, &byte) in bytes.iter().enumerate() {
            let at = addr.wrapping_add(i as u64);
            let offset = (at % PAGE) as usize;
            let page = self.page(at / PAGE, offset, 1);
            page.bytes[offset] = byte;
            let mask = page.read_only.get_or_insert_with(|| Box::new([0; (PAGE / 64) as usize]));
            mask[offset / 64] |= 1u64 << (offset % 64);
        }
    }

    /// Reads `out.len()` bytes starting at `addr` (wrapping at the end of the address space).
    pub fn read(&mut self, addr: u64, out: &mut [u8]) {
        if let Some(log) = &mut self.log {
            log.push(Access { addr, len: out.len() as u32, write: false });
        }
        let offset = (addr % PAGE) as usize;
        if offset + out.len() <= PAGE as usize {
            if self.pages.contains_key(&(addr / PAGE)) {
                let page = self.page(addr / PAGE, offset, out.len());
                out.copy_from_slice(&page.bytes[offset..offset + out.len()]);
            } else {
                // A page nothing wrote holds the background: computed, not materialised.
                for (i, byte) in out.iter_mut().enumerate() {
                    *byte = Self::background(self.seed, addr.wrapping_add(i as u64));
                }
            }
            return;
        }
        for (i, byte) in out.iter_mut().enumerate() {
            let at = addr.wrapping_add(i as u64);
            let offset = (at % PAGE) as usize;
            *byte = self.page(at / PAGE, offset, 1).bytes[offset];
        }
    }

    /// Writes `bytes` starting at `addr` (wrapping at the end of the address space). Read-only
    /// bytes are left intact, but the entire attempted write is recorded.
    pub fn write(&mut self, mut addr: u64, mut bytes: &[u8]) {
        if let Some(log) = &mut self.log {
            log.push(Access { addr, len: bytes.len() as u32, write: true });
        }
        while !bytes.is_empty() {
            let offset = (addr % PAGE) as usize;
            let len = bytes.len().min(PAGE as usize - offset);
            let page = self.page(addr / PAGE, offset, len);
            let dst = &mut page.bytes[offset..offset + len];
            if let Some(mask) = &page.read_only {
                for (i, (&byte, dst)) in bytes.iter().zip(dst).enumerate() {
                    let at = offset + i;
                    if mask[at / 64] & (1u64 << (at % 64)) == 0 {
                        *dst = byte;
                    }
                }
            } else {
                dst.copy_from_slice(&bytes[..len]);
            }
            bytes = &bytes[len..];
            addr = addr.wrapping_add(len as u64);
        }
    }

    /// Executes the ordered checked-write effect shared by the IR and AST interpreters. An
    /// unsuccessful check returns the terminating event; no data is accessed unless committed.
    pub fn store_checked_if(
        &mut self,
        trace: &mut Trace,
        va: Va,
        addr: u64,
        value: Value,
        commit: bool,
    ) -> Result<(), EventKind> {
        const LEN: u32 = 4;
        debug_assert_eq!(value.ty(), Ty::I32);
        trace.events.push(Event { va, kind: EventKind::WriteCheck { addr, len: LEN } });
        for i in 0..LEN {
            let at = addr.wrapping_add(u64::from(i));
            let offset = (at % PAGE) as usize;
            let read_only = self.pages.get(&(at / PAGE)).and_then(|page| page.read_only.as_ref());
            if self.write_ranges.as_ref().is_some_and(|ranges| !ranges.iter().any(|r| r.contains(&at)))
                || read_only.is_some_and(|mask| mask[offset / 64] & (1u64 << (offset % 64)) != 0)
            {
                return Err(EventKind::WriteFault { addr: at });
            }
        }
        if commit {
            self.store(addr, &value);
            trace.events.push(Event { va, kind: EventKind::Store { addr, value } });
        }
        Ok(())
    }

    /// Little-endian load of a value whose type is a whole number of bytes.
    pub fn load(&mut self, addr: u64, ty: Ty) -> Value {
        let mut bytes = [0u8; 64];
        let len = (ty.bits() / 8) as usize;
        self.read(addr, &mut bytes[..len]);
        Value::from_le_bytes(ty, &bytes[..len])
    }

    /// Little-endian store of a value whose type is a whole number of bytes.
    pub fn store(&mut self, addr: u64, value: &Value) {
        let mut bytes = [0u8; 64];
        let len = (value.bits() / 8) as usize;
        value.write_le_bytes(&mut bytes[..len]);
        self.write(addr, &bytes[..len]);
    }
}

/// What kind of instruction an [`Effect`] is.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum EffectKind {
    Call,
    Unknown,
}

/// A call or unknown effect being executed, as the oracle sees it.
#[derive(Clone, Copy, Debug)]
pub struct Effect<'a> {
    /// Number of effects (calls, unknown effects, impure intrinsics) executed before this one.
    pub index: u64,
    pub kind: EffectKind,
    /// Provenance of the instruction.
    pub va: Va,
    /// The call target value (0 for an unknown effect).
    pub target: u64,
    /// The statically known callee, if any.
    pub direct: Option<Va>,
    pub mem: MemEffect,
    /// The snapshot: registers read and their values, in site order.
    pub regs: &'a [RegId],
    pub values: &'a [Value],
}

/// Supplies what the IR leaves open: the register values after a call or unknown effect, the
/// results of intrinsics, the value of `Undef`.
pub trait Oracle {
    /// Called once when a call or unknown effect executes, before its register results are asked
    /// for. The oracle may read and write memory here to model the callee.
    fn begin_effect(&mut self, effect: &Effect<'_>, memory: &mut Memory);

    /// The value of `reg` after the effect last passed to `begin_effect`. Asked once per register
    /// of the site's write set, by increasing register id, in both forms.
    fn reg_after(&mut self, effect: &Effect<'_>, reg: RegId, ty: Ty) -> Value;

    /// Fills `results` (pre-sized, typed, zeroed) for intrinsic `id` of `isa`. `index` is the
    /// effect index for an impure intrinsic and 0 for a pure one, whose results must depend on
    /// `id` and `args` only.
    fn intrinsic(&mut self, isa: &IsaDesc, id: u32, index: u64, args: &[Value], results: &mut [Value]);

    /// The value an `Undef` of type `ty` with provenance `va` evaluates to (except
    /// `undef.clobber`, see [`clobbered`](Self::clobbered)).
    fn undef(&mut self, va: Va, reason: UndefReason, ty: Ty) -> Value;

    /// The value of `undef.clobber reg`, which is also what `reg` holds after every call or
    /// unknown effect that clobbers it. Within one run the answer must depend on `reg` only.
    /// The default asks [`undef`](Self::undef) with a synthetic provenance.
    fn clobbered(&mut self, reg: RegId, ty: Ty) -> Value {
        let _ = reg;
        self.undef(crate::SYNTHETIC, UndefReason::Clobber, ty)
    }
}

/// The default oracle: every answer is a hash of a seed and of the question, so that two versions
/// of a function that ask the same questions get the same answers.
///
/// With `scribble` set, each call (and each unknown effect that may write memory) also overwrites
/// the 8 bytes at every address-sized snapshot value whose register is not in `scribble_skip`
/// (put the stack pointer there): a cheap model of a callee writing through its pointer arguments,
/// which makes an invalid store-to-load forwarding across a call visible.
#[derive(Clone, Debug)]
pub struct HashOracle {
    pub seed: u64,
    pub scribble: bool,
    pub scribble_skip: RegSet,
    current: u64,
}

impl HashOracle {
    pub fn new(seed: u64) -> HashOracle {
        HashOracle { seed, scribble: false, scribble_skip: RegSet::EMPTY, current: 0 }
    }

    /// What [`Oracle::clobbered`] answers for `reg` under `seed`.
    pub fn clobber_value(seed: u64, reg: RegId, ty: Ty) -> Value {
        hashed_value(ty, combine(combine(seed, 0x4000), u64::from(reg.0)))
    }

    /// Whether a snapshot entry of a call is the clobbered value of its register: such entries
    /// do not influence the answers, so that dropping them from a call's snapshot (`fd-opt`'s
    /// rule under premise P1) leaves the oracle's behaviour unchanged.
    fn is_clobbered(&self, kind: EffectKind, reg: RegId, value: &Value) -> bool {
        kind == EffectKind::Call && *value == Self::clobber_value(self.seed, reg, value.ty())
    }
}

fn hash_values(mut hash: u64, values: &[Value]) -> u64 {
    for value in values {
        for &limb in &value.limbs()[..value.bits().div_ceil(64) as usize] {
            hash = combine(hash, limb);
        }
    }
    hash
}

impl Oracle for HashOracle {
    fn begin_effect(&mut self, effect: &Effect<'_>, memory: &mut Memory) {
        let mut hash = combine(self.seed, effect.index);
        hash = combine(hash, effect.target);
        for (&reg, value) in effect.regs.iter().zip(effect.values) {
            if !self.is_clobbered(effect.kind, reg, value) {
                hash = hash_values(hash, core::slice::from_ref(value));
            }
        }
        self.current = hash;
        if self.scribble && effect.mem == MemEffect::ReadWrite {
            for (&reg, value) in effect.regs.iter().zip(effect.values) {
                let skip = self.scribble_skip.contains(reg) || self.is_clobbered(effect.kind, reg, value);
                if value.bits() == 64 && !skip {
                    let bytes = combine(self.current, u64::from(reg.0)).to_le_bytes();
                    memory.write(value.low_u64(), &bytes);
                }
            }
        }
    }

    fn reg_after(&mut self, _effect: &Effect<'_>, reg: RegId, ty: Ty) -> Value {
        hashed_value(ty, combine(self.current, 0x1000 + u64::from(reg.0)))
    }

    fn intrinsic(&mut self, _isa: &IsaDesc, id: u32, index: u64, args: &[Value], results: &mut [Value]) {
        let hash = hash_values(combine(combine(self.seed, 0x2000 + u64::from(id)), index), args);
        for (i, result) in results.iter_mut().enumerate() {
            *result = hashed_value(result.ty(), combine(hash, i as u64));
        }
    }

    fn undef(&mut self, va: Va, _reason: UndefReason, ty: Ty) -> Value {
        hashed_value(ty, combine(combine(self.seed, 0x3000 + u64::from(ty.bits())), va.0))
    }

    fn clobbered(&mut self, reg: RegId, ty: Ty) -> Value {
        Self::clobber_value(self.seed, reg, ty)
    }
}

/// An observable event. Register/value lists are ranges of the trace's pools; read them with
/// [`Trace::regs`] and [`Trace::values`].
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum EventKind {
    /// A checked store attempts to obtain write permission without accessing data.
    WriteCheck {
        addr: u64,
        len: u32,
    },
    /// The first byte denied write permission. The event VA is the faulting instruction.
    WriteFault {
        addr: u64,
    },
    Store {
        addr: u64,
        value: Value,
    },
    Call {
        target: u64,
        direct: Option<Va>,
        snapshot: ListRef,
    },
    Unknown {
        reason: UnknownReason,
        snapshot: ListRef,
    },
    /// An impure intrinsic and its operand values.
    Intrinsic {
        id: u32,
        args: ListRef,
    },
    /// The function returned.
    Return {
        snapshot: ListRef,
    },
    TailCall {
        target: u64,
        direct: Option<Va>,
        snapshot: ListRef,
    },
    /// An unresolved indirect jump was reached.
    IndirectJump {
        target: u64,
        snapshot: ListRef,
    },
    Trap(TrapKind),
    /// A call marked `noreturn` was executed (its `Call` event precedes this one).
    NoReturn,
    /// `Unreachable` was executed: the IR claims this point cannot be reached.
    Unreachable,
    /// The step limit ran out.
    StepLimit,
    /// The interpreter met IR it cannot execute (the verifier would have rejected it).
    Malformed,
}

impl EventKind {
    /// Whether the event ends the run.
    pub fn is_end(&self) -> bool {
        !matches!(
            self,
            EventKind::Store { .. }
                | EventKind::WriteCheck { .. }
                | EventKind::Call { .. }
                | EventKind::Unknown { .. }
                | EventKind::Intrinsic { .. }
        )
    }
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct Event {
    /// Provenance of the instruction that caused the event.
    pub va: Va,
    pub kind: EventKind,
}

/// The observable events of one run, in order. The last one ends the run.
#[derive(Clone, Default, Debug)]
pub struct Trace {
    pub events: Vec<Event>,
    regs: Vec<RegId>,
    values: Vec<Value>,
}

/// How [`Trace::first_difference`] compares.
#[derive(Clone, Debug, Default)]
pub struct TraceCompare {
    /// Compare, in each pair of snapshots, only the registers present in both. Needed across a
    /// pass that narrows snapshots.
    pub common_registers_only: bool,
    /// Ignore stores that start inside this address range. Needed across a pass that removes
    /// stores to stack slots it promoted.
    pub ignore_stores: Option<Range<u64>>,
    /// The seed of the [`HashOracle`] both runs used, when a register of a `Call`/`TailCall`
    /// snapshot that only the left trace lists is accepted if it holds that oracle's clobbered
    /// value ([`HashOracle::clobber_value`]). Needed across `fd-opt`'s rule that drops clobbered
    /// registers from call snapshots (premise P1).
    pub dropped_clobbers: Option<u64>,
}

impl Trace {
    pub fn new() -> Trace {
        Trace::default()
    }

    pub fn clear(&mut self) {
        self.events.clear();
        self.regs.clear();
        self.values.clear();
    }

    /// The registers of a snapshot list, parallel to [`values`](Self::values). An intrinsic's
    /// argument list has no registers: its entries are `RegId(u16::MAX)`.
    pub fn regs(&self, list: ListRef) -> &[RegId] {
        self.regs.get(list.start as usize..list.start as usize + list.len()).unwrap_or(&[])
    }

    /// The values of a snapshot or argument list.
    pub fn values(&self, list: ListRef) -> &[Value] {
        self.values.get(list.start as usize..list.start as usize + list.len()).unwrap_or(&[])
    }

    /// The event that ended the run.
    pub fn end(&self) -> Option<&EventKind> {
        self.events.last().map(|event| &event.kind).filter(|kind| kind.is_end())
    }

    /// Stores a snapshot (or, with `regs` empty, an intrinsic's argument list) and returns the
    /// range an [`EventKind`] refers to it by. For code that records traces of its own, like an
    /// interpreter of a later program representation.
    pub fn push_list(&mut self, regs: &[RegId], values: &[Value]) -> ListRef {
        // The two pools are kept the same length so that one range addresses both.
        let start = self.values.len() as u32;
        self.values.extend_from_slice(values);
        self.regs.extend_from_slice(regs);
        self.regs.resize(self.values.len(), RegId(u16::MAX));
        ListRef { start, len: values.len() as u32 }
    }

    /// One line describing `event`, with register names from `isa`.
    pub fn describe(&self, event: &Event, isa: &IsaDesc) -> String {
        let mut text = String::new();
        let list = |text: &mut String, list: ListRef| {
            text.push_str(" [");
            for (i, value) in self.values(list).iter().enumerate() {
                let separator = if i == 0 { "" } else { ", " };
                match self.regs(list).get(i).filter(|reg| reg.0 != u16::MAX) {
                    Some(&reg) => write!(text, "{separator}{}={value}", isa.reg_name(reg)),
                    None => write!(text, "{separator}{value}"),
                }
                .ok();
            }
            text.push(']');
        };
        match event.kind {
            EventKind::WriteCheck { addr, len } => {
                write!(text, "check write of {len} bytes at {addr:#x}").ok()
            }
            EventKind::WriteFault { addr } => write!(text, "write fault at {addr:#x}").ok(),
            EventKind::Store { addr, value } => {
                write!(text, "store {}:{} at {addr:#x}", value, value.bits()).ok()
            }
            EventKind::Call { target, direct, snapshot } => {
                write!(text, "call {target:#x}").ok();
                if let Some(direct) = direct {
                    write!(text, " direct={direct}").ok();
                }
                list(&mut text, snapshot);
                Some(())
            }
            EventKind::Unknown { reason, snapshot } => {
                write!(text, "unknown {reason}").ok();
                list(&mut text, snapshot);
                Some(())
            }
            EventKind::Intrinsic { id, args } => {
                write!(text, "intrinsic {}", isa.intrinsics.get(id as usize).map_or("?", |d| d.name)).ok();
                list(&mut text, args);
                Some(())
            }
            EventKind::Return { snapshot } => {
                text.push_str("return");
                list(&mut text, snapshot);
                Some(())
            }
            EventKind::TailCall { target, direct, snapshot } => {
                write!(text, "tailcall {target:#x}").ok();
                if let Some(direct) = direct {
                    write!(text, " direct={direct}").ok();
                }
                list(&mut text, snapshot);
                Some(())
            }
            EventKind::IndirectJump { target, snapshot } => {
                write!(text, "ijump {target:#x}").ok();
                list(&mut text, snapshot);
                Some(())
            }
            EventKind::Trap(kind) => write!(text, "trap {kind}").ok(),
            EventKind::NoReturn => write!(text, "noreturn call").ok(),
            EventKind::Unreachable => write!(text, "unreachable executed").ok(),
            EventKind::StepLimit => write!(text, "step limit").ok(),
            EventKind::Malformed => write!(text, "malformed IR").ok(),
        };
        if event.va != crate::SYNTHETIC {
            write!(text, " @{}", event.va).ok();
        }
        text
    }

    /// Compares two traces event by event (only a write fault compares provenance). `None` when they are
    /// equal under `options`; otherwise a description of the first difference.
    pub fn first_difference(&self, other: &Trace, options: &TraceCompare, isa: &IsaDesc) -> Option<String> {
        let kept = |event: &&Event| match (&event.kind, &options.ignore_stores) {
            (EventKind::Store { addr, .. }, Some(range)) => !range.contains(addr),
            _ => true,
        };
        let mut left = self.events.iter().filter(kept);
        let mut right = other.events.iter().filter(kept);
        let mut index = 0;
        loop {
            let (a, b) = match (left.next(), right.next()) {
                (None, None) => return None,
                (Some(a), None) => {
                    return Some(format!("event {index}: left has `{}`, right ends", self.describe(a, isa)));
                }
                (None, Some(b)) => {
                    return Some(format!("event {index}: left ends, right has `{}`", other.describe(b, isa)));
                }
                (Some(a), Some(b)) => (a, b),
            };
            if let Some(what) = self.event_difference(a, other, b, options, isa) {
                let (left, right) = (self.describe(a, isa), other.describe(b, isa));
                return Some(format!("event {index}: {what}\n  left:  {left}\n  right: {right}"));
            }
            index += 1;
        }
    }

    fn event_difference(
        &self,
        a: &Event,
        other: &Trace,
        b: &Event,
        options: &TraceCompare,
        isa: &IsaDesc,
    ) -> Option<String> {
        use EventKind as K;
        let lists = |x: ListRef, y: ListRef| self.list_difference(x, other, y, options, None, isa);
        let call_lists = |x: ListRef, y: ListRef| {
            self.list_difference(x, other, y, options, options.dropped_clobbers, isa)
        };
        match (a.kind, b.kind) {
            (K::Store { addr: a1, value: v1 }, K::Store { addr: a2, value: v2 }) => {
                if a1 != a2 {
                    Some("stores at different addresses".to_owned())
                } else if v1 != v2 {
                    Some("stores of different values or widths".to_owned())
                } else {
                    None
                }
            }
            (
                K::Call { target: t1, direct: d1, snapshot: s1 },
                K::Call { target: t2, direct: d2, snapshot: s2 },
            )
            | (
                K::TailCall { target: t1, direct: d1, snapshot: s1 },
                K::TailCall { target: t2, direct: d2, snapshot: s2 },
            ) => {
                // A static target is a fact about the instruction, not an observation: a pass may
                // prove one. Only two different static targets are a difference.
                if t1 != t2 || matches!((d1, d2), (Some(x), Some(y)) if x != y) {
                    Some("different targets".to_owned())
                } else {
                    call_lists(s1, s2)
                }
            }
            (K::IndirectJump { target: t1, snapshot: s1 }, K::IndirectJump { target: t2, snapshot: s2 }) => {
                if t1 != t2 {
                    Some("different targets".to_owned())
                } else {
                    lists(s1, s2)
                }
            }
            (K::Unknown { reason: r1, snapshot: s1 }, K::Unknown { reason: r2, snapshot: s2 }) => {
                if r1 != r2 { Some("different unknown effects".to_owned()) } else { lists(s1, s2) }
            }
            (K::Intrinsic { id: i1, args: s1 }, K::Intrinsic { id: i2, args: s2 }) => {
                if i1 != i2 || self.values(s1) != other.values(s2) {
                    Some("different intrinsic or arguments".to_owned())
                } else {
                    None
                }
            }
            (K::Return { snapshot: s1 }, K::Return { snapshot: s2 }) => lists(s1, s2),
            (K::WriteFault { .. }, K::WriteFault { .. }) if a.va != b.va => {
                Some("different write-fault instruction addresses".to_owned())
            }
            (x, y) if x == y => None,
            _ => Some("different events".to_owned()),
        }
    }

    /// Compares two snapshots. With `dropped_clobbers`, a register only `x` lists is accepted
    /// when it holds the clobbered value of that oracle seed.
    fn list_difference(
        &self,
        x: ListRef,
        other: &Trace,
        y: ListRef,
        options: &TraceCompare,
        dropped_clobbers: Option<u64>,
        isa: &IsaDesc,
    ) -> Option<String> {
        let (regs_x, regs_y) = (self.regs(x), other.regs(y));
        if !options.common_registers_only && regs_x != regs_y {
            // `y` must be `x` without some entries that hold their clobbered value.
            let dropped = |reg: RegId, value: &Value| {
                dropped_clobbers
                    .is_some_and(|seed| *value == HashOracle::clobber_value(seed, reg, value.ty()))
            };
            let mut next = 0;
            for (&reg, value) in regs_x.iter().zip(self.values(x)) {
                if regs_y.get(next) == Some(&reg) {
                    next += 1;
                } else if !dropped(reg, value) {
                    return Some("snapshots list different registers".to_owned());
                }
            }
            if next != regs_y.len() {
                return Some("snapshots list different registers".to_owned());
            }
        }
        for (reg, value) in regs_x.iter().zip(self.values(x)) {
            let Some(position) = regs_y.iter().position(|r| r == reg) else { continue };
            if other.values(y)[position] != *value {
                return Some(format!("register {} differs", isa.reg_name(*reg)));
            }
        }
        None
    }
}

/// Register values indexed by [`RegId`], each of its register's width.
#[derive(Clone, PartialEq, Eq, Debug)]
pub struct RegState {
    values: Vec<Value>,
}

impl RegState {
    /// All registers zero.
    pub fn zeroed(isa: &IsaDesc) -> RegState {
        RegState { values: isa.regs.iter().map(|desc| Value::zero(desc.ty())).collect() }
    }

    /// Every register a pseudo-random value derived from `seed`.
    pub fn random(isa: &IsaDesc, seed: u64) -> RegState {
        let values = isa.regs.iter().enumerate();
        RegState {
            values: values.map(|(i, desc)| hashed_value(desc.ty(), combine(seed, i as u64))).collect(),
        }
    }

    /// The value of `reg` (a zero bit for an unknown register).
    pub fn get(&self, reg: RegId) -> Value {
        self.values.get(reg.index()).copied().unwrap_or(Value::zero(Ty::I1))
    }

    /// Sets `reg` to the low bits of `value`, resized to the register's width.
    pub fn set(&mut self, reg: RegId, value: Value) {
        if let Some(slot) = self.values.get_mut(reg.index()) {
            *slot = value.zext(slot.ty());
        }
    }

    pub fn set_u64(&mut self, reg: RegId, value: u64) {
        self.set(reg, Value::new(Ty::I64, value));
    }

    pub fn as_slice(&self) -> &[Value] {
        &self.values
    }
}

/// The interpreter. Holds only reusable buffers; see [`Interp::run`].
#[derive(Default)]
pub struct Interp {
    /// One slot per instruction: the value when it is at most 64 bits wide, otherwise an index
    /// into `wide` (`UNSET` until first defined).
    slots: Vec<u64>,
    wide: Vec<Value>,
    regs: Vec<Value>,
    /// Register results of the effect instruction executed last, sorted by register.
    defs: Vec<(RegId, Value)>,
    /// Results of the intrinsic executed last.
    results: Vec<Value>,
    scratch_values: Vec<Value>,
    scratch_regs: Vec<RegId>,
    edge_small: Vec<u64>,
    edge_wide: Vec<Value>,
}

const UNSET: u64 = u64::MAX;

/// What [`Interp::run`] returns besides the trace.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct RunStats {
    /// Instructions executed.
    pub steps: u64,
}

struct Run<'a> {
    func: &'a Function,
    memory: &'a mut Memory,
    oracle: &'a mut dyn Oracle,
    trace: &'a mut Trace,
    effects: u64,
}

impl Interp {
    pub fn new() -> Interp {
        Interp::default()
    }

    /// The register values when the last run ended (register form; in SSA form, the initial ones).
    pub fn regs(&self) -> &[Value] {
        &self.regs
    }

    /// The value instruction `inst` had when the last run ended (for debugging tests).
    pub fn value(&self, func: &Function, inst: Inst) -> Value {
        self.get(func, inst)
    }

    #[inline]
    fn get(&self, func: &Function, inst: Inst) -> Value {
        let ty = func.ty(inst);
        let slot = self.slots[inst.index()];
        if ty.bits() <= 64 {
            Value::new(ty, slot)
        } else {
            self.wide.get(slot as usize).copied().unwrap_or(Value::zero(ty))
        }
    }

    #[inline]
    fn set(&mut self, inst: Inst, value: Value) {
        if value.bits() <= 64 {
            self.slots[inst.index()] = value.low_u64();
        } else {
            self.set_wide(inst, value);
        }
    }

    fn set_wide(&mut self, inst: Inst, value: Value) {
        let slot = &mut self.slots[inst.index()];
        if *slot == UNSET {
            *slot = self.wide.len() as u64;
            self.wide.push(value);
        } else {
            self.wide[*slot as usize] = value;
        }
    }

    /// Runs `func` from its entry block. The function must be one the verifier accepts: the
    /// evaluator relies on the typing rules. (Structural damage the interpreter happens to notice
    /// ends the run with `Malformed`; ill-typed instructions may panic.)
    ///
    /// `regs` are the register values at entry. Execution stops at a terminating event or after
    /// `step_limit` instructions. `trace` is cleared first and receives the events; the last one
    /// is the terminating event.
    pub fn run(
        &mut self,
        func: &Function,
        regs: &RegState,
        memory: &mut Memory,
        oracle: &mut dyn Oracle,
        step_limit: u64,
        trace: &mut Trace,
    ) -> RunStats {
        trace.clear();
        self.slots.clear();
        self.slots.resize(func.num_insts(), UNSET);
        self.wide.clear();
        self.regs.clear();
        self.regs.extend_from_slice(regs.as_slice());
        self.defs.clear();
        self.results.clear();
        let mut run = Run { func, memory, oracle, trace, effects: 0 };
        let mut steps = 0;
        let mut cursor = func.entry().expand().and_then(|entry| func.first_inst(entry));
        let end = loop {
            let Some(inst) = cursor else { break (crate::SYNTHETIC, EventKind::Malformed) };
            if steps >= step_limit {
                break (func.inst_va(inst), EventKind::StepLimit);
            }
            steps += 1;
            match self.step(&mut run, inst) {
                Flow::Next => cursor = func.next_inst(inst),
                Flow::Goto(block) => {
                    cursor = func.first_inst(block).and_then(|first| self.skip_params(func, block, first))
                }
                Flow::End(kind) => break (func.inst_va(inst), kind),
            }
        };
        run.trace.events.push(Event { va: end.0, kind: end.1 });
        RunStats { steps }
    }

    /// The first instruction of `block` after its parameters (already assigned by the edge).
    fn skip_params(&self, func: &Function, block: Block, first: Inst) -> Option<Inst> {
        let mut inst = Some(first);
        for _ in 0..func.num_params(block) {
            inst = func.next_inst(inst?);
        }
        inst
    }

    #[inline]
    fn step(&mut self, run: &mut Run<'_>, inst: Inst) -> Flow {
        let func = run.func;
        let data = *func.inst(inst);
        let op = data.op;
        if op.is_pure() {
            return self.step_pure(run, inst);
        }
        match op {
            Op::GetReg => match self.regs.get(data.reg().index()) {
                Some(&value) => self.set(inst, value),
                None => return Flow::End(EventKind::Malformed),
            },
            Op::SetReg => {
                let value = self.get(func, func.args(inst)[0]);
                match self.regs.get_mut(data.reg().index()) {
                    Some(slot) => *slot = value,
                    None => return Flow::End(EventKind::Malformed),
                }
            }
            Op::Load => {
                let addr = self.slots[func.args(inst)[0].index()];
                let value = run.memory.load(addr, data.ty);
                self.set(inst, value);
            }
            Op::Store => {
                let args = func.args(inst);
                let addr = self.slots[args[0].index()];
                let value = self.get(func, args[1]);
                run.memory.store(addr, &value);
                run.trace
                    .events
                    .push(Event { va: func.inst_va(inst), kind: EventKind::Store { addr, value } });
            }
            Op::StoreCheckedIf => {
                let args = func.args(inst);
                let addr = self.slots[args[0].index()];
                let value = self.get(func, args[1]);
                let commit = self.slots[args[2].index()] & 1 != 0;
                if let Err(fault) =
                    run.memory.store_checked_if(run.trace, func.inst_va(inst), addr, value, commit)
                {
                    return Flow::End(fault);
                }
            }
            Op::Call | Op::Unknown => return self.step_effect(run, inst),
            Op::CallDef | Op::EffectDef => {
                let reg = data.reg();
                match self.defs.binary_search_by_key(&reg, |&(r, _)| r) {
                    Ok(position) => self.set(inst, self.defs[position].1),
                    Err(_) => return Flow::End(EventKind::Malformed),
                }
            }
            Op::Intrinsic => return self.step_intrinsic(run, inst),
            Op::Result => match self.results.get(data.aux() as usize) {
                Some(&value) => self.set(inst, value),
                None => return Flow::End(EventKind::Malformed),
            },
            Op::TrapIf => {
                if self.slots[func.args(inst)[0].index()] & 1 != 0 {
                    return Flow::End(EventKind::Trap(data.trap_kind()));
                }
            }
            Op::Jump | Op::Branch | Op::Switch => return self.step_jump(func, inst),
            Op::Return | Op::TailCall | Op::IndirectJump => return self.step_exit(run, inst),
            Op::Trap => return Flow::End(EventKind::Trap(data.trap_kind())),
            Op::Unreachable => return Flow::End(EventKind::Unreachable),
            // `Param` is skipped at block entry; reaching one, or a tombstone, is malformed IR.
            _ => return Flow::End(EventKind::Malformed),
        }
        Flow::Next
    }

    #[inline]
    fn step_pure(&mut self, run: &mut Run<'_>, inst: Inst) -> Flow {
        let func = run.func;
        let data = *func.inst(inst);
        let ty = data.ty;
        match data.op {
            Op::Const => {
                if ty.bits() <= 64 {
                    self.slots[inst.index()] = data.imm();
                } else {
                    self.set_wide(inst, Value::from_limbs(ty, &[data.imm()]));
                }
                return Flow::Next;
            }
            Op::ConstWide => {
                let Some(value) = func.const_value(inst) else { return Flow::End(EventKind::Malformed) };
                self.set(inst, value);
                return Flow::Next;
            }
            Op::Undef => {
                let value = match data.undef_reason() {
                    UndefReason::Clobber => run.oracle.clobbered(data.reg(), ty).zext(ty),
                    reason => run.oracle.undef(func.inst_va(inst), reason, ty),
                };
                self.set(inst, value);
                return Flow::Next;
            }
            Op::EntryReg => {
                match self.regs.get(data.reg().index()) {
                    Some(&value) => self.set(inst, value),
                    None => return Flow::End(EventKind::Malformed),
                }
                return Flow::Next;
            }
            _ => {}
        }
        let args = func.args(inst);
        let arg = |i: usize| args.get(i).copied();
        let arg_ty = |i: usize| arg(i).map_or(Ty::I1, |a| func.ty(a));
        let (ta, tb, tc) = (arg_ty(0), arg_ty(1), arg_ty(2));
        let small = data.lane().is_scalar()
            && ty.bits() <= 64
            && ta.bits() <= 64
            && tb.bits() <= 64
            && tc.bits() <= 64;
        if small && data.op != Op::Shuffle {
            let slot = |i: usize| arg(i).map_or(0, |a| self.slots[a.index()]);
            match eval_small(data.op, data.sub, ty, data.aux(), slot(0), slot(1), slot(2), ta, tb) {
                Ok(value) => self.slots[inst.index()] = value,
                Err(kind) => return Flow::End(EventKind::Trap(kind)),
            }
            return Flow::Next;
        }
        let mut values = [Value::zero(Ty::I1); 3];
        for (value, &operand) in values.iter_mut().zip(args) {
            *value = self.get(func, operand);
        }
        match eval(data.op, data.sub, ty, data.aux(), &values[..args.len().min(3)], func.shuffle_table(inst))
        {
            Ok(value) => self.set(inst, value),
            Err(kind) => return Flow::End(EventKind::Trap(kind)),
        }
        Flow::Next
    }

    /// Collects the snapshot of a site-carrying instruction into the scratch buffers: from the
    /// operands after the first `fixed` ones in SSA form, from the current registers otherwise.
    fn collect_snapshot(&mut self, func: &Function, inst: Inst, fixed: usize) -> bool {
        let reads = func.site_reads(func.inst(inst).site());
        self.scratch_regs.clear();
        self.scratch_regs.extend_from_slice(reads);
        self.scratch_values.clear();
        if func.form == Form::Ssa {
            let Some(operands) =
                func.args(inst).get(fixed..).filter(|operands| operands.len() == reads.len())
            else {
                return false;
            };
            for &operand in operands {
                let value = self.get(func, operand);
                self.scratch_values.push(value);
            }
        } else {
            for &reg in reads {
                let Some(&value) = self.regs.get(reg.index()) else { return false };
                self.scratch_values.push(value);
            }
        }
        true
    }

    fn step_effect(&mut self, run: &mut Run<'_>, inst: Inst) -> Flow {
        let func = run.func;
        let data = *func.inst(inst);
        let site = *func.site(data.site());
        let is_call = data.op == Op::Call;
        if !self.collect_snapshot(func, inst, usize::from(is_call)) {
            return Flow::End(EventKind::Malformed);
        }
        let target = if is_call { self.slots[func.args(inst)[0].index()] } else { 0 };
        let va = func.inst_va(inst);
        let snapshot = run.trace.push_list(&self.scratch_regs, &self.scratch_values);
        let kind = if is_call {
            EventKind::Call { target, direct: site.target, snapshot }
        } else {
            EventKind::Unknown { reason: site.reason, snapshot }
        };
        run.trace.events.push(Event { va, kind });
        if site.noreturn {
            return Flow::End(EventKind::NoReturn);
        }
        let effect = Effect {
            index: run.effects,
            kind: if is_call { EffectKind::Call } else { EffectKind::Unknown },
            va,
            target,
            direct: site.target,
            mem: site.mem,
            regs: &self.scratch_regs,
            values: &self.scratch_values,
        };
        run.effects += 1;
        run.oracle.begin_effect(&effect, run.memory);
        self.defs.clear();
        for reg in site.writes.iter() {
            let Some(ty) = func.isa().reg_ty(reg) else { return Flow::End(EventKind::Malformed) };
            let value = run.oracle.reg_after(&effect, reg, ty).zext(ty);
            if func.form == Form::Ssa {
                self.defs.push((reg, value));
            } else {
                self.regs[reg.index()] = value;
            }
        }
        // In SSA form a clobbered register is read through the function's `undef.clobber`.
        if func.form == Form::Register {
            for reg in site.clobbers.iter() {
                let Some(ty) = func.isa().reg_ty(reg) else { return Flow::End(EventKind::Malformed) };
                self.regs[reg.index()] = run.oracle.clobbered(reg, ty).zext(ty);
            }
        }
        Flow::Next
    }

    fn step_intrinsic(&mut self, run: &mut Run<'_>, inst: Inst) -> Flow {
        let func = run.func;
        let id = func.inst(inst).aux();
        let Some(desc) = func.isa().intrinsics.get(id as usize) else {
            return Flow::End(EventKind::Malformed);
        };
        self.scratch_values.clear();
        for &operand in func.args(inst) {
            let value = self.get(func, operand);
            self.scratch_values.push(value);
        }
        let mut index = 0;
        if !desc.pure {
            let args = run.trace.push_list(&[], &self.scratch_values);
            run.trace.events.push(Event { va: func.inst_va(inst), kind: EventKind::Intrinsic { id, args } });
            index = run.effects;
            run.effects += 1;
        }
        self.results.clear();
        self.results.extend(desc.results.iter().map(|&ty| Value::zero(ty)));
        run.oracle.intrinsic(func.isa(), id, index, &self.scratch_values, &mut self.results);
        for (result, &ty) in self.results.iter_mut().zip(desc.results) {
            *result = result.zext(ty);
        }
        Flow::Next
    }

    fn step_jump(&mut self, func: &Function, inst: Inst) -> Flow {
        let mut edges = func.succ_edges(inst);
        let edge = match func.op(inst).shape() {
            Shape::Jump => edges.next(),
            Shape::Branch => {
                let taken = self.slots[func.args(inst)[0].index()] & 1 != 0;
                edges.nth(usize::from(!taken))
            }
            _ => {
                let selector = self.slots[func.args(inst)[0].index()];
                let default = edges.next_back();
                edges.find(|&edge| func.edge(edge).case == selector).or(default)
            }
        };
        match edge {
            Some(edge) => self.take_edge(func, edge),
            None => Flow::End(EventKind::Malformed),
        }
    }

    /// Passes the edge's arguments to the target's parameters, all at once.
    fn take_edge(&mut self, func: &Function, edge: Edge) -> Flow {
        let target = func.edge_target(edge);
        let args = func.edge_args(edge);
        if args.len() != func.num_params(target) {
            return Flow::End(EventKind::Malformed);
        }
        if !args.is_empty() {
            // Read every argument before writing any parameter: the assignment is simultaneous.
            self.edge_small.clear();
            self.edge_wide.clear();
            for (&arg, param) in args.iter().zip(func.block_params(target)) {
                if func.ty(arg) != func.ty(param) {
                    return Flow::End(EventKind::Malformed);
                }
                if func.ty(arg).bits() <= 64 {
                    self.edge_small.push(self.slots[arg.index()]);
                } else {
                    self.edge_wide.push(self.get(func, arg));
                }
            }
            let (mut small, mut wide) = (0, 0);
            for param in func.block_params(target) {
                if func.ty(param).bits() <= 64 {
                    self.slots[param.index()] = self.edge_small[small];
                    small += 1;
                } else {
                    let value = self.edge_wide[wide];
                    self.set_wide(param, value);
                    wide += 1;
                }
            }
        }
        Flow::Goto(target)
    }

    fn step_exit(&mut self, run: &mut Run<'_>, inst: Inst) -> Flow {
        let func = run.func;
        let data = *func.inst(inst);
        let has_target = data.op != Op::Return;
        if !self.collect_snapshot(func, inst, usize::from(has_target)) {
            return Flow::End(EventKind::Malformed);
        }
        let snapshot = run.trace.push_list(&self.scratch_regs, &self.scratch_values);
        let target = if has_target { self.slots[func.args(inst)[0].index()] } else { 0 };
        Flow::End(match data.op {
            Op::Return => EventKind::Return { snapshot },
            Op::TailCall => EventKind::TailCall { target, direct: func.site(data.site()).target, snapshot },
            _ => EventKind::IndirectJump { target, snapshot },
        })
    }
}

enum Flow {
    Next,
    Goto(Block),
    End(EventKind),
}
