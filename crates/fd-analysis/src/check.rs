//! Validity check V3 for the stack analysis: the function before and after `analyze` runs in the
//! reference interpreter on the same states, with an oracle whose callees behave as the frame
//! premises allow and no better, and the observable behaviour must agree. STACK.md section 9 says
//! what this can and cannot detect.
//!
//! Differences from `fd_opt::equiv`, which knows nothing about the frame:
//!
//! - the entry stack pointer is a fixed-looking stack address far from every other register value,
//!   so that no unrelated pointer aliases the frame by chance (that would violate premise P6, not
//!   reveal a wrong promotion);
//! - stores into the stack window are not compared (promotion removes them), but the callee's view
//!   of the stack is: at every call the oracle reads the call's possible argument area and, with
//!   scribbling, the plausible object extent behind every pointer argument, and records hashes of
//!   what it read; both runs' records must be equal;
//! - with scribbling, a callee overwrites those object extents, its argument area and its shadow
//!   space (all of which P8 lets it write) but never a saved-register or canary slot (P8(b));
//! - calls to stack-protector check functions are not compared (their removal is premise P9), and a
//!   run in which the analysed version evaluates an `undef.uninit` (the value of a slot read before
//!   any store, which the original read from stale memory) is not compared but counted, as is a
//!   run in which the original stores something else into a saved-register or canary slot (an
//!   out-of-bounds store on random inputs, which premise P8(b) excludes).

use core::fmt;

use fd_ir::{
    Effect, EventKind, Function, HashOracle, Interp, IsaDesc, Memory, Oracle, RegId, RegState, Trace,
    TraceCompare, Ty, UndefReason, Va, Value,
};
use fd_opt::equiv::{Rng, edge_biased_state};

use crate::stack::{Base, CanarySource, EscapeRule, FrameInfo, SlotKind};

/// Where the entry stack pointer of run `seed` lies, and how far around it the stack window reaches.
const STACK_BASE: u64 = 0x7ffd_0000_0008;
/// The value of a thread-local canary base register.
const TLS_BASE: u64 = 0x7f3c_0000_0000;
const WINDOW: u64 = 1 << 26;

/// Options of [`FrameChecker::check`].
#[derive(Clone)]
pub struct FrameCheckOptions<'a> {
    pub runs: u32,
    pub seed: u64,
    pub step_limit: u64,
    pub sp: RegId,
    pub shadow_space: u32,
    /// Bytes of the object a callee may read and write behind a pointer argument.
    pub object_bytes: u32,
    /// The escape rule the analysis used: with `WholeFrame` the object extends both ways from the
    /// pointer, with `Floor` only upwards (what that rule assumes).
    pub escape_rule: EscapeRule,
    /// The analysis' facts about the function (protected slots, argument areas).
    pub frame: &'a FrameInfo,
    /// Calls to these static targets are not compared (stack-protector checks).
    pub is_check: Option<&'a dyn Fn(Va) -> bool>,
    /// The canary sources: a callee never writes them (P9), and a thread-local base register gets
    /// a value of its own, away from every other register.
    pub canary: &'a [CanarySource],
    /// Callees answer independently of their snapshot (the registers they write depend on the
    /// call's position in the run only) and never write through pointer arguments: for comparing
    /// across a pass that narrows call snapshots to the registers callees can read (the interface
    /// stage), which the snapshot-hashing oracle would see as a different call.
    pub independent_answers: bool,
}

/// A run on which the two versions behaved differently.
#[derive(Clone, Debug)]
pub struct FrameMismatch {
    pub run: u32,
    pub seed: u64,
    pub scribble: bool,
    pub difference: String,
}

impl fmt::Display for FrameMismatch {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "run {} (seed {:#x}, scribble {}): {}", self.run, self.seed, self.scribble, self.difference)
    }
}

impl std::error::Error for FrameMismatch {}

#[derive(Clone, Copy, PartialEq, Eq, Debug, Default)]
pub struct FrameCheckStats {
    pub runs: u32,
    pub events: u64,
    pub step_limited: u32,
    /// Runs not compared because the analysed version read an uninitialised slot, because the
    /// original's stack protector fired, or because the original overwrote a slot premise P8(b)
    /// keeps private.
    pub uninit_runs: u32,
}

/// The callee model of the check.
struct FrameOracle<'a> {
    inner: HashOracle,
    options: &'a FrameCheckOptions<'a>,
    /// Per call (by provenance) the end of its possible argument area, as an entry offset.
    areas: &'a [(Va, i64)],
    entry_sp: u64,
    ptr: Ty,
    scribble: bool,
    /// Hashes of what callees read, in order.
    log: Vec<u64>,
    uninit: bool,
}

fn mix(mut x: u64) -> u64 {
    x = (x ^ (x >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
    x = (x ^ (x >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
    x ^ (x >> 31)
}

impl FrameOracle<'_> {
    /// Whether absolute address `addr` is in a saved-register or canary slot.
    fn protected(&self, addr: u64) -> bool {
        let source = self.options.canary.iter().any(|source| {
            let at = match *source {
                CanarySource::Tls { offset, .. } => TLS_BASE.wrapping_add(offset),
                CanarySource::Global(a) | CanarySource::Indirect(a) => a,
            };
            addr.wrapping_sub(at) < 8
        });
        if source {
            return true;
        }
        let offset = addr.wrapping_sub(self.entry_sp) as i64;
        self.options.frame.slots.iter().any(|slot| {
            matches!(slot.kind, SlotKind::Saved(_) | SlotKind::Canary)
                && slot.base == Base::Entry
                && (slot.offset..slot.offset + i64::from(slot.size)).contains(&offset)
        })
    }

    /// Reads `[start, end)` (skipping protected bytes) into the log.
    fn read(&mut self, memory: &mut Memory, start: u64, end: u64) {
        let mut hash = mix(start);
        let mut byte = [0u8; 1];
        let mut addr = start;
        while addr != end {
            if !self.protected(addr) {
                memory.read(addr, &mut byte);
                hash = mix(hash ^ u64::from(byte[0]) ^ addr.rotate_left(17));
            }
            addr = addr.wrapping_add(1);
        }
        self.log.push(hash);
    }

    /// Overwrites `[start, end)` (skipping protected bytes) with bytes derived from `salt`.
    fn write(&self, memory: &mut Memory, start: u64, end: u64, salt: u64) {
        let mut addr = start;
        while addr != end {
            if !self.protected(addr) {
                memory.write(addr, &[mix(salt ^ addr) as u8]);
            }
            addr = addr.wrapping_add(1);
        }
    }
}

impl Oracle for FrameOracle<'_> {
    fn begin_effect(&mut self, effect: &Effect<'_>, memory: &mut Memory) {
        self.inner.begin_effect(effect, memory);
        // A stack-protector check is not compared and its removal is premise P9: it reads and
        // writes nothing here.
        if effect.direct.is_some_and(|t| self.options.is_check.is_some_and(|f| f(t))) {
            return;
        }
        let salt = self.inner.reg_after(effect, RegId(0), Ty::I64).low_u64();
        let shadow = u64::from(self.options.shadow_space);
        let sp = effect
            .regs
            .iter()
            .zip(effect.values)
            .find(|(r, _)| **r == self.options.sp)
            .map(|(_, v)| v.low_u64());
        // The callee reads its possible argument area.
        if let Some(sp) = sp {
            let area = self.areas.iter().find(|(va, _)| *va == effect.va);
            let end = area.map_or(0, |&(_, end)| self.entry_sp.wrapping_add(end as u64));
            let start = sp.wrapping_add(shadow);
            if area.is_some() && (end.wrapping_sub(start) as i64) > 0 && end.wrapping_sub(start) <= 4096 {
                self.read(memory, start, end);
                if self.scribble {
                    self.write(memory, start, end, salt);
                }
            }
            if self.scribble {
                self.write(memory, sp, sp.wrapping_add(shadow), salt ^ 1);
            }
        }
        if !self.scribble || effect.mem != fd_ir::MemEffect::ReadWrite {
            return;
        }
        let size = u64::from(self.options.object_bytes);
        for (i, (&reg, value)) in effect.regs.iter().zip(effect.values).enumerate() {
            // A clobbered register holds no pointer (P1), and the simplifier may drop it.
            let clobbered = HashOracle::clobber_value(self.inner.seed, reg, self.ptr) == *value;
            if reg == self.options.sp || value.bits() != self.ptr.bits() || clobbered {
                continue;
            }
            let p = value.low_u64();
            // Random register values that would cross the 32-bit address-space boundary
            // are not useful test pointees. The synthetic frame never reaches either end.
            if self.ptr == Ty::I32 && (p < size || p + size > 1 << 32) {
                continue;
            }
            let start = match self.options.escape_rule {
                EscapeRule::WholeFrame => p.wrapping_sub(size),
                EscapeRule::Floor => p,
            };
            let end = p.wrapping_add(size);
            self.read(memory, start, end);
            self.write(memory, start, end, salt ^ (i as u64 + 2));
        }
    }

    fn reg_after(&mut self, effect: &Effect<'_>, reg: RegId, ty: Ty) -> Value {
        if self.options.independent_answers {
            return HashOracle::clobber_value(mix(self.inner.seed ^ mix(effect.index ^ 0x5eed)), reg, ty);
        }
        self.inner.reg_after(effect, reg, ty)
    }

    fn intrinsic(&mut self, isa: &IsaDesc, id: u32, index: u64, args: &[Value], results: &mut [Value]) {
        self.inner.intrinsic(isa, id, index, args, results);
    }

    fn undef(&mut self, va: Va, reason: UndefReason, ty: Ty) -> Value {
        self.uninit |= reason == UndefReason::Uninit;
        self.inner.undef(va, reason, ty)
    }

    fn clobbered(&mut self, reg: RegId, ty: Ty) -> Value {
        self.inner.clobbered(reg, ty)
    }
}

/// Reusable buffers.
#[derive(Default)]
pub struct FrameChecker {
    interp: Interp,
    memory: Option<Memory>,
    before: Trace,
    after: Trace,
    logs: [Vec<u64>; 2],
    areas: Vec<(Va, i64)>,
    /// The private bytes of the run (P8(b)), by address: what [`preseed`] put there.
    private: Vec<(u64, u8)>,
}

impl FrameChecker {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn check(
        &mut self,
        before: &Function,
        after: &Function,
        options: &FrameCheckOptions,
    ) -> Result<FrameCheckStats, FrameMismatch> {
        let mut stats = FrameCheckStats::default();
        self.areas.clear();
        self.areas.extend(options.frame.calls.iter().map(|c| (after.inst_va(c.inst), c.area_end)));
        let mut seeds = Rng(options.seed);
        for run in 0..options.runs {
            let seed = if run == 0 { options.seed } else { seeds.next_u64() };
            let scribble = run % 2 == 1;
            match self.check_run(before, after, seed, scribble, options) {
                Ok(Some((events, limited))) => {
                    stats.runs += 1;
                    stats.events += events;
                    stats.step_limited += u32::from(limited);
                }
                Ok(None) => stats.uninit_runs += 1,
                Err(difference) => return Err(FrameMismatch { run, seed, scribble, difference }),
            }
        }
        Ok(stats)
    }

    /// The traces of the last run (before, after), as compared.
    pub fn traces(&self) -> (&Trace, &Trace) {
        (&self.before, &self.after)
    }

    /// One run. `Ok(None)`: not compared (the analysed version read an uninitialised slot).
    pub fn check_run(
        &mut self,
        before: &Function,
        after: &Function,
        seed: u64,
        scribble: bool,
        options: &FrameCheckOptions,
    ) -> Result<Option<(u64, bool)>, String> {
        let isa = before.isa();
        let mut regs = edge_biased_state(isa, seed);
        let entry_sp = stack_base(isa) + (seed % 4096) * 16;
        let tls: Vec<RegId> = options
            .canary
            .iter()
            .filter_map(|s| match *s {
                CanarySource::Tls { base, .. } => Some(base),
                _ => None,
            })
            .collect();
        let near = |value: u64, base: u64| value.wrapping_sub(base.wrapping_sub(WINDOW)) < 2 * WINDOW;
        for (index, desc) in isa.regs.iter().enumerate() {
            let reg = RegId(index as u16);
            if reg == options.sp || tls.contains(&reg) || desc.bits != isa.ptr_bits {
                continue;
            }
            let value = regs.get(reg).low_u64();
            if near(value, entry_sp) || near(value, TLS_BASE) {
                regs.set_u64(reg, value ^ if isa.ptr_bits == 32 { 1 << 28 } else { 1 << 44 });
            }
        }
        regs.set_u64(options.sp, entry_sp);
        for &base in &tls {
            regs.set_u64(base, TLS_BASE);
        }
        let memory = self.memory.get_or_insert_with(|| Memory::new(seed));
        let mut uninit = false;
        for (i, (func, trace)) in
            [(before, &mut self.before), (after, &mut self.after)].into_iter().enumerate()
        {
            memory.reset(seed);
            if i == 0 {
                private_bytes(memory, options.frame, &regs, entry_sp, &mut self.private);
            }
            for &(addr, byte) in &self.private {
                memory.write(addr, &[byte]);
            }
            let mut inner = HashOracle::new(seed);
            inner.scribble = false;
            let log = core::mem::take(&mut self.logs[i]);
            let areas = &self.areas;
            let scribble = scribble && !options.independent_answers;
            let mut oracle = FrameOracle {
                inner,
                options,
                areas,
                entry_sp,
                ptr: isa.ptr_ty(),
                scribble,
                log,
                uninit: false,
            };
            oracle.log.clear();
            self.interp.run(func, &regs, memory, &mut oracle, options.step_limit, trace);
            uninit |= i == 1 && oracle.uninit;
            self.logs[i] = oracle.log;
        }
        // A run in which the original's stack protector fires violates premise P9: the inputs made
        // the function overflow a buffer. Not compared either.
        let fired = self.before.events.windows(2).any(|pair| {
            matches!(pair[0].kind, EventKind::Call { direct: Some(t), .. } if options.is_check.is_some_and(|f| f(t)))
                && pair[1].kind == EventKind::NoReturn
        });
        if uninit || fired || self.strays_onto_private() {
            return Ok(None);
        }
        // Stores into the stack window are not compared (promotion removes them), nor calls of
        // stack-protector checks; they are dropped first so that a run cut at the step limit is
        // compared on what both sides got to.
        let window = entry_sp.wrapping_sub(WINDOW)..entry_sp.wrapping_add(WINDOW);
        let is_check = options.is_check;
        for trace in [&mut self.before, &mut self.after] {
            trace.events.retain(|e| match e.kind {
                EventKind::Store { addr, .. } => !window.contains(&addr),
                EventKind::Call { direct: Some(t), .. } => !is_check.is_some_and(|f| f(t)),
                _ => true,
            });
        }
        let limited =
            |trace: &Trace| matches!(trace.events.last().map(|e| &e.kind), Some(EventKind::StepLimit));
        let step_limited = limited(&self.before) || limited(&self.after);
        let [left, right] = &mut self.logs;
        if step_limited {
            let common = [&self.before, &self.after]
                .iter()
                .map(|trace| trace.events.len() - usize::from(limited(trace)))
                .min()
                .unwrap_or(0);
            self.before.events.truncate(common);
            self.after.events.truncate(common);
            let logs = left.len().min(right.len());
            left.truncate(logs);
            right.truncate(logs);
        }
        let compare =
            TraceCompare { common_registers_only: true, ignore_stores: None, dropped_clobbers: Some(seed) };
        if let Some(difference) = self.before.first_difference(&self.after, &compare, isa) {
            return Err(difference);
        }
        if left != right {
            let at = left
                .iter()
                .zip(right.iter())
                .position(|(a, b)| a != b)
                .unwrap_or(left.len().min(right.len()));
            return Err(format!("callee observation {at} differs (of {} / {})", left.len(), right.len()));
        }
        Ok(Some((self.before.events.len() as u64, step_limited)))
    }
}

impl FrameChecker {
    /// Whether the original stored, in the last run, into a byte of a saved-register or canary
    /// slot a value other than what the slot holds. Its own stores there write that value (the
    /// entry value of the saved register, the canary), so such a store went through a pointer
    /// that strayed out of its object on the random inputs: premise P8(b) excludes it, and the
    /// promoted version, which no longer stores the saved value back, reads the stray bytes.
    fn strays_onto_private(&self) -> bool {
        if self.private.is_empty() {
            return false;
        }
        self.before.events.iter().any(|e| {
            let EventKind::Store { addr, value } = e.kind else { return false };
            let limbs = value.limbs();
            (0..u64::from(value.bits() / 8)).any(|i| {
                let at = addr.wrapping_add(i);
                let byte = limbs.get((i / 8) as usize).map_or(0, |limb| (limb >> (8 * (i % 8))) as u8);
                self.private
                    .binary_search_by_key(&at, |&(a, _)| a)
                    .is_ok_and(|k| self.private.get(k).is_some_and(|&(_, b)| b != byte))
            })
        })
    }
}

/// The bytes of the saved-register slots (the entry values the original stores there) and of the
/// canary slot (the canary), sorted by address, which are written before a run of either
/// version. The promoted version stores nothing there, so without this an access the function
/// makes through an unclassified pointer that strays onto those slots (an out-of-bounds read on
/// random inputs, which premise P8(b) excludes) would differ.
fn private_bytes(
    memory: &mut Memory,
    frame: &FrameInfo,
    regs: &RegState,
    entry_sp: u64,
    out: &mut Vec<(u64, u8)>,
) {
    out.clear();
    let mut put = |offset: i64, value: Value, size: u32| {
        let limbs = value.limbs();
        let addr = entry_sp.wrapping_add(offset as u64);
        for i in 0..size as usize {
            let byte = limbs.get(i / 8).map_or(0, |limb| (limb >> (8 * (i % 8))) as u8);
            out.push((addr.wrapping_add(i as u64), byte));
        }
    };
    for slot in &frame.slots {
        if let (SlotKind::Saved(reg), Base::Entry) = (slot.kind, slot.base) {
            put(slot.offset, regs.get(reg), slot.size);
        }
    }
    if let Some(canary) = frame.canary {
        let value = match canary.source {
            CanarySource::Tls { offset, .. } => memory.load(TLS_BASE.wrapping_add(offset), Ty::I64),
            CanarySource::Global(a) => memory.load(a, Ty::I64),
            CanarySource::Indirect(a) => {
                let pointer = memory.load(a, Ty::I64).low_u64();
                memory.load(pointer, Ty::I64)
            }
        };
        let mask = canary.mask.map_or(0, |m| entry_sp.wrapping_add(m as u64));
        put(canary.offset, Value::new(Ty::I64, value.low_u64() ^ mask), 8);
    }
    out.sort_unstable_by_key(|&(a, _)| a);
    out.dedup_by_key(|&mut (a, _)| a);
}

/// The register state a run of [`FrameChecker`] uses for `seed` (for reproducing a failure).
pub fn run_state(isa: &IsaDesc, sp: RegId, seed: u64) -> RegState {
    let mut regs = edge_biased_state(isa, seed);
    regs.set_u64(sp, stack_base(isa) + (seed % 4096) * 16);
    regs
}

fn stack_base(isa: &IsaDesc) -> u64 {
    if isa.ptr_bits == 32 { 0x7ffd_000c } else { STACK_BASE }
}
