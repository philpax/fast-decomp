//! `FrameInfo`: what the stack analysis found out about one function, as plain data.
//!
//! Offsets are relative to `entry_sp`, the stack pointer at function entry (which points at the return
//! address), unless noted. Everything here is cleared and refilled for each function, so one
//! `FrameInfo` per worker thread serves every function without allocating in steady state.

use fd_core::Diagnostic;
use fd_ir::{Function, Inst, RegId, RegSet};

use super::CanarySource;

/// What an offset is relative to.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Base {
    /// `entry_sp`.
    Entry,
    /// The `k`-th realigned base (`and rsp, -2^j`, in order of discovery): a value somewhere in
    /// `entry_sp + [lo, hi]` of `FrameInfo::aligned_bases[k]`.
    Aligned(u8),
}

/// A realigned frame base: `entry_sp + lo <= base <= entry_sp + hi`.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct AlignedBase {
    /// The `and` instruction that computes it.
    pub inst: Inst,
    pub lo: i64,
    pub hi: i64,
}

/// Why a slot was not promoted and stays in memory.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum MemoryReason {
    /// Relative to a realigned base, or several bases.
    Aligned,
    /// Overlaps the return address.
    ReturnAddress,
    /// Wider than 64 bytes, or a store that does not write the whole slot (partial overlaps, mixed
    /// widths).
    Shape,
    /// An overlapping checked write, or one whose range is unknown.
    CheckedWrite,
    /// A frame address escapes and the escape rule lets it reach this slot.
    Escaped,
    /// Live across a call while (partly) below its stack pointer or in its shadow space.
    BelowCall,
    /// The entry block has predecessors, so entry values cannot be merged: nothing is promoted.
    EntryLoop,
}

/// What a slot is.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum SlotKind {
    /// Holds the entry value of a callee-saved register (a push or a `mov` save); promoted.
    Saved(RegId),
    /// The stack-protector slot whose stores and checks were removed (premise P9).
    Canary,
    /// Became SSA values: its loads and its unobservable stores are gone from the IR.
    Promoted,
    /// Stays memory; its accesses remain in the IR (the emitter prints them as a named local).
    Memory(MemoryReason),
}

/// Where a slot lies.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Area {
    /// Below `entry_sp`: this function's frame.
    Local,
    /// The return address.
    ReturnAddress,
    /// The Win64 home area (`entry_sp + 8 .. + 8 + shadow`), owned by this function.
    Home,
    /// Incoming stack arguments (above the return address and the home area).
    Incoming,
}

/// One slot: a maximal group of accesses whose ranges overlap.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct Slot {
    pub base: Base,
    /// Offset of the lowest byte from the base, and size of the range in bytes.
    pub offset: i64,
    pub size: u32,
    pub kind: SlotKind,
    pub area: Area,
    pub loads: u32,
    pub stores: u32,
    /// Some call has a prepared stack argument in this slot (see [`CallFrame`]).
    pub outgoing: bool,
}

/// How an exit leaves the stack.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Balance {
    /// The stack pointer is where the ABI says (`entry_sp + return_address_bytes + return_pop` at a return,
    /// `entry_sp` at a tail call); it was removed from the snapshot.
    Balanced,
    /// The stack pointer is a known offset other than that; it stays in the snapshot.
    Offset(i64),
    /// The stack pointer is not provable; it stays in the snapshot.
    Unknown,
}

/// One `Return` or `TailCall`.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct ExitFrame {
    pub inst: Inst,
    pub tail_call: bool,
    pub balance: Balance,
    /// Callee-saved registers removed from this exit's snapshot because they hold their entry value.
    pub preserved: RegSet,
    /// Snapshot registers (kept) that hold `undef.clobber` of themselves: left by a call, not a
    /// result. For the interface stage, which decides results.
    pub clobbered: RegSet,
    /// Callee-saved registers (kept in the snapshot) that this exit reloads from a frame slot of
    /// the shape of their saved-register slot (every store of the slot writes the register's
    /// entry value) that could not be promoted: an escape points at it, or it is not a slot on
    /// the entry base. Not proven to hold the entry value; by premises P1 and P8(b) they do, and
    /// the interface stage says so (INTERFACE.md section 2).
    pub restored: RegSet,
}

/// A prepared stack argument candidate of a call: the latest store to an argument position.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct StackArg {
    /// Offset of the position from entry SP, or from the call's SP if `CallFrame::relative`.
    pub offset: i64,
    /// Bytes stored (at most 8).
    pub size: u32,
    /// The stored value and the store, which stays in the IR.
    pub value: Inst,
    pub store: Inst,
    /// Nothing but the call can read what the store writes: its slot is never loaded and no
    /// frame address that escapes points into it, so the store would be dead if it were no
    /// argument. (A slot whose address is taken, a temporary passed by reference, is not.)
    pub only_argument: bool,
}

/// The stack facts of one `Call`.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct CallFrame {
    pub inst: Inst,
    /// Entry offset of the stack pointer at the call, when provable on the entry base.
    pub sp: Option<i64>,
    /// The call has no exact entry SP offset: the offsets of `args` are from the call's SP.
    pub relative: bool,
    /// For calls with an entry offset only, bit `k`: some store writes at or covers
    /// `sp + shadow + stride * k` exactly (whether or not it reaches the call).
    pub written: u32,
    /// IA-32 with unknown entry SP: bit `k` marks a full word written at call SP + 4*k
    /// in this block, after any earlier call or opaque effect. The stored value need not reach.
    pub relative_words: u32,
    /// The call's prepared stack arguments: `FrameInfo::stack_args[args.0 .. args.0 + args.1]`, in
    /// argument order; a position without a store is left out.
    pub args: (u32, u32),
    /// Upper end (exclusive entry offset) of the possible argument area: the lowest slot live after
    /// the call, capped at 0.
    pub area_end: i64,
}

/// An incoming stack slot whose entry value is read or may be observed through its address.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct StackInput {
    pub offset: i64,
    pub size: u32,
    pub area: Area,
    /// Inferred from the address escaping, without a direct read establishing its width.
    pub address_only: bool,
    /// The canonical entry load (`load(entry_sp + offset)` at the start of the entry block) when the
    /// slot was promoted; `None` when it stays memory.
    pub load: Option<Inst>,
}

/// The function's stack protector, when one was recognised and removed (premise P9).
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct Canary {
    /// Entry offset of the canary slot.
    pub offset: i64,
    /// Checks removed.
    pub checks: u32,
    pub source: CanarySource,
    /// The canary is stored xored with the frame address `entry_sp + mask` (MSVC, mingw-clang).
    pub mask: Option<i64>,
}

/// Premises a promotion or removal relied on (ARCHITECTURE.md numbering).
#[derive(Clone, Copy, PartialEq, Eq, Debug, Default)]
pub struct Premises {
    /// P4/P8(a): promotion or a reaching stack argument relied on a callee's frame ownership.
    pub call_frame: bool,
    /// P8(b): a saved-register slot was promoted while a frame address escapes, or its store removed.
    pub compiler_slots: bool,
    /// P1/P8(b): an exit reloads a callee-saved register from its saved-register slot, which was
    /// not promoted (`ExitFrame::restored`): the register is called preserved by those premises.
    pub reloaded_saves: bool,
    /// P8(c) with the floor rule: a slot below an escape's floor was promoted.
    pub escape_floor: bool,
    /// P9: a stack protector was removed.
    pub protector: bool,
}

/// Everything the stack analysis records about one function.
#[derive(Clone, Debug, Default)]
pub struct FrameInfo {
    /// Bytes from `entry_sp` down to the lowest provable stack pointer or access (0 for a function
    /// that touches nothing below its entry).
    pub frame_size: u64,
    /// The stack pointer becomes unprovable somewhere (dynamic allocation, an unknown effect writes it).
    pub dynamic: bool,
    pub aligned_bases: Vec<AlignedBase>,
    /// Slots by base, then offset.
    pub slots: Vec<Slot>,
    /// Some frame address escapes; `escape_floor` is the lowest floor (`None`: unbounded or none).
    pub escaped: bool,
    pub escape_floor: Option<i64>,
    /// Loads and stores through stack-derived addresses that are not provable offsets.
    pub unclassified_accesses: u32,
    /// Callee-saved registers equal to their entry value at every exit (no `IndirectJump` exists).
    pub preserved: RegSet,
    pub exits: Vec<ExitFrame>,
    /// Every exit is balanced (and there is at least one exit).
    pub balanced: bool,
    /// IA-32 leaf with no accesses through its stack pointer outside its locals, no other
    /// stores or opaque effects, and no escaping stack address. Does not prove cleanup.
    pub(crate) local_stack_leaf: bool,
    pub calls: Vec<CallFrame>,
    /// The tail calls made with the stack pointer at its entry value: `sp` is the offset a
    /// call instruction there would have (`return_address_bytes`), so that an argument's
    /// position is computed as for a call, and `args` the stores into the function's own
    /// incoming argument slots, which are the tail callee's (STACK.md section 5).
    pub tail_calls: Vec<CallFrame>,
    pub stack_args: Vec<StackArg>,
    pub inputs: Vec<StackInput>,
    /// A read of the first IA-32 incoming word on a bounded entry prefix, not a global
    /// classification of the load. Only used for presentation.
    pub first_stack_read_witness: Option<Inst>,
    pub canary: Option<Canary>,
    pub premises: Premises,
    pub diagnostics: Vec<Diagnostic>,
}

impl FrameInfo {
    pub fn clear(&mut self) {
        self.frame_size = 0;
        self.dynamic = false;
        self.aligned_bases.clear();
        self.slots.clear();
        self.escaped = false;
        self.escape_floor = None;
        self.unclassified_accesses = 0;
        self.preserved = RegSet::EMPTY;
        self.exits.clear();
        self.balanced = false;
        self.local_stack_leaf = false;
        self.calls.clear();
        self.tail_calls.clear();
        self.stack_args.clear();
        self.inputs.clear();
        self.first_stack_read_witness = None;
        self.canary = None;
        self.premises = Premises::default();
        self.diagnostics.clear();
    }

    /// Drops what refers to instructions that are gone (re-simplification removed them: an exit in
    /// a block that became unreachable, a canonical input load nothing uses) and re-reads the stored
    /// values of the stack arguments, which simplification may have replaced by equal ones.
    pub fn retain_live(&mut self, func: &Function) {
        let live = |inst: Inst| func.inst_block(inst).is_some();
        self.exits.retain(|exit| live(exit.inst));
        self.calls.retain(|call| live(call.inst));
        for arg in &mut self.stack_args {
            if live(arg.store) {
                arg.value = func.args(arg.store)[1];
            }
        }
        for call in &mut self.calls {
            let (start, len) = (call.args.0 as usize, call.args.1 as usize);
            let args = self.stack_args.get(start..start + len).unwrap_or(&[]);
            call.args.1 = args.iter().take_while(|arg| live(arg.store)).count() as u32;
        }
        self.inputs.retain(|input| input.load.is_none_or(live));
        self.first_stack_read_witness = self.first_stack_read_witness.filter(|&inst| live(inst));
    }

    /// The prepared stack arguments of `call`.
    pub fn call_args(&self, call: &CallFrame) -> &[StackArg] {
        let (start, len) = (call.args.0 as usize, call.args.1 as usize);
        self.stack_args.get(start..start + len).unwrap_or(&[])
    }
}
