//! The exit state of every register, joined over the returning exits: preserved, written or
//! clobbered (INTERFACE.md section 2).

use fd_ir::{AbiDesc, Cfg, Function, Inst, Op, RegClass, RegId, RegSet, UndefReason};

use super::{Callee, InterfaceContext};
use crate::stack::FrameInfo;

/// What one register holds at one exit, from the least to the most a caller must allow for.
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Debug)]
pub(crate) enum Kind {
    /// Its value at function entry.
    Entry,
    /// Its own `undef.clobber` (nothing meaningful), or a mix of that and its entry value.
    Clobber,
    /// Anything else: a value a caller may read.
    Value,
    /// Not visible (not in the snapshot, an unresolved jump): the ABI's default applies.
    Unknown,
}

/// One exit the interface stage looks at.
#[derive(Clone, Copy, Debug)]
pub(crate) struct Exit {
    pub(crate) inst: Inst,
    pub(crate) tail: bool,
    /// An unresolved jump: every register is `Unknown` there.
    pub(crate) unknown: bool,
    /// For a tail call: the tail callee's write and clobber sets (what it does to the registers
    /// it does not preserve).
    pub(crate) callee_writes: RegSet,
    pub(crate) callee_clobbers: RegSet,
    /// The tail callee's sets are an assumption of a fixpoint round (`Callee::Opaque`): a
    /// register it clobbers keeps the kind of the snapshot's value when that is higher, so that
    /// the exit state only grows with the assumption (INTERFACE.md section 2).
    pub(crate) assumed: bool,
}

/// Buffers of [`kind_of`].
#[derive(Default)]
pub(crate) struct Walk {
    pub(crate) visited: Vec<Inst>,
    pub(crate) stack: Vec<Inst>,
    /// Parallel to `stack` for the walks that need it: the block at whose end the value is.
    pub(crate) at: Vec<fd_ir::Block>,
}

#[derive(Default)]
pub(crate) struct ExitScratch {
    pub(crate) walk: Walk,
    pub(crate) exits: Vec<Exit>,
}

/// The joined exit state.
#[derive(Clone, Copy, Debug, Default)]
pub(crate) struct Exits {
    pub(crate) writes: RegSet,
    pub(crate) clobbers: RegSet,
    pub(crate) has_ijump: bool,
    /// Returning exits (`Return`, and tail calls to callees that return).
    pub(crate) returning: u32,
    /// Registers that hold a `Value` at every returning exit.
    pub(crate) value_everywhere: RegSet,
    /// Registers that hold their entry value or a clobbered value at some returning exit.
    pub(crate) void_somewhere: RegSet,
    /// Registers that hold another call's result (a `calldef` of themselves, or a tail callee's
    /// write) at some returning exit.
    pub(crate) forwarded: RegSet,
    /// Callee-saved registers some exit reloads from an unpromoted saved-register slot
    /// (`ExitFrame::restored`): preserved by premises P1 and P8(b), not by proof.
    pub(crate) restored: RegSet,
    pub(crate) stack_dependent_writes: RegSet,
}

/// Largest number of values `kind_of` walks through block parameters.
const WALK_LIMIT: usize = 64;

/// What `value`, found in `reg`'s slot of an exit snapshot, is for `reg`. Through block parameters:
/// every leaf the entry value → `Entry`; leaves entry or own clobber only → `Clobber`; anything else
/// (or too many values) → `Value`. `forwarded` is set when a leaf is a `calldef` of `reg`.
pub(crate) fn kind_of(
    func: &Function,
    cfg: &Cfg,
    value: Inst,
    reg: RegId,
    scratch: &mut Walk,
    forwarded: &mut bool,
) -> Kind {
    scratch.visited.clear();
    scratch.stack.clear();
    scratch.stack.push(value);
    let (mut entry, mut clobber) = (false, false);
    while let Some(v) = scratch.stack.pop() {
        if scratch.visited.contains(&v) {
            continue;
        }
        if scratch.visited.len() >= WALK_LIMIT {
            return Kind::Value;
        }
        scratch.visited.push(v);
        let data = func.inst(v);
        match data.op {
            Op::EntryReg if data.reg() == reg => entry = true,
            Op::Undef if data.undef_reason() == UndefReason::Clobber && data.reg() == reg => clobber = true,
            Op::Param => {
                let Some(block) = func.inst_block(v) else { return Kind::Value };
                let Some(index) = func.block_params(block).position(|p| p == v) else { return Kind::Value };
                for (&pred, &edge) in cfg.preds(block).iter().zip(cfg.pred_edges(block)) {
                    if !cfg.is_reachable(pred) {
                        continue;
                    }
                    match func.edge_args(edge).get(index) {
                        Some(&arg) => scratch.stack.push(arg),
                        None => return Kind::Value,
                    }
                }
            }
            Op::CallDef if data.reg() == reg => {
                *forwarded = true;
                return Kind::Value;
            }
            _ => return Kind::Value,
        }
    }
    match (entry, clobber) {
        (true, false) => Kind::Entry,
        (_, true) => Kind::Clobber,
        // A parameter cycle with no leaf (unreachable in practice): nothing is known.
        (false, false) => Kind::Value,
    }
}

/// A direct return load from an IA-32 stack address that may depend on a call's unknown ESP.
/// This is an explanation for retaining an output, not proof of where the load came from.
fn stack_dependent_load(func: &Function, cfg: &Cfg, sp: RegId, value: Inst, walk: &mut Walk) -> bool {
    if func.op(value) != Op::Load {
        return false;
    }
    walk.visited.clear();
    walk.stack.clear();
    walk.stack.push(func.args(value)[0]);
    let mut depends = false;
    while let Some(v) = walk.stack.pop() {
        if walk.visited.contains(&v) {
            continue;
        }
        if walk.visited.len() >= WALK_LIMIT {
            return false;
        }
        walk.visited.push(v);
        let data = func.inst(v);
        match data.op {
            Op::EntryReg if data.reg() == sp => {}
            Op::CallDef if data.reg() == sp => depends = true,
            Op::Add | Op::Sub if data.lane().bits() == 0 => {
                let args = func.args(v);
                if func.const_u64(args[1]).is_some() {
                    walk.stack.push(args[0]);
                } else if data.op == Op::Add && func.const_u64(args[0]).is_some() {
                    walk.stack.push(args[1]);
                } else {
                    return false;
                }
            }
            Op::Param => {
                let Some(block) = func.inst_block(v) else { return false };
                let Some(index) = func.block_params(block).position(|p| p == v) else { return false };
                for (&pred, &edge) in cfg.preds(block).iter().zip(cfg.pred_edges(block)) {
                    if !cfg.is_reachable(pred) {
                        continue;
                    }
                    let Some(&arg) = func.edge_args(edge).get(index) else { return false };
                    walk.stack.push(arg);
                }
            }
            _ => return false,
        }
    }
    depends
}

/// The registers whose exit state the summary decides: every register a call may change and
/// every callee-saved register, except the stack pointer and the status flags (a call always
/// clobbers those).
pub(crate) fn tracked(func: &Function, abi: &AbiDesc) -> RegSet {
    let mut set = abi.call_clobbers.union(abi.callee_saved);
    set.remove(abi.sp);
    for reg in set.iter() {
        if func.isa().reg(reg).is_some_and(|d| d.class == RegClass::Flag) {
            set.remove(reg);
        }
    }
    set
}

/// The write and clobber sets of a call to an unknown callee, as the lifter uses them.
pub(crate) fn unknown_sets(abi: &AbiDesc, ctx: &InterfaceContext) -> (RegSet, RegSet) {
    ctx.unknown_call.unwrap_or_else(|| abi.call_site_sets())
}

/// Collects the exits and joins the exit state of every register.
pub(crate) fn classify(
    func: &Function,
    cfg: &Cfg,
    abi: &AbiDesc,
    ctx: &InterfaceContext,
    frame: &FrameInfo,
    scratch: &mut ExitScratch,
) -> Exits {
    let (dflt_writes, dflt_clobbers) = unknown_sets(abi, ctx);
    let tracked = tracked(func, abi);
    let mut out = Exits::default();
    scratch.exits.clear();
    for &block in cfg.rpo() {
        let Some(term) = func.terminator(block) else { continue };
        match func.op(term) {
            Op::Return => scratch.exits.push(Exit {
                inst: term,
                tail: false,
                unknown: false,
                callee_writes: RegSet::EMPTY,
                callee_clobbers: RegSet::EMPTY,
                assumed: false,
            }),
            Op::TailCall => {
                let site = func.site(func.inst(term).site());
                let callee =
                    ctx.callees.map_or(Callee::Unknown, |c| c.callee(func.inst_va(term), site.target, true));
                let (writes, clobbers, noreturn, assumed) = match callee {
                    Callee::Summary(s, _) if s.known => (s.writes, s.clobbers, s.noreturn, false),
                    Callee::Opaque(s) => (s.writes, s.clobbers, s.noreturn, true),
                    Callee::Proto(p, _) => (p.writes, p.clobbers, p.noreturn, false),
                    _ => (dflt_writes, dflt_clobbers, false, false),
                };
                if !noreturn {
                    scratch.exits.push(Exit {
                        inst: term,
                        tail: true,
                        unknown: false,
                        callee_writes: writes,
                        callee_clobbers: clobbers,
                        assumed,
                    });
                }
            }
            Op::IndirectJump => {
                // The continuation is unknown code: it may return to this function's caller.
                out.has_ijump = true;
                scratch.exits.push(Exit {
                    inst: term,
                    tail: true,
                    unknown: true,
                    callee_writes: RegSet::EMPTY,
                    callee_clobbers: RegSet::EMPTY,
                    assumed: false,
                });
            }
            _ => {}
        }
    }
    out.returning = scratch.exits.len() as u32;

    // A register the function never writes holds its entry value at a return, listed or not.
    let unwritten = ctx.written.map_or(RegSet::EMPTY, |w| tracked.difference(w));
    // Per register: seen at some exit as each kind; `Entry` at every exit.
    let mut seen = Seen { all_entry: tracked, value_everywhere: tracked, ..Seen::default() };
    let mut stack_dependent_writes = RegSet::EMPTY;
    let mut other_changes = RegSet::EMPTY;
    // `FrameInfo::exits` lists the exits in the order this walk meets them, mostly: a cursor
    // makes the lookup linear in the usual case.
    let mut exit_cursor = 0;
    for exit in &scratch.exits {
        let data = func.inst(exit.inst);
        let reads = func.site_reads(data.site());
        let args = func.args(exit.inst);
        let head = args.len() - reads.len();
        let exit_frame = frame
            .exits
            .get(exit_cursor..)
            .and_then(|rest| rest.iter().position(|e| e.inst == exit.inst).map(|p| (p, rest[p])))
            .map_or_else(
                || frame.exits.iter().find(|e| e.inst == exit.inst).copied(),
                |(p, found)| {
                    exit_cursor += p + 1;
                    Some(found)
                },
            );
        let preserved_by_stack = exit_frame.map_or(RegSet::EMPTY, |e| e.preserved);
        // Reloaded from its saved-register slot, which the stack stage could not promote: not
        // proven, and no proof of the contrary either. Premises P1 and P8(b) say the register
        // holds its entry value, as they do for a callee without a summary.
        let restored = exit_frame.map_or(RegSet::EMPTY, |e| e.restored);
        out.restored = out.restored.union(restored);
        for reg in tracked.iter() {
            let mut forwarded = false;
            // What the exit's own snapshot says `reg` holds.
            let mut visible = |forwarded: &mut bool| {
                if restored.contains(reg) {
                    Kind::Entry
                } else if let Some(i) = reads.iter().position(|&r| r == reg) {
                    kind_of(func, cfg, args[head + i], reg, &mut scratch.walk, forwarded)
                } else if preserved_by_stack.contains(reg) || unwritten.contains(reg) {
                    Kind::Entry
                } else {
                    Kind::Unknown
                }
            };
            let kind = if exit.unknown {
                Kind::Unknown
            } else if exit.tail && exit.callee_writes.contains(reg) {
                forwarded = true;
                Kind::Value
            } else if exit.tail && exit.callee_clobbers.contains(reg) {
                if exit.assumed { visible(&mut forwarded).max(Kind::Clobber) } else { Kind::Clobber }
            } else {
                visible(&mut forwarded)
            };
            seen.record(reg, kind, forwarded);
            if func.isa().ptr_bits == 32 && abi.callee_saved.contains(reg) && kind != Kind::Entry {
                if !exit.tail
                    && kind == Kind::Value
                    && reads.iter().position(|&r| r == reg).is_some_and(|i| {
                        stack_dependent_load(func, cfg, abi.sp, args[head + i], &mut scratch.walk)
                    })
                {
                    stack_dependent_writes.insert(reg);
                } else {
                    other_changes.insert(reg);
                }
            }
        }
    }
    let Seen { all_entry, any_value, any_unknown, any_clobber, any_void, value_everywhere, forwarded } = seen;

    if out.returning == 0 {
        // No exit to look at (the function does not return, or returns only through an unresolved
        // jump or a path the graph lacks): the ABI's defaults, as for an unknown callee.
        out.writes = dflt_writes;
        out.clobbers = dflt_clobbers;
        return out;
    }
    // The ABI's defaults (premise P1), refined only by what the exits prove: a register holding
    // its entry value at every exit is preserved; a result register that holds no value at any
    // exit is clobbered; a callee-saved register not proven preserved is written (whatever it
    // holds, it is not claimed to be the caller's value). A volatile register that is not a
    // result is clobbered as for any callee: the code after a call does not depend on it.
    let mut writes = RegSet::EMPTY;
    let mut clobbers = RegSet::EMPTY;
    for reg in tracked.iter() {
        if all_entry.contains(reg) {
            continue;
        }
        if abi.callee_saved.contains(reg) {
            if any_value.contains(reg) || any_clobber.contains(reg) {
                writes.insert(reg);
            }
            // Otherwise `Entry` at every visible exit and unknown only after an unresolved jump:
            // preserved by P1 there (code nothing is known about preserves the callee-saved
            // registers, as an unknown callee does).
        } else if dflt_writes.contains(reg) {
            if any_value.contains(reg) || any_unknown.contains(reg) {
                writes.insert(reg);
            } else {
                clobbers.insert(reg);
            }
        } else {
            clobbers.insert(reg);
        }
    }
    // A register no call may change and the function does not track (direction flag, MXCSR,
    // segment bases): preserved as the ABI says (premises P2, P3). The status flags: clobbered.
    let untracked = abi.call_clobbers.difference(tracked);
    writes = writes.union(untracked.intersection(dflt_writes));
    clobbers = clobbers.union(untracked.difference(dflt_writes));
    out.writes = writes;
    out.stack_dependent_writes = stack_dependent_writes.difference(other_changes);
    out.clobbers = clobbers.difference(writes);
    out.value_everywhere = value_everywhere;
    out.void_somewhere = any_void;
    out.forwarded = forwarded;
    out
}

/// Accumulates the kinds seen per register over the exits.
#[derive(Default)]
struct Seen {
    all_entry: RegSet,
    any_value: RegSet,
    any_unknown: RegSet,
    any_clobber: RegSet,
    any_void: RegSet,
    value_everywhere: RegSet,
    forwarded: RegSet,
}

impl Seen {
    fn record(&mut self, reg: RegId, kind: Kind, forwarded: bool) {
        if kind != Kind::Entry {
            self.all_entry.remove(reg);
        }
        if kind != Kind::Value {
            self.value_everywhere.remove(reg);
        }
        match kind {
            Kind::Value => self.any_value.insert(reg),
            Kind::Unknown => self.any_unknown.insert(reg),
            Kind::Clobber => {
                self.any_void.insert(reg);
                self.any_clobber.insert(reg)
            }
            Kind::Entry => self.any_void.insert(reg),
        };
        if forwarded {
            self.forwarded.insert(reg);
        }
    }
}
