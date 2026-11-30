//! Exits (preserved registers, balance, snapshot narrowing) and call-site stack facts. STACK.md
//! sections 4 and 5.

use fd_core::{DiagCode, Diagnostic};
use fd_ir::{AbiDesc, Cfg, Function, Inst, Op, RegId, RegSet, Ty, UndefReason};

use super::classify::Val;
use super::frame::{Balance, CallFrame, ExitFrame, FrameInfo, StackArg};
use super::live::Liveness;
use super::slots::{Scan, SiteKind};
use crate::interface::{Callee, CalleeFacts, Evidence};
use crate::signed_const;

#[derive(Default)]
pub(crate) struct ExitScratch {
    regs: Vec<RegId>,
    operands: Vec<Inst>,
    old_regs: Vec<RegId>,
    old_values: Vec<Inst>,
    visited: Vec<Inst>,
    stack: Vec<Inst>,
    stored: Vec<i64>,
    walk: Vec<(fd_ir::Block, u32, Option<Inst>)>,
    seen: Vec<(fd_ir::Block, u32)>,
    reach: [Reach; MAX_POSITIONS],
}

/// Largest number of values `holds_entry` looks at.
const ENTRY_WALK_LIMIT: usize = 64;

fn class(vals: &[Val], inst: Inst) -> Val {
    vals.get(inst.index()).copied().unwrap_or(Val::None)
}

/// Whether `value` is `EntryReg reg`, directly or through block parameters all of whose arguments
/// are (parameters that only receive each other and that value included).
fn holds_entry(func: &Function, cfg: &Cfg, value: Inst, reg: RegId, scratch: &mut ExitScratch) -> bool {
    scratch.visited.clear();
    scratch.stack.clear();
    scratch.stack.push(value);
    while let Some(v) = scratch.stack.pop() {
        if scratch.visited.contains(&v) {
            continue;
        }
        if scratch.visited.len() >= ENTRY_WALK_LIMIT {
            return false;
        }
        scratch.visited.push(v);
        let data = func.inst(v);
        match data.op {
            Op::EntryReg if data.reg() == reg => {}
            Op::Param => {
                let Some(block) = func.inst_block(v) else { return false };
                let Some(index) = func.block_params(block).position(|p| p == v) else { return false };
                for (&pred, &edge) in cfg.preds(block).iter().zip(cfg.pred_edges(block)) {
                    if !cfg.is_reachable(pred) {
                        continue;
                    }
                    match func.edge_args(edge).get(index) {
                        Some(&arg) => scratch.stack.push(arg),
                        None => return false,
                    }
                }
            }
            _ => return false,
        }
    }
    true
}

/// Whether `value`, found in the callee-saved `reg`'s slot of an exit, is a reload of `reg` from
/// a frame slot of the shape of its saved-register slot (`save_shaped`), directly or through
/// block parameters whose other arguments are such reloads or `EntryReg reg`.
fn reloads_saved(
    func: &Function,
    cfg: &Cfg,
    abi: &AbiDesc,
    scan: &Scan,
    value: Inst,
    reg: RegId,
    scratch: &mut ExitScratch,
) -> bool {
    scratch.visited.clear();
    scratch.stack.clear();
    scratch.stack.push(value);
    let mut reload = false;
    while let Some(v) = scratch.stack.pop() {
        if scratch.visited.contains(&v) {
            continue;
        }
        if scratch.visited.len() >= ENTRY_WALK_LIMIT {
            return false;
        }
        scratch.visited.push(v);
        let data = func.inst(v);
        match data.op {
            Op::EntryReg if data.reg() == reg => {}
            Op::Load => {
                let saved = scan.access(v).and_then(|a| super::save_shaped(func, abi, scan, a.slot));
                if saved != Some(reg) {
                    return false;
                }
                reload = true;
            }
            Op::Param => {
                let Some(block) = func.inst_block(v) else { return false };
                let Some(index) = func.block_params(block).position(|p| p == v) else { return false };
                for (&pred, &edge) in cfg.preds(block).iter().zip(cfg.pred_edges(block)) {
                    if !cfg.is_reachable(pred) {
                        continue;
                    }
                    match func.edge_args(edge).get(index) {
                        Some(&arg) => scratch.stack.push(arg),
                        None => return false,
                    }
                }
            }
            _ => return false,
        }
    }
    reload
}

/// Narrows the `Return` and `TailCall` snapshots and records `FrameInfo::exits`, `preserved` and
/// `balanced`. `cfg` must describe `func` as it is now (edges unchanged by promotion).
pub(crate) fn narrow_exits(
    func: &mut Function,
    cfg: &Cfg,
    abi: &AbiDesc,
    vals: &[Val],
    scan: &Scan,
    out: &mut FrameInfo,
    scratch: &mut ExitScratch,
) {
    let rab = i64::from(abi.return_address_bytes);
    let mut preserved_everywhere = abi.callee_saved;
    let mut balanced = true;
    let mut has_ijump = false;
    for site in &scan.sites {
        let tail_call = match site.kind {
            SiteKind::Return => false,
            SiteKind::TailCall => true,
            SiteKind::IndirectJump => {
                has_ijump = true;
                continue;
            }
            SiteKind::Call { .. } => continue,
        };
        let inst = site.inst;
        let data = *func.inst(inst);
        let reads = func.site_reads(data.site());
        let args = func.args(inst);
        let head = args.len() - reads.len();
        scratch.regs.clear();
        scratch.operands.clear();
        scratch.operands.extend_from_slice(&args[..head]);
        let mut preserved = RegSet::EMPTY;
        let mut clobbered = RegSet::EMPTY;
        let mut restored = RegSet::EMPTY;
        let mut balance = Balance::Unknown;
        scratch.old_regs.clear();
        scratch.old_regs.extend_from_slice(reads);
        scratch.old_values.clear();
        scratch.old_values.extend_from_slice(&args[head..]);
        for i in 0..scratch.old_regs.len() {
            let (reg, value) = (scratch.old_regs[i], scratch.old_values[i]);
            if reg == abi.sp {
                let expected = if tail_call { 0 } else { rab + i64::from(func.site(data.site()).return_pop) };
                balance = match class(vals, value) {
                    Val::Frame { base: 0, off } if off == expected => Balance::Balanced,
                    Val::Frame { base: 0, off } => Balance::Offset(off - expected),
                    _ => Balance::Unknown,
                };
                if balance == Balance::Balanced {
                    continue;
                }
            } else if abi.callee_saved.contains(reg) && holds_entry(func, cfg, value, reg, scratch) {
                preserved.insert(reg);
                continue;
            } else if abi.callee_saved.contains(reg)
                && reloads_saved(func, cfg, abi, scan, value, reg, scratch)
            {
                restored.insert(reg);
            } else {
                let data = func.inst(value);
                if data.op == Op::Undef && data.undef_reason() == UndefReason::Clobber && data.reg() == reg {
                    clobbered.insert(reg);
                }
            }
            scratch.regs.push(reg);
            scratch.operands.push(value);
        }
        // A callee-saved register the snapshot does not list is not proven at this exit.
        preserved_everywhere = preserved_everywhere.intersection(preserved);
        if balance != Balance::Balanced {
            balanced = false;
            out.diagnostics.push(
                Diagnostic::warning(DiagCode::UnprovenStack, Some(func.inst_va(inst)))
                    .with_message("stack pointer at exit not proven balanced"),
            );
        }
        if scratch.regs.len() != scratch.old_regs.len() {
            let site_id = data.site();
            func.set_site_reads(site_id, &scratch.regs);
            let new = func.variadic(data.op, data.sub, data.ty, &[], &scratch.operands, site_id.as_u32());
            func.replace(inst, new);
        }
        out.premises.reloaded_saves |= !restored.is_empty();
        out.exits.push(ExitFrame { inst, tail_call, balance, preserved, clobbered, restored });
    }
    if out.exits.is_empty() || has_ijump {
        preserved_everywhere = RegSet::EMPTY;
    }
    out.preserved = preserved_everywhere;
    out.balanced = balanced && !out.exits.is_empty();
}

/// Records `FrameInfo::calls` and `stack_args`: the stack pointer at each call and its prepared
/// stack arguments, the store that reaches the call at each argument position (STACK.md
/// section 5).
#[allow(clippy::too_many_arguments)]
pub(crate) fn call_facts(
    func: &Function,
    cfg: &Cfg,
    abi: &AbiDesc,
    callees: Option<&dyn CalleeFacts>,
    scan: &Scan,
    live: &Liveness,
    out: &mut FrameInfo,
    scratch: &mut ExitScratch,
) {
    let shadow = i64::from(abi.shadow_space);
    let stride = i64::from(abi.stack_slot_bytes);
    let rab = i64::from(abi.return_address_bytes);
    let intervening = callees.filter(|_| {
        func.isa().ptr_bits == 32
            && (shadow, stride, rab) == (0, 4, 4)
            && scan.escapes.is_empty()
            && scan.unclassified == 0
            && !cfg.rpo().iter().any(|&block| {
                func.block_insts(block)
                    .any(|i| func.op(i) == Op::Intrinsic && !func.is_removable_when_unused(i))
            })
    });
    // The entry offsets some store writes exactly: the only positions worth a walk.
    scratch.stored.clear();
    for block in cfg.rpo() {
        for inst in func.block_insts(*block) {
            if func.op(inst) == Op::Store
                && let Some(a) = scan.access(inst)
                && a.base == 0
                && a.size <= 8
            {
                scratch.stored.push(a.lo);
                if i64::from(a.size) == 2 * stride {
                    scratch.stored.push(a.lo + stride);
                }
            }
        }
    }
    scratch.stored.sort_unstable();
    scratch.stored.dedup();
    for site in &scan.sites {
        let tail = match site.kind {
            SiteKind::Call { .. } => false,
            // A jump made at the entry stack pointer: the callee's stack arguments are this
            // function's own incoming slots, as if a call were made one return address up.
            SiteKind::TailCall if site.sp.exact() == Some(0) => true,
            _ => continue,
        };
        let call = site.inst;
        let sp = if tail { Some(rab) } else { site.sp.exact() };
        // (No slot is live after a tail call: the area is bounded by the argument positions.)
        let area_end = if tail { rab + shadow + stride * 32 } else { live.area_end(call).unwrap_or(0) };
        let first = out.stack_args.len() as u32;
        // Without an entry offset, use the stack pointer's SSA value as the origin.
        let relative = if sp.is_none() {
            snapshot_sp(func, abi, call).map(|sp| {
                if func.isa().ptr_ty() == Ty::I32 {
                    let (base, off) = split_disp32(func, sp);
                    RelativeSp::Affine32 { base, off }
                } else {
                    RelativeSp::Direct(sp)
                }
            })
        } else {
            None
        };
        let intervening = intervening
            .filter(|_| !tail && sp.is_some_and(|sp| sp < 0 && sp % stride == 0))
            .map(|callees| InterveningCall { callees, live, sp_reg: abi.sp });
        let locate = Locate { scan, relative, intervening };
        let start = match (sp, relative) {
            (Some(sp), _) => Some(sp + shadow),
            (None, Some(_)) => Some(shadow),
            (None, None) => None,
        };
        let mut written = 0u32;
        if let Some(start) = start {
            let mut wanted = 0u32;
            for k in 0..MAX_POSITIONS {
                let lo = start + stride * k as i64;
                if relative.is_some() {
                    wanted |= 1 << k;
                    continue;
                }
                if lo >= area_end {
                    break;
                }
                if scratch.stored.binary_search(&lo).is_ok() {
                    wanted |= 1 << k;
                }
            }
            written = if relative.is_some() { 0 } else { wanted };
            let crossed = reaching_stores(func, cfg, &locate, call, start, stride, wanted, scratch);
            // Every position written: one the function left alone still holds its own incoming
            // argument (a tail call), or one the callee does not read (a call), so a gap does
            // not end the list.
            for (k, &reach) in scratch.reach.iter().enumerate() {
                if let Reach::Store(store) = reach {
                    let lo = start + stride * k as i64;
                    let Place::At { lo: store_lo, hi: store_hi, .. } = locate.place(func, store) else {
                        continue;
                    };
                    let size = (store_hi - store_lo) as u32;
                    // A multi-word value is usable only at its start and if the very same
                    // store reaches all its words. The continuations are not extra arguments.
                    if store_lo != lo
                        || store_hi > area_end && relative.is_none() && i64::from(size) > stride
                        || (i64::from(size) > stride && scratch.reach.get(k + 1) != Some(&reach))
                    {
                        continue;
                    }
                    let only_argument = relative.is_none() && only_argument(scan, lo);
                    let value = func.args(store)[1];
                    out.stack_args.push(StackArg { offset: lo, size, value, store, only_argument });
                    out.premises.call_frame |= crossed & (1 << k) != 0;
                }
            }
        }
        let count = out.stack_args.len() as u32 - first;
        let frame = CallFrame {
            inst: call,
            sp,
            relative: relative.is_some(),
            written,
            relative_words: relative_words(func, &locate, call, shadow, stride),
            args: (first, count),
            area_end,
        };
        if tail {
            out.tail_calls.push(frame);
        } else {
            out.calls.push(frame);
        }
    }
}

/// Whether the slot at entry offset `lo` is never loaded and no escaping frame address points
/// into it (`StackArg::only_argument`).
fn only_argument(scan: &Scan, lo: i64) -> bool {
    let Some(slot) = scan.slot_at(lo).and_then(|i| scan.slots.get(i as usize)) else { return false };
    slot.loads == 0
        && !slot.checked_write
        && !scan.unclassified_checked_write
        && !scan
            .escapes
            .iter()
            .any(|e| e.designates && e.at.is_some_and(|(a, b)| a < slot.hi && b >= slot.lo))
}

/// The stack pointer operand of a call's snapshot.
fn snapshot_sp(func: &Function, abi: &AbiDesc, call: Inst) -> Option<Inst> {
    let regs = func.site_reads(func.inst(call).site());
    let args = func.args(call);
    let head = args.len().checked_sub(regs.len())?;
    regs.iter().position(|&r| r == abi.sp).and_then(|i| args.get(head + i).copied())
}

/// Where a store writes, in the coordinates of one call's argument positions.
struct Locate<'a> {
    scan: &'a Scan,
    relative: Option<RelativeSp>,
    intervening: Option<InterveningCall<'a>>,
}

struct InterveningCall<'a> {
    callees: &'a dyn CalleeFacts,
    live: &'a Liveness,
    sp_reg: RegId,
}

#[derive(Clone, Copy)]
enum RelativeSp {
    /// A store uses the stack pointer itself, possibly with a displacement.
    Direct(Inst),
    /// A run of IA-32 pushes can simplify to sibling addresses with a common opaque base.
    Affine32 { base: Inst, off: i32 },
}

/// Confirms a prepared first word without relying on the ordinary entry-frame non-alias premise.
/// A possible callee input only binds a definite local preparation, never a speculative load.
pub(crate) fn confirm_first_stack_store(func: &Function, abi: &AbiDesc, call: Inst, store: Inst) -> bool {
    local_stack_top_store(func, abi, call) == Some(store)
}

/// A full store reaching pre-call `[esp]` in the same IA-32 block.
pub(crate) fn local_stack_top_store(func: &Function, abi: &AbiDesc, call: Inst) -> Option<Inst> {
    let (base, off) = split_disp32(func, snapshot_sp(func, abi, call)?);
    let mut at = call;
    for _ in 0..128 {
        at = func.prev_inst(at)?;
        match func.op(at) {
            Op::Call | Op::Unknown => return None,
            Op::Intrinsic if !func.is_removable_when_unused(at) => return None,
            op @ (Op::Store | Op::StoreCheckedIf) => {
                let args = func.args(at);
                let size = func.ty(args[1]).bits() / 8;
                let (addr_base, addr_off) = split_disp32(func, args[0]);
                if addr_base != base {
                    return None;
                }
                let lo = addr_off.wrapping_sub(off);
                if lo < 4 && i64::from(lo) + i64::from(size) > 0 {
                    return (op == Op::Store && lo == 0 && size == 4).then_some(at);
                }
            }
            _ => {}
        }
    }
    None
}

/// Splits scalar constant arithmetic, without interpreting its root (e.g. an alignment mask,
/// a call result, or a loop parameter). Displacements wrap at IA-32 address width.
fn split_disp32(func: &Function, mut addr: Inst) -> (Inst, i32) {
    let mut off = 0i32;
    for _ in 0..16 {
        let data = func.inst(addr);
        if !matches!(data.op, Op::Add | Op::Sub) || data.ty != Ty::I32 || data.lane().bits() != 0 {
            break;
        }
        let args = func.args(addr);
        if let Some(c) = func.const_u64(args[1]) {
            off = if data.op == Op::Sub { off.wrapping_sub(c as i32) } else { off.wrapping_add(c as i32) };
            addr = args[0];
        } else if data.op == Op::Add
            && let Some(c) = func.const_u64(args[0])
        {
            off = off.wrapping_add(c as i32);
            addr = args[1];
        } else {
            break;
        }
    }
    (addr, off)
}

/// A store's place for [`reaching_stores`].
enum Place {
    /// `[lo, hi)`, exact when the bytes are exactly known.
    At { lo: i64, hi: i64, exact: bool },
    /// Skip the store under the normal frame premises.
    Elsewhere,
    /// No proof that the effect is disjoint from any pending position.
    MayAlias,
}

impl Locate<'_> {
    fn same_block_only(&self) -> bool {
        matches!(self.relative, Some(RelativeSp::Affine32 { .. }))
    }

    /// At the same exact SP, the return address and callee locals lie strictly below the
    /// pending words. A proven stack-neutral leaf cannot touch the caller's non-escaped frame
    /// (P4, P6, P8) and does not pop any of the words.
    fn preserves_words(&self, func: &Function, call: Inst, sp: i64) -> bool {
        let Some(proof) = &self.intervening else { return false };
        let site = func.site(func.inst(call).site());
        let Some(target) = site.target else { return false };
        if site.noreturn
            || site.writes.contains(proof.sp_reg)
            || site.clobbers.contains(proof.sp_reg)
            || func.args(call).first().and_then(|&arg| func.const_u64(arg)) != Some(target.0)
            || proof.live.site_index(call).and_then(|i| self.scan.sites[i as usize].sp.exact()) != Some(sp)
        {
            return false;
        }
        matches!(
            proof.callees.callee(func.inst_va(call), Some(target), false),
            Callee::Summary(summary, Evidence::Proven)
                if summary.known && !summary.noreturn && summary.stack_neutral_leaf
        )
    }

    fn place(&self, func: &Function, store: Inst) -> Place {
        let args = func.args(store);
        let addr = args[0];
        let size = i64::from(func.ty(args[1]).bits() / 8);
        match self.relative {
            None => match self.scan.access(store) {
                Some(a) => Place::At { lo: a.lo, hi: a.hi, exact: a.base == 0 },
                None => Place::Elsewhere,
            },
            Some(RelativeSp::Direct(sp)) => {
                let off = if addr == sp {
                    Some(0)
                } else if func.op(addr) == Op::Add && func.args(addr)[0] == sp {
                    signed_const(func, func.args(addr)[1])
                } else {
                    None
                };
                match off {
                    Some(lo) => Place::At { lo, hi: lo.saturating_add(size), exact: true },
                    None => Place::Elsewhere,
                }
            }
            Some(RelativeSp::Affine32 { base, off }) => {
                let (addr_base, addr_off) = split_disp32(func, addr);
                if addr_base != base {
                    return Place::MayAlias;
                }
                let lo = i64::from(addr_off.wrapping_sub(off));
                Place::At { lo, hi: lo + size, exact: true }
            }
        }
    }
}

/// Records places a read can use even when a later store kills the reaching value. Do not
/// carry this evidence across effects or use it to recover the earlier store's value.
fn relative_words(func: &Function, locate: &Locate, call: Inst, start: i64, stride: i64) -> u32 {
    if !locate.same_block_only() || stride != 4 || start != 0 {
        return 0;
    }
    let mut words = 0;
    let mut cursor = func.prev_inst(call);
    while let Some(inst) = cursor {
        cursor = func.prev_inst(inst);
        match func.op(inst) {
            Op::Call | Op::Unknown => break,
            Op::Intrinsic if !func.is_removable_when_unused(inst) => break,
            Op::Store => {
                if let Place::At { lo, hi, exact: true } = locate.place(func, inst)
                    && hi - lo == stride
                    && (lo - start) % stride == 0
                    && let k = (lo - start) / stride
                    && (0..MAX_POSITIONS as i64).contains(&k)
                {
                    words |= 1 << k;
                }
            }
            _ => {}
        }
    }
    words
}

/// Argument positions looked at per call (the fifth to the twentieth argument on Win64).
const MAX_POSITIONS: usize = 16;
/// Blocks a walk for one call looks at; beyond, its pending positions have no store.
const MAX_WALK_BLOCKS: usize = 64;

/// What reaches a call at one argument position.
#[derive(Clone, Copy, PartialEq, Eq, Debug, Default)]
pub(crate) enum Reach {
    /// No store of the function writes the position.
    #[default]
    Nothing,
    /// This store, on every path to the call, with nothing that may write the position after it.
    Store(Inst),
    /// A path from the entry (or the start of the local search) with no store.
    Entry,
    /// An intervening effect or a store that may alias the argument position.
    Kill,
    /// A store that covers part of the position, or a store through a frame address whose
    /// offset is not provable.
    Partial,
    /// Different stores on different paths.
    Merge,
    /// The walk's bound.
    Limit,
}

/// Fills `scratch.reach[k]` for the positions `start + stride * k` of `wanted` (the others: `Nothing`):
/// a backward walk from `call` over every path, ending on each at the first store to the
/// position, a call or unknown effect, or the entry. Normally an unclassified address does not
/// end the walk (P8(a)). For IA-32 without an entry offset, limit the proof to the call's own
/// block, so an opaque base (including a block parameter) is the same value for stores and call.
/// In that case a store with an unproved displacement may alias any unresolved position.
/// Returns the positions whose search crossed a proven stack-neutral IA-32 call locally.
#[allow(clippy::too_many_arguments)]
fn reaching_stores(
    func: &Function,
    cfg: &Cfg,
    locate: &Locate,
    call: Inst,
    start: i64,
    stride: i64,
    wanted: u32,
    scratch: &mut ExitScratch,
) -> u32 {
    scratch.reach = [Reach::Nothing; MAX_POSITIONS];
    if wanted == 0 {
        return 0;
    }
    let Some(home) = func.inst_block(call) else { return 0 };
    scratch.walk.clear();
    scratch.seen.clear();
    scratch.walk.push((home, wanted, Some(call)));
    let mut resolved = 0u32;
    let mut crossed = 0u32;
    let set = |reach: &mut [Reach; MAX_POSITIONS], k: usize, r: Reach| {
        reach[k] = match (reach[k], r) {
            (Reach::Nothing, r) => r,
            (Reach::Store(a), Reach::Store(b)) if a == b => Reach::Store(a),
            (Reach::Store(_), Reach::Store(_)) => Reach::Merge,
            (Reach::Store(_), r) => r,
            (old, _) => old,
        };
    };
    let mut blocks = 0usize;
    while let Some((block, mut pending, from)) = scratch.walk.pop() {
        pending &= !resolved;
        if pending == 0 {
            continue;
        }
        blocks += 1;
        if blocks > MAX_WALK_BLOCKS {
            for k in 0..MAX_POSITIONS {
                if pending & (1 << k) != 0 {
                    set(&mut scratch.reach, k, Reach::Limit);
                    resolved |= 1 << k;
                }
            }
            continue;
        }
        let mut cursor = match from {
            Some(inst) => func.prev_inst(inst),
            None => func.terminator(block),
        };
        while let Some(inst) = cursor {
            if pending == 0 {
                break;
            }
            cursor = func.prev_inst(inst);
            let place = match func.op(inst) {
                Op::Call if from.is_some() && crossed == 0 && locate.preserves_words(func, inst, start) => {
                    crossed = pending;
                    continue;
                }
                Op::Call | Op::Unknown => Place::MayAlias,
                Op::Intrinsic if locate.same_block_only() && !func.is_removable_when_unused(inst) => {
                    Place::MayAlias
                }
                Op::Store => locate.place(func, inst),
                Op::StoreCheckedIf if func.const_u64(func.args(inst)[2]) == Some(0) => {
                    // The permission check stays in the IR. If control reaches the call,
                    // the check did not fault and the false guard left memory untouched.
                    continue;
                }
                Op::StoreCheckedIf => match locate.place(func, inst) {
                    Place::At { lo, hi, .. } => Place::At { lo, hi, exact: false },
                    // A checked write is never a reaching definition, and failure to locate
                    // it does not prove it cannot overwrite an argument.
                    _ => Place::MayAlias,
                },
                _ => continue,
            };
            match place {
                Place::MayAlias => {
                    for k in 0..MAX_POSITIONS {
                        if pending & (1 << k) != 0 {
                            set(&mut scratch.reach, k, Reach::Kill);
                            resolved |= 1 << k;
                        }
                    }
                    pending = 0;
                }
                Place::At { lo: slo, hi: shi, exact } => {
                    for k in 0..MAX_POSITIONS {
                        if pending & (1 << k) == 0 {
                            continue;
                        }
                        let lo = start + stride * k as i64;
                        if shi <= lo || slo >= lo + stride {
                            continue;
                        }
                        pending &= !(1 << k);
                        let size = shi - slo;
                        let word = slo == lo && size <= stride;
                        let pair = size == 2 * stride && size <= 8 && (slo == lo || slo + stride == lo);
                        if exact && (word || pair) {
                            set(&mut scratch.reach, k, Reach::Store(inst));
                        } else {
                            set(&mut scratch.reach, k, Reach::Partial);
                            resolved |= 1 << k;
                        }
                    }
                }
                Place::Elsewhere => {}
            }
        }
        if pending == 0 {
            continue;
        }
        if locate.same_block_only() || crossed != 0 || block == func.entry() || cfg.preds(block).is_empty() {
            for k in 0..MAX_POSITIONS {
                if pending & (1 << k) != 0 {
                    set(&mut scratch.reach, k, Reach::Entry);
                    resolved |= 1 << k;
                }
            }
            continue;
        }
        for &pred in cfg.preds(block) {
            // A block is walked once per position.
            let i = match scratch.seen.iter().position(|&(b, _)| b == pred) {
                Some(i) => i,
                None => {
                    scratch.seen.push((pred, 0));
                    scratch.seen.len() - 1
                }
            };
            let new = pending & !scratch.seen[i].1;
            scratch.seen[i].1 |= new;
            if new != 0 {
                scratch.walk.push((pred, new, None));
            }
        }
    }
    crossed
}
