//! Stack protector recognition and removal (premise P9). STACK.md section 7.

use fd_ir::{AbiDesc, Block, Edge, Function, Inst, InstData, IntCC, Op, RegId, Uses, Va};

use super::classify::Val;
use super::slots::Scan;

/// Where a function's canary value comes from.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum CanarySource {
    /// `load(EntryReg base + offset)`: the System V thread-local canary (`fs_base`, `0x28`).
    Tls { base: RegId, offset: u64 },
    /// `load(addr)`: a global guard (`__security_cookie`, `__stack_chk_guard`).
    Global(u64),
    /// `load(load(addr))`: a global guard reached through a pointer slot (mingw's
    /// `.refptr.__stack_chk_guard`).
    Indirect(u64),
}

/// What the pipeline knows about the image's stack protector.
#[derive(Clone, Copy, Default)]
pub struct CanaryFacts<'a> {
    pub sources: &'a [CanarySource],
    /// Whether a static call target is a check function (`__stack_chk_fail`,
    /// `__security_check_cookie`, their import stubs).
    pub is_check: Option<&'a dyn Fn(Va) -> bool>,
}

/// One recognised check.
#[derive(Clone, Copy, Debug)]
enum Check {
    /// `branch` whose `fail` edge leads to the failing call; it becomes a jump along `pass`.
    Branch { branch: Inst, pass: Edge },
    /// A call of the check function (MSVC `__security_check_cookie`).
    Call { call: Inst },
}

/// The result of a successful removal.
pub(crate) struct Removed {
    pub(crate) offset: i64,
    pub(crate) checks: u32,
    pub(crate) source: CanarySource,
    /// Entry offset of the frame address the canary is xored with.
    pub(crate) mask: Option<i64>,
}

#[derive(Default)]
pub(crate) struct CanaryScratch {
    uses: Uses,
    checks: Vec<(Check, Inst)>,
    /// Differences of the two sides of a check, which are 0 under P9.
    zeros: Vec<Inst>,
    dead: Vec<Inst>,
}

/// The canary value `value` is, ignoring an `xor` with a frame address: the source index and the
/// mask (the frame value and its class).
fn canary_value(
    func: &Function,
    facts: &CanaryFacts,
    vals: &[Val],
    value: Inst,
) -> Option<(usize, Option<Val>, Option<Inst>)> {
    let (inner, mask, xor) = unmask(func, vals, value);
    let source = source_of(func, facts, inner)?;
    Some((source, mask, xor))
}

/// `(x, Some(class of m), Some(xor))` for `xor(x, m)` with `m` a frame address, `(value, None, None)`
/// otherwise.
fn unmask(func: &Function, vals: &[Val], value: Inst) -> (Inst, Option<Val>, Option<Inst>) {
    if func.op(value) == Op::Xor {
        let args = func.args(value);
        for (x, m) in [(args[0], args[1]), (args[1], args[0])] {
            let class = vals.get(m.index()).copied().unwrap_or(Val::None);
            if matches!(class, Val::Frame { .. }) {
                return (x, Some(class), Some(value));
            }
        }
    }
    (value, None, None)
}

fn source_of(func: &Function, facts: &CanaryFacts, value: Inst) -> Option<usize> {
    if func.op(value) != Op::Load || func.ty(value).bits() != 64 {
        return None;
    }
    let addr = func.args(value)[0];
    facts.sources.iter().position(|source| match *source {
        CanarySource::Tls { base, offset } => {
            func.op(addr) == Op::Add && {
                let args = func.args(addr);
                [(args[0], args[1]), (args[1], args[0])].iter().any(|&(r, c)| {
                    func.op(r) == Op::EntryReg
                        && func.inst(r).reg() == base
                        && func.const_u64(c) == Some(offset)
                })
            }
        }
        CanarySource::Global(a) => func.const_u64(addr) == Some(a),
        CanarySource::Indirect(a) => {
            func.op(addr) == Op::Load
                && func.ty(addr).bits() == 64
                && func.const_u64(func.args(addr)[0]) == Some(a)
        }
    })
}

/// Whether `block` only has parameters, computes pure values, calls a check function that does not return, and ends
/// in `unreachable`.
fn is_fail_block(func: &Function, facts: &CanaryFacts, block: Block) -> bool {
    let Some(is_check) = facts.is_check else { return false };
    let mut called = false;
    for inst in func.block_insts(block) {
        let data = func.inst(inst);
        match data.op {
            Op::Call if !called => {
                let site = func.site(data.site());
                if !site.noreturn || !site.target.is_some_and(is_check) {
                    return false;
                }
                called = true;
            }
            Op::CallDef if called => {}
            Op::Param => {}
            Op::Unreachable => return called,
            op if op.is_pure() && !called => {}
            _ => return false,
        }
    }
    false
}

/// Recognises and removes the stack protector of `func`. All or nothing: either every load of the
/// canary slot is part of a recognised check and everything is removed, or nothing changes.
pub(crate) fn remove(
    func: &mut Function,
    abi: &AbiDesc,
    facts: &CanaryFacts,
    vals: &[Val],
    scan: &Scan,
    scratch: &mut CanaryScratch,
) -> Option<Removed> {
    if facts.sources.is_empty() || facts.is_check.is_none() {
        return None;
    }
    if scan.unclassified_checked_write {
        return None;
    }
    // The candidate slot: 8 bytes on the entry base, every store a canary value with one mask.
    let (slot, source, mask) = scan.slots.iter().enumerate().find_map(|(index, slot)| {
        if slot.base != Some(0)
            || slot.size() != 8
            || slot.stores == 0
            || slot.loads == 0
            || slot.checked_write
        {
            return None;
        }
        let mut found: Option<(usize, Option<Val>)> = None;
        for access in scan.slot_accesses(index as u32) {
            if access.size != 8 || access.lo != slot.lo {
                return None;
            }
            if access.store {
                let (source, mask, _) = canary_value(func, facts, vals, func.args(access.inst)[1])?;
                if found.is_some_and(|f| f != (source, mask)) {
                    return None;
                }
                found = Some((source, mask));
            }
        }
        // A mask must be an exact frame offset (it is reported as one).
        found
            .filter(|f| f.1.is_none_or(|m| matches!(m, Val::Frame { base: 0, .. })))
            .map(|(source, mask)| (index as u32, source, mask))
    })?;
    let (lo, hi) = (scan.slots[slot as usize].lo, scan.slots[slot as usize].hi);
    let inside = |e: &super::slots::Escape| e.designates && e.at.is_some_and(|(a, b)| a < hi && b >= lo);
    if scan.escapes.iter().any(|e| inside(e) && !is_mask_xor(func, vals, e.inst)) {
        return None;
    }
    scratch.uses.compute(func);
    let uses = &scratch.uses;
    // A (masked) load of the canary slot; a masked load is used only by its mask.
    let slot_load = |value: Inst| -> Option<Inst> {
        let (inner, m, xor) = unmask(func, vals, value);
        let access = scan.access(inner)?;
        let single = xor.is_none() || uses.count(inner) == 1;
        (access.slot == slot && !access.store && m == mask && single).then_some(inner)
    };
    scratch.checks.clear();
    scratch.zeros.clear();
    for site in &scan.sites {
        let data = func.inst(site.inst);
        if data.op != Op::Call {
            continue;
        }
        let info = func.site(data.site());
        if info.noreturn || !info.target.is_some_and(|t| facts.is_check.is_some_and(|f| f(t))) {
            continue;
        }
        let reads = func.site_reads(data.site());
        let Some(position) = abi.int_args.first().and_then(|&r| reads.iter().position(|&x| x == r)) else {
            continue;
        };
        let arg = func.args(site.inst)[1 + position];
        let projections_unused = core::iter::successors(func.next_inst(site.inst), |&i| func.next_inst(i))
            .take_while(|&i| func.op(i) == Op::CallDef)
            .all(|i| uses.count(i) == 0);
        if let Some(load) = slot_load(arg).filter(|_| uses.count(arg) == 1) {
            if !projections_unused {
                return None;
            }
            scratch.checks.push((Check::Call { call: site.inst }, load));
        }
    }
    for block in func.blocks() {
        let Some(branch) = func.terminator(block) else { continue };
        if func.op(branch) != Op::Branch {
            continue;
        }
        let cond = func.args(branch)[0];
        if func.op(cond) != Op::ICmp || uses.count(cond) != 1 {
            continue;
        }
        let cc = func.inst(cond).int_cc();
        if cc != IntCC::Eq && cc != IntCC::Ne {
            continue;
        }
        let args = func.args(cond);
        let first_zero = scratch.zeros.len();
        let found = [(args[0], args[1]), (args[1], args[0])].iter().find_map(|&(a, b)| {
            let load = slot_load(a)?;
            (source_of(func, facts, b) == Some(source)).then_some((a, b, load))
        });
        let Some((a, b, load)) = found else { continue };
        // Besides the comparison, the two sides may only meet in `a - b` or `a ^ b` (gcc's
        // `sub rax, fs:0x28; jne` leaves the difference in a result register): zero under P9.
        for user in uses.users(a) {
            let args = func.args(user);
            let pair = args.len() == 2 && ((args[0], args[1]) == (a, b) || (args[0], args[1]) == (b, a));
            if pair && matches!(func.op(user), Op::Sub | Op::Xor) && !scratch.zeros.contains(&user) {
                scratch.zeros.push(user);
            }
        }
        let zeros = (scratch.zeros.len() - first_zero) as u32;
        if uses.count(a) != 1 + zeros || uses.count(b) != 1 + zeros {
            scratch.zeros.truncate(first_zero);
            continue;
        }
        let mut edges = func.succ_edges(branch);
        let (taken, not_taken) = (edges.next()?, edges.next()?);
        let (fail, pass) = if cc == IntCC::Ne { (taken, not_taken) } else { (not_taken, taken) };
        if !is_fail_block(func, facts, func.edge_target(fail)) {
            scratch.zeros.truncate(first_zero);
            continue;
        }
        scratch.checks.push((Check::Branch { branch, pass }, load));
    }
    // Every load of the slot must be in a check.
    let loads = scan.slot_accesses(slot).filter(|a| !a.store).count();
    if scratch.checks.len() != loads || scratch.checks.is_empty() {
        return None;
    }
    // Remove: the checks, then everything that became dead, then the stores.
    scratch.dead.clear();
    for &zero in &scratch.zeros {
        scratch.dead.extend(func.args(zero).iter().copied());
        func.replace(zero, InstData::konst(func.ty(zero), 0));
    }
    for &(check, _) in &scratch.checks {
        match check {
            Check::Branch { branch, pass } => {
                scratch.dead.push(func.args(branch)[0]);
                func.replace(branch, Function::jump_data(pass));
            }
            Check::Call { call } => {
                scratch.dead.extend(func.args(call).iter().copied());
                while let Some(next) = func.next_inst(call).filter(|&i| func.op(i) == Op::CallDef) {
                    func.remove(next);
                }
                func.remove(call);
            }
        }
    }
    for access in scan.slot_accesses(slot).filter(|a| a.store) {
        scratch.dead.push(func.args(access.inst)[1]);
        func.remove(access.inst);
    }
    remove_dead(func, &mut scratch.uses, &mut scratch.dead);
    let mask = match mask {
        Some(Val::Frame { base: 0, off }) => Some(off),
        _ => None,
    };
    let offset = scan.slots[slot as usize].lo;
    Some(Removed { offset, checks: scratch.checks.len() as u32, source: facts.sources[source], mask })
}

fn is_mask_xor(func: &Function, vals: &[Val], inst: Inst) -> bool {
    unmask(func, vals, inst).2.is_some()
}

/// Removes the values in `dead` and, transitively, their operands, when nothing uses them any more
/// (pure instructions and loads: premise P7).
fn remove_dead(func: &mut Function, uses: &mut Uses, dead: &mut Vec<Inst>) {
    uses.compute(func);
    while let Some(inst) = dead.pop() {
        if func.inst_block(inst).is_none() || uses.count(inst) != 0 {
            continue;
        }
        let op = func.op(inst);
        if !(func.is_removable_when_unused(inst) || op == Op::Load) || op == Op::EntryReg || op == Op::Param {
            continue;
        }
        dead.extend(func.args(inst).iter().copied());
        uses.remove_inst(func, inst);
    }
}
