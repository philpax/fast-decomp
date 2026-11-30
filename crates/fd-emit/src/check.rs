//! The validity check of the lowering: the AST and the IR must behave the same.

use fd_ir::{EventKind, HashOracle, Interp, Memory, RegSet, RegState, Trace, TraceCompare};

use crate::{AstInterp, CallFact, EmitInput, EmitScratch, Facts};

/// How many times the IR's steps the AST may take, in statements, before a run that ends in
/// the IR and not in the AST is a difference, besides the copies of an edge (one per block
/// parameter, which the IR passes for free; the function's largest count is added).
const ONE_SIDED_FACTOR: u64 = 64;

/// Reusable state of [`AstChecker::check`].
pub struct AstChecker {
    interp: Interp,
    ast_interp: AstInterp,
    ir_trace: Trace,
    ast_trace: Trace,
    /// The function with the snapshot entries the text leaves out removed.
    narrowed: fd_ir::Function,
    /// Instructions the IR interpreter may execute per run. A run that needs more is compared up
    /// to the events it produced.
    pub step_limit: u64,
    /// Run [`check_likely`] too (default). Tests that give the lowering random facts turn it off:
    /// those facts hide computation on purpose, which the analysis' facts never may.
    pub check_likely: bool,
    likely: LikelyScratch,
    /// Check that every variable the text reads is assigned on every path to the read
    /// ([`check_assigned`](crate::check_assigned)); with `unreachable_reads` (default) also that
    /// the blocks the entry does not reach read only variables some statement assigns. A
    /// pipeline never prints such blocks for code its IR reaches; graphs made up by tests
    /// have unreachable blocks whose parameters nothing passes, and turn the second part off.
    pub unreachable_reads: bool,
    assigned: crate::AssignedScratch,
}

/// Buffers of [`check_likely`].
#[derive(Default)]
pub struct LikelyScratch {
    with: Vec<fd_ir::Inst>,
    without: Vec<fd_ir::Inst>,
    args: Vec<fd_ir::Inst>,
    ranges: Vec<(usize, usize)>,
    hidden: Vec<fd_ir::Inst>,
    served: Vec<fd_ir::Inst>,
    stack: Vec<fd_ir::Inst>,
    seen: Vec<fd_ir::Inst>,
    visited: fd_core::BitSet<fd_ir::Inst>,
    /// The values [`check_likely_lowered`] starts from, with the index of the likely call whose
    /// entry each is (`u32::MAX`: a return's, of a likely result).
    starts: Vec<(fd_ir::Inst, u32)>,
    /// What the last failing [`check_likely_lowered`] takes back: per call fact, and the result.
    withdraw_calls: Vec<bool>,
    withdraw_result: bool,
    lower: crate::LowerScratch,
    ast: crate::Ast,
}

impl Default for AstChecker {
    fn default() -> AstChecker {
        AstChecker::new()
    }
}

impl AstChecker {
    pub fn new() -> AstChecker {
        AstChecker {
            interp: Interp::default(),
            ast_interp: AstInterp::default(),
            ir_trace: Trace::default(),
            ast_trace: Trace::default(),
            narrowed: fd_ir::Function::new(&fd_ir::test_isa::ISA),
            step_limit: 20_000,
            check_likely: true,
            likely: LikelyScratch::default(),
            unreachable_reads: true,
            assigned: crate::AssignedScratch::new(),
        }
    }

    /// Lowers the function of `input` into `scratch.ast` and runs it and the IR on one random
    /// register state, memory and oracle per seed (odd seeds let calls scribble over memory).
    /// Returns the first difference between the two traces.
    pub fn check(
        &mut self,
        input: &EmitInput<'_>,
        scratch: &mut EmitScratch,
        seeds: &[u64],
    ) -> Result<(), String> {
        if self.check_likely {
            check_likely(input, &mut self.likely)?;
        }
        crate::lower(input, scratch);
        check_return_pair(input, &scratch.ast)?;
        check_frame(&scratch.ast)?;
        crate::check_assigned(&scratch.ast, self.unreachable_reads, &mut self.assigned)?;
        let isa = input.func.isa();
        // The text states the IR minus the snapshot entries it leaves out (facts, and registers
        // that provably carry nothing): that program is what the AST must match.
        let func = if crate::lower::narrow(input, &mut self.narrowed) { &self.narrowed } else { input.func };
        for &seed in seeds {
            let regs = RegState::random(isa, seed);
            let oracle = || {
                let mut oracle = HashOracle::new(seed);
                oracle.scribble = seed & 1 == 1;
                oracle.scribble_skip = RegSet::from_regs(&[input.abi.sp]);
                oracle
            };
            let mut memory = Memory::new(seed);
            let ir_steps = self
                .interp
                .run(func, &regs, &mut memory, &mut oracle(), self.step_limit, &mut self.ir_trace)
                .steps;
            memory.reset(seed);
            // A run cut off by the step limit is compared on the events both produced: when the
            // IR's was, the AST needs to produce no more events than it did.
            let cut =
                |trace: &Trace| matches!(trace.events.last().map(|e| e.kind), Some(EventKind::StepLimit));
            let event_limit = if cut(&self.ir_trace) { self.ir_trace.events.len() - 1 } else { usize::MAX };
            // The AST executes fewer, larger steps than the IR: the same budget is ample.
            self.ast_interp.run_until(
                &scratch.ast,
                isa,
                input.abi.sp,
                &regs,
                &mut memory,
                &mut oracle(),
                self.step_limit.saturating_mul(4),
                event_limit,
                &mut self.ast_trace,
            );
            if cut(&self.ast_trace) && !cut(&self.ir_trace) {
                // The IR ended and the AST did not: it may be slower (copies, `Seq`s), so it
                // runs again with room for that; still running then, it does not end where the
                // IR does, which is a difference, not a run to compare up to the cut.
                let copies = func.blocks().map(|block| func.num_params(block) as u64).max().unwrap_or(0);
                let factor = ONE_SIDED_FACTOR.saturating_add(copies);
                let limit = ir_steps.saturating_mul(factor).saturating_add(self.step_limit);
                memory.reset(seed);
                self.ast_interp.run_until(
                    &scratch.ast,
                    isa,
                    input.abi.sp,
                    &regs,
                    &mut memory,
                    &mut oracle(),
                    limit,
                    usize::MAX,
                    &mut self.ast_trace,
                );
                if cut(&self.ast_trace) {
                    return Err(format!(
                        "seed {seed}: the IR ends after {ir_steps} steps, the AST does not end within {limit} statements"
                    ));
                }
            }
            if cut(&self.ir_trace) || cut(&self.ast_trace) {
                if cut(&self.ir_trace) {
                    self.ir_trace.events.pop();
                }
                if cut(&self.ast_trace) {
                    self.ast_trace.events.pop();
                }
                let common = self.ir_trace.events.len().min(self.ast_trace.events.len());
                self.ir_trace.events.truncate(common);
                self.ast_trace.events.truncate(common);
            }
            let compare = TraceCompare::default();
            if let Some(difference) = self.ir_trace.first_difference(&self.ast_trace, &compare, isa) {
                return Err(format!("seed {seed}: IR (left) and AST (right) differ: {difference}"));
            }
        }
        Ok(())
    }
}

/// The trace comparison uses the presentation's narrowed snapshots. Independently require
/// every visible return to expose both words of a declared register pair.
fn check_return_pair(input: &EmitInput<'_>, ast: &crate::Ast) -> Result<(), String> {
    let Some(pair) = input.facts.result.and_then(|r| crate::lower::ia32_pair(input.abi, r.regs)) else {
        return Ok(());
    };
    if input.options.raw {
        return Ok(());
    }
    for effect in ast.effects.iter().filter(|e| e.kind == crate::EffectKind::Return) {
        let args = ast.effect_args(effect);
        let shown = ast.effect_shown(effect);
        for reg in pair {
            if !shown.iter().any(|&i| args.get(i as usize).is_some_and(|a| a.reg == reg)) {
                let name = input.func.isa().reg_name(reg);
                return Err(format!("register pair at {:#x}: return is missing {name}", effect.va.0));
            }
        }
    }
    Ok(())
}

/// A `likely` fact may change names, types and the shape of a declaration, never the computation
/// the text shows (ARCHITECTURE.md, "Three statuses"). Checked by presenting the function twice:
/// with its facts, and with the `likely` ones taken back (a `likely` result, `void` or a register
/// of some width: the `return` of the first integer and first vector result registers, whole; a
/// call whose argument list is `likely`, or whose callee's list is incomplete (`CallFact::open`):
/// its argument registers, with the proven narrowings kept and the likely ones taken back). Every computation the second presentation prints (a pure
/// operation or a load that is no copy and no constant) must be printed by the first: a `likely`
/// decision must not leave out of the text what the code computes.
pub fn check_likely(input: &EmitInput<'_>, s: &mut LikelyScratch) -> Result<(), String> {
    let facts = input.facts;
    let likely_result = facts.result.is_some_and(|r| r.likely);
    let likely_calls = facts.calls.iter().any(CallFact::is_decision);
    if input.options.raw || (!likely_result && !likely_calls) {
        return Ok(());
    }
    crate::lower::printed_computation(input, *facts, &mut s.lower, &mut s.ast, &mut s.with);
    let (lower, ast, without) = (&mut s.lower, &mut s.ast, &mut s.without);
    with_proven(input, &mut s.args, &mut s.ranges, None, |proven| {
        crate::lower::printed_computation(proven, *proven.facts, lower, ast, without);
    });
    // The computations only the second presentation prints.
    s.hidden.clear();
    let mut with = s.with.iter().peekable();
    for &inst in &s.without {
        while with.next_if(|&&w| w < inst).is_some() {}
        if with.peek() != Some(&&inst) {
            s.hidden.push(inst);
        }
    }
    judge(input, s, likely_result, likely_calls)
}

/// [`check_likely`] on the lowering [`crate::emit`] just made of `input` into `lowered`: the
/// same verdict without lowering twice. What the presentation without the likely decisions
/// prints beyond `input`'s is what it reads beyond it: the snapshot entries of likely calls
/// and of the returns (a likely result) that only it shows, and the operands of the argument
/// stores a likely list removes; from those, the values the lowering did not need, back to
/// the needed ones. On a failure, `s` records which likely decisions lead to what is hidden
/// (the calls and the result), which [`with_withdrawn_facts`] takes back. The run's texts are
/// checked this way (`fd-pipeline`); `check_likely` stays the reference the AST checker runs.
pub fn check_likely_lowered(
    input: &EmitInput<'_>,
    lowered: &crate::EmitScratch,
    s: &mut LikelyScratch,
) -> Result<(), String> {
    use fd_ir::Op;
    let facts = input.facts;
    let likely_result = facts.result.is_some_and(|r| r.likely);
    let likely_calls = facts.calls.iter().any(CallFact::is_decision);
    if input.options.raw || (!likely_result && !likely_calls) {
        return Ok(());
    }
    let func = input.func;
    let flags = &lowered.lower.flags;
    let needed = |v: fd_ir::Inst| flags.get(v).is_some_and(|f| f & crate::lower::NEEDED != 0);
    s.starts.clear();
    // The likely calls' argument registers, and at the returns (a likely result) the first
    // integer and vector result registers: what the presentation without the likely decisions
    // reads there (`with_proven`), without building it.
    proven_args(input, &mut s.args, &mut s.ranges, None);
    for (k, _) in facts.calls.iter().enumerate().filter(|(_, c)| c.likely || c.open) {
        let (a, b) = s.ranges[k];
        s.starts.extend(s.args[a..b].iter().copied().filter(|&v| !needed(v)).map(|v| (v, k as u32)));
    }
    if likely_result {
        let first = [input.abi.int_results.first(), input.abi.vec_results.first()];
        for block in func.blocks() {
            if let Some(term) = func.block_insts(block).last()
                && func.op(term) == Op::Return
            {
                let regs = func.site_reads(func.inst(term).site());
                let snapshot = func.args(term);
                let head = snapshot.len() - regs.len().min(snapshot.len());
                for (reg, &v) in regs.iter().zip(&snapshot[head..]) {
                    if first.contains(&Some(reg)) && !needed(v) {
                        s.starts.push((v, u32::MAX));
                    }
                }
            }
        }
    }
    // The values of the registers a likely width narrows (the whole register, without it).
    for (k, fact) in facts.calls.iter().enumerate() {
        if fact.narrow_likely.is_empty() {
            continue;
        }
        let regs = func.site_reads(func.inst(fact.call).site());
        let snapshot = func.args(fact.call);
        let head = snapshot.len() - regs.len().min(snapshot.len());
        for (reg, &v) in regs.iter().zip(&snapshot[head..]) {
            if fact.narrow_likely.iter().any(|&(r, _)| r == *reg) && !needed(v) {
                s.starts.push((v, k as u32));
            }
        }
    }
    for (k, fact) in facts.calls.iter().enumerate().filter(|(_, c)| c.likely || c.open) {
        for &store in fact.removable_stores {
            if func.op(store) == Op::Store && !needed(store) {
                s.starts
                    .extend(func.args(store).iter().copied().filter(|&v| !needed(v)).map(|v| (v, k as u32)));
            }
        }
    }
    // Back from those to the values the text prints anyway.
    s.hidden.clear();
    s.visited.reset(func.num_insts());
    s.stack.clear();
    s.stack.extend(s.starts.iter().map(|&(v, _)| v));
    walk_hidden(input, &needed, &mut s.stack, &mut s.visited, &mut s.hidden);
    if s.hidden.is_empty() {
        return Ok(());
    }
    s.hidden.sort_unstable();
    let verdict = judge(input, s, likely_result, likely_calls);
    if verdict.is_err() {
        // The decisions to take back: those whose entries lead to what is hidden (the hidden set
        // as the verdict left it).
        s.withdraw_calls.clear();
        s.withdraw_calls.resize(facts.calls.len(), false);
        s.withdraw_result = false;
        let mut reach = Vec::new();
        let mut origins: Vec<u32> = s.starts.iter().map(|&(_, o)| o).collect();
        origins.sort_unstable();
        origins.dedup();
        let mut any = false;
        for origin in origins {
            s.visited.reset(func.num_insts());
            s.stack.clear();
            s.stack.extend(s.starts.iter().filter(|&&(_, o)| o == origin).map(|&(v, _)| v));
            reach.clear();
            walk_hidden(input, &needed, &mut s.stack, &mut s.visited, &mut reach);
            if reach.iter().any(|v| s.hidden.binary_search(v).is_ok()) {
                any = true;
                match s.withdraw_calls.get_mut(origin as usize) {
                    Some(call) => *call = true,
                    None => s.withdraw_result = true,
                }
            }
        }
        if !any {
            for (k, fact) in facts.calls.iter().enumerate() {
                s.withdraw_calls[k] = fact.is_decision();
            }
            s.withdraw_result = likely_result;
        }
    }
    verdict
}

/// What the last failing [`check_likely_lowered`] takes back: per call fact whether its likely
/// argument list, and whether the likely result.
pub fn withdrawn(s: &LikelyScratch) -> (&[bool], bool) {
    (&s.withdraw_calls, s.withdraw_result)
}

/// From `stack`, back through operands and block parameters to the values `needed` holds: the
/// computations met on the way (pure operations and loads, not copies, constants, inputs or
/// frame addresses), pushed to `out`.
fn walk_hidden(
    input: &EmitInput<'_>,
    needed: &dyn Fn(fd_ir::Inst) -> bool,
    stack: &mut Vec<fd_ir::Inst>,
    visited: &mut fd_core::BitSet<fd_ir::Inst>,
    out: &mut Vec<fd_ir::Inst>,
) {
    use fd_ir::Op;
    let func = input.func;
    while let Some(v) = stack.pop() {
        if needed(v) || !visited.insert(v) {
            continue;
        }
        let op = func.op(v);
        match op {
            Op::Param => push_incoming(input, v, stack),
            Op::Const
            | Op::ConstWide
            | Op::EntryReg
            | Op::Undef
            | Op::CallDef
            | Op::EffectDef
            | Op::Result => {}
            op if is_copy(op) => stack.extend_from_slice(func.args(v)),
            Op::Add | Op::Sub if crate::lower::frame_offset_of(func, input.abi, v).is_some() => {}
            op if op.is_pure() || op == Op::Load => {
                out.push(v);
                stack.extend_from_slice(func.args(v));
            }
            _ => {}
        }
    }
}

/// The verdict of [`check_likely`] on `s.hidden` (sorted: the computations only the proven
/// presentation prints).
fn judge(
    input: &EmitInput<'_>,
    s: &mut LikelyScratch,
    likely_result: bool,
    likely_calls: bool,
) -> Result<(), String> {
    let func = input.func;
    // A load is no computation here: premise P7 lets the text drop a load nothing uses, and the
    // address computed for it (the entry of a resolved switch's jump table) with it.
    s.stack.clear();
    s.stack.extend(s.hidden.iter().copied().filter(|&i| func.op(i) == fd_ir::Op::Load));
    s.seen.clear();
    while let Some(v) = s.stack.pop() {
        if s.seen.contains(&v) || s.seen.len() > 4096 {
            continue;
        }
        s.seen.push(v);
        if let Ok(i) = s.hidden.binary_search(&v) {
            s.hidden.remove(i);
            s.stack.extend_from_slice(func.args(v));
        } else if is_copy(func.op(v)) {
            s.stack.extend_from_slice(func.args(v));
        } else if func.op(v) == fd_ir::Op::Param {
            push_incoming(input, v, &mut s.stack);
        }
    }
    // A hidden computation an operation outside the hidden set also uses serves that operation
    // too, which neither presentation prints (a value also handed on in a callee-saved register
    // to code reached by a jump): its absence is no decision of the likely facts.
    s.served.clear();
    for block in func.blocks() {
        for inst in func.block_insts(block) {
            let op = func.op(inst);
            if op.has_site() || is_copy(op) || s.hidden.binary_search(&inst).is_ok() {
                continue;
            }
            for &arg in func.args(inst) {
                if s.hidden.binary_search(&arg).is_ok() {
                    s.served.push(arg);
                }
            }
        }
    }
    s.served.sort_unstable();
    s.served.dedup();
    let served = &s.served;
    s.hidden.retain(|h| served.binary_search(h).is_err());
    // A hidden computation computed from another one (through copies): a chain or a loop the
    // likely facts leave out. One operation alone on values the text prints anyway is an
    // instruction's second output (the quotient beside a remainder, the scaled index beside an
    // address), which INTERFACE.md section 5 lets a likely result leave out.
    for &inst in &s.hidden {
        s.stack.clear();
        s.seen.clear();
        s.stack.extend_from_slice(func.args(inst));
        while let Some(v) = s.stack.pop() {
            if s.seen.len() > 4096 || s.seen.contains(&v) {
                continue;
            }
            s.seen.push(v);
            if s.hidden.binary_search(&v).is_ok() {
                return Err(format!(
                    "likely: the text leaves out a computation its likely facts hide: {} at {} from {} at {} ({})",
                    func.op(inst).name(),
                    func.inst_va(inst),
                    func.op(v).name(),
                    func.inst_va(v),
                    if likely_result && likely_calls {
                        "a likely result or argument list"
                    } else if likely_result {
                        "a likely result"
                    } else {
                        "a likely argument list"
                    }
                ));
            }
            match func.op(v) {
                op if is_copy(op) => s.stack.extend_from_slice(func.args(v)),
                fd_ir::Op::Param => push_incoming(input, v, &mut s.stack),
                _ => {}
            }
        }
    }
    Ok(())
}

/// Calls `f` with `input` whose `likely` decisions are taken back: a `likely` result is the
/// ABI's first integer and first vector result registers, returned whole (a second result
/// register, `rdx` of a pair, is a limit of the result model: INTERFACE.md section 8); a call
/// whose argument list is `likely` passes its argument registers (with the proven narrowings
/// kept). What [`check_likely`] compares against, and what the text is printed from when the
/// likely facts would hide a computation.
pub fn with_proven_facts<R>(
    input: &EmitInput<'_>,
    s: &mut LikelyScratch,
    f: impl FnOnce(&EmitInput<'_>) -> R,
) -> R {
    with_proven(input, &mut s.args, &mut s.ranges, None, f)
}

/// [`with_proven_facts`] for some decisions only: the likely calls whose index in `calls` is
/// true, and the result when `result` (what a failing [`check_likely_lowered`] names,
/// [`withdrawn`]); the other likely facts stay.
pub fn with_withdrawn_facts<R>(
    input: &EmitInput<'_>,
    s: &mut LikelyScratch,
    (calls, result): (&[bool], bool),
    f: impl FnOnce(&EmitInput<'_>) -> R,
) -> R {
    with_proven(input, &mut s.args, &mut s.ranges, Some((calls, result)), f)
}

/// The argument lists of the likely calls of `input` without their likely decisions: per call
/// fact, a range of `args` (empty for a proven call) with the argument registers it passes.
fn proven_args(
    input: &EmitInput<'_>,
    args: &mut Vec<fd_ir::Inst>,
    ranges: &mut Vec<(usize, usize)>,
    select: Option<&[bool]>,
) {
    let facts = input.facts;
    let func = input.func;
    // Registers whose clobbered value (`__clobbered_rsi`) the function reads: it keeps a value
    // there across calls (a callee that preserves it in fact); a merge in such a register at a
    // call is that kept value, no argument (INTERFACE.md section 3).
    let mut kept = fd_ir::RegSet::EMPTY;
    for block in func.blocks() {
        for inst in func.block_insts(block) {
            func.for_each_use(inst, |v| {
                let data = func.inst(v);
                if data.op == fd_ir::Op::Undef && data.undef_reason() == fd_ir::UndefReason::Clobber {
                    kept.insert(data.reg());
                }
            });
        }
    }
    args.clear();
    ranges.clear();
    for (k, fact) in facts.calls.iter().enumerate() {
        let start = args.len();
        if (fact.likely || fact.open) && select.is_none_or(|m| m.get(k).copied().unwrap_or(false)) {
            let site = func.inst(fact.call).site();
            let regs = func.site_reads(site);
            let snapshot = func.args(fact.call);
            let head = snapshot.len() - regs.len().min(snapshot.len());
            // The argument registers: what an argument list can show (a value an unknown callee
            // takes in another register, MSVC's guard dispatch target in `rax`, is a limit of the
            // presentation, EMIT.md section 9).
            // Win64 passes one argument per position, in its integer or its vector register: a
            // position whose register the list shows does not show the other one too.
            let abi = input.abi;
            let shown = |reg: fd_ir::RegId| {
                regs.iter().zip(&snapshot[head..]).any(|(&r, v)| r == reg && fact.args.contains(v))
            };
            for (&reg, &value) in regs.iter().zip(&snapshot[head..]) {
                // A position the callee does not read (0 bits): no argument, whatever it holds.
                if fact.narrow.iter().any(|&(r, bits)| r == reg && bits == 0) {
                    continue;
                }
                let int = abi.int_args.iter().position(|&r| r == reg);
                let vec = abi.vec_args.iter().position(|&r| r == reg);
                if (int.is_none() && vec.is_none())
                    || (kept.contains(reg) && func.op(value) == fd_ir::Op::Param)
                {
                    continue;
                }
                if abi.args_share_positions && !shown(reg) {
                    let other = match (int, vec) {
                        (Some(k), _) => abi.vec_args.get(k),
                        (_, Some(k)) => abi.int_args.get(k),
                        _ => None,
                    };
                    if other.is_some_and(|&o| shown(o)) {
                        continue;
                    }
                }
                args.push(value);
            }
        }
        ranges.push((start, args.len()));
    }
}

fn with_proven<R>(
    input: &EmitInput<'_>,
    args: &mut Vec<fd_ir::Inst>,
    ranges: &mut Vec<(usize, usize)>,
    select: Option<(&[bool], bool)>,
    f: impl FnOnce(&EmitInput<'_>) -> R,
) -> R {
    proven_args(input, args, ranges, select.map(|s| s.0));
    let facts = input.facts;
    let calls: Vec<CallFact<'_>> = facts
        .calls
        .iter()
        .enumerate()
        .zip(ranges.iter())
        .map(|((k, fact), &(a, b))| {
            let selected = select.is_none_or(|s| s.0.get(k).copied().unwrap_or(false));
            if selected && !(fact.likely || fact.open) {
                // A proven list with likely widths: only the widths are taken back.
                CallFact { narrow_likely: &[], ..*fact }
            } else if (fact.likely || fact.open) && selected {
                CallFact {
                    args: &args[a..b],
                    unset: &[],
                    removable_stores: &[],
                    narrow_likely: &[],
                    vcall: fact.vcall.filter(|v| matches!(v, crate::VcallFact::StackReceiver { .. })),
                    this_cast: None,
                    likely: false,
                    open: false,
                    ..*fact
                }
            } else {
                *fact
            }
        })
        .collect();
    // A likely scalar result: the ABI's first integer and vector result registers, whole.
    // A register pair has no narrow type to withdraw; both words must keep their place.
    let mut first = [fd_ir::RegId(0); 2];
    let mut n = 0;
    for &reg in [input.abi.int_results.first(), input.abi.vec_results.first()].into_iter().flatten() {
        first[n] = reg;
        n += 1;
    }
    let result = match facts.result {
        Some(r) if crate::lower::ia32_pair(input.abi, r.regs).is_some() => {
            Some(crate::ResultFact { likely: false, ..r })
        }
        Some(r) if r.likely && select.is_none_or(|s| s.1) => {
            Some(crate::ResultFact { regs: &first[..n], ty: None, bits: 0, likely: false })
        }
        other => other,
    };
    let proven = Facts { result, calls: &calls, ..*facts };
    f(&EmitInput { facts: &proven, ..*input })
}

/// Pushes the arguments every edge passes to block parameter `param`.
fn push_incoming(input: &EmitInput<'_>, param: fd_ir::Inst, out: &mut Vec<fd_ir::Inst>) {
    let func = input.func;
    let Some(block) = func.inst_block(param) else { return };
    let Some(index) = func.block_params(block).position(|p| p == param) else { return };
    for &edge in input.cfg.pred_edges(block) {
        if let Some(&arg) = func.edge_args(edge).get(index) {
            out.push(arg);
        }
    }
}

/// Operations that copy bits of their operands (no computation for [`check_likely`]).
fn is_copy(op: fd_ir::Op) -> bool {
    use fd_ir::Op;
    matches!(op, Op::ZExt | Op::SExt | Op::Trunc | Op::Extract | Op::Insert | Op::Concat)
}

/// The text names frame locations as C variables (`local_18`, the stack parameter `a8`): each
/// is its own storage in C, so an access the text prints through one must lie inside it. The
/// interpreters see one stack, so this is checked on the tree: every load and store whose address
/// is a frame address stays inside the object that holds its first byte, and a parameter's object
/// is a scalar (C has no array parameters: an array's name would be read as its address).
pub fn check_frame(ast: &crate::Ast) -> Result<(), String> {
    use crate::ast::{Expr, Stmt};
    let inside = |addr: crate::ExprId, bytes: Option<u32>| -> Result<(), String> {
        let Expr::FrameAddr(offset) = ast.expr(addr) else { return Ok(()) };
        let Some(object) = ast.frame_object(offset) else {
            return Err(format!("frame: an access at entry sp {offset:+#x} is in no frame object"));
        };
        let end = offset.saturating_add(i64::from(bytes.unwrap_or(0)));
        if end > object.offset + i64::from(object.size) {
            return Err(format!(
                "frame: an access of {} bytes at entry sp {offset:+#x} reaches beyond the object at {:+#x} ({} bytes{})",
                bytes.unwrap_or(0),
                object.offset,
                object.size,
                if object.param.is_some() { ", a stack parameter" } else { "" }
            ));
        }
        Ok(())
    };
    for node in ast.exprs.iter() {
        if let Expr::Load(addr) = node.expr {
            inside(addr, node.ty.bytes())?;
        }
    }
    for node in ast.stmts.iter() {
        if let Stmt::Store { addr, value } | Stmt::StoreCheckedIf { addr, value, .. } = node.stmt {
            inside(addr, ast.ty(value).bytes())?;
        }
    }
    for object in &ast.frame {
        if object.param.is_some() && (!object.scalar || !matches!(object.size, 1 | 2 | 4 | 8 | 16)) {
            return Err(format!("frame: the stack parameter at {:+#x} is not a scalar", object.offset));
        }
    }
    Ok(())
}

/// Checks that the lowered form of `input`'s function behaves like the function itself: for each
/// seed, the trace of the AST interpreter must equal the trace of the IR interpreter. This is
/// what `--verify` runs per function.
pub fn check_ast(input: &EmitInput<'_>, seeds: &[u64]) -> Result<(), String> {
    AstChecker::new().check(input, &mut EmitScratch::new(), seeds)
}
