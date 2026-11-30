//! An interpreter of the [`Ast`]: the semantics of the emitted text, made executable.
//!
//! It runs the tree as C would run the printed statements (`goto` into nested statements
//! included), computes every operator with `fd_ir::eval`, uses the same [`Memory`] and
//! [`Oracle`] as `fd_ir::Interp`, and records the same kind of [`Trace`]. Comparing the two
//! traces on the same inputs checks the lowering end to end: out-of-SSA copies, expression
//! inlining across effects, and the mapping of the region tree to statements. Test and
//! `--verify` support; nothing here is on the path of a normal run.

use fd_core::Va;
use fd_ir::{
    Block, EffectKind as OracleEffectKind, Event, EventKind, IsaDesc, Memory, Op, Oracle, RegId, RegState,
    Trace, Ty, UndefReason, Value,
};

use crate::ast::{Ast, Effect, EffectId, EffectKind, Expr, ExprId, NO_REG, Stmt, StmtId, VarKind, op_arity};

/// Reusable buffers of the interpreter.
#[derive(Default)]
pub struct AstInterp {
    vars: Vec<Value>,
    /// Per block id: the path to its label as a range of `paths`, and which body it is in.
    labels: Vec<(u32, u32, bool)>,
    /// Steps from a top-level body down to a label: the statement, and which of its bodies
    /// holds the next step.
    paths: Vec<(StmtId, u32)>,
    path_stack: Vec<(StmtId, u32)>,
    resume: Vec<(StmtId, u32)>,
    defs: Vec<(RegId, Value)>,
    results: Vec<Value>,
    regs: Vec<RegId>,
    values: Vec<Value>,
}

enum Flow {
    Normal,
    Break,
    Continue,
    Goto(Block),
    End(EventKind),
}

type Eval = Result<Value, EventKind>;

struct Exec<'a> {
    ast: &'a Ast,
    isa: &'static IsaDesc,
    entry_sp: u64,
    memory: &'a mut Memory,
    oracle: &'a mut dyn Oracle,
    trace: &'a mut Trace,
    vars: &'a mut Vec<Value>,
    defs: &'a mut Vec<(RegId, Value)>,
    results: &'a mut Vec<Value>,
    regs: &'a mut Vec<RegId>,
    values: &'a mut Vec<Value>,
    effects: u64,
    steps: u64,
    step_limit: u64,
    /// Events after which the run stops as if at the step limit.
    event_limit: usize,
    va: Va,
}

impl AstInterp {
    pub fn new() -> AstInterp {
        AstInterp::default()
    }

    /// Runs `ast` (lowered from a function of `isa` whose stack pointer is `sp`) on the register
    /// state `regs`. `trace` is cleared and receives the events; the last one ends the run.
    /// A run that executes more than `step_limit` statements ends with `StepLimit`. Returns the
    /// number of statements executed.
    #[allow(clippy::too_many_arguments)]
    pub fn run(
        &mut self,
        ast: &Ast,
        isa: &'static IsaDesc,
        sp: RegId,
        regs: &RegState,
        memory: &mut Memory,
        oracle: &mut dyn Oracle,
        step_limit: u64,
        trace: &mut Trace,
    ) -> u64 {
        self.run_until(ast, isa, sp, regs, memory, oracle, step_limit, usize::MAX, trace)
    }

    /// [`run`](Self::run) that also stops, ending with `StepLimit`, once the trace holds
    /// `event_limit` events: when the run it is compared with was cut there, the events after it
    /// are compared with nothing.
    #[allow(clippy::too_many_arguments)]
    pub fn run_until(
        &mut self,
        ast: &Ast,
        isa: &'static IsaDesc,
        sp: RegId,
        regs: &RegState,
        memory: &mut Memory,
        oracle: &mut dyn Oracle,
        step_limit: u64,
        event_limit: usize,
        trace: &mut Trace,
    ) -> u64 {
        trace.clear();
        self.vars.clear();
        for var in ast.vars.iter() {
            self.vars.push(match var.kind {
                VarKind::Input(reg) => regs.get(reg).zext(var.ty),
                _ => Value::zero(var.ty),
            });
        }
        self.index_labels(ast);
        self.resume.clear();
        let mut in_rest = false;
        let mut exec = Exec {
            ast,
            isa,
            entry_sp: regs.get(sp).low_u64(),
            memory,
            oracle,
            trace,
            vars: &mut self.vars,
            defs: &mut self.defs,
            results: &mut self.results,
            regs: &mut self.regs,
            values: &mut self.values,
            effects: 0,
            steps: 0,
            step_limit,
            event_limit,
            va: fd_ir::SYNTHETIC,
        };
        let end = loop {
            let body = if in_rest { ast.unreachable_body } else { ast.body };
            match exec.list(body, &self.resume) {
                Flow::End(kind) => break kind,
                Flow::Goto(block) => {
                    let Some(&(start, len, rest)) =
                        self.labels.get(block.index()).filter(|&&(_, len, _)| len != 0)
                    else {
                        break EventKind::Malformed;
                    };
                    self.resume.clear();
                    self.resume.extend_from_slice(&self.paths[start as usize..(start + len) as usize]);
                    in_rest = rest;
                }
                // Control fell off the end of the text, or left a loop that does not exist.
                Flow::Normal | Flow::Break | Flow::Continue => break EventKind::Malformed,
            }
        };
        let va = exec.va;
        let steps = exec.steps;
        trace.events.push(Event { va, kind: end });
        steps
    }

    fn index_labels(&mut self, ast: &Ast) {
        self.labels.clear();
        self.labels.resize(ast.label_refs.len(), (0, 0, false));
        self.paths.clear();
        self.path_stack.clear();
        self.index_body(ast, ast.body, false);
        self.index_body(ast, ast.unreachable_body, true);
    }

    fn index_body(&mut self, ast: &Ast, first: StmtId, rest: bool) {
        for stmt in ast.body(first) {
            let child = |this: &mut Self, slot: u32, body: StmtId| {
                this.path_stack.push((stmt, slot));
                this.index_body(ast, body, rest);
                this.path_stack.pop();
            };
            match ast.stmt(stmt) {
                Stmt::Label(block) => {
                    let start = self.paths.len() as u32;
                    self.paths.extend_from_slice(&self.path_stack);
                    self.paths.push((stmt, 0));
                    if let Some(slot) = self.labels.get_mut(block.index()) {
                        *slot = (start, self.paths.len() as u32 - start, rest);
                    }
                }
                Stmt::If { then_body, else_body, .. } => {
                    child(self, 0, then_body);
                    child(self, 1, else_body);
                }
                Stmt::Loop { body }
                | Stmt::While { body, .. }
                | Stmt::DoWhile { body, .. }
                | Stmt::For { body, .. } => child(self, 0, body),
                Stmt::Switch { cases, .. } => {
                    for (index, case) in ast.case_list(cases).iter().enumerate() {
                        child(self, index as u32, case.body);
                    }
                }
                _ => {}
            }
        }
    }
}

impl Exec<'_> {
    /// Runs the body that starts at `first`. With a non-empty `resume`, starts at the statement
    /// its first step names (a statement of this body) and enters it along the rest.
    fn list(&mut self, first: StmtId, resume: &[(StmtId, u32)]) -> Flow {
        let mut resume = resume;
        let mut at = resume.first().map_or(first, |&(stmt, _)| stmt);
        while let Some(stmt) = at.expand() {
            let flow = self.stmt(stmt, resume);
            resume = &[];
            if !matches!(flow, Flow::Normal) {
                return flow;
            }
            at = self.ast.stmts[stmt].next;
        }
        Flow::Normal
    }

    fn test(&mut self, cond: ExprId) -> Result<bool, EventKind> {
        Ok(self.eval(cond)?.low_u64() & 1 != 0)
    }

    fn stmt(&mut self, id: StmtId, resume: &[(StmtId, u32)]) -> Flow {
        self.steps += 1;
        if self.steps > self.step_limit || self.trace.events.len() >= self.event_limit {
            return Flow::End(EventKind::StepLimit);
        }
        let ast = self.ast;
        let node = ast.stmts[id];
        self.va = node.va;
        // Entering a statement on the way to a label: which body, and the path inside it.
        let (slot, inner) = match resume {
            [(_, slot), rest @ ..] if !rest.is_empty() => (Some(*slot), rest),
            _ => (None, &[][..]),
        };
        macro_rules! value {
            ($expr:expr) => {
                match $expr {
                    Ok(value) => value,
                    Err(kind) => return Flow::End(kind),
                }
            };
        }
        match node.stmt {
            Stmt::Assign { var, value } => {
                let value = value!(self.eval(value));
                self.vars[var.index()] = value;
            }
            Stmt::Store { addr, value } => {
                let addr = value!(self.eval(addr)).low_u64();
                let value = value!(self.eval(value));
                self.memory.store(addr, &value);
                self.trace.events.push(Event { va: node.va, kind: EventKind::Store { addr, value } });
            }
            Stmt::StoreCheckedIf { addr, value, commit } => {
                let addr = value!(self.eval(addr)).low_u64();
                let value = value!(self.eval(value));
                let commit = value!(self.test(commit));
                if let Err(fault) = self.memory.store_checked_if(self.trace, node.va, addr, value, commit) {
                    return Flow::End(fault);
                }
            }
            Stmt::Effect(effect) | Stmt::Exit(effect) => {
                if let Err(kind) = self.effect(effect) {
                    return Flow::End(kind);
                }
            }
            Stmt::Intrinsic { id, args, outs } => {
                let args = value!(self.intrinsic_args(args));
                value!(self.intrinsic(id, args).map(|()| Value::zero(Ty::I1)));
                for out in ast.out_list(outs) {
                    if let Some(&result) = self.results.get(out.reg.index()) {
                        self.vars[out.var.index()] = result;
                    }
                }
            }
            Stmt::Eval(expr) => {
                value!(self.eval(expr));
            }
            Stmt::TrapIf { cond, kind } => {
                if value!(self.test(cond)) {
                    return Flow::End(EventKind::Trap(kind));
                }
            }
            Stmt::If { cond, then_body, else_body } => {
                let then = match slot {
                    Some(slot) => slot == 0,
                    None => value!(self.test(cond)),
                };
                return self.list(if then { then_body } else { else_body }, inner);
            }
            Stmt::Loop { body } => {
                let mut inner = inner;
                loop {
                    match self.list(body, inner) {
                        Flow::Normal | Flow::Continue => {}
                        Flow::Break => break,
                        flow => return flow,
                    }
                    inner = &[];
                    if let Some(flow) = self.tick() {
                        return flow;
                    }
                }
            }
            Stmt::While { cond, body } => {
                let (mut inner, mut entered) = (inner, slot.is_some());
                loop {
                    if !entered && !value!(self.test(cond)) {
                        break;
                    }
                    entered = false;
                    match self.list(body, inner) {
                        Flow::Normal | Flow::Continue => {}
                        Flow::Break => break,
                        flow => return flow,
                    }
                    inner = &[];
                    if let Some(flow) = self.tick() {
                        return flow;
                    }
                }
            }
            Stmt::DoWhile { body, cond } => {
                let mut inner = inner;
                loop {
                    match self.list(body, inner) {
                        Flow::Normal | Flow::Continue => {}
                        Flow::Break => break,
                        flow => return flow,
                    }
                    inner = &[];
                    if !value!(self.test(cond)) {
                        break;
                    }
                    if let Some(flow) = self.tick() {
                        return flow;
                    }
                }
            }
            Stmt::For { init, cond, step, body } => {
                let (mut inner, mut entered) = (inner, slot.is_some());
                if !entered {
                    match self.list(init, &[]) {
                        Flow::Normal => {}
                        flow => return flow,
                    }
                }
                loop {
                    if !entered && !value!(self.test(cond)) {
                        break;
                    }
                    entered = false;
                    match self.list(body, inner) {
                        Flow::Normal | Flow::Continue => {}
                        Flow::Break => break,
                        flow => return flow,
                    }
                    inner = &[];
                    match self.list(step, &[]) {
                        Flow::Normal => {}
                        flow => return flow,
                    }
                    if let Some(flow) = self.tick() {
                        return flow;
                    }
                }
            }
            Stmt::Switch { value, cases } => {
                let cases = ast.case_list(cases);
                let start = match slot {
                    Some(slot) => Some(slot as usize),
                    None => {
                        let selector = value!(self.eval(value)).low_u64();
                        let matching = cases
                            .iter()
                            .position(|case| ast.case_value_list(case.values).contains(&selector));
                        matching.or_else(|| cases.iter().position(|case| case.default))
                    }
                };
                let Some(start) = start else { return Flow::Normal };
                let mut inner = inner;
                for case in cases.get(start..).unwrap_or(&[]) {
                    match self.list(case.body, inner) {
                        Flow::Normal => {}
                        Flow::Break => break,
                        flow => return flow,
                    }
                    inner = &[];
                }
            }
            Stmt::Break => return Flow::Break,
            Stmt::Continue => return Flow::Continue,
            Stmt::Goto(block) => return Flow::Goto(block),
            Stmt::Label(_) => {}
            Stmt::Trap(kind) => return Flow::End(EventKind::Trap(kind)),
            Stmt::Unreachable => return Flow::End(EventKind::Unreachable),
        }
        Flow::Normal
    }

    /// Counts one loop iteration against the step limit (an empty loop body executes no
    /// statement).
    fn tick(&mut self) -> Option<Flow> {
        self.steps += 1;
        (self.steps > self.step_limit || self.trace.events.len() >= self.event_limit)
            .then_some(Flow::End(EventKind::StepLimit))
    }

    fn eval(&mut self, id: ExprId) -> Eval {
        let ast = self.ast;
        let node = ast.exprs[id];
        let ty = node.ty;
        Ok(match node.expr {
            Expr::Const(imm) => Value::new(ty, imm),
            Expr::ConstWide(_) => ast.const_value(id).ok_or(EventKind::Malformed)?,
            Expr::Var(var) => self.vars[var.index()],
            Expr::FrameAddr(offset) => Value::new(ty, self.entry_sp.wrapping_add(offset as u64)),
            Expr::Op { op, sub, aux, args } => {
                if op == Op::Select && sub.lane().is_scalar() {
                    let chosen = if self.test(args[0])? { args[1] } else { args[2] };
                    return self.eval(chosen);
                }
                let mut values = [Value::zero(Ty::I1); 3];
                let count = op_arity(op).min(3);
                for (value, &arg) in values.iter_mut().zip(&args[..count]) {
                    *value = self.eval(arg)?;
                }
                let (aux, table) = match op {
                    Op::Shuffle => (0, ast.shuffle_table(id)),
                    _ => (aux, &[][..]),
                };
                fd_ir::eval(op, sub, ty, aux, &values[..count], table).map_err(EventKind::Trap)?
            }
            Expr::Load(addr) => {
                let addr = self.eval(addr)?.low_u64();
                self.memory.load(addr, ty)
            }
            Expr::Undef(site) => {
                let site = ast.undefs.get(site as usize).ok_or(EventKind::Malformed)?;
                match site.reason {
                    UndefReason::Clobber => self.oracle.clobbered(site.reg, ty).zext(ty),
                    reason => self.oracle.undef(site.va, reason, ty).zext(ty),
                }
            }
            Expr::Intrinsic { id, args } => {
                let args = self.intrinsic_args(args)?;
                self.intrinsic(id, args)?;
                self.results.first().copied().ok_or(EventKind::Malformed)?
            }
            Expr::Call(effect) => self.effect(effect)?.ok_or(EventKind::Malformed)?,
            Expr::Not(inner) => Value::from_bool(!self.test(inner)?),
            Expr::And(a, b) => Value::from_bool(self.test(a)? && self.test(b)?),
            Expr::Or(a, b) => Value::from_bool(self.test(a)? || self.test(b)?),
            Expr::Seq { assigns, value } => {
                for &(var, assigned) in ast.seq(assigns) {
                    let assigned = self.eval(assigned)?;
                    self.vars[var.index()] = assigned;
                }
                self.eval(value)?
            }
        })
    }

    /// Evaluates an intrinsic's operands onto the value stack; returns where they start.
    fn intrinsic_args(&mut self, args: fd_core::ListRef) -> Result<usize, EventKind> {
        let base = self.values.len();
        for &arg in self.ast.expr_list(args) {
            let value = self.eval(arg)?;
            self.values.push(value);
        }
        Ok(base)
    }

    /// Runs intrinsic `id` on the operands at `values[base..]`, leaving its results in
    /// `self.results`.
    fn intrinsic(&mut self, id: u32, base: usize) -> Result<(), EventKind> {
        let desc = self.isa.intrinsics.get(id as usize).ok_or(EventKind::Malformed)?;
        let mut index = 0;
        if !desc.pure {
            let args = self.trace.push_list(&[], &self.values[base..]);
            self.trace.events.push(Event { va: self.va, kind: EventKind::Intrinsic { id, args } });
            index = self.effects;
            self.effects += 1;
        }
        self.results.clear();
        self.results.extend(desc.results.iter().map(|&ty| Value::zero(ty)));
        self.oracle.intrinsic(self.isa, id, index, &self.values[base..], self.results);
        for (result, &ty) in self.results.iter_mut().zip(desc.results) {
            *result = result.zext(ty);
        }
        self.values.truncate(base);
        Ok(())
    }

    /// Executes a call, an unknown effect or an exit. Returns the value of a call's primary
    /// output; an exit always ends the run (as an `Err`).
    fn effect(&mut self, id: EffectId) -> Result<Option<Value>, EventKind> {
        let ast = self.ast;
        let effect: Effect = ast.effects[id];
        let va = self.va;
        let target = if effect.target.is_some() { self.eval(effect.target)?.low_u64() } else { 0 };
        // The operands are evaluated in order; the snapshot is the ones with a register.
        let (reg_base, value_base) = (self.regs.len(), self.values.len());
        for arg in ast.effect_args(&effect) {
            let value = self.eval(arg.value)?;
            if arg.reg != NO_REG {
                self.regs.push(arg.reg);
                self.values.push(value);
            }
        }
        let snapshot = self.trace.push_list(&self.regs[reg_base..], &self.values[value_base..]);
        let direct = effect.direct;
        let kind = match effect.kind {
            EffectKind::Call => EventKind::Call { target, direct, snapshot },
            EffectKind::Unknown => EventKind::Unknown { reason: effect.reason, snapshot },
            EffectKind::Return => return Err(EventKind::Return { snapshot }),
            EffectKind::TailCall => return Err(EventKind::TailCall { target, direct, snapshot }),
            EffectKind::IndirectJump => return Err(EventKind::IndirectJump { target, snapshot }),
        };
        self.trace.events.push(Event { va, kind });
        if effect.noreturn {
            return Err(EventKind::NoReturn);
        }
        let question = fd_ir::Effect {
            index: self.effects,
            kind: if effect.kind == EffectKind::Call {
                OracleEffectKind::Call
            } else {
                OracleEffectKind::Unknown
            },
            va: effect.va,
            target,
            direct,
            mem: effect.mem,
            regs: &self.regs[reg_base..],
            values: &self.values[value_base..],
        };
        self.effects += 1;
        self.oracle.begin_effect(&question, self.memory);
        self.defs.clear();
        for reg in effect.writes.iter() {
            let ty = self.isa.reg_ty(reg).ok_or(EventKind::Malformed)?;
            let value = self.oracle.reg_after(&question, reg, ty).zext(ty);
            self.defs.push((reg, value));
        }
        self.regs.truncate(reg_base);
        self.values.truncate(value_base);
        let outs = ast.effect_outs(&effect);
        let mut primary = None;
        for (index, out) in outs.iter().enumerate() {
            let position = self.defs.binary_search_by_key(&out.reg, |&(reg, _)| reg);
            let value = position.map(|position| self.defs[position].1).map_err(|_| EventKind::Malformed)?;
            if out.var.is_some() {
                self.vars[out.var.index()] = value;
            }
            if effect.primary == Some(index as u32) {
                primary = Some(value);
            }
        }
        Ok(primary)
    }
}
