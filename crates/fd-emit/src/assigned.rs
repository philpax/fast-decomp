//! Definite assignment over the printed tree: every variable the text reads is assigned on
//! every path that reaches the read, or holds a register at entry (a parameter, an input).
//!
//! The AST interpreter starts every other variable at zero, so a read that no assignment
//! reaches runs without a difference against the IR, and the trace check cannot see it. In the
//! text it reads a variable nothing defines: a sign that the tree does not follow the function
//! (a block printed apart from the paths that define its values).
//!
//! A forward "must" analysis over the statements as C runs them (`goto` into nested statements
//! included): the set of variables assigned on every path, the meet is the intersection, a
//! statement that does not complete passes nothing on. Labels and loop heads take the
//! intersection of what reaches them, iterated over the whole tree until nothing changes (a set
//! only shrinks, so this ends). The blocks printed under `// not reached from the entry:` are
//! entered from nowhere, so the rule says nothing about them; with `unreachable_reads` they are
//! a second entry where a read needs an assignment of the variable somewhere in the text (a
//! variable nothing assigns, read there: a block cut off from the paths that pass it its values).

use fd_core::Va;
use fd_ir::Block;

use crate::ast::{Ast, Effect, EffectId, Expr, ExprId, Stmt, StmtId, VarId, VarKind, op_arity};

/// Passes over the tree after which the analysis gives up (it settles in a few in practice:
/// each pass carries what is known one jump further).
const MAX_PASSES: u32 = 10_000;

/// A set of variables, one bit each; `None` where control does not arrive.
type Set = Vec<u64>;

/// Reusable buffers of [`check_assigned`].
#[derive(Default)]
pub struct AssignedScratch {
    words: usize,
    free: Vec<Set>,
    /// Per block id: its index among the labels, `u32::MAX` for none.
    label_of: Vec<u32>,
    /// Per label: what the gotos of the last pass bring (in), of this pass (out).
    labels_in: Vec<u64>,
    labels_out: Vec<u64>,
    /// Per statement id: its index among the loops, `u32::MAX` for none.
    loop_of: Vec<u32>,
    /// Per loop: what its back edges brought in the last pass (in), in this pass (out).
    backs_in: Vec<u64>,
    backs_out: Vec<u64>,
    /// Enclosing loops and switches, innermost last.
    ctx: Vec<Ctx>,
    report: bool,
    unreachable_reads: bool,
    error: Option<(VarId, Va)>,
    va: Va,
}

struct Ctx {
    is_loop: bool,
    breaks: Option<Set>,
    continues: Option<Set>,
}

/// Checks that every variable `ast` reads is assigned on every path to the read, and with
/// `unreachable_reads` that the blocks the entry does not reach read only variables something
/// assigns (see the module documentation). The error names the variable (its index among the
/// AST's variables) and the statement that reads it.
pub fn check_assigned(ast: &Ast, unreachable_reads: bool, s: &mut AssignedScratch) -> Result<(), String> {
    s.prepare(ast);
    s.unreachable_reads = unreachable_reads;
    let mut passes = 0;
    loop {
        passes += 1;
        if passes > MAX_PASSES {
            return Err(format!("assigned: the analysis did not settle in {MAX_PASSES} passes"));
        }
        s.pass(ast);
        let settled = s.labels_in == s.labels_out && s.backs_in == s.backs_out;
        core::mem::swap(&mut s.labels_in, &mut s.labels_out);
        core::mem::swap(&mut s.backs_in, &mut s.backs_out);
        if settled {
            break;
        }
    }
    s.report = true;
    s.pass(ast);
    s.report = false;
    match s.error.take() {
        Some((var, va)) => Err(format!(
            "assigned: variable {} is read where no assignment reaches it (statement of {va})",
            var.index()
        )),
        None => Ok(()),
    }
}

impl AssignedScratch {
    pub fn new() -> Self {
        Self::default()
    }

    fn prepare(&mut self, ast: &Ast) {
        self.words = ast.vars.len().div_ceil(64).max(1);
        self.error = None;
        self.report = false;
        self.label_of.clear();
        self.label_of.resize(ast.label_refs.len(), u32::MAX);
        self.loop_of.clear();
        self.loop_of.resize(ast.stmts.len(), u32::MAX);
        let (mut labels, mut loops) = (0u32, 0u32);
        for (id, node) in ast.stmts.iter_enumerated() {
            match node.stmt {
                Stmt::Label(block) => {
                    if block.index() >= self.label_of.len() {
                        self.label_of.resize(block.index() + 1, u32::MAX);
                    }
                    self.label_of[block.index()] = labels;
                    labels += 1;
                }
                Stmt::Loop { .. } | Stmt::While { .. } | Stmt::DoWhile { .. } | Stmt::For { .. } => {
                    self.loop_of[id.index()] = loops;
                    loops += 1;
                }
                _ => {}
            }
        }
        // Nothing known yet: everything (the meet's identity).
        self.labels_in.clear();
        self.labels_in.resize(labels as usize * self.words, u64::MAX);
        self.backs_in.clear();
        self.backs_in.resize(loops as usize * self.words, u64::MAX);
    }

    fn pass(&mut self, ast: &Ast) {
        self.labels_out.clear();
        self.labels_out.resize(self.labels_in.len(), u64::MAX);
        self.backs_out.clear();
        self.backs_out.resize(self.backs_in.len(), u64::MAX);
        self.ctx.clear();
        let inputs = self.inputs(ast);
        let end = self.body(ast, ast.body, Some(inputs));
        self.give(end);
        let start = if self.unreachable_reads { Some(self.assigned_anywhere(ast)) } else { None };
        let end = self.body(ast, ast.unreachable_body, start);
        self.give(end);
    }

    /// The inputs and every variable some statement or expression assigns.
    fn assigned_anywhere(&mut self, ast: &Ast) -> Set {
        let mut set = self.inputs(ast);
        let mut add = |var: VarId| {
            if var.is_some() {
                set[var.index() / 64] |= 1 << (var.index() % 64);
            }
        };
        for node in ast.stmts.iter() {
            match node.stmt {
                Stmt::Assign { var, .. } => add(var),
                Stmt::Intrinsic { outs, .. } => ast.out_list(outs).iter().for_each(|out| add(out.var)),
                _ => {}
            }
        }
        for effect in ast.effects.iter() {
            ast.effect_outs(effect).iter().for_each(|out| add(out.var));
        }
        for &(var, _) in &ast.seq_assigns {
            add(var);
        }
        set
    }

    /// The variables that hold a register at entry.
    fn inputs(&mut self, ast: &Ast) -> Set {
        let mut set = self.take(0);
        for (var, node) in ast.vars.iter_enumerated() {
            if matches!(node.kind, VarKind::Input(_)) {
                set[var.index() / 64] |= 1 << (var.index() % 64);
            }
        }
        set
    }

    fn take(&mut self, fill: u64) -> Set {
        let mut set = self.free.pop().unwrap_or_default();
        set.clear();
        set.resize(self.words, fill);
        set
    }

    fn give(&mut self, set: Option<Set>) {
        if let Some(set) = set {
            self.free.push(set);
        }
    }

    fn copy(&mut self, set: &Option<Set>) -> Option<Set> {
        let source = set.as_ref()?;
        let mut copy = self.take(0);
        copy.copy_from_slice(source);
        Some(copy)
    }

    /// The meet of two states (`None`: control does not arrive, the identity).
    fn meet(&mut self, a: Option<Set>, b: Option<Set>) -> Option<Set> {
        match (a, b) {
            (Some(mut a), Some(b)) => {
                for (x, y) in a.iter_mut().zip(&b) {
                    *x &= y;
                }
                self.free.push(b);
                Some(a)
            }
            (a, None) => a,
            (None, b) => b,
        }
    }

    /// `state` met with the stored set `index` of `pool` (a label's or a loop's).
    fn meet_stored(&mut self, state: Option<Set>, stored: Stored, index: u32) -> Option<Set> {
        let words = self.words;
        let start = index as usize * words;
        let mut state = state.unwrap_or_else(|| self.take(u64::MAX));
        let pool = match stored {
            Stored::Label => &self.labels_in,
            Stored::Back => &self.backs_in,
        };
        for (x, y) in state.iter_mut().zip(&pool[start..start + words]) {
            *x &= y;
        }
        Some(state)
    }

    /// Meets `state` into this pass's stored set `index`.
    fn record(&mut self, state: &Option<Set>, stored: Stored, index: u32) {
        let Some(state) = state else { return };
        let start = index as usize * self.words;
        let pool = match stored {
            Stored::Label => &mut self.labels_out,
            Stored::Back => &mut self.backs_out,
        };
        for (x, y) in pool[start..start + state.len()].iter_mut().zip(state) {
            *x &= y;
        }
    }

    fn assign(state: &mut Option<Set>, var: VarId) {
        if let Some(set) = state
            && var.is_some()
        {
            set[var.index() / 64] |= 1 << (var.index() % 64);
        }
    }

    fn read(&mut self, state: &Option<Set>, var: VarId) {
        if self.report
            && self.error.is_none()
            && let Some(set) = state
            && set[var.index() / 64] & (1 << (var.index() % 64)) == 0
        {
            self.error = Some((var, self.va));
        }
    }

    fn body(&mut self, ast: &Ast, first: StmtId, mut state: Option<Set>) -> Option<Set> {
        for stmt in ast.body(first) {
            state = self.stmt(ast, stmt, state);
        }
        state
    }

    fn stmt(&mut self, ast: &Ast, id: StmtId, state: Option<Set>) -> Option<Set> {
        self.va = ast.stmts[id].va;
        let mut state = state;
        match ast.stmt(id) {
            Stmt::Assign { var, value } => {
                state = self.expr(ast, value, state);
                Self::assign(&mut state, var);
            }
            Stmt::Store { addr, value } => {
                state = self.expr(ast, addr, state);
                state = self.expr(ast, value, state);
            }
            Stmt::StoreCheckedIf { addr, value, commit } => {
                state = self.expr(ast, addr, state);
                state = self.expr(ast, value, state);
                state = self.expr(ast, commit, state);
            }
            Stmt::Effect(effect) => state = self.effect(ast, effect, state),
            Stmt::Exit(effect) => {
                let end = self.effect(ast, effect, state);
                self.give(end);
                return None;
            }
            Stmt::Intrinsic { args, outs, .. } => {
                for &arg in ast.expr_list(args) {
                    state = self.expr(ast, arg, state);
                }
                for out in ast.out_list(outs) {
                    Self::assign(&mut state, out.var);
                }
            }
            Stmt::Eval(expr) | Stmt::TrapIf { cond: expr, .. } => state = self.expr(ast, expr, state),
            Stmt::If { cond, then_body, else_body } => {
                let state = self.expr(ast, cond, state);
                let copy = self.copy(&state);
                let then = self.body(ast, then_body, copy);
                let other = self.body(ast, else_body, state);
                return self.meet(then, other);
            }
            Stmt::Loop { body } => {
                let index = self.loop_of[id.index()];
                let head = self.meet_stored(state, Stored::Back, index);
                self.ctx.push(Ctx { is_loop: true, breaks: None, continues: None });
                let end = self.body(ast, body, head);
                let ctx = self.ctx.pop().unwrap_or(Ctx { is_loop: true, breaks: None, continues: None });
                let back = self.meet(end, ctx.continues);
                self.record(&back, Stored::Back, index);
                self.give(back);
                return ctx.breaks;
            }
            Stmt::While { cond, body } => {
                let index = self.loop_of[id.index()];
                let head = self.meet_stored(state, Stored::Back, index);
                let tested = self.expr(ast, cond, head);
                let copy = self.copy(&tested);
                self.ctx.push(Ctx { is_loop: true, breaks: None, continues: None });
                let end = self.body(ast, body, copy);
                let ctx = self.ctx.pop().unwrap_or(Ctx { is_loop: true, breaks: None, continues: None });
                let back = self.meet(end, ctx.continues);
                self.record(&back, Stored::Back, index);
                self.give(back);
                return self.meet(tested, ctx.breaks);
            }
            Stmt::DoWhile { body, cond } => {
                let index = self.loop_of[id.index()];
                let head = self.meet_stored(state, Stored::Back, index);
                self.ctx.push(Ctx { is_loop: true, breaks: None, continues: None });
                let end = self.body(ast, body, head);
                let ctx = self.ctx.pop().unwrap_or(Ctx { is_loop: true, breaks: None, continues: None });
                let at_test = self.meet(end, ctx.continues);
                let tested = self.expr(ast, cond, at_test);
                self.record(&tested, Stored::Back, index);
                return self.meet(tested, ctx.breaks);
            }
            Stmt::For { init, cond, step, body } => {
                let index = self.loop_of[id.index()];
                let started = self.body(ast, init, state);
                let head = self.meet_stored(started, Stored::Back, index);
                let tested = self.expr(ast, cond, head);
                let copy = self.copy(&tested);
                self.ctx.push(Ctx { is_loop: true, breaks: None, continues: None });
                let end = self.body(ast, body, copy);
                let ctx = self.ctx.pop().unwrap_or(Ctx { is_loop: true, breaks: None, continues: None });
                let at_step = self.meet(end, ctx.continues);
                let back = self.body(ast, step, at_step);
                self.record(&back, Stored::Back, index);
                self.give(back);
                return self.meet(tested, ctx.breaks);
            }
            Stmt::Switch { value, cases } => {
                let selected = self.expr(ast, value, state);
                self.ctx.push(Ctx { is_loop: false, breaks: None, continues: None });
                let mut previous = None;
                let mut default = false;
                for case in ast.case_list(cases) {
                    default |= case.default;
                    let entry = self.copy(&selected);
                    let entry = self.meet(entry, previous);
                    previous = self.body(ast, case.body, entry);
                }
                let ctx = self.ctx.pop().unwrap_or(Ctx { is_loop: false, breaks: None, continues: None });
                let out = self.meet(previous, ctx.breaks);
                // No case matches: the switch is skipped.
                return if default {
                    self.give(selected);
                    out
                } else {
                    self.meet(out, selected)
                };
            }
            Stmt::Break => {
                if let Some(ctx) = self.ctx.last_mut() {
                    let breaks = ctx.breaks.take();
                    let met = self.meet(breaks, state);
                    if let Some(ctx) = self.ctx.last_mut() {
                        ctx.breaks = met;
                    }
                } else {
                    self.give(state);
                }
                return None;
            }
            Stmt::Continue => {
                if let Some(position) = self.ctx.iter().rposition(|ctx| ctx.is_loop) {
                    let continues = self.ctx[position].continues.take();
                    self.ctx[position].continues = self.meet(continues, state);
                } else {
                    self.give(state);
                }
                return None;
            }
            Stmt::Goto(block) => {
                if let Some(index) = self.label(block) {
                    self.record(&state, Stored::Label, index);
                }
                self.give(state);
                return None;
            }
            Stmt::Label(block) => {
                if let Some(index) = self.label(block) {
                    return self.meet_stored(state, Stored::Label, index);
                }
            }
            Stmt::Trap(_) | Stmt::Unreachable => {
                self.give(state);
                return None;
            }
        }
        state
    }

    fn label(&self, block: Block) -> Option<u32> {
        self.label_of.get(block.index()).copied().filter(|&index| index != u32::MAX)
    }

    fn effect(&mut self, ast: &Ast, id: EffectId, mut state: Option<Set>) -> Option<Set> {
        let effect: Effect = ast.effects[id];
        if effect.target.is_some() {
            state = self.expr(ast, effect.target, state);
        }
        for arg in ast.effect_args(&effect) {
            state = self.expr(ast, arg.value, state);
        }
        for out in ast.effect_outs(&effect) {
            Self::assign(&mut state, out.var);
        }
        state
    }

    fn expr(&mut self, ast: &Ast, id: ExprId, mut state: Option<Set>) -> Option<Set> {
        match ast.expr(id) {
            Expr::Const(_) | Expr::ConstWide(_) | Expr::FrameAddr(_) | Expr::Undef(_) => {}
            Expr::Var(var) => self.read(&state, var),
            Expr::Op { op, sub, args, .. } => {
                if op == fd_ir::Op::Select && sub.lane().is_scalar() {
                    // Only the chosen arm is evaluated.
                    state = self.expr(ast, args[0], state);
                    let copy = self.copy(&state);
                    let one = self.expr(ast, args[1], copy);
                    let other = self.expr(ast, args[2], state);
                    return self.meet(one, other);
                }
                for &arg in &args[..op_arity(op).min(3)] {
                    state = self.expr(ast, arg, state);
                }
            }
            Expr::Load(inner) | Expr::Not(inner) => state = self.expr(ast, inner, state),
            Expr::Intrinsic { args, .. } => {
                for &arg in ast.expr_list(args) {
                    state = self.expr(ast, arg, state);
                }
            }
            Expr::Call(effect) => state = self.effect(ast, effect, state),
            Expr::And(a, b) | Expr::Or(a, b) => {
                // The second operand is evaluated on some paths only.
                state = self.expr(ast, a, state);
                let copy = self.copy(&state);
                let second = self.expr(ast, b, copy);
                self.give(second);
            }
            Expr::Seq { assigns, value } => {
                for &(var, assigned) in ast.seq(assigns) {
                    state = self.expr(ast, assigned, state);
                    Self::assign(&mut state, var);
                }
                state = self.expr(ast, value, state);
            }
        }
        state
    }
}

#[derive(Clone, Copy)]
enum Stored {
    Label,
    Back,
}

#[cfg(test)]
mod tests {
    use fd_core::Va;
    use fd_ir::{Block, Ty};

    use super::*;
    use crate::ast::{Body, Var, VarClass};

    /// A tree built by hand: variables `v0..`, `v0` an input.
    struct Tree {
        ast: Ast,
        vars: Vec<VarId>,
    }

    impl Tree {
        fn new(vars: usize) -> Tree {
            let mut ast = Ast::new();
            let vars = (0..vars)
                .map(|i| {
                    let kind = if i == 0 { VarKind::Input(fd_ir::RegId(0)) } else { VarKind::Local };
                    ast.vars.push(Var {
                        ty: Ty::I64,
                        kind,
                        class: VarClass::Unsigned,
                        fact: None,
                        pointee: None,
                        param: None,
                    })
                })
                .collect();
            Tree { ast, vars }
        }

        fn var(&mut self, i: usize) -> ExprId {
            self.ast.push_expr(Ty::I64, Expr::Var(self.vars[i]))
        }

        fn constant(&mut self, value: u64) -> ExprId {
            self.ast.push_expr(Ty::I1, Expr::Const(value))
        }

        /// `v<to> = v<from>` (`from` = None: a constant).
        fn assign(&mut self, to: usize, from: Option<usize>) -> StmtId {
            let value = match from {
                Some(from) => self.var(from),
                None => self.ast.push_expr(Ty::I64, Expr::Const(7)),
            };
            self.ast.push_stmt(Stmt::Assign { var: self.vars[to], value }, Va(0x1000 + to as u64))
        }

        fn stmt(&mut self, stmt: Stmt) -> StmtId {
            self.ast.push_stmt(stmt, Va(0x2000))
        }

        fn body(&mut self, stmts: &[StmtId]) -> StmtId {
            let mut body = Body::new();
            for &stmt in stmts {
                body.push(&mut self.ast, stmt);
            }
            body.first
        }

        fn check(
            &mut self,
            body: &[StmtId],
            unreachable: &[StmtId],
            unreachable_reads: bool,
        ) -> Result<(), String> {
            self.ast.body = self.body(body);
            self.ast.unreachable_body = self.body(unreachable);
            self.ast.label_refs.resize(8, 1);
            check_assigned(&self.ast, unreachable_reads, &mut AssignedScratch::new())
        }
    }

    #[test]
    fn an_input_and_an_assigned_variable_may_be_read() {
        let mut t = Tree::new(3);
        let body = [t.assign(1, Some(0)), t.assign(2, Some(1))];
        assert_eq!(t.check(&body, &[], true), Ok(()));
    }

    #[test]
    fn a_variable_nothing_assigns_is_reported() {
        let mut t = Tree::new(3);
        let body = [t.assign(1, Some(2))];
        let error = t.check(&body, &[], true).unwrap_err();
        assert!(error.contains("variable 2 is read where no assignment reaches it"), "{error}");
        assert!(error.contains("0x1001"), "{error}");
    }

    #[test]
    fn an_assignment_in_one_arm_does_not_reach_the_join() {
        let mut t = Tree::new(3);
        let cond = t.constant(1);
        let then_body = [t.assign(1, None)];
        let then_body = t.body(&then_body);
        let one = t.stmt(Stmt::If { cond, then_body, else_body: StmtId::NONE });
        let read = t.assign(2, Some(1));
        assert!(t.check(&[one, read], &[], true).is_err());
        // In both arms it does.
        let mut t2 = Tree::new(3);
        let cond = t2.constant(1);
        let a = t2.assign(1, None);
        let b = t2.assign(1, None);
        let (then_body, else_body) = (t2.body(&[a]), t2.body(&[b]));
        let both_arms = t2.stmt(Stmt::If { cond, then_body, else_body });
        let read = t2.assign(2, Some(1));
        assert_eq!(t2.check(&[both_arms, read], &[], true), Ok(()));
    }

    #[test]
    fn a_loop_reads_on_its_first_iteration_what_its_end_assigns() {
        // for (;;) { v2 = v1; v1 = 7; if (c) break; }: the first iteration reads v1 unassigned.
        let mut t = Tree::new(3);
        let read = t.assign(2, Some(1));
        let write = t.assign(1, None);
        let cond = t.constant(1);
        let brk = t.stmt(Stmt::Break);
        let brk = t.body(&[brk]);
        let test = t.stmt(Stmt::If { cond, then_body: brk, else_body: StmtId::NONE });
        let body = t.body(&[read, write, test]);
        let lp = t.stmt(Stmt::Loop { body });
        assert!(t.check(&[lp], &[], true).is_err());
        // Assigned first, read after the loop (left by `break` only): fine.
        let mut t = Tree::new(3);
        let write = t.assign(1, None);
        let cond = t.constant(1);
        let brk = t.stmt(Stmt::Break);
        let brk = t.body(&[brk]);
        let test = t.stmt(Stmt::If { cond, then_body: brk, else_body: StmtId::NONE });
        let body = t.body(&[write, test]);
        let lp = t.stmt(Stmt::Loop { body });
        let after = t.assign(2, Some(1));
        assert_eq!(t.check(&[lp, after], &[], true), Ok(()));
    }

    #[test]
    fn a_goto_brings_what_is_assigned_where_it_stands() {
        // if (c) { v1 = 7; goto L; }  goto L;  L: v2 = v1;  -- the second goto has no v1.
        let mut t = Tree::new(3);
        let cond = t.constant(1);
        let write = t.assign(1, None);
        let jump = t.stmt(Stmt::Goto(Block::from_u32(3)));
        let then_body = t.body(&[write, jump]);
        let test = t.stmt(Stmt::If { cond, then_body, else_body: StmtId::NONE });
        let other = t.stmt(Stmt::Goto(Block::from_u32(3)));
        let label = t.stmt(Stmt::Label(Block::from_u32(3)));
        let read = t.assign(2, Some(1));
        assert!(t.check(&[test, other, label, read], &[], true).is_err());
        // Without the second goto only the first path reaches the label.
        let mut t = Tree::new(3);
        let cond = t.constant(1);
        let write = t.assign(1, None);
        let jump = t.stmt(Stmt::Goto(Block::from_u32(3)));
        let then_body = t.body(&[write, jump]);
        let test = t.stmt(Stmt::If { cond, then_body, else_body: StmtId::NONE });
        let ret = t.stmt(Stmt::Unreachable);
        let label = t.stmt(Stmt::Label(Block::from_u32(3)));
        let read = t.assign(2, Some(1));
        assert_eq!(t.check(&[test, ret, label, read], &[], true), Ok(()));
    }

    #[test]
    fn unreachable_blocks_read_only_what_something_assigns() {
        // The SQLite case: a block printed apart reads a parameter nothing passes (`v33`).
        let mut t = Tree::new(4);
        let write = t.assign(1, None);
        let end = t.stmt(Stmt::Unreachable);
        let reads_assigned = t.assign(2, Some(1));
        let reads_nothing = t.assign(2, Some(3));
        let error = t.check(&[write, end], &[reads_assigned, reads_nothing], true).unwrap_err();
        assert!(error.contains("variable 3"), "{error}");
        assert_eq!(t.check(&[write, end], &[reads_assigned, reads_nothing], false), Ok(()));
    }
}
