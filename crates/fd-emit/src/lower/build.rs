//! The walk of the region tree that writes the AST: statements of blocks, conditions, loop
//! forms, switch cases, the transfer of every edge and its parallel copy.

use fd_core::{ListRef, Va};
use fd_ir::{Block, Edge, Inst, IntCC, Op, RegSet, SYNTHETIC, Sub, Ty, UndefReason};
use fd_structure::{Cond, CondExit, CondId, LoopForm, LoopInfo, Node, NodeId, Transfer};

use super::{CALL, Class, FrameUse, LowArg, Lower, Move, ONCE};
use crate::ast::{
    Arg, Body, Case, Effect, EffectId, EffectKind, Expr, ExprId, NO_REG, Out, Stmt, StmtId, UndefSite, VarId,
    VarKind, op_arity,
};

/// What `break` and `continue` mean at the current place of the text.
#[derive(Clone, Copy)]
struct Ctx {
    /// The innermost enclosing loop or switch.
    breakable: NodeId,
    /// The innermost enclosing loop, and whether C's `continue` reaches its continue target in
    /// the form it is printed in.
    loop_node: NodeId,
    continue_ok: bool,
}

/// The step clause of a `for` holds at most this many assignments.
const MAX_FOR_STEP: u32 = 3;

impl Lower<'_, '_> {
    pub(crate) fn build(&mut self) {
        let func = self.func;
        let regions = self.regions;
        let t = &mut *self.t;
        t.extra_label.reset(func.num_blocks());
        t.copy_depth = 0;
        t.break_count.reset(regions.num_nodes(), 0);
        t.node_stack.clear();
        t.arg_stack.clear();
        t.shown_stack.clear();
        t.expr_stack.clear();
        t.seq_stack.clear();
        t.case_stack.clear();
        t.value_stack.clear();
        t.frame_uses.clear();
        t.read_count.clear();
        self.ast.label_refs.resize(func.num_blocks(), 0);
        self.ast.label_kinds.resize(func.num_blocks(), 0);
        for block in func.blocks() {
            for edge in func.block_succs(block) {
                if let Transfer::Break(node) = regions.transfer(edge)
                    && let Some(count) = self.t.break_count.get_mut(node)
                {
                    *count += 1;
                }
            }
        }
        let ctx = Ctx { breakable: NodeId::NONE, loop_node: NodeId::NONE, continue_ok: false };
        let mut body = Body::new();
        self.gen_body(regions.root(), ctx, &mut body);
        self.ast.body = body.first;
        let mut rest = Body::new();
        self.gen_body(regions.unreachable_root(), ctx, &mut rest);
        self.ast.unreachable_body = rest.first;
    }

    // ---- expressions ----

    pub(crate) fn push(&mut self, out: &mut Body, stmt: Stmt, va: Va) -> StmtId {
        if self.t.copy_depth > 0 {
            let call = match stmt {
                Stmt::Effect(_) => true,
                Stmt::Assign { value, .. } | Stmt::Eval(value) => {
                    matches!(self.ast.expr(value), Expr::Call(_))
                }
                Stmt::Exit(effect) => self.ast.effects[effect].kind == EffectKind::TailCall,
                _ => false,
            };
            self.stats.copied_statements += 1;
            self.stats.copied_calls += u32::from(call);
        }
        let id = self.ast.push_stmt(stmt, va);
        out.push(self.ast, id);
        id
    }

    fn frame_addr(&mut self, offset: i64) -> ExprId {
        self.t.frame_uses.push(FrameUse { offset, size: 0 });
        self.ast.push_expr(self.func.isa().ptr_ty(), Expr::FrameAddr(offset))
    }

    /// Records that `addr` is accessed with the width of `ty` when it is a frame address (the
    /// leaf was just built and recorded as an address).
    fn note_frame_access(&mut self, addr: ExprId, ty: Ty) {
        if let Expr::FrameAddr(offset) = self.ast.expr(addr)
            && let (Some(last), Some(bytes)) = (self.t.frame_uses.last_mut(), ty.bytes())
            && last.offset == offset
            && last.size == 0
        {
            last.size = bytes;
        }
    }

    /// A load of `ty` at frame offset `offset` that lies in stack parameters: their values, or
    /// parts of them (`(uint8_t)a8`, `(uint16_t)(a8 >> 16)`, two parameters read by one 16-byte
    /// load concatenated). The variable of a parameter is its stack slot (C passes it there), so
    /// each part reads exactly the bytes the load reads, when it reads them. `None` when the
    /// bytes are not all in parameter slots.
    fn param_load(&mut self, offset: i64, ty: Ty) -> Option<ExprId> {
        let bytes = i64::from(ty.bytes()?);
        let end = offset.checked_add(bytes)?;
        self.param_slot_at(offset)?;
        let mut result: Option<ExprId> = None;
        let mut at = offset;
        while at < end {
            let slot = self.param_slot_at(at)?;
            let slot_end = slot.offset + i64::from(slot.size);
            let part_end = slot_end.min(end);
            let whole = self.frame_addr(slot.offset);
            let whole_ty = Ty::bits_of(slot.size * 8);
            self.note_frame_access(whole, whole_ty);
            let mut part = self.ast.push_expr(whole_ty, Expr::Load(whole));
            let shift = (at - slot.offset) * 8;
            if shift != 0 {
                let count = self.ast.push_expr(whole_ty, Expr::Const(shift as u64));
                let args = [part, count, ExprId::NONE];
                part = self.ast.push_expr(whole_ty, Expr::Op { op: Op::LShr, sub: Sub::NONE, aux: 0, args });
            }
            part = self.resize(part, ((part_end - at) * 8) as u32);
            result = Some(match result {
                None => part,
                Some(low) => {
                    let bits = self.ast.ty(low).bits() + self.ast.ty(part).bits();
                    let args = [part, low, ExprId::NONE];
                    self.ast.push_expr(
                        Ty::bits_of(bits),
                        Expr::Op { op: Op::Concat, sub: Sub::NONE, aux: 0, args },
                    )
                }
            });
            at = part_end;
        }
        result
    }

    /// The expression that reads `value` at a use.
    fn use_expr(&mut self, value: Inst) -> ExprId {
        if self.t.class[value].is_variable() {
            let var = self.t.var[value];
            if var.is_some() {
                return self.ast.push_expr(self.ast.vars[var].ty, Expr::Var(var));
            }
        }
        self.def_expr(value)
    }

    fn var_expr(&mut self, value: Inst) -> ExprId {
        let ty = self.func.ty(value);
        match self.t.var[value].expand() {
            Some(var) => self.ast.push_expr(self.ast.vars[var].ty, Expr::Var(var)),
            // Not reachable for IR the verifier accepts; an explicit unknown keeps the text honest.
            None => self.undef_expr(ty, UndefReason::Other, self.func.inst_va(value)),
        }
    }

    fn undef_expr(&mut self, ty: Ty, reason: UndefReason, va: Va) -> ExprId {
        self.undef_site(ty, UndefSite { va, reason, reg: NO_REG, unset: None })
    }

    fn undef_site(&mut self, ty: Ty, undef: UndefSite) -> ExprId {
        let site = self.ast.undefs.len() as u32;
        self.ast.undefs.push(undef);
        self.stats.undefs += 1;
        self.ast.push_expr(ty, Expr::Undef(site))
    }

    /// The expression that computes `value`.
    fn def_expr(&mut self, value: Inst) -> ExprId {
        let func = self.func;
        let data = *func.inst(value);
        let ty = data.ty;
        match data.op {
            Op::Const => self.ast.push_expr(ty, Expr::Const(data.imm())),
            Op::ConstWide => match func.const_value(value) {
                Some(constant) => {
                    let start = self.ast.wide.len() as u32;
                    let limbs = ty.bits().div_ceil(64) as usize;
                    self.ast.wide.extend_from_slice(&constant.limbs()[..limbs]);
                    self.ast.push_expr(ty, Expr::ConstWide(start))
                }
                None => self.undef_expr(ty, UndefReason::Other, func.inst_va(value)),
            },
            Op::EntryReg => {
                if data.reg() == self.abi.sp {
                    self.frame_addr(0)
                } else {
                    let first = self.through(value);
                    self.var_expr(first)
                }
            }
            Op::Undef => {
                let (va, reason) = (func.inst_va(value), data.undef_reason());
                let reg = if reason == UndefReason::Clobber { data.reg() } else { NO_REG };
                self.undef_site(ty, UndefSite { va, reason, reg, unset: None })
            }
            Op::CallDef if self.t.class[value] == Class::Inline => {
                let effect = self.gen_effect(func.args(value)[0]);
                self.ast.push_expr(ty, Expr::Call(effect))
            }
            Op::Result if self.t.class[func.args(value)[0]] == Class::Inline => {
                let parent = func.args(value)[0];
                let args = self.expr_list(parent);
                self.ast.push_expr(ty, Expr::Intrinsic { id: func.inst(parent).aux(), args })
            }
            Op::Param | Op::CallDef | Op::EffectDef | Op::Result => self.var_expr(value),
            Op::Load => {
                if let Some(offset) = self.frame_offset(func.args(value)[0])
                    && let Some(expr) = self.param_load(offset, ty)
                {
                    return expr;
                }
                let addr = self.use_expr(func.args(value)[0]);
                self.note_frame_access(addr, ty);
                self.ast.push_expr(ty, Expr::Load(addr))
            }
            op if op.is_pure() => {
                if matches!(op, Op::Add | Op::Sub)
                    && let Some(offset) = self.frame_offset(value)
                {
                    return self.frame_addr(offset);
                }
                self.op_expr(value)
            }
            _ => self.undef_expr(ty, UndefReason::Other, func.inst_va(value)),
        }
    }

    /// The operands of the variadic instruction `inst` as an expression list.
    fn expr_list(&mut self, inst: Inst) -> ListRef {
        let func = self.func;
        let base = self.t.expr_stack.len();
        for index in 0..func.args(inst).len() {
            let expr = self.use_expr(func.args(inst)[index]);
            self.t.expr_stack.push(expr);
        }
        let start = self.ast.expr_lists.len() as u32;
        self.ast.expr_lists.extend_from_slice(&self.t.expr_stack[base..]);
        let len = (self.t.expr_stack.len() - base) as u32;
        self.t.expr_stack.truncate(base);
        ListRef { start, len }
    }

    /// The narrowed variable a `Trunc`/`Extract` reads (an input declared narrower than its
    /// register, or a variable of which only the low bits are read), and its width.
    fn narrowed_operand(&self, value: Inst) -> Option<(VarId, u32)> {
        let func = self.func;
        let data = func.inst(value);
        if !matches!(data.op, Op::Trunc | Op::Extract) || !data.lane().is_scalar() {
            return None;
        }
        let operand = func.args(value)[0];
        if func.op(operand) != Op::EntryReg {
            let bits = self.t.narrow[operand];
            return (bits != 0 && self.t.class[operand].is_variable()).then(|| (self.t.var[operand], bits));
        }
        let bits = *self.t.narrow_bits.get(func.inst(operand).reg().index())?;
        (bits != 0).then(|| (self.t.var[self.through(operand)], bits))
    }

    /// The low `bits` bits of `value` as an expression of that width, for the definition
    /// (`define`) or a copy of a narrowed variable: the low part where the expression of `value`
    /// shows it (operands the statement evaluates anyway), truncated or extended to `bits`.
    fn narrow_expr(&mut self, value: Inst, bits: u32, define: bool) -> ExprId {
        let t = &*self.t;
        let enter = |v: Inst| (define && v == value) || matches!(t.class[v], Class::Inline | Class::Cast);
        let drop = |v: Inst| t.class[v] != Class::Inline || t.flags[v] & (ONCE | CALL) == 0;
        let low = super::low_part(self.func, value, bits, enter, drop);
        let ty = Ty::bits_of(bits);
        let Some(part) = low.value else { return self.ast.push_expr(ty, Expr::Const(low.konst)) };
        let expr = if define && part == value { self.def_expr(value) } else { self.use_expr(part) };
        self.resize(expr, bits)
    }

    /// What the assignment of the variable of the `Var`-class value `inst` assigns.
    fn var_def(&mut self, inst: Inst) -> ExprId {
        match self.t.narrow[inst] {
            0 => self.def_expr(inst),
            bits => self.narrow_expr(inst, bits, true),
        }
    }

    /// `expr` truncated or zero-extended to `bits` (as it is when it has that width).
    fn resize(&mut self, expr: ExprId, bits: u32) -> ExprId {
        let width = self.ast.ty(expr).bits();
        let op = match width.cmp(&bits) {
            core::cmp::Ordering::Equal => return expr,
            core::cmp::Ordering::Greater => Op::Trunc,
            core::cmp::Ordering::Less => Op::ZExt,
        };
        let args = [expr, ExprId::NONE, ExprId::NONE];
        self.ast.push_expr(Ty::bits_of(bits), Expr::Op { op, sub: Sub::NONE, aux: 0, args })
    }

    fn op_expr(&mut self, value: Inst) -> ExprId {
        let func = self.func;
        let data = *func.inst(value);
        // Of a parameter declared narrower than its register: the variable holds the low bits.
        if let Some((var, bits)) = self.narrowed_operand(value) {
            let input = self.ast.push_expr(Ty::bits_of(bits), Expr::Var(var));
            if data.ty.bits() == bits && (data.op == Op::Trunc || data.aux() == 0) {
                return input;
            }
            let aux = if data.op == Op::Extract { data.aux() } else { 0 };
            let args = [input, ExprId::NONE, ExprId::NONE];
            return self.ast.push_expr(data.ty, Expr::Op { op: data.op, sub: data.sub, aux, args });
        }
        let operands = func.args(value);
        let mut args = [ExprId::NONE; 3];
        for (slot, index) in args.iter_mut().zip(0..operands.len().min(3)) {
            *slot = self.use_expr(func.args(value)[index]);
        }
        let mut sub = data.sub;
        let mut aux = match data.op {
            Op::Extract | Op::Insert => data.aux(),
            _ => 0,
        };
        match data.op {
            Op::Shuffle => {
                aux = self.ast.tables.len() as u32;
                self.ast.tables.extend_from_slice(func.shuffle_table(value));
            }
            // Constants read best on the right.
            Op::ICmp if self.is_const(args[0]) && !self.is_const(args[1]) => {
                args.swap(0, 1);
                sub = Sub::new(data.int_cc().swapped() as u8, sub.lane());
            }
            Op::Add | Op::Mul | Op::And | Op::Or | Op::Xor
                if self.is_const(args[0]) && !self.is_const(args[1]) =>
            {
                args.swap(0, 1);
            }
            _ => {}
        }
        self.ast.push_expr(data.ty, Expr::Op { op: data.op, sub, aux, args })
    }

    fn is_const(&self, expr: ExprId) -> bool {
        matches!(self.ast.expr(expr), Expr::Const(_) | Expr::ConstWide(_))
    }

    /// The logical negation of a 1-bit expression, pushed inwards where that reads better.
    pub(crate) fn negate(&mut self, expr: ExprId) -> ExprId {
        let node = self.ast.exprs[expr];
        let negated = match node.expr {
            Expr::Not(inner) => return inner,
            Expr::And(a, b) => {
                let (a, b) = (self.negate(a), self.negate(b));
                Expr::Or(a, b)
            }
            Expr::Or(a, b) => {
                let (a, b) = (self.negate(a), self.negate(b));
                Expr::And(a, b)
            }
            Expr::Op { op: Op::ICmp, sub, aux, args } if sub.lane().is_scalar() => {
                let cc = IntCC::from_raw(sub.kind()).unwrap_or(IntCC::Eq).inverse();
                Expr::Op { op: Op::ICmp, sub: Sub::new(cc as u8, sub.lane()), aux, args }
            }
            Expr::Op { op: Op::FCmp, sub, aux, args } if sub.lane().is_scalar() => {
                let cc = fd_ir::FloatCC::from_raw(sub.kind()).unwrap_or(fd_ir::FloatCC::Oeq).inverse();
                Expr::Op { op: Op::FCmp, sub: Sub::new(cc as u8, sub.lane()), aux, args }
            }
            Expr::Seq { assigns, value } => {
                let value = self.negate(value);
                Expr::Seq { assigns, value }
            }
            Expr::Const(bit) if node.ty == Ty::I1 => Expr::Const(bit ^ 1),
            _ => Expr::Not(expr),
        };
        self.ast.push_expr(Ty::I1, negated)
    }

    // ---- effects ----

    /// An argument without an SSA value: a load at the call or an unset value. It is not a
    /// register snapshot entry.
    fn unset_arg(&mut self, missing: crate::UnsetArg, call_sp: Option<Inst>, va: Va, arg_base: usize) {
        let ty = self.func.isa().ptr_ty();
        let value = match missing.stack_load.filter(|_| !missing.noarg) {
            // A declared stack parameter narrower than the slot is not the whole argument.
            Some(crate::StackArgLoad::Frame { offset, size })
                if self
                    .param_slot_at(offset)
                    .is_none_or(|p| p.offset == offset && p.size >= size.clamp(1, 8)) =>
            {
                let ty = Ty::bits_of(size.clamp(1, 8) * 8);
                match self.param_load(offset, ty) {
                    Some(load) => load,
                    None => {
                        let addr = self.frame_addr(offset);
                        self.note_frame_access(addr, ty);
                        self.ast.push_expr(ty, Expr::Load(addr))
                    }
                }
            }
            Some(crate::StackArgLoad::CallSpWord { offset }) if let Some(sp) = call_sp => {
                let mut addr = self.use_expr(sp);
                if offset != 0 {
                    let disp = self.ast.push_expr(ty, Expr::Const(u64::from(offset as u32)));
                    let args = [addr, disp, ExprId::NONE];
                    addr = self.ast.push_expr(ty, Expr::Op { op: Op::Add, sub: Sub::NONE, aux: 0, args });
                }
                self.ast.push_expr(Ty::I32, Expr::Load(addr))
            }
            _ => {
                let unset = Some((missing.loc, missing.noarg));
                self.undef_site(ty, UndefSite { va, reason: UndefReason::Other, reg: NO_REG, unset })
            }
        };
        self.t.arg_stack.push(Arg { reg: NO_REG, register_input: false, value });
        self.t.shown_stack.push((self.t.arg_stack.len() - arg_base - 1) as u32);
    }

    /// A low part reached through a sign extension of a variable (`return (int64_t)a1` of an
    /// `int32_t` result): the variable is read as signed there, as the extension it replaces did.
    fn note_signed_low(&mut self, value: Inst, low: LowArg) {
        let Some(part) = low.value else { return };
        let func = self.func;
        let (mut at, mut signed) = (value, false);
        for _ in 0..8 {
            if at == part {
                break;
            }
            let op = func.op(at);
            if !matches!(op, Op::SExt | Op::ZExt | Op::Trunc) {
                return;
            }
            signed |= op == Op::SExt;
            at = func.args(at)[0];
        }
        let var = self.through(part);
        if signed && at == part && self.t.class[var].is_variable() {
            self.t.signed_reads.push(self.t.var[var]);
        }
    }

    /// The argument expression of a [`LowArg`], of the register's type `ty`.
    fn low_arg_expr(&mut self, ty: Ty, low: LowArg) -> ExprId {
        let Some(value) = low.value else {
            let part = self.ast.push_expr(Ty::bits_of(low.bits), Expr::Const(low.konst));
            return self.resize(part, ty.bits());
        };
        let mut expr = self.use_expr(value);
        if self.ast.ty(expr).bits() > low.bits {
            expr = self.resize(expr, low.bits);
        }
        self.resize(expr, ty.bits())
    }

    /// Builds the [`Effect`] of a call, unknown effect or exit instruction.
    fn gen_effect(&mut self, inst: Inst) -> EffectId {
        let func = self.func;
        let data = *func.inst(inst);
        let site = *func.site(data.site());
        let kind = match data.op {
            Op::Call => EffectKind::Call,
            Op::Unknown => EffectKind::Unknown,
            Op::Return => EffectKind::Return,
            Op::TailCall => EffectKind::TailCall,
            _ => EffectKind::IndirectJump,
        };
        let fixed = usize::from(!matches!(kind, EffectKind::Return | EffectKind::Unknown));
        let target = if fixed == 1 { self.use_expr(func.args(inst)[0]) } else { ExprId::NONE };
        let reads_len = func.site_reads(data.site()).len();
        let fact = match kind {
            EffectKind::Call | EffectKind::TailCall => self.facts.call(inst).copied(),
            _ => None,
        };

        let custom = if fact.is_some() { self.facts.custom_gprs(inst) } else { RegSet::EMPTY };
        let register_inputs = if fact.is_some() { self.facts.register_inputs(inst) } else { RegSet::EMPTY };
        let (arg_base, shown_base) = (self.t.arg_stack.len(), self.t.shown_stack.len());
        let count = func.args(inst).len().saturating_sub(fixed).min(reads_len);
        // Only the printed entries: a hidden one is no use of its value (its instructions may
        // not be emitted at all), and `AstChecker` narrows the IR's snapshot alike.
        for index in 0..count {
            if !self.shown(inst, fixed + index) {
                continue;
            }
            let value = func.args(inst)[fixed + index];
            let reg = func.site_reads(data.site())[index];
            let expr = match self.low_arg(inst, fixed + index) {
                Some(low) => {
                    self.note_signed_low(value, low);
                    self.low_arg_expr(func.ty(value), low)
                }
                None => self.use_expr(value),
            };
            self.t.arg_stack.push(Arg {
                reg,
                register_input: register_inputs.contains(reg) || custom.contains(reg),
                value: expr,
            });
            if fact.is_none() {
                self.t.shown_stack.push((self.t.arg_stack.len() - arg_base - 1) as u32);
            }
        }
        if let Some(fact) = fact {
            let call_sp = self.call_sp_operand(inst).map(|pos| func.args(inst)[pos]);
            let mut unset = fact.unset.iter().peekable();
            for (position, &arg) in fact.args.iter().enumerate() {
                while let Some(missing) = unset.next_if(|missing| missing.position as usize <= position) {
                    self.unset_arg(*missing, call_sp, func.inst_va(inst), arg_base);
                }
                let kept = &self.t.arg_stack[arg_base..];
                let position =
                    (0..count).filter(|&index| func.args(inst)[fixed + index] == arg).find_map(|index| {
                        let reg = func.site_reads(data.site())[index];
                        kept.iter().position(|kept| kept.reg == reg && !kept.register_input)
                    });
                let index = match position {
                    Some(index) => index,
                    None => {
                        let expr = self.use_expr(arg);
                        self.t.arg_stack.push(Arg { reg: NO_REG, register_input: false, value: expr });
                        self.t.arg_stack.len() - arg_base - 1
                    }
                };
                self.t.shown_stack.push(index as u32);
            }
            for missing in unset {
                self.unset_arg(*missing, call_sp, func.inst_va(inst), arg_base);
            }
            for reg in custom.iter() {
                if let Some(index) = self.t.arg_stack[arg_base..].iter().position(|arg| arg.reg == reg) {
                    self.t.shown_stack.push(index as u32);
                } else {
                    self.unset_arg(
                        crate::UnsetArg {
                            position: 0,
                            loc: crate::ParamLoc::Reg(reg),
                            noarg: false,
                            stack_load: None,
                        },
                        None,
                        func.inst_va(inst),
                        arg_base,
                    );
                }
            }
            for (index, arg) in self.t.arg_stack[arg_base..].iter().enumerate() {
                if register_inputs.contains(arg.reg) && !custom.contains(arg.reg) {
                    self.t.shown_stack.push(index as u32);
                }
            }
        }
        let args =
            ListRef { start: self.ast.args.len() as u32, len: (self.t.arg_stack.len() - arg_base) as u32 };
        self.ast.args.extend_from_slice(&self.t.arg_stack[arg_base..]);
        self.t.arg_stack.truncate(arg_base);
        let shown = ListRef {
            start: self.ast.shown.len() as u32,
            len: (self.t.shown_stack.len() - shown_base) as u32,
        };
        self.ast.shown.extend_from_slice(&self.t.shown_stack[shown_base..]);
        self.t.shown_stack.truncate(shown_base);

        // Outputs: the projections that follow.
        let out_start = self.ast.outs.len() as u32;
        let inline = self.t.class[inst] == Class::Inline;
        let mut cursor = func.next_inst(inst);
        while let Some(def) = cursor {
            if !matches!(func.op(def), Op::CallDef | Op::EffectDef) || func.args(def).first() != Some(&inst) {
                break;
            }
            cursor = func.next_inst(def);
            let reg = func.inst(def).reg();
            match self.t.class[def] {
                Class::Out => self.ast.outs.push(Out { reg, var: self.t.var[def] }),
                Class::Inline if inline => self.ast.outs.push(Out { reg, var: VarId::NONE }),
                _ => {}
            }
        }
        let outs = ListRef { start: out_start, len: self.ast.outs.len() as u32 - out_start };
        let primary = if kind == EffectKind::Call { self.primary_out(inst, outs) } else { None };

        if kind == EffectKind::Unknown {
            self.stats.unknowns += 1;
        }
        if kind == EffectKind::IndirectJump {
            self.stats.indirect_jumps += 1;
        }
        let likely = fact.is_some_and(|fact| fact.likely);
        if likely {
            self.stats.likely += 1;
        }
        self.ast.effects.push(Effect {
            kind,
            target,
            direct: site.target,
            mem: site.mem,
            reason: site.reason,
            noreturn: site.noreturn,
            return_pop: site.return_pop,
            writes: site.writes,
            args,
            shown,
            outs,
            primary,
            from_fact: fact.is_some(),
            likely,
            // A tail call has no `calldef` for its caller to use: its callee's result is the
            // function's own, whatever the facts list as used results.
            void_result: kind != EffectKind::TailCall && fact.is_some_and(|fact| fact.results.is_empty()),
            result_pair: fact.and_then(|fact| super::ia32_pair(self.abi, fact.results)),
            va: func.inst_va(inst),
            vcall: fact.and_then(|fact| fact.vcall),
            this_cast: fact.and_then(|fact| fact.this_cast),
        })
    }

    /// Which output a call statement assigns with `=`: the one of the call's primary result
    /// register.
    fn primary_out(&self, call: Inst, outs: ListRef) -> Option<u32> {
        let reg = self.primary_reg(call)?;
        self.ast.out_list(outs).iter().position(|out| out.reg == reg).map(|index| index as u32)
    }

    // ---- statements of a block ----

    /// The statements of `block`'s instructions (not its terminator).
    fn block_stmts(&mut self, block: Block, out: &mut Body) {
        let func = self.func;
        for inst in func.block_insts(block) {
            match self.t.class[inst] {
                Class::Var => {
                    let value = self.var_def(inst);
                    self.push(out, Stmt::Assign { var: self.t.var[inst], value }, func.inst_va(inst));
                }
                Class::Stmt => self.inst_stmt(inst, out),
                _ => {}
            }
        }
    }

    fn inst_stmt(&mut self, inst: Inst, out: &mut Body) {
        let func = self.func;
        let data = *func.inst(inst);
        let va = func.inst_va(inst);
        let stmt = match data.op {
            Op::Store => {
                let addr = self.use_expr(func.args(inst)[0]);
                self.note_frame_access(addr, func.ty(func.args(inst)[1]));
                let value = self.use_expr(func.args(inst)[1]);
                Stmt::Store { addr, value }
            }
            Op::StoreCheckedIf => {
                let args = func.args(inst);
                let addr = self.use_expr(args[0]);
                self.note_frame_access(addr, Ty::I32);
                let value = self.use_expr(args[1]);
                let commit = self.use_expr(args[2]);
                Stmt::StoreCheckedIf { addr, value, commit }
            }
            Op::Call | Op::Unknown => Stmt::Effect(self.gen_effect(inst)),
            Op::Intrinsic => {
                let args = self.expr_list(inst);
                let start = self.ast.outs.len() as u32;
                let mut cursor = func.next_inst(inst);
                while let Some(def) = cursor {
                    if func.op(def) != Op::Result || func.args(def).first() != Some(&inst) {
                        break;
                    }
                    cursor = func.next_inst(def);
                    if self.t.class[def] == Class::Out {
                        let index = fd_ir::RegId(func.inst(def).aux() as u16);
                        self.ast.outs.push(Out { reg: index, var: self.t.var[def] });
                    }
                }
                let outs = ListRef { start, len: self.ast.outs.len() as u32 - start };
                Stmt::Intrinsic { id: data.aux(), args, outs }
            }
            Op::TrapIf => Stmt::TrapIf { cond: self.use_expr(func.args(inst)[0]), kind: data.trap_kind() },
            op if op.is_pure() => Stmt::Eval(self.def_expr(inst)),
            _ => return,
        };
        self.push(out, stmt, va);
    }

    /// Whether `block_stmts` emits nothing for `block`.
    fn block_is_silent(&self, block: Block) -> bool {
        self.func.block_insts(block).all(|inst| match self.t.class[inst] {
            Class::Var => false,
            Class::Stmt => self.func.op(inst).is_terminator(),
            _ => true,
        })
    }

    /// The number of statements `block_stmts` emits when they are all assignments.
    fn block_assign_count(&self, block: Block) -> Option<u32> {
        let mut count = 0;
        for inst in self.func.block_insts(block) {
            match self.t.class[inst] {
                Class::Var => count += 1,
                Class::Stmt if !self.func.op(inst).is_terminator() => return None,
                _ => {}
            }
        }
        Some(count)
    }

    fn terminator_va(&self, block: Block) -> Va {
        self.func.terminator(block).map_or(SYNTHETIC, |inst| self.func.inst_va(inst))
    }

    /// The label of `block` in front of its instructions, at its original occurrence only: a
    /// copy of the block (STRUCTURE.md, "Copies") runs the same code, and a jump goes to the
    /// original.
    fn label(&mut self, block: Block, node: NodeId, out: &mut Body) {
        let wanted = self.regions.has_label(block) || self.t.extra_label.contains(block);
        if wanted && !self.regions.is_copy(node) {
            self.push(out, Stmt::Label(block), SYNTHETIC);
        }
    }

    fn label_kind(&mut self, block: Block, kind: u8) {
        if let Some(kinds) = self.ast.label_kinds.get_mut(block.index()) {
            *kinds |= kind;
        }
    }

    fn goto(&mut self, block: Block, va: Va, out: &mut Body) {
        if let Some(count) = self.ast.label_refs.get_mut(block.index()) {
            *count += 1;
        }
        self.stats.gotos += 1;
        self.push(out, Stmt::Goto(block), va);
    }

    // ---- copies ----

    /// Whether taking `edge` assigns anything: some live parameter of the target does not share
    /// its variable with the argument.
    fn has_copies(&self, edge: Edge) -> bool {
        self.count_copies(edge) != 0
    }

    fn count_copies(&self, edge: Edge) -> u32 {
        let func = self.func;
        let target = func.edge_target(edge);
        let mut count = 0;
        for (param, &arg) in func.block_params(target).zip(func.edge_args(edge)) {
            if self.t.class[param] == Class::Param && !self.same_variable(param, arg) {
                count += 1;
            }
        }
        count
    }

    fn same_variable(&self, param: Inst, arg: Inst) -> bool {
        let arg = if self.t.class[arg] == Class::Alias { self.through(arg) } else { arg };
        self.t.class[arg].is_variable() && self.t.var[arg] == self.t.var[param]
    }

    /// The parallel copy of `edge`, as assignments in an order that reads every source before
    /// its variable is overwritten; a cycle is broken with a temporary.
    fn copies(&mut self, edge: Edge, va: Va, out: &mut Body) {
        let func = self.func;
        let target = func.edge_target(edge);
        if func.num_params(target) == 0 {
            return;
        }
        self.t.moves.clear();
        self.t.move_reads.clear();
        let params = func.block_params(target);
        for (index, param) in params.enumerate() {
            let Some(&arg) = func.edge_args(edge).get(index) else { break };
            if self.t.class[param] != Class::Param || self.same_variable(param, arg) {
                continue;
            }
            let dst = self.t.var[param];
            let src = match self.t.narrow[param] {
                0 => self.use_expr(arg),
                bits => self.narrow_expr(arg, bits, false),
            };
            // A narrowed argument into a parameter that is not: the parameter's reads read no
            // more than the argument's.
            let src = self.resize(src, self.ast.vars[dst].ty.bits());
            let start = self.t.move_reads.len() as u32;
            let mut reads = core::mem::take(&mut self.t.move_reads);
            collect_reads(self.ast, src, &mut reads);
            self.t.move_reads = reads;
            let end = self.t.move_reads.len() as u32;
            self.t.moves.push(Move { dst, src, reads: (start, end), done: false });
        }
        self.stats.copies += self.t.moves.len() as u32;
        if self.t.moves.len() == 1 {
            let Move { dst, src, .. } = self.t.moves[0];
            self.push(out, Stmt::Assign { var: dst, value: src }, va);
            return;
        }
        self.sequentialise(va, out);
    }

    fn sequentialise(&mut self, va: Va, out: &mut Body) {
        // read_count[v]: pending moves whose source reads v.
        let needed = self.ast.vars.len();
        if self.t.read_count.len() < needed {
            self.t.read_count.resize(needed, 0);
        }
        for index in 0..self.t.moves.len() {
            let (start, end) = self.t.moves[index].reads;
            for read in start..end {
                let var = self.t.move_reads[read as usize];
                self.t.read_count[var.index()] += 1;
            }
        }
        let mut pending = self.t.moves.len();
        while pending > 0 {
            let mut progressed = false;
            for index in 0..self.t.moves.len() {
                let Move { dst, src, reads: (start, end), done } = self.t.moves[index];
                if done {
                    continue;
                }
                // Blocked while another pending source still reads the destination.
                let own =
                    self.t.move_reads[start as usize..end as usize].iter().filter(|&&var| var == dst).count();
                if self.t.read_count[dst.index()] as usize > own {
                    continue;
                }
                self.push(out, Stmt::Assign { var: dst, value: src }, va);
                for read in start..end {
                    let var = self.t.move_reads[read as usize];
                    self.t.read_count[var.index()] -= 1;
                }
                self.t.moves[index].done = true;
                pending -= 1;
                progressed = true;
            }
            if progressed || pending == 0 {
                continue;
            }
            // Every pending destination is still read: a cycle. Evaluate one source now.
            // (A source already in a temporary reads nothing and blocks nobody.)
            let unsaved =
                |pending_move: &Move| !pending_move.done && pending_move.reads.0 != pending_move.reads.1;
            let Some(index) = self.t.moves.iter().position(unsaved) else { break };
            let Move { src, reads: (start, end), .. } = self.t.moves[index];
            let ty = self.ast.ty(src);
            let temp = self.new_var(ty, VarKind::Temp);
            self.t.read_count.resize(self.ast.vars.len(), 0);
            self.push(out, Stmt::Assign { var: temp, value: src }, va);
            for read in start..end {
                let var = self.t.move_reads[read as usize];
                self.t.read_count[var.index()] -= 1;
            }
            self.t.moves[index].src = self.ast.push_expr(ty, Expr::Var(temp));
            self.t.moves[index].reads = (0, 0);
            self.stats.temps += 1;
        }
    }

    // ---- transfers ----

    fn transfer(&mut self, edge: Edge, ctx: Ctx, va: Va, out: &mut Body) {
        let target = self.func.edge_target(edge);
        match self.regions.transfer(edge) {
            Transfer::Next | Transfer::Operand => {}
            Transfer::Break(node) if node == ctx.breakable => {
                self.push(out, Stmt::Break, va);
            }
            Transfer::Continue(node) if node == ctx.loop_node && ctx.continue_ok => {
                self.push(out, Stmt::Continue, va);
            }
            Transfer::Continue(node) => {
                let target = self.regions.loop_info(node).map_or(target, |info| info.continue_target);
                self.goto(target, va, out);
                self.label_kind(target, crate::ast::LABEL_CONTINUE);
            }
            Transfer::Break(_) => {
                self.goto(target, va, out);
                self.label_kind(target, crate::ast::LABEL_BREAK);
            }
            Transfer::Goto | Transfer::Unset => {
                self.goto(target, va, out);
                self.label_kind(target, crate::ast::LABEL_PLAIN);
            }
        }
    }

    // ---- the tree ----

    fn gen_body(&mut self, first: NodeId, ctx: Ctx, out: &mut Body) {
        let regions = self.regions;
        for node in regions.body(first) {
            self.gen_node(node, ctx, out);
        }
    }

    fn gen_node(&mut self, node: NodeId, ctx: Ctx, out: &mut Body) {
        let copy = u32::from(self.regions.is_copy(node));
        self.t.copy_depth += copy;
        self.gen_node_here(node, ctx, out);
        self.t.copy_depth -= copy;
    }

    fn gen_node_here(&mut self, node: NodeId, ctx: Ctx, out: &mut Body) {
        match self.regions.node(node) {
            Node::Block { block } => self.gen_block(block, node, ctx, out),
            Node::If { head, cond, then_body, else_body } => {
                self.label(head, node, out);
                self.block_stmts(head, out);
                self.gen_if(head, cond, then_body, else_body, ctx, out);
            }
            Node::Switch { head, .. } => self.gen_switch(node, head, ctx, out),
            Node::Loop { index, body } => self.gen_loop(node, index, body, ctx, out),
        }
    }

    fn gen_block(&mut self, block: Block, node: NodeId, ctx: Ctx, out: &mut Body) {
        let func = self.func;
        self.label(block, node, out);
        self.block_stmts(block, out);
        let Some(term) = func.terminator(block) else { return };
        let va = func.inst_va(term);
        match func.op(term) {
            Op::Jump => {
                if let Some(edge) = func.succ_edges(term).next() {
                    self.copies(edge, va, out);
                    self.transfer(edge, ctx, va, out);
                }
            }
            Op::Return | Op::TailCall | Op::IndirectJump => {
                let effect = self.gen_effect(term);
                self.push(out, Stmt::Exit(effect), va);
            }
            Op::Trap => {
                self.push(out, Stmt::Trap(func.inst(term).trap_kind()), va);
            }
            Op::Unreachable => {
                self.push(out, Stmt::Unreachable, va);
            }
            // A tree that `verify_regions` accepts has no other terminator in a block node.
            // Spell the edges out as jumps so that nothing is invented if one does.
            _ => self.raw_terminator(term, va, out),
        }
    }

    /// A `Branch` or `Switch` printed from the instruction: every edge copies and jumps.
    fn raw_terminator(&mut self, term: Inst, va: Va, out: &mut Body) {
        let func = self.func;
        let value = self.use_expr(func.args(term)[0]);
        let mut edges = func.succ_edges(term);
        let last = edges.next_back();
        let is_switch = func.op(term) == Op::Switch;
        for edge in edges {
            let mut arm = Body::new();
            self.copies(edge, va, &mut arm);
            self.goto(func.edge_target(edge), va, &mut arm);
            let test = if is_switch {
                let case = self.ast.push_expr(self.ast.ty(value), Expr::Const(func.edge(edge).case));
                let sub = Sub::kind_only(IntCC::Eq as u8);
                let args = [value, case, ExprId::NONE];
                self.ast.push_expr(Ty::I1, Expr::Op { op: Op::ICmp, sub, aux: 0, args })
            } else {
                value
            };
            self.push(out, Stmt::If { cond: test, then_body: arm.first, else_body: StmtId::NONE }, va);
        }
        if let Some(edge) = last {
            self.copies(edge, va, out);
            self.goto(func.edge_target(edge), va, out);
        }
    }

    /// The first edge of each arm of a condition, and how many edges the arms have.
    fn arm_edges(&self, cond: CondId) -> ([Option<Edge>; 2], [u32; 2]) {
        let mut edges = [None, None];
        let mut counts = [0, 0];
        self.regions.for_each_cond_exit(self.func, cond, &mut |edge, exit| {
            let arm = match exit {
                CondExit::Then => 0,
                CondExit::Else => 1,
                CondExit::Operand(_) => return,
            };
            counts[arm] += 1;
            edges[arm].get_or_insert(edge);
        });
        (edges, counts)
    }

    /// The condition tree as an expression. The instructions of `head` have been emitted as
    /// statements (pass `Block::NONE` when no block has: every leaf is then evaluated inside the
    /// condition).
    fn cond_expr(&mut self, cond: CondId, head: Block) -> ExprId {
        match self.regions.cond(cond) {
            Cond::Leaf { block, negated } => {
                let expr = if block == head { self.branch_cond(block) } else { self.cond_block(block) };
                if negated { self.negate(expr) } else { expr }
            }
            Cond::Not(inner) => {
                let expr = self.cond_expr(inner, head);
                self.negate(expr)
            }
            Cond::And(a, b) => {
                let (a, b) = (self.cond_expr(a, head), self.cond_expr(b, head));
                self.ast.push_expr(Ty::I1, Expr::And(a, b))
            }
            Cond::Or(a, b) => {
                let (a, b) = (self.cond_expr(a, head), self.cond_expr(b, head));
                self.ast.push_expr(Ty::I1, Expr::Or(a, b))
            }
        }
    }

    fn branch_cond(&mut self, block: Block) -> ExprId {
        let func = self.func;
        match func.terminator(block).filter(|&term| func.op(term) == Op::Branch) {
            Some(term) => self.use_expr(func.args(term)[0]),
            None => self.ast.push_expr(Ty::I1, Expr::Const(1)),
        }
    }

    /// A block evaluated inside a condition: its branch condition, preceded by the assignments
    /// of the values it uses more than once.
    fn cond_block(&mut self, block: Block) -> ExprId {
        let func = self.func;
        let base = self.t.seq_stack.len();
        for inst in func.block_insts(block) {
            if self.t.class[inst] == Class::Var {
                let value = self.var_def(inst);
                self.t.seq_stack.push((self.t.var[inst], value));
            }
        }
        let value = self.branch_cond(block);
        if self.t.seq_stack.len() == base {
            return value;
        }
        let start = self.ast.seq_assigns.len() as u32;
        self.ast.seq_assigns.extend_from_slice(&self.t.seq_stack[base..]);
        let len = (self.t.seq_stack.len() - base) as u32;
        self.t.seq_stack.truncate(base);
        self.ast.push_expr(Ty::I1, Expr::Seq { assigns: ListRef { start, len }, value })
    }

    /// One arm of an `if` or one case: the copies of its edges, then its body or its jump.
    fn gen_arm(&mut self, edge: Option<Edge>, body: NodeId, ctx: Ctx, va: Va, out: &mut Body) {
        if let Some(edge) = edge {
            self.copies(edge, va, out);
        }
        if body.is_some() {
            self.gen_body(body, ctx, out);
        } else if let Some(edge) = edge {
            self.transfer(edge, ctx, va, out);
        }
    }

    /// `if (v == c) { v = c; ... }`: the arm where the test says the variable holds the constant
    /// starts by assigning it that constant (an edge copy into a variable the test's value
    /// shares). The assignment changes nothing and is left out.
    fn drop_known_copy(&mut self, test: ExprId, then_list: &mut Body, else_list: &mut Body) {
        let ast = &*self.ast;
        let Expr::Op { op: Op::ICmp, sub, args, .. } = ast.expr(test) else { return };
        let arm = match fd_ir::IntCC::from_raw(sub.kind()) {
            Some(fd_ir::IntCC::Eq) => then_list,
            Some(fd_ir::IntCC::Ne) => else_list,
            _ => return,
        };
        let (var, constant) = match (ast.expr(args[0]), ast.expr(args[1])) {
            (Expr::Var(var), Expr::Const(c)) | (Expr::Const(c), Expr::Var(var)) => (var, c),
            _ => return,
        };
        let Some(first) = arm.first.expand() else { return };
        let same = match ast.stmt(first) {
            Stmt::Assign { var: assigned, value } => {
                assigned == var
                    && ast.vars[var].ty == ast.ty(args[0])
                    && ast.ty(value) == ast.ty(args[0])
                    && matches!(ast.expr(value), Expr::Const(c) if c == constant)
            }
            _ => false,
        };
        if same {
            arm.pop_front(ast);
        }
    }

    /// The `if` itself; the statements of `head` are already emitted.
    fn gen_if(
        &mut self,
        head: Block,
        cond: CondId,
        then_body: NodeId,
        else_body: NodeId,
        ctx: Ctx,
        out: &mut Body,
    ) {
        let va = self.terminator_va(head);
        let (edges, _) = self.arm_edges(cond);
        let test = self.cond_expr(cond, head);
        let (mut then_list, mut else_list) = (Body::new(), Body::new());
        self.gen_arm(edges[0], then_body, ctx, va, &mut then_list);
        self.gen_arm(edges[1], else_body, ctx, va, &mut else_list);
        self.drop_known_copy(test, &mut then_list, &mut else_list);
        if self.rotated_while(then_body, else_body, test, [then_list, else_list], edges, out) {
            return;
        }
        let stmt = match (then_list.is_empty(), else_list.is_empty()) {
            (true, true) => {
                // Nothing depends on the test. It is still evaluated when it can trap or calls.
                let func = self.func;
                let value = func.terminator(head).and_then(|term| func.args(term).first().copied());
                let effectful = value.is_some_and(|value| {
                    self.t.class[value] == Class::Inline && self.t.flags[value] & (ONCE | CALL) != 0
                });
                if !effectful {
                    return;
                }
                Stmt::Eval(test)
            }
            (true, false) => {
                let test = self.negate(test);
                Stmt::If { cond: test, then_body: else_list.first, else_body: StmtId::NONE }
            }
            _ => {
                // An arm that ends in a jump needs no `else`: the other arm follows the `if`
                // (`if (c) break; rest` rather than `if (c) { break; } else { rest }`). With two
                // such arms the shorter one is the `if`'s.
                let jumps = [self.ends_in_jump(&then_list), self.ends_in_jump(&else_list)];
                let shorter_then =
                    self.ast.body(then_list.first).count() <= self.ast.body(else_list.first).count();
                let (cond, first, rest) = match jumps {
                    [true, true] if shorter_then => (test, then_list, else_list),
                    [true, false] => (test, then_list, else_list),
                    [_, true] => (self.negate(test), else_list, then_list),
                    _ => {
                        let stmt =
                            Stmt::If { cond: test, then_body: then_list.first, else_body: else_list.first };
                        self.push(out, stmt, va);
                        return;
                    }
                };
                self.push(out, Stmt::If { cond, then_body: first.first, else_body: StmtId::NONE }, va);
                self.append(out, rest);
                return;
            }
        };
        self.push(out, stmt, va);
    }

    /// Moves the statements of `list` to the end of `out`.
    fn append(&mut self, out: &mut Body, list: Body) {
        let mut at = list.first;
        while let Some(stmt) = at.expand() {
            at = self.ast.stmts[stmt].next;
            out.push(self.ast, stmt);
        }
    }

    fn gen_switch(&mut self, node: NodeId, head: Block, ctx: Ctx, out: &mut Body) {
        let func = self.func;
        let regions = self.regions;
        self.label(head, node, out);
        self.block_stmts(head, out);
        let Some(term) = func.terminator(head) else { return };
        let va = func.inst_va(term);
        let value = self.use_expr(func.args(term)[0]);
        let default_edge = func.succ_edges(term).next_back();
        let inner = Ctx { breakable: node, ..ctx };

        // Cases in layout order, grouped into runs that fall through.
        let case_base = self.t.case_stack.len();
        let group_base = self.t.case_groups.len();
        let mut previous_falls = false;
        for case in regions.cases(node) {
            let edges = regions.case_edges(case);
            let value_base = self.t.value_stack.len();
            let mut default = false;
            for &edge in edges {
                if Some(edge) == default_edge {
                    default = true;
                } else {
                    self.t.value_stack.push(func.edge(edge).case);
                }
            }
            self.t.value_stack[value_base..].sort_unstable();
            let values = ListRef {
                start: self.ast.case_values.len() as u32,
                len: (self.t.value_stack.len() - value_base) as u32,
            };
            let least = self.t.value_stack.get(value_base).copied();
            self.ast.case_values.extend_from_slice(&self.t.value_stack[value_base..]);
            self.t.value_stack.truncate(value_base);

            let mut body = Body::new();
            self.gen_arm(edges.first().copied(), case.body, inner, va, &mut body);
            if !case.falls_through {
                if default && values.is_empty() && body.is_empty() && !previous_falls {
                    // `default: break;` says nothing.
                    continue;
                }
                if !self.ends_in_jump(&body) {
                    self.push(&mut body, Stmt::Break, SYNTHETIC);
                }
            }
            let index = (self.t.case_stack.len() - case_base) as u32;
            self.t.case_stack.push(Case { values, default, body: body.first });
            // Sort key: the least value; a default without values goes last.
            let key = least.unwrap_or(u64::MAX);
            if previous_falls {
                if let Some(group) = self.t.case_groups.last_mut() {
                    group.0 = group.0.min(key);
                    group.2 += 1;
                }
            } else {
                self.t.case_groups.push((key, index, 1));
            }
            previous_falls = case.falls_through;
        }
        self.t.case_groups[group_base..].sort_by_key(|group| group.0);
        let start = self.ast.cases.len() as u32;
        for group in group_base..self.t.case_groups.len() {
            let (_, first, count) = self.t.case_groups[group];
            let range = case_base + first as usize..case_base + (first + count) as usize;
            self.ast.cases.extend_from_slice(&self.t.case_stack[range]);
        }
        let cases = ListRef { start, len: self.ast.cases.len() as u32 - start };
        self.t.case_groups.truncate(group_base);
        self.t.case_stack.truncate(case_base);
        self.push(out, Stmt::Switch { value, cases }, va);
    }

    /// Whether control cannot fall out of the end of `body`.
    fn ends_in_jump(&self, body: &Body) -> bool {
        let Some(last) = body.last() else { return false };
        match self.ast.stmt(last) {
            Stmt::Break
            | Stmt::Continue
            | Stmt::Goto(_)
            | Stmt::Exit(_)
            | Stmt::Trap(_)
            | Stmt::Unreachable => true,
            Stmt::Effect(effect) => self.ast.effects[effect].noreturn,
            _ => false,
        }
    }

    // ---- loops ----

    fn gen_loop(&mut self, node: NodeId, index: u32, body: NodeId, ctx: Ctx, out: &mut Body) {
        let Some(&info) = self.regions.loops().get(index as usize) else {
            return self.gen_body(body, ctx, out);
        };
        let done = match info.form {
            LoopForm::While => self.gen_while(node, &info, body, out),
            LoopForm::DoWhile => self.gen_do_while(node, &info, body, out),
            LoopForm::Endless => false,
        };
        if done {
            return;
        }
        let continue_ok = info.continue_target == info.header || self.silent_tail(info.continue_target);
        if !continue_ok {
            self.t.extra_label.insert(info.continue_target);
        }
        let inner = Ctx { breakable: node, loop_node: node, continue_ok };
        let mut list = Body::new();
        self.gen_body(body, inner, &mut list);
        self.push(out, Stmt::Loop { body: list.first }, SYNTHETIC);
    }

    /// Whether the tail `block` of a loop is a block node that prints nothing at all: going to
    /// it is then the same as starting the next iteration.
    fn silent_tail(&self, block: Block) -> bool {
        let func = self.func;
        let is_block_node = self
            .regions
            .node_of(block)
            .is_some_and(|node| matches!(self.regions.node(node), Node::Block { .. }));
        let jump = func.terminator(block).filter(|&term| func.op(term) == Op::Jump);
        is_block_node
            && !self.regions.has_label(block)
            && self.block_is_silent(block)
            && jump.and_then(|term| func.succ_edges(term).next()).is_some_and(|edge| !self.has_copies(edge))
    }

    /// The exit arm and the arm that stays in the loop of the `if` that tests a `while` or
    /// `do-while` loop: `(exit edge, stay edge, exit is the then arm)`, when the copies of the
    /// arms allow the form (STRUCTURE.md, "Loop forms").
    pub(crate) fn loop_test(
        &self,
        node: NodeId,
        cond: CondId,
        stay_may_copy: bool,
    ) -> Option<(Edge, Edge, bool)> {
        let (edges, counts) = self.arm_edges(cond);
        let (then_edge, else_edge) = (edges[0]?, edges[1]?);
        let breaks = |edge: Edge| self.regions.transfer(edge) == Transfer::Break(node);
        let stays = |edge: Edge| self.regions.transfer(edge) == Transfer::Next;
        let (exit, stay, exit_is_then) = if breaks(then_edge) && stays(else_edge) {
            (then_edge, else_edge, true)
        } else if breaks(else_edge) && stays(then_edge) {
            (else_edge, then_edge, false)
        } else {
            return None;
        };
        if !stay_may_copy && self.has_copies(stay) {
            return None;
        }
        // Copies of the exit go after the loop, which is only right when nothing else leaves it.
        let exit_edges = counts[usize::from(!exit_is_then)];
        if self.has_copies(exit) && self.t.break_count.get(node).copied().unwrap_or(0) != exit_edges {
            return None;
        }
        Some((exit, stay, exit_is_then))
    }

    fn gen_while(&mut self, node: NodeId, info: &LoopInfo, body: NodeId, out: &mut Body) -> bool {
        let regions = self.regions;
        let func = self.func;
        let Some(first) = body.expand() else { return false };
        let Node::If { head, cond, then_body, else_body } = regions.node(first) else { return false };
        if head != info.header || then_body.is_some() || else_body.is_some() {
            return false;
        }
        let Some((exit, stay, exit_is_then)) = self.loop_test(node, cond, true) else { return false };
        let va = self.terminator_va(head);

        // A step block that is only a few assignments becomes the third clause of a `for`.
        let step = info.step;
        let mut for_step = false;
        let last_is_step = regions.body(body).last().is_some_and(
            |last| matches!(regions.node(last), Node::Block { block } if block == step && last != first),
        );
        if let Some(step) = step.expand().filter(|_| last_is_step) {
            let jump = func.terminator(step).and_then(|term| func.succ_edges(term).next());
            if let (Some(assigns), Some(edge)) = (self.block_assign_count(step), jump) {
                let total = assigns + self.count_copies(edge);
                for_step = (1..=MAX_FOR_STEP).contains(&total)
                    && !regions.has_label(step)
                    && func.terminator(step).is_some_and(|term| func.op(term) == Op::Jump);
            }
        }
        let continue_ok = info.continue_target == info.header
            || (for_step && info.continue_target == step)
            || self.silent_tail(info.continue_target);
        if !continue_ok {
            self.t.extra_label.insert(info.continue_target);
        }
        let inner = Ctx { breakable: node, loop_node: node, continue_ok };

        self.label(head, first, out);
        let mut test = self.cond_expr(cond, Block::NONE);
        if exit_is_then {
            test = self.negate(test);
        }
        let mut list = Body::new();
        self.copies(stay, va, &mut list);
        let mut step_list = Body::new();
        let mut next = regions.next(first);
        while let Some(member) = next {
            next = regions.next(member);
            if for_step && next.is_none() {
                // The last node is the step block.
                let step_va = self.terminator_va(step);
                self.block_stmts(step, &mut step_list);
                if let Some(edge) = func.terminator(step).and_then(|term| func.succ_edges(term).next()) {
                    self.copies(edge, step_va, &mut step_list);
                }
                break;
            }
            self.gen_node(member, inner, &mut list);
        }
        if for_step {
            let init = self.for_init(step_list.first, out);
            self.push(out, Stmt::For { init, cond: test, step: step_list.first, body: list.first }, va);
        } else {
            self.push(out, Stmt::While { cond: test, body: list.first }, va);
        }
        self.copies(exit, va, out);
        true
    }

    /// Moves the statement in front of a `for` into its first clause when it assigns a variable
    /// the step assigns: `i = 0; for (; ..; i = i + 1)` reads better as one line.
    fn for_init(&mut self, step: StmtId, out: &mut Body) -> StmtId {
        let Some(last) = out.last() else { return StmtId::NONE };
        let Stmt::Assign { var, value } = self.ast.stmt(last) else { return StmtId::NONE };
        if !matches!(self.ast.expr(value), Expr::Const(_) | Expr::Var(_)) {
            return StmtId::NONE;
        }
        let stepped = self
            .ast
            .body(step)
            .any(|stmt| matches!(self.ast.stmt(stmt), Stmt::Assign { var: stepped, .. } if stepped == var));
        if !stepped {
            return StmtId::NONE;
        }
        out.pop(self.ast).unwrap_or(StmtId::NONE)
    }

    fn gen_do_while(&mut self, node: NodeId, info: &LoopInfo, body: NodeId, out: &mut Body) -> bool {
        let regions = self.regions;
        let Some(last) = regions.body(body).last() else { return false };
        let Node::If { head, cond, then_body, else_body } = regions.node(last) else { return false };
        if then_body.is_some() || else_body.is_some() {
            return false;
        }
        let Some((exit, stay, exit_is_then)) = self.loop_test(node, cond, true) else { return false };
        if self.func.edge_target(stay) != info.header {
            return false;
        }
        let va = self.terminator_va(head);
        // The copies of the way back run in front of the test when that is the same program
        // (`hoisted_test`); `continue` must then not skip them. Otherwise the loop is the endless
        // form, as `gen_loop` prints it.
        let stay_copies = self.has_copies(stay);
        // C's `continue` goes to the test: right when the tail prints nothing in front of it.
        let continue_ok = if stay_copies {
            info.continue_target == info.header
        } else {
            info.continue_target == head && self.block_is_silent(head)
        };
        if !continue_ok {
            self.t.extra_label.insert(info.continue_target);
        }
        let inner = Ctx { breakable: node, loop_node: node, continue_ok };
        let mut list = Body::new();
        for member in regions.body(body) {
            if member == last {
                break;
            }
            self.gen_node(member, inner, &mut list);
        }
        self.label(head, last, &mut list);
        self.block_stmts(head, &mut list);
        let mut test = self.cond_expr(cond, head);
        let mut after = Body::new();
        if stay_copies {
            let (mut back, mut leave) = (Body::new(), Body::new());
            self.copies(stay, va, &mut back);
            self.copies(exit, va, &mut leave);
            match self.hoisted_test(test, &back, &leave, self.func.edge_target(exit)) {
                Some(hoisted) => {
                    test = hoisted;
                    self.append(&mut list, back);
                    after = leave;
                }
                None => {
                    // `for (;;) { ..; if (c) { copies } else { copies; break; } }`, as `gen_if`
                    // writes the test.
                    self.transfer(exit, inner, va, &mut leave);
                    let (then_list, else_list) = if exit_is_then { (leave, back) } else { (back, leave) };
                    let stmt = if then_list.is_empty() {
                        let negated = self.negate(test);
                        Stmt::If { cond: negated, then_body: else_list.first, else_body: StmtId::NONE }
                    } else {
                        Stmt::If { cond: test, then_body: then_list.first, else_body: else_list.first }
                    };
                    self.push(&mut list, stmt, va);
                    self.push(out, Stmt::Loop { body: list.first }, SYNTHETIC);
                    return true;
                }
            }
        }
        if exit_is_then {
            test = self.negate(test);
        }
        self.push(out, Stmt::DoWhile { body: list.first, cond: test }, va);
        if stay_copies {
            self.append(out, after);
        } else {
            self.copies(exit, va, out);
        }
        true
    }

    /// The test of a `do-while` whose way back has copies, `back` (assignments of the header's
    /// variables), evaluated after them, when running them in front of the test is the same
    /// program: the test reads none of the variables they assign, or reads one only as
    /// `x == c` / `x != c` where the copy is `x = x + k` (then it is `x == c + k`, exact in
    /// modular arithmetic); a variable assigned from another one, `x = y`, is read as `x`. The
    /// test calls nothing (the copies' loads would move across the call). On the way out the
    /// copies have run too: their variables must be dead where the loop exits, and the exit's
    /// own copies (`leave`, printed after the loop) must not read them.
    fn hoisted_test(
        &mut self,
        test: ExprId,
        back: &Body,
        leave: &Body,
        exit_target: Block,
    ) -> Option<ExprId> {
        let mut assigned = core::mem::take(&mut self.t.hoisted);
        assigned.clear();
        let result = self.hoisted_test_with(test, back, leave, exit_target, &mut assigned);
        self.t.hoisted = assigned;
        result
    }

    fn hoisted_test_with(
        &mut self,
        test: ExprId,
        back: &Body,
        leave: &Body,
        exit_target: Block,
        assigned: &mut Vec<(VarId, ExprId)>,
    ) -> Option<ExprId> {
        for stmt in self.ast.body(back.first) {
            let Stmt::Assign { var, value } = self.ast.stmt(stmt) else { return None };
            assigned.push((var, value));
        }
        if contains_call(self.ast, test) {
            return None;
        }
        let mut reads = core::mem::take(&mut self.t.move_reads);
        reads.clear();
        for stmt in self.ast.body(leave.first) {
            if let Stmt::Assign { value, .. } = self.ast.stmt(stmt) {
                collect_reads(self.ast, value, &mut reads);
            }
        }
        let is_assigned = |read: &VarId| assigned.iter().any(|&(var, _)| var == *read);
        let leave_reads = reads.iter().any(is_assigned);
        reads.clear();
        collect_reads(self.ast, test, &mut reads);
        let mut test_reads = reads.iter().copied().filter(is_assigned);
        let (first, second) = (test_reads.next(), test_reads.next());
        self.t.move_reads = reads;
        if leave_reads || !assigned.iter().all(|&(var, _)| self.dead_at(var, exit_target)) {
            return None;
        }
        let test = match (first, second) {
            (None, _) => test,
            (Some(var), None) => self.stepped_test(test, var, assigned)?,
            _ => return None,
        };
        Some(self.renamed_test(test, assigned))
    }

    /// `x == c` (or `!=`, either side) read before the copy `x = x + k`: the same test after it,
    /// `x == c + k`.
    fn stepped_test(&mut self, test: ExprId, var: VarId, assigned: &[(VarId, ExprId)]) -> Option<ExprId> {
        let ast = &*self.ast;
        let Expr::Op { op: Op::ICmp, sub, aux, args } = ast.expr(test) else { return None };
        if !matches!(IntCC::from_raw(sub.kind()), Some(IntCC::Eq | IntCC::Ne)) {
            return None;
        }
        let constant = |e: ExprId| match ast.expr(e) {
            Expr::Const(c) => Some(c),
            _ => None,
        };
        let (side, c) = match (ast.expr(args[0]), ast.expr(args[1])) {
            (Expr::Var(v), _) if v == var => (0, constant(args[1])?),
            (_, Expr::Var(v)) if v == var => (1, constant(args[0])?),
            _ => return None,
        };
        let mut copies = assigned.iter().filter(|&&(v, _)| v == var);
        let (Some(&(_, value)), None) = (copies.next(), copies.next()) else { return None };
        let Expr::Op { op: Op::Add, args: add, .. } = ast.expr(value) else { return None };
        let k = match (ast.expr(add[0]), ast.expr(add[1])) {
            (Expr::Var(v), Expr::Const(k)) if v == var => k,
            _ => return None,
        };
        let ty = ast.ty(args[1 - side]);
        let bits = ty.bits();
        if bits == 0 || bits > 64 || ast.ty(value) != ast.ty(args[side]) {
            return None;
        }
        let mask = if bits == 64 { u64::MAX } else { (1u64 << bits) - 1 };
        let stepped = self.ast.push_expr(ty, Expr::Const(c.wrapping_add(k) & mask));
        let mut new_args = args;
        new_args[1 - side] = stepped;
        Some(self.ast.push_expr(Ty::I1, Expr::Op { op: Op::ICmp, sub, aux, args: new_args }))
    }

    /// `test` with every variable `y` that a copy `x = y` read replaced by `x`: after the copies
    /// both hold the value (`y` is not assigned by them), and the test then reads what the next
    /// iteration starts with.
    fn renamed_test(&mut self, test: ExprId, assigned: &[(VarId, ExprId)]) -> ExprId {
        let ast = &*self.ast;
        let renamed = match ast.expr(test) {
            Expr::Var(var) => assigned.iter().find_map(|&(dest, value)| match ast.expr(value) {
                Expr::Var(source) if source == var && ast.vars[dest].ty == ast.vars[var].ty => Some(dest),
                _ => None,
            }),
            _ => None,
        };
        let ty = ast.ty(test);
        if let Some(dest) = renamed {
            return self.ast.push_expr(ty, Expr::Var(dest));
        }
        match self.ast.expr(test) {
            Expr::Op { op, sub, aux, args } => {
                let mut new_args = args;
                for arg in new_args[..op_arity(op).min(3)].iter_mut().filter(|arg| arg.is_some()) {
                    *arg = self.renamed_test(*arg, assigned);
                }
                if new_args == args {
                    test
                } else {
                    self.ast.push_expr(ty, Expr::Op { op, sub, aux, args: new_args })
                }
            }
            Expr::Load(inner) => {
                let new = self.renamed_test(inner, assigned);
                if new == inner { test } else { self.ast.push_expr(ty, Expr::Load(new)) }
            }
            Expr::Not(inner) => {
                let new = self.renamed_test(inner, assigned);
                if new == inner { test } else { self.ast.push_expr(ty, Expr::Not(new)) }
            }
            Expr::And(a, b) | Expr::Or(a, b) => {
                let (x, y) = (self.renamed_test(a, assigned), self.renamed_test(b, assigned));
                if (x, y) == (a, b) {
                    test
                } else if matches!(self.ast.expr(test), Expr::And(..)) {
                    self.ast.push_expr(ty, Expr::And(x, y))
                } else {
                    self.ast.push_expr(ty, Expr::Or(x, y))
                }
            }
            _ => test,
        }
    }
}

/// Whether `expr` calls anything.
fn contains_call(ast: &crate::Ast, expr: ExprId) -> bool {
    match ast.expr(expr) {
        Expr::Call(_) => true,
        Expr::Op { op, args, .. } => {
            args[..op_arity(op).min(3)].iter().any(|&arg| arg.is_some() && contains_call(ast, arg))
        }
        Expr::Load(inner) | Expr::Not(inner) => contains_call(ast, inner),
        Expr::And(a, b) | Expr::Or(a, b) => contains_call(ast, a) || contains_call(ast, b),
        Expr::Intrinsic { args, .. } => ast.expr_list(args).iter().any(|&arg| contains_call(ast, arg)),
        Expr::Seq { assigns, value } => {
            ast.seq(assigns).iter().any(|&(_, assigned)| contains_call(ast, assigned))
                || contains_call(ast, value)
        }
        Expr::Var(_) | Expr::Const(_) | Expr::ConstWide(_) | Expr::FrameAddr(_) | Expr::Undef(_) => false,
    }
}

/// Appends the variables `expr` reads to `out`.
pub(crate) fn collect_reads(ast: &crate::Ast, expr: ExprId, out: &mut Vec<VarId>) {
    match ast.expr(expr) {
        Expr::Var(var) => out.push(var),
        Expr::Op { op, args, .. } => {
            for &arg in &args[..op_arity(op).min(3)] {
                if arg.is_some() {
                    collect_reads(ast, arg, out);
                }
            }
        }
        Expr::Load(inner) | Expr::Not(inner) => collect_reads(ast, inner, out),
        Expr::And(a, b) | Expr::Or(a, b) => {
            collect_reads(ast, a, out);
            collect_reads(ast, b, out);
        }
        Expr::Intrinsic { args, .. } => {
            for &arg in ast.expr_list(args) {
                collect_reads(ast, arg, out);
            }
        }
        Expr::Seq { assigns, value } => {
            for &(_, assigned) in ast.seq(assigns) {
                collect_reads(ast, assigned, out);
            }
            collect_reads(ast, value, out);
        }
        Expr::Call(effect) => {
            let effect = &ast.effects[effect];
            if effect.target.is_some() {
                collect_reads(ast, effect.target, out);
            }
            for arg in ast.effect_args(effect) {
                collect_reads(ast, arg.value, out);
            }
        }
        Expr::Const(_) | Expr::ConstWide(_) | Expr::FrameAddr(_) | Expr::Undef(_) => {}
    }
}
