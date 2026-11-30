//! What every instruction becomes: use counts, classes, and the statement an inlined value is
//! evaluated in.

use fd_ir::{Block, Inst, Op};

use super::{CALL, Class, FORCE_VAR, Lower, MAX_EXPR_DEPTH, NEEDED, NO_CAND, NO_SENS, ONCE, PART};

/// An instruction no load or trapping operation may be moved across: it changes memory or is an
/// event of its own.
fn is_barrier(lower: &Lower<'_, '_>, inst: Inst) -> bool {
    let data = lower.func.inst(inst);
    match data.op {
        Op::Store | Op::StoreCheckedIf | Op::Call | Op::Unknown | Op::TrapIf => true,
        Op::Intrinsic => !lower.func.isa().intrinsics.get(data.aux() as usize).is_some_and(|d| d.pure),
        _ => false,
    }
}

/// Casts that are cheaper to repeat at every use than to name.
fn is_cast(op: Op) -> bool {
    matches!(op, Op::Trunc | Op::ZExt | Op::SExt | Op::Extract)
}

impl Lower<'_, '_> {
    pub(crate) fn classify(&mut self) {
        let n = self.func.num_insts();
        let t = &mut *self.t;
        t.uses.reset(n, 0);
        t.user.reset(n, Inst::NONE);
        t.class.reset(n, Class::None);
        t.flags.reset(n, 0);
        t.num.reset(n, 0);
        t.epoch.reset(n, 0);
        t.sens.reset(n, NO_SENS);
        t.depth.reset(n, 0);
        t.root.reset(n, Inst::NONE);
        t.cand.reset(n, NO_CAND);
        t.first_entry.clear();
        t.first_entry.resize(self.func.isa().regs.len(), Inst::NONE);
        t.input_bits.clear();
        t.input_bits.resize(self.func.isa().regs.len(), 0);
        t.narrow_bits.clear();
        t.narrow_bits.resize(self.func.isa().regs.len(), 0);
        t.removable.reset(n);
        t.signed_reads.clear();
        for call in self.facts.calls {
            for &store in call.removable_stores {
                if store.index() < n && self.func.op(store) == Op::Store {
                    t.removable.insert(store);
                }
            }
        }
        self.count_uses();
        self.drop_repeated_traps();
        self.assign_classes();
        self.demanded_bits();
    }

    /// How many low bits of `arg` (what the text reads for operand `index` of `inst`) that read
    /// reads: a truncation or a low extraction those, a narrowed call argument or result its
    /// width, anything else everything.
    fn read_width(&self, inst: Inst, index: usize, arg: Inst) -> u32 {
        let func = self.func;
        let data = func.inst(inst);
        match data.op {
            Op::Trunc if data.lane().is_scalar() => data.ty.bits(),
            Op::Extract if data.lane().is_scalar() => data.aux() + data.ty.bits(),
            Op::Call | Op::TailCall | Op::Return => match self.low_arg(inst, index) {
                Some(low) if func.ty(arg).bits() > low.bits => low.bits,
                _ => u32::MAX,
            },
            _ => u32::MAX,
        }
    }

    /// How many low bits of every value the text reads: a truncation or a low extraction reads
    /// those, a narrowed call argument or result its width, an edge argument what the
    /// parameter's reads need (to a fixpoint), anything else everything.
    fn demanded_bits(&mut self) {
        let func = self.func;
        let cfg = self.cfg;
        self.t.need.reset(func.num_insts(), 0);
        self.t.need_pairs.clear();
        self.t.need_inserts.clear();
        for block in func.blocks() {
            let reachable = cfg.is_reachable(block);
            for inst in func.block_insts(block) {
                if self.t.flags[inst] & NEEDED == 0 {
                    continue;
                }
                let data = *func.inst(inst);
                // A variable-like insertion into the low bits: what its base and its part must
                // give depends on how much of it is read (`v = insert128(v, x, 0, 64)` read only
                // as a `double` reads nothing of the old `v`).
                let insertion = data.op == Op::Insert
                    && data.aux() == 0
                    && data.lane().is_scalar()
                    && reachable
                    && (matches!(self.t.class[inst], Class::Var | Class::Param) || self.is_edge_copy(inst));
                for index in 0..func.args(inst).len() {
                    let Some(arg) = self.operand_read(inst, index) else { continue };
                    if insertion && index < 2 {
                        let part = func.ty(func.args(inst)[1]).bits();
                        self.t.need_inserts.push((arg, inst, part | if index == 1 { PART } else { 0 }));
                        continue;
                    }
                    let bits = if reachable { self.read_width(inst, index, arg) } else { u32::MAX };
                    let need = &mut self.t.need[arg];
                    *need = (*need).max(bits);
                }
                if matches!(data.op, Op::Call | Op::TailCall)
                    && let Some(fact) = self.facts.call(inst)
                {
                    for &arg in fact.args {
                        if !self.is_positional_snapshot_arg(inst, arg) {
                            self.t.need[arg] = u32::MAX;
                        }
                    }
                }
                for edge in func.succ_edges(inst) {
                    let params = func.block_params(func.edge_target(edge));
                    for (param, &arg) in params.zip(func.edge_args(edge)) {
                        if self.t.flags[param] & NEEDED == 0 {
                            continue;
                        }
                        if reachable {
                            self.t.need_pairs.push((arg, param));
                        } else {
                            self.t.need[arg] = u32::MAX;
                        }
                    }
                }
            }
        }
        // An argument needs what its parameter's reads need; the base of an insertion of `w` bits
        // nothing when at most `w` bits of it are read, else that; its part at most `w` bits.
        // Bounded, then everything.
        let mut changed = true;
        for _ in 0..16 {
            changed = false;
            let t = &mut *self.t;
            for &(arg, param) in &t.need_pairs {
                let need = t.need[param];
                if need > t.need[arg] {
                    t.need[arg] = need;
                    changed = true;
                }
            }
            for &(operand, insert, code) in &t.need_inserts {
                let (width, part) = (code & !PART, code & PART != 0);
                let read = t.need[insert];
                let need = match (part, read <= width) {
                    (false, true) => 0,
                    (true, true) => read,
                    (false, false) => read,
                    (true, false) => width,
                };
                if need > t.need[operand] {
                    t.need[operand] = need;
                    changed = true;
                }
            }
            if !changed {
                break;
            }
        }
        if changed {
            let t = &mut *self.t;
            for &(arg, param) in &t.need_pairs {
                t.need[arg] = u32::MAX;
                t.need[param] = u32::MAX;
            }
            for &(operand, insert, _) in &t.need_inserts {
                t.need[operand] = u32::MAX;
                t.need[insert] = u32::MAX;
            }
        }
        // The parameter each inlined insertion is copied into.
        let t = &mut *self.t;
        t.insert_params.clear();
        for &(arg, param) in &t.need_pairs {
            if t.class[arg] == Class::Inline && func.op(arg) == Op::Insert {
                t.insert_params.push((arg, param));
            }
        }
        t.insert_params.sort_unstable();
    }

    /// Whether the inlined value `inst` is evaluated only as the argument of an edge (its copy
    /// into a block parameter).
    fn is_edge_copy(&self, inst: Inst) -> bool {
        if self.t.class[inst] != Class::Inline {
            return false;
        }
        let user = self.t.user[inst];
        user.is_some() && self.func.op(user).is_terminator() && !self.func.args(user).contains(&inst)
    }

    /// Calls `f` with every value the emitted form of `inst` reads: its operands, the arguments
    /// on its edges for the parameters that are needed (the others get no copy), and the
    /// arguments a call fact names beyond the snapshot. Valid once `mark_needed` has run.
    fn for_each_read(&self, inst: Inst, mut f: impl FnMut(Inst)) {
        let func = self.func;
        self.for_each_operand_read(inst, &mut f);
        for edge in func.succ_edges(inst) {
            let params = func.block_params(func.edge_target(edge));
            for (param, &arg) in params.zip(func.edge_args(edge)) {
                if self.t.flags[param] & NEEDED != 0 {
                    f(arg);
                }
            }
        }
    }

    /// The reads of [`for_each_read`](Self::for_each_read) that are part of the statement of
    /// `inst` (not the copies on its edges): its operands as printed (a narrowed argument is
    /// the low part of its snapshot value, a value the snapshot need not hold) and the
    /// arguments a call fact names beyond the snapshot.
    fn for_each_operand_read(&self, inst: Inst, mut f: impl FnMut(Inst)) {
        let func = self.func;
        for index in 0..func.args(inst).len() {
            // A snapshot entry the text leaves out is no read.
            if let Some(arg) = self.operand_read(inst, index) {
                f(arg);
            }
        }
        if self.facts.calls.is_empty() || !matches!(func.op(inst), Op::Call | Op::TailCall) {
            return;
        }
        let Some(fact) = self.facts.call(inst) else { return };
        for &arg in fact.args {
            if !self.is_positional_snapshot_arg(inst, arg) {
                f(arg);
            }
        }
    }

    /// An annotated register input does not fill a positional argument, even when both
    /// get the same SSA value. Count both uses so an inlined effect is evaluated only once.
    fn is_positional_snapshot_arg(&self, call: Inst, arg: Inst) -> bool {
        let snapshot = self.func.args(call).get(1..).unwrap_or(&[]);
        let annotated = self.facts.register_inputs(call).union(self.facts.custom_gprs(call));
        if annotated.is_empty() {
            return snapshot.contains(&arg);
        }
        let regs = self.func.site_reads(self.func.inst(call).site());
        snapshot.iter().zip(regs).any(|(&value, &reg)| value == arg && !annotated.contains(reg))
    }

    /// Whether `inst` is emitted whatever uses its value: it has an effect, can trap, or ends
    /// its block.
    fn is_root(&self, inst: Inst) -> bool {
        let func = self.func;
        let data = func.inst(inst);
        match data.op {
            Op::Param | Op::Load | Op::CallDef | Op::EffectDef | Op::Result => false,
            // A prepared stack-argument store the call's argument list states.
            Op::Store => !self.t.removable.contains(inst),
            Op::Intrinsic => !func.isa().intrinsics.get(data.aux() as usize).is_some_and(|desc| desc.pure),
            op if op.is_pure() => op.may_trap(),
            _ => true,
        }
    }

    fn mark(&mut self, inst: Inst) {
        if self.t.flags[inst] & NEEDED == 0 {
            self.t.flags[inst] |= NEEDED;
            self.t.work.push(inst);
        }
    }

    /// Records that the needed instruction `user` reads `value`, which is needed therefore.
    /// `unreachable` is the user's block when the entry does not reach it: a value it uses from
    /// another block must be a variable.
    fn read(&mut self, value: Inst, user: Inst, unreachable: Option<fd_ir::Block>, bits: u32) {
        self.t.uses[value] += 1;
        self.t.user[value] = user;
        let func = self.func;
        if func.op(value) == Op::EntryReg {
            // How many low bits of the register this use reads.
            let slot = &mut self.t.input_bits[func.inst(value).reg().index()];
            *slot = (*slot).max(bits);
        }
        if let Some(block) = unreachable
            && self.func.inst_block(value) != Some(block)
        {
            self.t.flags[value] |= FORCE_VAR;
        }
        self.mark(value);
    }

    /// Pass A: the instructions the text needs, as a worklist from the roots, and the use count
    /// and user of every value. A needed value needs its operands, a needed parameter the
    /// argument of every edge into its block (read by that edge's terminator). So a value that
    /// only feeds a dead parameter, or a cycle of parameters nothing reads, is not emitted.
    /// Code the entry does not reach is never executed and kept as it is. The reads are those
    /// of [`for_each_read`](Self::for_each_read).
    fn count_uses(&mut self) {
        let func = self.func;
        let cfg = self.cfg;
        self.t.work.clear();
        for block in func.blocks() {
            let reachable = cfg.is_reachable(block);
            // `num` holds the index of each parameter until positions are numbered.
            for (index, param) in func.block_params(block).enumerate() {
                self.t.num[param] = index as u32;
            }
            for inst in func.block_insts(block) {
                if !reachable || self.is_root(inst) {
                    self.mark(inst);
                }
            }
        }
        let all_reachable = func.num_live_blocks() == cfg.rpo().len();
        let unreachable_block =
            |block: fd_ir::Block| (!all_reachable && !cfg.is_reachable(block)).then_some(block);
        while let Some(inst) = self.t.work.pop() {
            let block = func.inst_block(inst);
            let unreachable = block.and_then(unreachable_block);
            for index in 0..func.args(inst).len() {
                // A snapshot entry the text leaves out is no use: what only it reads is not
                // emitted (`docs/internals/EMIT.md`, "Hidden snapshot entries").
                if let Some(arg) = self.operand_read(inst, index) {
                    let bits = self.read_width(inst, index, arg);
                    self.read(arg, inst, unreachable, bits);
                }
            }
            match func.op(inst) {
                Op::Call | Op::TailCall if !self.facts.calls.is_empty() => {
                    let Some(fact) = self.facts.call(inst) else { continue };
                    for &arg in fact.args {
                        if !self.is_positional_snapshot_arg(inst, arg) {
                            self.read(arg, inst, unreachable, u32::MAX);
                        }
                    }
                }
                Op::Param => {
                    let Some(block) = block else { continue };
                    let index = self.t.num[inst] as usize;
                    for (&edge, &pred) in cfg.pred_edges(block).iter().zip(cfg.preds(block)) {
                        let (Some(&arg), Some(term)) =
                            (func.edge_args(edge).get(index), func.terminator(pred))
                        else {
                            continue;
                        };
                        self.read(arg, term, unreachable_block(pred), u32::MAX);
                    }
                }
                _ => {}
            }
        }
    }

    /// A division whose value the text does not use is kept for its trap alone (`(void)(a % b);`).
    /// When another division of the same operands and signedness stands in the same block with
    /// no barrier between them (the quotient of the `div` that also gives the remainder), and the
    /// text prints that one for its value or keeps it earlier, the text traps exactly when the
    /// code does without this one: it is not emitted. Its reads of the operands are taken back.
    fn drop_repeated_traps(&mut self) {
        const WINDOW: usize = 8;
        let func = self.func;
        let family = |op: Op| match op {
            Op::UDiv | Op::URem => Some(false),
            Op::SDiv | Op::SRem => Some(true),
            _ => None,
        };
        for &block in self.cfg.rpo() {
            let mut window = [Inst::NONE; WINDOW];
            let mut count = 0usize;
            let mut cursor = func.first_inst(block);
            while let Some(inst) = cursor {
                cursor = func.next_inst(inst);
                if is_barrier(self, inst) {
                    count = 0;
                    continue;
                }
                let data = func.inst(inst);
                let Some(signed) = family(data.op).filter(|_| data.lane().is_scalar()) else { continue };
                let trap_only = self.t.flags[inst] & NEEDED != 0 && self.t.uses[inst] == 0;
                let args = func.args(inst);
                let (a, b) = (args[0], args[1]);
                let twin = |lower: &Self, other: Inst, earlier: bool| {
                    let o = func.inst(other);
                    family(o.op) == Some(signed)
                        && o.lane().is_scalar()
                        && func.args(other) == [a, b]
                        && lower.t.flags[other] & NEEDED != 0
                        && (lower.t.uses[other] > 0 || earlier)
                };
                let before = window[..count.min(WINDOW)].iter().any(|&other| twin(self, other, true));
                let after = || {
                    let mut next = func.next_inst(inst);
                    for _ in 0..WINDOW {
                        let Some(other) = next else { return false };
                        if is_barrier(self, other) {
                            return false;
                        }
                        if twin(self, other, false) {
                            return true;
                        }
                        next = func.next_inst(other);
                    }
                    false
                };
                if trap_only && (before || after()) {
                    self.t.flags[inst] &= !NEEDED;
                    for value in [a, b] {
                        self.t.uses[value] = self.t.uses[value].saturating_sub(1);
                    }
                    continue;
                }
                window[count % WINDOW] = inst;
                count += 1;
            }
        }
        // A value left with one reader: that reader is one of the divisions that stay.
        for &block in self.cfg.rpo() {
            for inst in func.block_insts(block) {
                if self.t.flags[inst] & NEEDED == 0 || family(func.op(inst)).is_none() {
                    continue;
                }
                for &value in func.args(inst) {
                    if self.t.uses[value] == 1 && self.t.flags[self.t.user[value]] & NEEDED == 0 {
                        self.t.user[value] = inst;
                    }
                }
            }
        }
    }

    /// Depth, sensitivity and flags that the inlined operands of `inst` pass on to it, and
    /// whether one of them holds a call. The operands are those the statement prints, which
    /// are not always the instruction's own (narrowed arguments, a call fact's arguments).
    fn operand_summary(&self, inst: Inst) -> (u8, u32, u8, u32, bool) {
        let (mut depth, mut sens, mut flags, mut calls, mut other_sens) = (0u8, NO_SENS, 0u8, 0u32, false);
        self.for_each_operand_read(inst, |arg| {
            if self.t.class[arg] != Class::Inline {
                return;
            }
            depth = depth.max(self.t.depth[arg]);
            sens = sens.min(self.t.sens[arg]);
            let arg_flags = self.t.flags[arg];
            flags |= arg_flags & (ONCE | CALL);
            if arg_flags & CALL != 0 {
                calls += 1;
            } else if self.t.sens[arg] != NO_SENS {
                other_sens = true;
            }
        });
        // This memory read is introduced by the call fact, not an IR load operand. Do not
        // nest another call alongside it where C leaves the evaluation order unspecified.
        if calls > 0 && self.call_sp_operand(inst).is_some() {
            other_sens = true;
        }
        (depth, sens, flags, calls, other_sens)
    }

    /// Whether the single-use value `inst` (with the given summary of its own expression) may be
    /// evaluated inside its user instead of where it stands.
    fn can_inline(&self, inst: Inst, block: Block, reachable: bool, depth: u8, sens: u32, flags: u8) -> bool {
        let t = &*self.t;
        if t.uses[inst] != 1 || t.flags[inst] & FORCE_VAR != 0 || depth > MAX_EXPR_DEPTH {
            return false;
        }
        let user = t.user[inst];
        let same_block = self.func.inst_block(user) == Some(block);
        if !reachable && !same_block {
            return false;
        }
        // A load or a trapping operation is only moved within its block, and not across
        // anything that changes memory or is an event.
        if sens != NO_SENS && (!same_block || t.epoch[user] != sens) {
            return false;
        }
        // C does not order arguments to the checked-store primitive. Keep sensitive
        // computations at their own statements rather than inlining them as arguments.
        if sens != NO_SENS && self.func.op(user) == Op::StoreCheckedIf {
            return false;
        }
        if flags & ONCE != 0 {
            let position = self.func.args(user).iter().position(|&arg| arg == inst);
            let user_op = self.func.op(user);
            match position {
                // A block argument: its copy runs only when the edge is taken, and not at all
                // when the parameter is dead.
                None => return false,
                Some(index) => {
                    // C evaluates only the chosen arm of `?:`.
                    if user_op == Op::Select && index > 0 && self.func.inst(user).lane().is_scalar() {
                        return false;
                    }
                    if !self.shown(user, index) {
                        return false;
                    }
                }
            }
        }
        true
    }

    /// The only needed projection of `call`, if there is exactly one.
    fn single_projection(&self, call: Inst) -> Option<Inst> {
        let func = self.func;
        let mut found = None;
        let mut cursor = func.next_inst(call);
        while let Some(inst) = cursor {
            if !func.op(inst).is_projection() || func.args(inst).first() != Some(&call) {
                break;
            }
            if self.t.flags[inst] & NEEDED != 0 {
                if found.is_some() {
                    return None;
                }
                found = Some(inst);
            }
            cursor = func.next_inst(inst);
        }
        found
    }

    /// Makes the pending inlined call an ordinary statement again.
    fn flip_call(&mut self, calldef: Inst) {
        let call = self.func.args(calldef)[0];
        self.t.class[calldef] = Class::Out;
        self.t.class[call] = Class::Stmt;
        self.t.flags[calldef] &= !(ONCE | CALL);
        self.t.sens[calldef] = NO_SENS;
        self.t.depth[calldef] = 0;
    }

    /// Pass B, forward: position numbers, barrier epochs and the class of every instruction.
    fn assign_classes(&mut self) {
        let func = self.func;
        let mut num = 1u32;
        let all_reachable = func.num_live_blocks() == self.cfg.rpo().len();
        let reachable_blocks = self.cfg.rpo().iter().copied().map(|block| (block, true));
        let unreachable_blocks = func
            .blocks()
            .filter(|&block| !all_reachable && !self.cfg.is_reachable(block))
            .map(|block| (block, false));
        for (block, reachable) in reachable_blocks.chain(unreachable_blocks) {
            // Positions and epochs first: deciding whether a value may move to its user needs
            // the epoch of the user, which comes later in the block.
            let mut epoch = 0u32;
            for inst in func.block_insts(block) {
                self.t.num[inst] = num;
                num += 1;
                self.t.epoch[inst] = epoch;
                if self.t.flags[inst] & NEEDED != 0 && is_barrier(self, inst) {
                    epoch += 1;
                }
            }
            // The `CallDef` of a call that is being inlined into the statement after it.
            let mut pending = Inst::NONE;
            for inst in func.block_insts(block) {
                if self.t.flags[inst] & NEEDED == 0 {
                    continue;
                }
                // Barriers up to and including this instruction.
                let epoch = self.t.epoch[inst] + u32::from(is_barrier(self, inst));
                let class = self.class_of(inst, block, reachable, &mut pending, epoch);
                self.t.class[inst] = class;
            }
            debug_assert!(pending.is_none());
        }
    }

    fn class_of(
        &mut self,
        inst: Inst,
        block: Block,
        reachable: bool,
        pending: &mut Inst,
        epoch: u32,
    ) -> Class {
        let func = self.func;
        let data = *func.inst(inst);
        let (mut depth, mut sens, mut flags, calls, other_sens) = self.operand_summary(inst);

        // An inlined call must be alone in its statement: no second call, and no load or
        // division whose order relative to it C would leave open.
        if calls > 0
            && (calls > 1 || other_sens)
            && let Some(calldef) = pending.expand()
        {
            self.flip_call(calldef);
            *pending = Inst::NONE;
        }
        // The flags inherited from the operands are now stale but conservative.
        let holds_pending = calls > 0 && pending.is_some();

        let class = match data.op {
            Op::Param => Class::Param,
            // One value per register and run: rebuilt at every use like a constant.
            Op::Const | Op::ConstWide => Class::Leaf,
            Op::Undef if data.undef_reason() == fd_ir::UndefReason::Clobber => Class::Leaf,
            Op::EntryReg => {
                let reg = data.reg();
                if reg == self.abi.sp {
                    Class::Leaf
                } else {
                    match self.t.first_entry.get_mut(reg.index()) {
                        Some(first) if first.is_none() => {
                            *first = inst;
                            Class::Input
                        }
                        Some(_) => Class::Alias,
                        None => Class::Var,
                    }
                }
            }
            Op::Call => {
                let site = func.site(data.site());
                let inlinable = !site.noreturn
                    && reachable
                    && self.single_projection(inst).is_some_and(|def| {
                        self.t.uses[def] == 1 && Some(func.inst(def).reg()) == self.primary_reg(inst)
                    });
                if inlinable {
                    if !holds_pending && let Some(calldef) = pending.expand() {
                        self.flip_call(calldef);
                        *pending = Inst::NONE;
                    }
                    self.t.depth[inst] = depth.saturating_add(1);
                    self.t.sens[inst] = sens;
                    self.t.flags[inst] |= flags;
                    // Decided for good when the `CallDef` is classified, right after this.
                    Class::Inline
                } else {
                    Class::Stmt
                }
            }
            Op::CallDef => {
                let call = func.args(inst)[0];
                if self.t.class[call] == Class::Inline {
                    // The call is evaluated where its result is used: sensitive from here on.
                    let depth = self.t.depth[call];
                    let flags = ONCE | CALL;
                    self.t.depth[inst] = depth;
                    self.t.sens[inst] = epoch;
                    self.t.flags[inst] |= flags;
                    if self.can_inline(inst, block, reachable, depth, epoch, flags) {
                        // A call inside the arguments stays pending through this one.
                        *pending = inst;
                        return Class::Inline;
                    }
                    self.flip_call(inst);
                    // Whatever call its arguments hold is evaluated in this statement.
                    *pending = Inst::NONE;
                }
                return Class::Out;
            }
            Op::EffectDef => return Class::Out,
            Op::Intrinsic => {
                let pure_single = func
                    .isa()
                    .intrinsics
                    .get(data.aux() as usize)
                    .is_some_and(|desc| desc.pure && desc.results.len() == 1);
                if pure_single && self.t.uses[inst] == 1 {
                    self.t.depth[inst] = depth.saturating_add(1);
                    self.t.sens[inst] = sens;
                    self.t.flags[inst] |= flags;
                    return Class::Inline;
                }
                Class::Stmt
            }
            Op::Result => {
                let parent = func.args(inst)[0];
                if self.t.class[parent] != Class::Inline {
                    return Class::Out;
                }
                depth = self.t.depth[parent];
                sens = self.t.sens[parent];
                flags = self.t.flags[parent] & (ONCE | CALL);
                self.value_class(inst, block, reachable, depth, sens, flags)
            }
            Op::Load => {
                depth = depth.saturating_add(1);
                sens = sens.min(epoch);
                self.value_class(inst, block, reachable, depth, sens, flags)
            }
            op if op.is_pure() => {
                if matches!(op, Op::Add | Op::Sub) && self.frame_offset(inst).is_some() {
                    return Class::Leaf;
                }
                depth = depth.saturating_add(1);
                if op.may_trap() {
                    sens = sens.min(epoch);
                    flags |= ONCE;
                }
                if self.t.uses[inst] == 0 {
                    // Kept for its trap alone.
                    Class::Stmt
                } else if (is_cast(op) || self.is_field_address(inst))
                    && data.lane().is_scalar()
                    && self.t.uses[inst] >= 2
                    && self.cast_operand_is_variable(func.args(inst)[0])
                    && reachable
                {
                    Class::Cast
                } else {
                    self.value_class(inst, block, reachable, depth, sens, flags)
                }
            }
            _ => Class::Stmt,
        };

        // A statement ends the wait of a pending call: either the call is in it, or the call
        // could not be moved past it.
        if matches!(class, Class::Var | Class::Stmt)
            && let Some(calldef) = pending.expand()
        {
            if !holds_pending {
                self.flip_call(calldef);
            }
            *pending = Inst::NONE;
        }
        class
    }

    /// Whether `inst` is `p + c` for a pointer `p` whose structure has a field at offset `c`: the
    /// address of that field, rebuilt at every use like a cast so that the accesses through it
    /// print as `p->field` (it reads `p` wherever it is repeated, which liveness sees).
    fn is_field_address(&self, inst: Inst) -> bool {
        let func = self.func;
        if func.op(inst) != Op::Add || self.facts.structs.is_empty() {
            return false;
        }
        let (base, offset) = (func.args(inst)[0], func.args(inst)[1]);
        let Some(offset) = func.const_u64(offset) else { return false };
        let base = self.through(base);
        let pointee = match func.op(base) {
            Op::EntryReg => {
                let reg = func.inst(base).reg();
                self.facts.params.and_then(|params| {
                    params.iter().find(|p| p.loc == crate::ParamLoc::Reg(reg)).and_then(|p| p.ty)
                })
            }
            _ => self.facts.value_index(base).and_then(|i| self.facts.values.get(i as usize)?.ty),
        };
        let Some(crate::TypeHint::Ptr { pointee: Some(index) }) = pointee else { return false };
        self.facts
            .structs
            .get(index as usize)
            .is_some_and(|s| s.fields.iter().any(|f| u64::from(f.offset) == offset))
    }

    /// Whether the operand of a cast is a variable (directly, or as a repeated `EntryReg`), so
    /// that repeating the cast repeats nothing else.
    fn cast_operand_is_variable(&self, value: Inst) -> bool {
        match self.t.class[value] {
            Class::Alias => self.t.class[self.through(value)].is_variable(),
            class => class.is_variable(),
        }
    }

    fn value_class(
        &mut self,
        inst: Inst,
        block: Block,
        reachable: bool,
        depth: u8,
        sens: u32,
        flags: u8,
    ) -> Class {
        if self.can_inline(inst, block, reachable, depth, sens, flags) {
            self.t.depth[inst] = depth;
            self.t.sens[inst] = sens;
            self.t.flags[inst] |= flags;
            Class::Inline
        } else {
            Class::Var
        }
    }

    /// The statement the needed instruction `inst` is evaluated in. Valid once the users of
    /// `inst` have been visited by [`roots_and_uses`](Self::roots_and_uses).
    #[inline]
    fn root_of(&self, inst: Inst) -> Inst {
        if self.t.class[inst] == Class::Inline {
            let user = self.t.user[inst];
            let root = self.t.root[user];
            if root.is_some() { root } else { user }
        } else {
            inst
        }
    }

    /// Marks the values that block parameters connect (the candidates of coalescing), then
    /// records, for every candidate, the statements that read it: an inlined instruction reads
    /// its operands where the statement it is part of stands, not where it stands itself.
    pub(crate) fn roots_and_uses(&mut self) {
        let func = self.func;
        let t = &mut *self.t;
        t.cand_value.clear();
        t.eff_uses.clear();
        // A register input is assigned once, before the body runs, not where its `EntryReg`
        // stands: when the entry block is entered again, the input is live around that cycle,
        // which the liveness below does not model. Such inputs keep their own variable.
        let entry = func.entry();
        let entry_repeats = self.cfg.preds(entry).iter().any(|&pred| self.cfg.is_reachable(pred));
        // Candidates.
        for &block in self.cfg.rpo() {
            if func.num_params(block) == 0 {
                continue;
            }
            for (index, param) in func.block_params(block).enumerate() {
                if t.class[param] != Class::Param {
                    continue;
                }
                if t.cand[param] == NO_CAND {
                    t.cand[param] = t.cand_value.len() as u32;
                    t.cand_value.push(param);
                }
                for &edge in self.cfg.pred_edges(block) {
                    let Some(&arg) = func.edge_args(edge).get(index) else { continue };
                    if t.class[arg] == Class::Alias {
                        continue;
                    }
                    if t.class[arg].is_variable()
                        && !(entry_repeats && t.class[arg] == Class::Input)
                        && t.cand[arg] == NO_CAND
                        && func.inst_block(arg).is_some_and(|b| self.cfg.is_reachable(b))
                    {
                        t.cand[arg] = t.cand_value.len() as u32;
                        t.cand_value.push(arg);
                    }
                }
            }
        }
        // Roots and effective uses.
        if self.t.cand_value.is_empty() {
            return;
        }
        let with_facts = !self.facts.calls.is_empty();
        for &block in self.cfg.rpo().iter().rev() {
            let mut cursor = func.last_inst(block);
            while let Some(inst) = cursor {
                cursor = func.prev_inst(inst);
                if self.t.flags[inst] & NEEDED == 0 {
                    continue;
                }
                let root = self.root_of(inst);
                self.t.root[inst] = root;
                let Some(root_block) = func.inst_block(root) else { continue };
                let (root_block, position) = (root_block.as_u32(), self.t.num[root]);
                let record = |lower: &mut Self, value: Inst| {
                    // A repeated cast reads its operand wherever it is repeated.
                    let cand = lower.t.cand[lower.through(value)];
                    if cand != NO_CAND {
                        lower.t.eff_uses.push((cand, root_block, position));
                    }
                };
                if with_facts && matches!(func.op(inst), Op::Call | Op::TailCall) {
                    let mut values = core::mem::take(&mut self.t.block_stack_insts);
                    values.clear();
                    self.for_each_read(inst, |value| values.push(value));
                    for &value in &values {
                        record(self, value);
                    }
                    self.t.block_stack_insts = values;
                    continue;
                }
                for index in 0..func.args(inst).len() {
                    if let Some(value) = self.operand_read(inst, index) {
                        record(self, value);
                    }
                }
                for edge in func.succ_edges(inst) {
                    let params = func.block_params(func.edge_target(edge));
                    for (param, &value) in params.zip(func.edge_args(edge)) {
                        if self.t.flags[param] & NEEDED != 0 {
                            record(self, value);
                        }
                    }
                }
            }
        }
    }
}
