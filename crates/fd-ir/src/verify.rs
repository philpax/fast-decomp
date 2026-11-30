//! The verifier: every rule of both forms (`docs/internals/IR.md`, "Verifier rules").
//!
//! [`check_inst`] checks one instruction on its own (operand count and types, result type, lane,
//! sub-kind, aux word, form); the builder runs it in debug builds. [`Verifier`] adds the rules that
//! need the whole function (block structure, edges, dominance, projections) and reports every
//! violation it finds, not just the first.

use core::fmt;

use fd_core::IdxVec;

use crate::cfg::{Cfg, DomTree};
use crate::ops::{
    FToIMode, FloatCC, IntCC, MinMaxKind, Op, RoundMode, Shape, SubKind, TrapKind, UndefReason,
};
use crate::{Block, Form, Function, Inst, Ty};

/// A rule of the IR. The text of each is its `Display`.
#[derive(Clone, Copy, PartialEq, Eq, Hash, Debug)]
pub enum Rule {
    NoEntry,
    EntryHasParams,
    EmptyBlock,
    MissingTerminator,
    TerminatorNotLast,
    MisplacedParam,
    NopInBlock,
    BadResultType,
    BadOperandCount,
    BadOperand,
    VoidOperand,
    OperandType,
    BadLane,
    BadSubKind,
    BadAux,
    BadRegister,
    BadSite,
    BadIntrinsic,
    BadConstant,
    BadShuffleTable,
    WrongForm,
    UseBeforeDef,
    DefDoesNotDominate,
    BadEdgeTarget,
    EdgeArgCount,
    EdgeArgType,
    BadSwitch,
    BadProjection,
    ProjectionNotAdjacent,
    EntryRegOutsideEntry,
}

impl fmt::Display for Rule {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Rule::NoEntry => "the function has no live entry block",
            Rule::EntryHasParams => "the entry block has parameters",
            Rule::EmptyBlock => "the block is empty",
            Rule::MissingTerminator => "the block does not end with a terminator",
            Rule::TerminatorNotLast => "a terminator is not the last instruction of its block",
            Rule::MisplacedParam => "block parameters must be the first instructions of their block",
            Rule::NopInBlock => "a removed instruction is still in a block",
            Rule::BadResultType => "the result type is not one the op produces",
            Rule::BadOperandCount => "wrong number of operands",
            Rule::BadOperand => "an operand is not an instruction of a block of this function",
            Rule::VoidOperand => "an operand has no value",
            Rule::OperandType => "an operand type does not fit the op and result type",
            Rule::BadLane => "the lane width does not fit the op or does not divide the type",
            Rule::BadSubKind => "the sub-kind is not valid for the op",
            Rule::BadAux => "the bit offset or index is out of range, or the op takes none",
            Rule::BadRegister => "unknown register, or its width differs from the value's type",
            Rule::BadSite => "the site is missing or names an unknown register",
            Rule::BadIntrinsic => "unknown intrinsic or result index",
            Rule::BadConstant => "the constant does not fit its type or its pool entry is missing",
            Rule::BadShuffleTable => "the shuffle table is missing or names a lane out of range",
            Rule::WrongForm => "the op is not allowed in this form",
            Rule::UseBeforeDef => "a value is used before its definition in the same block",
            Rule::DefDoesNotDominate => "the definition of a used value does not dominate the use",
            Rule::BadEdgeTarget => "an edge targets a removed or unknown block",
            Rule::EdgeArgCount => {
                "an edge passes a different number of arguments than its target has parameters"
            }
            Rule::EdgeArgType => "an edge argument's type differs from the parameter's",
            Rule::BadSwitch => {
                "switch without default edge, with a duplicate case or a case beyond the selector type"
            }
            Rule::BadProjection => {
                "a projection's operand is not the kind of instruction it projects, or lacks the register"
            }
            Rule::ProjectionNotAdjacent => {
                "a projection must directly follow its instruction or another of its projections"
            }
            Rule::EntryRegOutsideEntry => "entryreg outside the entry block",
        })
    }
}

/// A broken rule and where: the instruction when one is at fault, its block otherwise.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct Violation {
    pub block: Option<Block>,
    pub inst: Option<Inst>,
    pub rule: Rule,
}

impl fmt::Display for Violation {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match (self.block, self.inst) {
            (Some(block), Some(inst)) => write!(f, "{block} {inst}: {}", self.rule),
            (Some(block), None) => write!(f, "{block}: {}", self.rule),
            (None, Some(inst)) => write!(f, "{inst}: {}", self.rule),
            (None, None) => write!(f, "{}", self.rule),
        }
    }
}

fn check(condition: bool, rule: Rule) -> Result<(), Rule> {
    if condition { Ok(()) } else { Err(rule) }
}

/// Checks the rules that concern `inst` alone. Operands must be valid instruction ids.
pub fn check_inst(func: &Function, inst: Inst) -> Result<(), Rule> {
    let data = *func.inst(inst);
    let isa = func.isa();
    let op = data.op;
    let args = func.args(inst);
    for &arg in args {
        check(arg.index() < func.num_insts() && func.op(arg) != Op::Nop, Rule::BadOperand)?;
    }
    let arg_ty = |i: usize| args.get(i).map_or(Ty::VOID, |&arg| func.ty(arg));
    let (ta, tb, tc) = (arg_ty(0), arg_ty(1), arg_ty(2));
    if !op.is_projection() {
        check(args.iter().all(|&arg| !func.ty(arg).is_void()), Rule::VoidOperand)?;
    }
    let ty = data.ty;
    let w = ty.bits();
    check(op.is_void() == ty.is_void(), Rule::BadResultType)?;

    let l = data.lane().bits();
    let lanes = w.checked_div(l).unwrap_or(1);
    if l != 0 {
        check(op.is_lane_capable() && w.is_multiple_of(l) && lanes >= 2, Rule::BadLane)?;
    }
    let kind = data.sub.kind();
    let kind_ok = match op.sub_kind() {
        SubKind::None => kind == 0,
        SubKind::IntCC => IntCC::from_raw(kind).is_some(),
        SubKind::FloatCC => FloatCC::from_raw(kind).is_some(),
        SubKind::MinMax => MinMaxKind::from_raw(kind).is_some(),
        SubKind::Round => RoundMode::from_raw(kind).is_some(),
        SubKind::FToI => FToIMode::from_raw(kind).is_some(),
        SubKind::Trap => TrapKind::from_raw(kind).is_some(),
        SubKind::Undef => UndefReason::from_raw(kind).is_some(),
    };
    check(kind_ok, Rule::BadSubKind)?;
    // One encoding per instruction: an aux word the op does not use is zero.
    let has_aux = match op.shape() {
        Shape::Nullary => {
            matches!(op, Op::ConstWide | Op::GetReg | Op::EntryReg)
                || (op == Op::Undef && data.undef_reason() == UndefReason::Clobber)
        }
        Shape::Fixed(3) | Shape::Variadic | Shape::Jump | Shape::Switch => true,
        Shape::Fixed(_) => {
            matches!(
                op,
                Op::Extract
                    | Op::Insert
                    | Op::Shuffle
                    | Op::SetReg
                    | Op::CallDef
                    | Op::EffectDef
                    | Op::Result
            )
        }
        Shape::Branch => false,
    };
    check(has_aux || data.aux() == 0, Rule::BadAux)?;

    let form_ok = match op {
        Op::GetReg | Op::SetReg => func.form == Form::Register,
        Op::Param | Op::EntryReg | Op::CallDef | Op::EffectDef => func.form == Form::Ssa,
        _ => true,
    };
    check(form_ok, Rule::WrongForm)?;

    let operands = |ok: bool| check(ok, Rule::OperandType);
    // Width of one lane of the result, and of one lane of the first operand of a conversion.
    let unit = if l == 0 { w } else { l };
    let src = if ta.bits() % lanes == 0 { ta.bits() / lanes } else { 0 };
    let is_float = |bits: u32| bits == 32 || bits == 64;
    let ptr = isa.ptr_ty();
    match op {
        Op::Nop => return Err(Rule::NopInBlock),
        Op::Const => check(w >= 64 || data.imm() >> w == 0, Rule::BadConstant)?,
        Op::ConstWide => check(w > 64 && func.const_value(inst).is_some(), Rule::BadConstant)?,
        Op::Param | Op::Jump | Op::Trap | Op::Unreachable => {}
        Op::Undef => {
            if data.undef_reason() == UndefReason::Clobber {
                check(isa.reg_ty(data.reg()) == Some(ty), Rule::BadRegister)?;
            }
        }
        Op::GetReg | Op::EntryReg => check(isa.reg_ty(data.reg()) == Some(ty), Rule::BadRegister)?,
        Op::Add
        | Op::Sub
        | Op::Mul
        | Op::UDiv
        | Op::SDiv
        | Op::URem
        | Op::SRem
        | Op::And
        | Op::Or
        | Op::Xor
        | Op::UMin
        | Op::UMax
        | Op::SMin
        | Op::SMax
        | Op::AddSatU
        | Op::AddSatS
        | Op::SubSatU
        | Op::SubSatS => operands(ta == ty && tb == ty)?,
        Op::MulHiU | Op::MulHiS => operands(ta == ty && tb == ty && unit <= 256)?,
        Op::Shl | Op::LShr | Op::AShr | Op::Rol | Op::Ror => operands(ta == ty)?,
        Op::Not | Op::Neg | Op::Clz | Op::Ctz | Op::Popcnt => operands(ta == ty)?,
        Op::Bswap => operands(ta == ty && unit % 8 == 0)?,
        Op::Parity => {
            check(w == 1, Rule::BadResultType)?;
            operands(ta.bits() >= 8)?;
        }
        Op::AddCarry | Op::AddOverflow | Op::SubBorrow | Op::SubOverflow => {
            check(w == 1, Rule::BadResultType)?;
            operands(ta == tb && tc == Ty::I1)?;
        }
        Op::ICmp => {
            check(l != 0 || w == 1, Rule::BadResultType)?;
            operands(ta == tb && (l == 0 || ta == ty))?;
        }
        Op::ZExt | Op::SExt => operands(src != 0 && src < unit)?,
        Op::Trunc | Op::TruncSatU | Op::TruncSatS | Op::TruncSatSU => operands(src > unit)?,
        Op::Extract => check(data.aux().checked_add(w).is_some_and(|end| end <= ta.bits()), Rule::BadAux)?,
        Op::Insert => {
            operands(ta == ty)?;
            check(data.aux().checked_add(tb.bits()).is_some_and(|end| end <= w), Rule::BadAux)?;
        }
        Op::Concat => operands(ta.bits() + tb.bits() == w)?,
        Op::Select => operands(tb == ty && tc == ty && if l == 0 { ta == Ty::I1 } else { ta == ty })?,
        Op::FAdd | Op::FSub | Op::FMul | Op::FDiv | Op::FMin | Op::FMax => {
            check(is_float(unit), Rule::BadResultType)?;
            operands(ta == ty && tb == ty)?;
        }
        Op::FSqrt | Op::FNeg | Op::FAbs | Op::FRound => {
            check(is_float(unit), Rule::BadResultType)?;
            operands(ta == ty)?;
        }
        Op::FMulAdd => {
            check(is_float(unit), Rule::BadResultType)?;
            operands(ta == ty && tb == ty && tc == ty)?;
        }
        Op::FCmp => {
            check(l != 0 || w == 1, Rule::BadResultType)?;
            operands(ta == tb && if l == 0 { is_float(ta.bits()) } else { is_float(l) && ta == ty })?;
        }
        Op::FConvert => {
            check(is_float(unit), Rule::BadResultType)?;
            operands(is_float(src) && src != unit)?;
        }
        Op::SIToF | Op::UIToF => {
            check(is_float(unit), Rule::BadResultType)?;
            operands((1..=64).contains(&src))?;
        }
        Op::FToSI | Op::FToUI => {
            check(unit <= 64, Rule::BadResultType)?;
            operands(is_float(src))?;
        }
        Op::X87StoreM32 => {
            check(ty == Ty::I64, Rule::BadResultType)?;
            operands(ta.bits() == 80 && tb == Ty::I16 && tc == Ty::I1)?;
        }
        Op::X87MulM32 | Op::X87AddM32 => {
            check(ty == Ty::I128, Rule::BadResultType)?;
            operands(ta.bits() == 80 && tb == Ty::I32 && tc.bits() == 17)?;
        }
        Op::Shuffle => {
            check(l != 0, Rule::BadLane)?;
            operands(ta == ty && tb == ty)?;
            let table = func.shuffle_table(inst);
            let valid = |&index: &u8| u32::from(index) < 2 * lanes || index == 0xff;
            check(table.len() == lanes as usize && table.iter().all(valid), Rule::BadShuffleTable)?;
        }
        Op::Load => {
            check(w.is_multiple_of(8), Rule::BadResultType)?;
            operands(ta == ptr)?;
        }
        Op::Store => operands(ta == ptr && tb.bits() % 8 == 0)?,
        Op::StoreCheckedIf => operands(ta == ptr && tb == Ty::I32 && tc == Ty::I1)?,
        Op::SetReg => check(isa.reg_ty(data.reg()) == Some(ta), Rule::BadRegister)?,
        Op::Call | Op::TailCall | Op::IndirectJump => check_site(func, inst, &[ptr])?,
        Op::Unknown | Op::Return => check_site(func, inst, &[])?,
        Op::CallDef | Op::EffectDef => {
            let parent_op = if op == Op::CallDef { Op::Call } else { Op::Unknown };
            let parent = *func.inst(args[0]);
            check(parent.op == parent_op, Rule::BadProjection)?;
            let site = func.sites_get(parent.site()).ok_or(Rule::BadSite)?;
            check(site.writes.contains(data.reg()), Rule::BadProjection)?;
            check(isa.reg_ty(data.reg()) == Some(ty), Rule::BadRegister)?;
        }
        Op::Intrinsic => {
            let desc = isa.intrinsics.get(data.aux() as usize).ok_or(Rule::BadIntrinsic)?;
            check(args.len() == desc.params.len(), Rule::BadOperandCount)?;
            operands(args.iter().zip(desc.params).all(|(&arg, &param)| func.ty(arg) == param))?;
        }
        Op::Result => {
            let parent = *func.inst(args[0]);
            check(parent.op == Op::Intrinsic, Rule::BadProjection)?;
            let desc = isa.intrinsics.get(parent.aux() as usize).ok_or(Rule::BadIntrinsic)?;
            check(desc.results.get(data.aux() as usize) == Some(&ty), Rule::BadIntrinsic)?;
        }
        Op::TrapIf | Op::Branch => operands(ta == Ty::I1)?,
        Op::Switch => operands(ta.bits() <= 64)?,
    }
    Ok(())
}

/// Operands of a site-carrying instruction: `fixed` operand types, then (SSA form only) one value
/// per register of the site's read list, of that register's width.
fn check_site(func: &Function, inst: Inst, fixed: &[Ty]) -> Result<(), Rule> {
    let isa = func.isa();
    let site_id = func.inst(inst).site();
    let site = func.sites_get(site_id).ok_or(Rule::BadSite)?;
    let reads = func.site_reads(site_id);
    let known = |reg| isa.reg(reg).is_some();
    let sets_known = site.writes.iter().all(known) && site.clobbers.iter().all(known);
    check(reads.iter().all(|&reg| known(reg)) && sets_known, Rule::BadSite)?;
    // A register is either given a meaningful value or clobbered, not both; an exit does
    // neither.
    let effect = matches!(func.inst(inst).op, Op::Call | Op::Unknown);
    let sets_ok = if effect {
        site.writes.intersection(site.clobbers).is_empty()
    } else {
        site.writes.is_empty() && site.clobbers.is_empty()
    };
    check(sets_ok && (site.return_pop == 0 || func.op(inst) == Op::Return), Rule::BadSite)?;
    let args = func.args(inst);
    let snapshot = if func.form == Form::Ssa { reads.len() } else { 0 };
    check(args.len() == fixed.len() + snapshot, Rule::BadOperandCount)?;
    let fixed_ok = args.iter().zip(fixed).all(|(&arg, &ty)| func.ty(arg) == ty);
    let snapshot_ok =
        args[fixed.len()..].iter().zip(reads).all(|(&arg, &reg)| Some(func.ty(arg)) == isa.reg_ty(reg));
    check(fixed_ok && snapshot_ok, Rule::OperandType)
}

/// Whole-function verifier with reusable buffers.
#[derive(Default, Debug)]
pub struct Verifier {
    cfg: Cfg,
    dom: DomTree,
    position: IdxVec<Inst, u32>,
    cases: Vec<u64>,
}

impl Verifier {
    pub fn new() -> Self {
        Self::default()
    }

    /// Appends every violation found in `func` to `out`. `out` is not cleared.
    pub fn verify(&mut self, func: &Function, out: &mut Vec<Violation>) {
        let entry = func.entry().expand().filter(|&entry| func.is_block_live(entry));
        let Some(entry) = entry else {
            out.push(Violation { block: None, inst: None, rule: Rule::NoEntry });
            return;
        };
        if func.num_params(entry) != 0 {
            out.push(Violation { block: Some(entry), inst: None, rule: Rule::EntryHasParams });
        }

        // Pass 1: block structure, and the position of every instruction for the ordering rules.
        self.position.reset(func.num_insts(), u32::MAX);
        let mut structure_ok = true;
        let mut position = 0;
        for block in func.blocks() {
            let before = out.len();
            self.check_block_structure(func, block, &mut position, out);
            structure_ok &= out.len() == before;
        }
        // Edge targets must be sound before the CFG can be walked.
        for block in func.blocks() {
            let Some(term) = func.terminator(block) else { continue };
            for edge in func.succ_edges(term) {
                if !func.is_block_live(func.edge_target(edge)) {
                    out.push(Violation { block: Some(block), inst: Some(term), rule: Rule::BadEdgeTarget });
                    structure_ok = false;
                }
            }
        }
        if !structure_ok {
            // Per-instruction rules still apply; dominance needs a sound CFG.
            for block in func.blocks() {
                for inst in func.block_insts(block) {
                    if let Err(rule) = check_inst(func, inst) {
                        out.push(Violation { block: Some(block), inst: Some(inst), rule });
                    }
                }
            }
            return;
        }

        self.cfg.compute(func);
        self.dom.compute(func, &self.cfg);
        for block in func.blocks() {
            for inst in func.block_insts(block) {
                let mut report = |rule| out.push(Violation { block: Some(block), inst: Some(inst), rule });
                let checked = check_inst(func, inst);
                if let Err(rule) = checked {
                    report(rule);
                    if matches!(rule, Rule::BadOperand) {
                        continue;
                    }
                }
                let data = func.inst(inst);
                if data.op == Op::EntryReg && block != entry {
                    report(Rule::EntryRegOutsideEntry);
                }
                if data.op.is_projection() && checked != Err(Rule::BadProjection) {
                    let parent = func.args(inst)[0];
                    let adjacent = func.prev_inst(inst).is_some_and(|prev| {
                        prev == parent || (func.op(prev).is_projection() && func.args(prev)[0] == parent)
                    });
                    if !adjacent {
                        report(Rule::ProjectionNotAdjacent);
                    }
                }
                let mut use_error = None;
                func.for_each_use(inst, |value| {
                    if let Err(rule) = self.check_use(func, block, inst, value) {
                        use_error.get_or_insert(rule);
                    }
                });
                if let Some(rule) = use_error {
                    report(rule);
                }
                if data.op.is_terminator() {
                    self.check_edges(func, block, inst, out);
                }
            }
        }
    }

    fn check_block_structure(
        &mut self,
        func: &Function,
        block: Block,
        position: &mut u32,
        out: &mut Vec<Violation>,
    ) {
        let mut report = |inst: Option<Inst>, rule| out.push(Violation { block: Some(block), inst, rule });
        let Some(last) = func.last_inst(block) else {
            report(None, Rule::EmptyBlock);
            return;
        };
        let params = func.num_params(block);
        for (i, inst) in func.block_insts(block).enumerate() {
            self.position[inst] = *position;
            *position += 1;
            let op = func.op(inst);
            if (op == Op::Param) != (i < params) {
                report(Some(inst), Rule::MisplacedParam);
            }
            if op.is_terminator() && inst != last {
                report(Some(inst), Rule::TerminatorNotLast);
            }
        }
        if !func.op(last).is_terminator() {
            report(Some(last), Rule::MissingTerminator);
        }
    }

    /// A used value must be defined earlier in the same block or in a block that strictly
    /// dominates the use. Uses in unreachable blocks are only checked within their block.
    fn check_use(&self, func: &Function, block: Block, user: Inst, value: Inst) -> Result<(), Rule> {
        if value.index() >= func.num_insts() {
            return Err(Rule::BadOperand);
        }
        let Some(def_block) = func.inst_block(value) else {
            return Err(Rule::BadOperand);
        };
        if def_block == block {
            return check(self.position[value] < self.position[user], Rule::UseBeforeDef);
        }
        let ok = !self.cfg.is_reachable(block) || self.dom.dominates(def_block, block, &self.cfg);
        check(ok, Rule::DefDoesNotDominate)
    }

    fn check_edges(&mut self, func: &Function, block: Block, term: Inst, out: &mut Vec<Violation>) {
        let mut report = |rule| out.push(Violation { block: Some(block), inst: Some(term), rule });
        for edge in func.succ_edges(term) {
            let target = func.edge_target(edge);
            let args = func.edge_args(edge);
            if args.len() != func.num_params(target) {
                report(Rule::EdgeArgCount);
                continue;
            }
            let types_ok = args
                .iter()
                .zip(func.block_params(target))
                .all(|(&arg, param)| arg.index() < func.num_insts() && func.ty(arg) == func.ty(param));
            if !types_ok {
                report(Rule::EdgeArgType);
            }
        }
        if func.op(term) == Op::Switch {
            let edges = func.succ_edges(term);
            let case_count = edges.len().saturating_sub(1);
            let selector_bits = func.args(term).first().map_or(64, |&sel| func.ty(sel).bits());
            self.cases.clear();
            self.cases.extend(edges.take(case_count).map(|edge| func.edge(edge).case));
            let in_range = self.cases.iter().all(|&case| selector_bits >= 64 || case >> selector_bits == 0);
            self.cases.sort_unstable();
            let unique = self.cases.windows(2).all(|pair| pair[0] != pair[1]);
            if func.succ_edges(term).len() == 0 || !in_range || !unique {
                report(Rule::BadSwitch);
            }
        }
    }
}

/// Verifies `func` with fresh buffers. `Err` holds every violation.
pub fn verify(func: &Function) -> Result<(), Vec<Violation>> {
    let mut violations = Vec::new();
    Verifier::new().verify(func, &mut violations);
    if violations.is_empty() { Ok(()) } else { Err(violations) }
}
