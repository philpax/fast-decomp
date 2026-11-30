//! The verifier: each rule is triggered by a minimal function, and valid functions pass.

use fd_ir::test_isa::{self, ISA, R0, R1, SP};
use fd_ir::*;

fn parsed(body: &str, form: &str) -> Function {
    let text = format!("func @0x1000 isa=test form={form} {{\n{body}}}\n");
    parse(&text, &ISA).unwrap_or_else(|error| panic!("{error}\n{text}"))
}

fn rules_of(func: &Function) -> Vec<Rule> {
    verify(func).err().unwrap_or_default().iter().map(|v| v.rule).collect()
}

fn reg(body: &str) -> Vec<Rule> {
    rules_of(&parsed(body, "reg"))
}

fn ssa(body: &str) -> Vec<Rule> {
    rules_of(&parsed(body, "ssa"))
}

#[test]
fn valid_functions_pass() {
    // A loop with parameters, a diamond, an unreachable block using outside values.
    let loop_and_diamond = "\
b0:
  v0:64 = entryreg r1
  v1:64 = const 0
  jump b1(v1)
b1(v2:64):
  v3:64 = const 1
  v4:64 = add v2, v3
  v5:1 = ult v4, v0
  branch v5, b1(v4), b2
b2:
  v6:1 = eq v4, v0
  branch v6, b3, b4
b3:
  jump b5(v4)
b4:
  jump b5(v0)
b5(v7:64):
  return [r0=v7]
b6:
  v8:64 = add v7, v4
  jump b6
";
    assert_eq!(ssa(loop_and_diamond), []);
    // The entry block may be a loop header as long as it needs no parameters.
    assert_eq!(reg("b0:\n  v0:64 = getreg r0\n  setreg r1, v0\n  jump b0\n"), []);
}

#[test]
fn structure_rules() {
    assert_eq!(rules_of(&Function::new(&ISA)), [Rule::NoEntry]);
    assert_eq!(ssa("b0(v0:64):\n  trap.ud\n"), [Rule::EntryHasParams]);
    assert_eq!(reg("b0:\n  jump b1\nb1:\n"), [Rule::EmptyBlock]);
    assert_eq!(reg("b0:\n  v0:64 = const 1\n"), [Rule::MissingTerminator]);
    assert_eq!(reg("b0:\n  jump b0\n  v0:64 = const 1\n  trap.ud\n"), [Rule::TerminatorNotLast]);

    let mut func = parsed("b0:\n  trap.ud\n", "ssa");
    let entry = func.entry();
    let term = func.terminator(entry).unwrap();
    let nop = func.create_inst(InstData::nullary(Op::Nop, Sub::NONE, Ty::VOID, 0), SYNTHETIC);
    func.insert_before(nop, term);
    assert_eq!(rules_of(&func), [Rule::NopInBlock]);

    // A `Param` that is not among the block's leading parameters.
    let mut func = parsed("b0:\n  jump b1\nb1:\n  trap.ud\n", "ssa");
    let b1 = func.blocks().nth(1).unwrap();
    let term = func.terminator(b1).unwrap();
    let stray = func.create_inst(InstData::nullary(Op::Param, Sub::NONE, Ty::I64, 0), SYNTHETIC);
    func.insert_before(stray, term);
    assert_eq!(rules_of(&func), [Rule::MisplacedParam]);

    // A removed entry block.
    let mut func = parsed("b0:\n  trap.ud\n", "reg");
    func.remove_block(func.entry());
    assert_eq!(rules_of(&func), [Rule::NoEntry]);
}

#[test]
fn type_rules() {
    let prologue = "b0:\n  v0:64 = getreg r0\n  v1:32 = trunc v0\n  v2:1 = eq v0, v0\n  v3:128 = getreg v0\n";
    let one = |line: &str| reg(&format!("{prologue}  {line}\n  trap.ud\n"));
    assert_eq!(one("v9:64 = add v0, v1"), [Rule::OperandType]);
    assert_eq!(one("v9:32 = add v0, v0"), [Rule::OperandType]);
    assert_eq!(one("v9:8 = parity v0"), [Rule::BadResultType]);
    assert_eq!(one("v9:1 = parity v2"), [Rule::OperandType]);
    assert_eq!(one("v9:1 = addcarry v0, v0, v0"), [Rule::OperandType]);
    assert_eq!(one("v9:64 = addcarry v0, v0, v2"), [Rule::BadResultType]);
    assert_eq!(one("v9:64 = eq v0, v0"), [Rule::BadResultType]);
    assert_eq!(one("v9:1 = eq v0, v1"), [Rule::OperandType]);
    assert_eq!(one("v9:64 = zext v0"), [Rule::OperandType]);
    assert_eq!(one("v9:32 = sext v0"), [Rule::OperandType]);
    assert_eq!(one("v9:64 = trunc v0"), [Rule::OperandType]);
    assert_eq!(one("v9:128 = truncsats v0"), [Rule::OperandType]);
    assert_eq!(one("v9:8 = extract v0, 57"), [Rule::BadAux]);
    assert_eq!(one("v9:8 = extract v0, 56"), []);
    assert_eq!(one("v9:64 = insert v0, v1, 33"), [Rule::BadAux]);
    assert_eq!(one("v9:64 = insert v0, v1, 32"), []);
    assert_eq!(one("v9:32 = insert v0, v1, 0"), [Rule::OperandType]);
    assert_eq!(one("v9:64 = concat v0, v1"), [Rule::OperandType]);
    assert_eq!(one("v9:96 = concat v0, v1"), []);
    assert_eq!(one("v9:64 = select v0, v0, v0"), [Rule::OperandType]);
    assert_eq!(one("v9:64 = select v2, v0, v1"), [Rule::OperandType]);
    assert_eq!(one("v9:64 = shl v0, v2"), []);
    assert_eq!(one("v9:64 = shl v1, v0"), [Rule::OperandType]);
    assert_eq!(one("v9:24 = bswap v0"), [Rule::OperandType]);
    assert_eq!(
        one(
            "v9:8 = const 5\n  v10:16 = concat v9, v9\n  v11:16 = bswap v10\n  v12:1 = trunc v9\n  v13:1 = bswap v12"
        ),
        [Rule::OperandType]
    );
    // Floats are 32 or 64 bits wide.
    assert_eq!(one("v9:128 = fadd v3, v3"), [Rule::BadResultType]);
    assert_eq!(one("v9:64 = fadd v0, v1"), [Rule::OperandType]);
    assert_eq!(one("v9:1 = fcmp.olt v3, v3"), [Rule::OperandType]);
    assert_eq!(one("v9:64 = fcmp.olt v0, v0"), [Rule::BadResultType]);
    assert_eq!(one("v9:64 = fconvert v0"), [Rule::OperandType]);
    assert_eq!(one("v9:16 = fconvert v0"), [Rule::BadResultType]);
    assert_eq!(one("v9:64 = sitof v3"), [Rule::OperandType]);
    assert_eq!(one("v9:128 = ftosi.rtz v0"), [Rule::BadResultType]);
    assert_eq!(one("v9:32 = ftosi.rtz v2"), [Rule::OperandType]);
    assert_eq!(one("v9:64 = fmuladd v0, v0, v1"), [Rule::OperandType]);
    assert_eq!(one("v9:64 = fsqrt v1"), [Rule::OperandType]);
    // Multiply-high needs twice the width inside 512 bits.
    assert_eq!(one("v9:512 = const 1\n  v10:512 = mulhiu v9, v9"), [Rule::OperandType]);
    assert_eq!(one("v9:256 = const 1\n  v10:256 = mulhis v9, v9"), []);
    // Memory and registers.
    assert_eq!(one("v9:64 = load v1"), [Rule::OperandType]);
    assert_eq!(one("v9:12 = load v0"), [Rule::BadResultType]);
    assert_eq!(one("store v0, v2"), [Rule::OperandType]);
    assert_eq!(one("store v1, v0"), [Rule::OperandType]);
    assert_eq!(one("v9:32 = getreg r0"), [Rule::BadRegister]);
    assert_eq!(one("setreg zf, v0"), [Rule::BadRegister]);
    assert_eq!(one("trapif.de v0"), [Rule::OperandType]);
    assert_eq!(one("v9 = call v1 [r1] -> {}"), [Rule::OperandType]);
    assert_eq!(one("v9 = intrinsic cpuid(v1)"), [Rule::BadOperandCount]);
    assert_eq!(one("v9 = intrinsic cpuid(v1, v0)"), [Rule::OperandType]);
    assert_eq!(one("v9 = intrinsic rdtsc()\n  v10:64 = result v9, 1"), [Rule::BadIntrinsic]);
    assert_eq!(one("v9 = intrinsic rdtsc()\n  v10:32 = result v9, 0"), [Rule::BadIntrinsic]);
    assert_eq!(one("v9:64 = result v0, 0"), [Rule::BadProjection]);
}

#[test]
fn x87addm32_requires_ordered_binary80_and_binary32_operands() {
    let body = |a, b| {
        reg(&format!(
            "b0:\n  v0:80 = const 0\n  v1:32 = const 0\n  v2:17 = const 0x037f\n  v3:128 = x87addm32 {a}, {b}, v2\n  trap.ud\n"
        ))
    };
    assert_eq!(body("v0", "v1"), []);
    assert_eq!(body("v1", "v0"), [Rule::OperandType]);
}

#[test]
fn lane_rules() {
    let prologue = "b0:\n  v0:64 = getreg r0\n  v1:32 = trunc v0\n  v3:128 = getreg v0\n";
    let one = |line: &str| reg(&format!("{prologue}  {line}\n  trap.ud\n"));
    assert_eq!(one("v9:128 = add.x32 v3, v3"), []);
    assert_eq!(one("v9:32 = add.x32 v1, v1"), [Rule::BadLane]); // a single lane is the scalar op
    assert_eq!(one("v9:24 = trunc v0\n  v10:24 = add.x16 v9, v9"), [Rule::BadLane]);
    assert_eq!(one("v9:128 = fadd.x16 v3, v3"), [Rule::BadResultType]);
    assert_eq!(one("v9:128 = fcmp.olt.x8 v3, v3"), [Rule::OperandType]);
    assert_eq!(one("v9:128 = ult.x32 v3, v3"), []);
    assert_eq!(one("v9:64 = ult.x32 v3, v3"), [Rule::OperandType]);
    assert_eq!(one("v9:128 = select.x32 v3, v3, v3"), []);
    assert_eq!(one("v9:1 = eq v0, v0\n  v10:128 = select.x32 v9, v3, v3"), [Rule::OperandType]);
    assert_eq!(one("v9:128 = zext.x32 v1"), []);
    assert_eq!(one("v9:128 = zext.x32 v3"), [Rule::OperandType]); // lanes must widen
    assert_eq!(one("v9:128 = zext.x64 v1"), []);
    assert_eq!(one("v9:128 = zext.x32 v0"), []);
    assert_eq!(one("v9:48 = trunc v0\n  v10:128 = zext.x32 v9"), []);
    assert_eq!(one("v9:40 = trunc v0\n  v10:128 = zext.x32 v9"), []);
    assert_eq!(one("v9:36 = trunc v0\n  v10:128 = zext.x32 v9"), []);
    assert_eq!(one("v9:34 = trunc v0\n  v10:128 = zext.x32 v9"), [Rule::OperandType]); // 34 is not 4 lanes
    assert_eq!(one("v9:64 = trunc.x8 v3"), []);
    assert_eq!(one("v9:64 = trunc.x32 v0"), [Rule::OperandType]);
    assert_eq!(one("v9:64 = fconvert.x32 v3"), []);
    assert_eq!(one("v9:128 = fconvert.x32 v3"), [Rule::OperandType]);
    assert_eq!(one("v9:128 = sitof.x32 v3"), []);
    assert_eq!(one("v9:128 = sitof.x64 v0"), []);
    assert_eq!(one("v9:64 = ftosi.rtz.x32 v3"), []);
    assert_eq!(one("v9:64 = ftosi.rtz.x16 v0"), [Rule::OperandType]);
    assert_eq!(one("v9:128 = shl.x32 v3, v0"), []);
    assert_eq!(one("v9:128 = shl.x32 v3, v3"), []);
    assert_eq!(one("v9:128 = shuffle.x32 v3, v3, [0, 8, 1, 2]"), [Rule::BadShuffleTable]);
    assert_eq!(one("v9:128 = shuffle.x32 v3, v3, [0, 7, z, 2]"), []);
    assert_eq!(one("v9:128 = shuffle.x64 v3, v0, [0, 1]"), [Rule::OperandType]);
}

#[test]
fn raw_instruction_rules() {
    // Malformed instructions the parser cannot produce.
    let base = || parsed("b0:\n  v0:64 = getreg r0\n  v1:128 = getreg v0\n  trap.ud\n", "reg");
    let with = |build: &dyn Fn(&mut Function, Inst, Inst) -> InstData| {
        let mut func = base();
        let entry = func.entry();
        let insts: Vec<Inst> = func.block_insts(entry).collect();
        let data = build(&mut func, insts[0], insts[1]);
        let inst = func.create_inst(data, SYNTHETIC);
        func.insert_before(inst, insts[2]);
        rules_of(&func)
    };
    assert_eq!(
        with(&|_, a, _| InstData::binary(Op::ICmp, Sub::kind_only(31), Ty::I1, a, a, 0)),
        [Rule::BadSubKind]
    );
    assert_eq!(
        with(&|_, a, _| InstData::binary(Op::Add, Sub::kind_only(1), Ty::I64, a, a, 0)),
        [Rule::BadSubKind]
    );
    assert_eq!(
        with(&|_, a, _| InstData::binary(Op::FToSI, Sub::kind_only(10), Ty::I64, a, a, 0)),
        [Rule::BadSubKind]
    );
    assert_eq!(
        with(&|_, _, _| InstData::nullary(Op::Trap, Sub::kind_only(30), Ty::VOID, 0)),
        [Rule::TerminatorNotLast, Rule::BadSubKind]
    );
    assert_eq!(
        with(&|_, a, _| InstData::binary(Op::Add, Sub::NONE, Ty::VOID, a, a, 0)),
        [Rule::BadResultType]
    );
    // An aux word on an op that has none: two encodings of one instruction are not allowed.
    assert_eq!(with(&|_, a, _| InstData::binary(Op::Add, Sub::NONE, Ty::I64, a, a, 5)), [Rule::BadAux]);
    assert_eq!(with(&|_, a, _| InstData::unary(Op::Not, Sub::NONE, Ty::I64, a, 1)), [Rule::BadAux]);
    assert_eq!(with(&|_, _, _| InstData::nullary(Op::Undef, Sub::NONE, Ty::I64, 3)), [Rule::BadAux]);
    assert_eq!(
        with(&|_, a, _| InstData::binary(Op::Store, Sub::NONE, Ty::I64, a, a, 0)),
        [Rule::BadResultType]
    );
    assert_eq!(
        with(&|_, a, _| InstData::binary(Op::UDiv, Sub::lane_only(Lane::X32), Ty::I64, a, a, 0)),
        [Rule::BadLane]
    );
    assert_eq!(with(&|_, _, v| InstData::binary(Op::Shuffle, Sub::NONE, Ty::I128, v, v, 0)), [Rule::BadLane]);
    assert_eq!(
        with(&|_, _, v| InstData::binary(Op::Shuffle, Sub::lane_only(Lane::X32), Ty::I128, v, v, 77)),
        [Rule::BadShuffleTable]
    );
    assert_eq!(
        with(&|_, _, _| InstData::nullary(Op::ConstWide, Sub::NONE, Ty::I256, 9999)),
        [Rule::BadConstant]
    );
    assert_eq!(with(&|_, _, _| InstData::nullary(Op::ConstWide, Sub::NONE, Ty::I32, 0)), [Rule::BadConstant]);
    assert_eq!(with(&|_, _, _| InstData::nullary(Op::GetReg, Sub::NONE, Ty::I64, 200)), [Rule::BadRegister]);
    assert_eq!(
        with(&|_, a, _| InstData::unary(Op::SetReg, Sub::NONE, Ty::VOID, a, 200)),
        [Rule::BadRegister]
    );
    assert_eq!(
        with(&|_, a, _| InstData::binary(Op::Add, Sub::NONE, Ty::I64, a, Inst::from_u32(5000), 0)),
        [Rule::BadOperand]
    );
    assert_eq!(
        with(&|f, a, _| f.variadic(Op::Intrinsic, Sub::NONE, Ty::VOID, &[a], &[], 99)),
        [Rule::BadIntrinsic]
    );
    assert_eq!(with(&|f, a, _| f.variadic(Op::Call, Sub::NONE, Ty::VOID, &[a], &[], 99)), [Rule::BadSite]);
    let bad_reads = |f: &mut Function, a: Inst, _: Inst| {
        let site = f.new_site(SiteData::call(None, false, RegSet::EMPTY), &[RegId(200)]);
        f.variadic(Op::Call, Sub::NONE, Ty::VOID, &[a], &[], site.as_u32())
    };
    assert_eq!(with(&bad_reads), [Rule::BadSite]);
    let bad_writes = |f: &mut Function, _: Inst, _: Inst| {
        let site = f.new_site(
            SiteData::unknown(UnknownReason::Other, MemEffect::None, RegSet::from_regs(&[RegId(99)])),
            &[],
        );
        f.variadic(Op::Unknown, Sub::NONE, Ty::VOID, &[], &[], site.as_u32())
    };
    assert_eq!(with(&bad_writes), [Rule::BadSite]);
    // A constant whose immediate has bits above its type (the constructors mask them).
    let mut func = base();
    let entry = func.entry();
    let first = func.first_inst(entry).unwrap();
    let mut data = InstData::konst(Ty::I64, 0x1ff);
    data.ty = Ty::I8;
    let inst = func.create_inst(data, SYNTHETIC);
    func.insert_after(inst, first);
    assert_eq!(rules_of(&func), [Rule::BadConstant]);

    // A void operand, and an operand that was removed from its block.
    let mut func =
        parsed("b0:\n  v0:64 = getreg r0\n  store v0, v0\n  v2:64 = add v0, v0\n  trap.ud\n", "reg");
    let insts: Vec<Inst> = func.block_insts(func.entry()).collect();
    func.replace(insts[2], InstData::binary(Op::Add, Sub::NONE, Ty::I64, insts[0], insts[1], 0));
    assert_eq!(rules_of(&func), [Rule::VoidOperand]);
    let mut func =
        parsed("b0:\n  v0:64 = getreg r0\n  v1:64 = add v0, v0\n  setreg r1, v1\n  trap.ud\n", "reg");
    let insts: Vec<Inst> = func.block_insts(func.entry()).collect();
    func.remove(insts[1]);
    assert_eq!(rules_of(&func), [Rule::BadOperand]);
}

#[test]
fn form_rules() {
    assert_eq!(ssa("b0:\n  v0:64 = getreg r0\n  trap.ud\n"), [Rule::WrongForm]);
    assert_eq!(ssa("b0:\n  v0:64 = const 1\n  setreg r0, v0\n  trap.ud\n"), [Rule::WrongForm]);
    assert_eq!(reg("b0:\n  v0:64 = entryreg r0\n  trap.ud\n"), [Rule::WrongForm]);
    assert_eq!(reg("b0:\n  jump b1\nb1(v0:64):\n  trap.ud\n"), [Rule::EdgeArgCount, Rule::WrongForm]);
    let projections =
        "b0:\n  v0:64 = getreg r0\n  v1 = call v0 [r1] -> {r0}\n  v2:64 = calldef v1, r0\n  trap.ud\n";
    assert_eq!(reg(projections), [Rule::WrongForm]);
    // Snapshot operands: none in register form, one per read register in SSA form.
    assert_eq!(
        reg("b0:\n  v0:64 = getreg r0\n  v1 = call v0 [r1=v0] -> {}\n  trap.ud\n"),
        [Rule::BadOperandCount]
    );
    assert_eq!(
        ssa("b0:\n  v0:64 = entryreg r0\n  v1 = call v0 [r1] -> {}\n  trap.ud\n"),
        [Rule::BadOperandCount]
    );
    assert_eq!(ssa("b0:\n  v0:64 = entryreg r0\n  return [r0, sp]\n"), [Rule::BadOperandCount]);
    assert_eq!(ssa("b0:\n  v0:1 = entryreg zf\n  return [r0=v0]\n"), [Rule::OperandType]);
    assert_eq!(
        ssa("b0:\n  v0:64 = entryreg r0\n  v1:1 = entryreg zf\n  tailcall v1 [r0=v0]\n"),
        [Rule::OperandType]
    );
    assert_eq!(ssa("b0:\n  v0:64 = entryreg r0\n  ijump v0 [r0=v0, zf=v0]\n"), [Rule::OperandType]);
    assert_eq!(
        ssa("b0:\n  v0:64 = entryreg r0\n  v1 = unknown other mem=none [zf=v0] -> {}\n  trap.ud\n"),
        [Rule::OperandType]
    );
    assert_eq!(ssa("b0:\n  jump b1\nb1:\n  v0:64 = entryreg r0\n  trap.ud\n"), [Rule::EntryRegOutsideEntry]);
}

#[test]
fn dominance_rules() {
    assert_eq!(reg("b0:\n  v0:64 = add v1, v1\n  v1:64 = const 1\n  trap.ud\n"), [Rule::UseBeforeDef]);
    assert_eq!(reg("b0:\n  v0:64 = add v0, v0\n  trap.ud\n"), [Rule::UseBeforeDef]);
    let diamond = "\
b0:
  v0:1 = entryreg zf
  branch v0, b1, b2
b1:
  v1:64 = const 1
  jump b3
b2:
  jump b3
b3:
  return [r0=v1]
";
    assert_eq!(ssa(diamond), [Rule::DefDoesNotDominate]);
    // An edge argument is a use at the end of the source block.
    let edge_use = "\
b0:
  v0:1 = entryreg zf
  branch v0, b1, b2
b1:
  v1:64 = const 1
  jump b3(v1)
b2:
  jump b3(v1)
b3(v2:64):
  return [r0=v2]
";
    assert_eq!(ssa(edge_use), [Rule::DefDoesNotDominate]);
    // A value defined in an unreachable block does not dominate reachable code; the other way
    // round is not checked.
    let unreachable = "\
b0:
  v0:64 = entryreg r0
  return [r0=v1]
b1:
  v1:64 = add v0, v0
  jump b1
";
    assert_eq!(ssa(unreachable), [Rule::DefDoesNotDominate]);
    // A loop-carried value used before the back edge redefines it is fine through a parameter
    // only: using the body's value at the loop head is a use before definition on first entry.
    let loop_head_use = "\
b0:
  v0:64 = entryreg r0
  jump b1
b1:
  v1:64 = add v2, v0
  v2:64 = const 1
  jump b1
";
    assert_eq!(ssa(loop_head_use), [Rule::UseBeforeDef]);
}

#[test]
fn edge_rules() {
    assert_eq!(ssa("b0:\n  jump b1\nb1(v0:64):\n  trap.ud\n"), [Rule::EdgeArgCount]);
    assert_eq!(
        ssa("b0:\n  v0:64 = entryreg r0\n  jump b1(v0, v0)\nb1(v1:64):\n  trap.ud\n"),
        [Rule::EdgeArgCount]
    );
    assert_eq!(ssa("b0:\n  v0:1 = entryreg zf\n  jump b1(v0)\nb1(v1:64):\n  trap.ud\n"), [Rule::EdgeArgType]);
    assert_eq!(
        ssa("b0:\n  v0:1 = entryreg zf\n  branch v0, b1(v0), b1\nb1(v1:1):\n  trap.ud\n"),
        [Rule::EdgeArgCount]
    );
    let switch = |cases: &str| {
        ssa(&format!("b0:\n  v0:8 = const 1\n  switch v0, {cases}default => b1\nb1:\n  trap.ud\n"))
    };
    assert_eq!(switch(""), []);
    assert_eq!(switch("0 => b1, 255 => b1, "), []);
    assert_eq!(switch("3 => b1, 3 => b1, "), [Rule::BadSwitch]);
    assert_eq!(switch("256 => b1, "), [Rule::BadSwitch]);
    assert_eq!(
        ssa("b0:\n  v0:128 = entryreg v0\n  switch v0, default => b1\nb1:\n  trap.ud\n"),
        [Rule::OperandType]
    );
    assert_eq!(ssa("b0:\n  v0:64 = entryreg r0\n  branch v0, b1, b1\nb1:\n  trap.ud\n"), [Rule::OperandType]);

    // An edge to a removed block: reported, and the rest of the function is still checked.
    let mut func = parsed("b0:\n  v0:8 = const 1\n  v1:64 = add v0, v0\n  jump b1\nb1:\n  trap.ud\n", "reg");
    let b1 = func.blocks().nth(1).unwrap();
    func.remove_block(b1);
    assert_eq!(rules_of(&func), [Rule::BadEdgeTarget, Rule::OperandType]);
}

#[test]
fn projection_rules() {
    let prologue = "b0:\n  v0:64 = entryreg r0\n";
    let one = |lines: &str| ssa(&format!("{prologue}{lines}  trap.ud\n"));
    let call = "  v1 = call v0 [] -> {r0, r1}\n";
    assert_eq!(one(&format!("{call}  v2:64 = calldef v1, r0\n  v3:64 = calldef v1, r1\n")), []);
    assert_eq!(one(&format!("{call}  v2:64 = calldef v1, r2\n")), [Rule::BadProjection]);
    assert_eq!(one(&format!("{call}  v2:1 = calldef v1, r0\n")), [Rule::BadRegister]);
    assert_eq!(one(&format!("{call}  v2:64 = effectdef v1, r0\n")), [Rule::BadProjection]);
    assert_eq!(one("  v2:64 = calldef v0, r0\n"), [Rule::BadProjection]);
    assert_eq!(
        one(&format!("{call}  v2:64 = const 1\n  v3:64 = calldef v1, r0\n")),
        [Rule::ProjectionNotAdjacent]
    );
    let two_calls = format!("{call}  v2 = call v0 [] -> {{r0}}\n  v3:64 = calldef v1, r0\n");
    assert_eq!(one(&two_calls), [Rule::ProjectionNotAdjacent]);
    let unknown = "  v1 = unknown unlifted mem=rw [] -> {zf}\n";
    assert_eq!(one(&format!("{unknown}  v2:1 = effectdef v1, zf\n")), []);
    assert_eq!(one(&format!("{unknown}  v2:1 = calldef v1, zf\n")), [Rule::BadProjection]);
    let intrinsic = "  v1:32 = trunc v0\n  v2 = intrinsic cpuid(v1, v1)\n";
    assert_eq!(one(&format!("{intrinsic}  v3:32 = result v2, 1\n  v4:32 = result v2, 0\n")), []);
    assert_eq!(
        one(&format!("{intrinsic}  v3:32 = add v1, v1\n  v4:32 = result v2, 0\n")),
        [Rule::ProjectionNotAdjacent]
    );
    // A projection in another block than its instruction.
    let split = "b0:\n  v0:64 = entryreg r0\n  v1 = call v0 [] -> {r0}\n  jump b1\nb1:\n  v2:64 = calldef v1, r0\n  trap.ud\n";
    assert_eq!(ssa(split), [Rule::ProjectionNotAdjacent]);
}

#[test]
fn every_violation_is_reported_with_its_location() {
    let func = parsed(
        "b0:\n  v0:64 = getreg r0\n  v1:32 = add v0, v0\n  v2:8 = extract v0, 60\n  jump b1\nb1:\n  v3:1 = eq v1, v1\n  trapif.de v0\n  return [r0]\n",
        "reg",
    );
    let violations = verify(&func).unwrap_err();
    let blocks: Vec<Block> = func.blocks().collect();
    let b0: Vec<Inst> = func.block_insts(blocks[0]).collect();
    let b1: Vec<Inst> = func.block_insts(blocks[1]).collect();
    assert_eq!(
        violations,
        [
            Violation { block: Some(blocks[0]), inst: Some(b0[1]), rule: Rule::OperandType },
            Violation { block: Some(blocks[0]), inst: Some(b0[2]), rule: Rule::BadAux },
            Violation { block: Some(blocks[1]), inst: Some(b1[1]), rule: Rule::OperandType },
        ]
    );
    assert_eq!(violations[0].to_string(), "b0 v1: an operand type does not fit the op and result type");
    let empty = Violation { block: Some(blocks[1]), inst: None, rule: Rule::EmptyBlock };
    assert_eq!(empty.to_string(), "b1: the block is empty");
    assert_eq!(
        Violation { block: None, inst: None, rule: Rule::NoEntry }.to_string(),
        "the function has no live entry block"
    );

    // The reusable verifier appends and can be run again.
    let mut verifier = Verifier::new();
    let mut out = Vec::new();
    verifier.verify(&func, &mut out);
    verifier.verify(&func, &mut out);
    assert_eq!(out.len(), 6);
    assert_eq!(check_inst(&func, b0[1]), Err(Rule::OperandType));
    assert_eq!(check_inst(&func, b0[0]), Ok(()));
}

#[test]
fn builder_output_verifies_in_both_forms() {
    let mut func = Function::new(&ISA);
    let mut b = Builder::new(&mut func);
    let (entry, exit) = (b.new_block(), b.new_block());
    b.switch_to(entry);
    b.set_va(Va(0x1000));
    let x = b.get_reg(R1);
    let one = b.iconst(Ty::I64, 1);
    let sum = b.add(x, one);
    b.set_reg(R0, sum);
    let mut reads = Vec::new();
    test_isa::ABI.call_reads(&mut reads);
    b.call(sum, SiteData::call(Some(Va(0x2000)), false, test_isa::ABI.call_clobbers), &reads, &[]);
    b.jump(exit);
    b.switch_to(exit);
    test_isa::ABI.return_reads(&mut reads);
    b.ret(&reads, &[]);
    assert!(b.is_terminated());
    assert_eq!(rules_of(&func), []);

    let mut func = Function::new(&ISA);
    func.form = Form::Ssa;
    let mut b = Builder::new(&mut func);
    let (entry, body) = (b.new_block(), b.new_block());
    b.switch_to(entry);
    let x = b.entry_reg(R1);
    let sp = b.entry_reg(SP);
    b.jump_args(body, &[x]);
    let p = b.param(body, Ty::I64);
    b.switch_to(body);
    let call = b.call(p, SiteData::call(None, false, RegSet::from_regs(&[R0])), &[R1, SP], &[p, sp]);
    let r0 = b.call_def(call, R0);
    b.ret(&[R0, SP], &[r0, sp]);
    assert_eq!(rules_of(&func), []);
}

#[test]
fn clobber_rules() {
    let prologue = "b0:\n  v0:64 = entryreg r0\n";
    let one = |lines: &str| ssa(&format!("{prologue}{lines}  trap.ud\n"));
    let call = "  v1 = call v0 [] -> {r0} clobbers {r1, zf}\n";
    // Only written registers have projections; a clobbered one reads as `undef.clobber`.
    assert_eq!(one(&format!("{call}  v2:64 = calldef v1, r0\n")), []);
    assert_eq!(one(&format!("{call}  v2:64 = calldef v1, r1\n")), [Rule::BadProjection]);
    let unknown = "  v1 = unknown unlifted mem=rw [] -> {r3} clobbers {zf}\n";
    assert_eq!(one(&format!("{unknown}  v2:1 = effectdef v1, zf\n")), [Rule::BadProjection]);
    // The two sets are disjoint; exits have neither.
    assert_eq!(one("  v1 = call v0 [] -> {r0, r1} clobbers {r1}\n"), [Rule::BadSite]);
    assert_eq!(
        reg("b0:\n  v0:64 = const 1\n  v1 = unknown io mem=rw [] -> {zf} clobbers {zf}\n  trap.ud\n"),
        [Rule::BadSite]
    );
    let mut func = parsed("b0:\n  v0:64 = const 1\n  tailcall v0 [sp]\n", "reg");
    let tail = func.terminator(func.entry()).unwrap();
    func.site_mut(func.inst(tail).site()).clobbers.insert(R0);
    assert_eq!(rules_of(&func), [Rule::BadSite]);
    // `undef.clobber` names a register and has its width, in both forms.
    assert_eq!(one("  v1:64 = undef.clobber r1\n  v2:1 = undef.clobber zf\n"), []);
    assert_eq!(reg("b0:\n  v1:128 = undef.clobber v3\n  trap.ud\n"), []);
    assert_eq!(one("  v1:32 = undef.clobber r1\n"), [Rule::BadRegister]);
    let mut func = parsed("b0:\n  v0:64 = undef.clobber r1\n  trap.ud\n", "reg");
    let undef = func.first_inst(func.entry()).unwrap();
    func.replace(undef, InstData::clobbered(RegId(999), Ty::I64));
    assert_eq!(rules_of(&func), [Rule::BadRegister]);
    // Other reasons carry no register.
    func.replace(undef, InstData::nullary(Op::Undef, Sub::kind_only(UndefReason::Value as u8), Ty::I64, 1));
    assert_eq!(rules_of(&func), [Rule::BadAux]);
}

#[test]
fn storecheckedif_requires_an_address_i32_value_i1_predicate_and_no_result() {
    let body = "b0:
  v0:64 = const 0
  v1:32 = const 1
  v2:1 = const 0
  storecheckedif v0, v1, v2
  return []
";
    assert!(ssa(body).is_empty());
    for (from, to) in [("v0:64", "v0:32"), ("v1:32", "v1:16"), ("v2:1 ", "v2:8 ")] {
        assert_eq!(ssa(&body.replace(from, to)), [Rule::OperandType]);
    }
    let mut func = parsed(body, "ssa");
    let inst = func.block_insts(func.entry()).find(|&i| func.op(i) == Op::StoreCheckedIf).unwrap();
    let &[addr, value, commit] = func.args(inst) else { panic!("expected three operands") };
    func.replace(inst, InstData::ternary(Op::StoreCheckedIf, Sub::NONE, Ty::I32, addr, value, commit));
    assert_eq!(rules_of(&func), [Rule::BadResultType]);
}

#[test]
fn x87storem32_requires_an_80_bit_payload_i16_control_i1_empty_and_i64_result() {
    let body = "b0:
  v0:80 = const 0
  v1:16 = const 0x37f
  v2:1 = const 0
  v3:64 = x87storem32 v0, v1, v2
  return []
";
    assert!(ssa(body).is_empty());
    for (from, to) in [("v0:80", "v0:64"), ("v1:16", "v1:32"), ("v2:1 ", "v2:8 ")] {
        assert_eq!(ssa(&body.replace(from, to)), [Rule::OperandType]);
    }
    assert_eq!(ssa(&body.replace("v3:64", "v3:32")), [Rule::BadResultType]);
}
