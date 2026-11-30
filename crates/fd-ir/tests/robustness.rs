//! Robustness: mutated text never panics the parser; whatever parses never panics the printer or
//! the verifier and round-trips; whatever verifies never panics the interpreter. Random well-typed
//! programs over every pure op and odd widths check that the typing rules are all the evaluator
//! needs.

use fd_ir::test_isa::ISA;
use fd_ir::*;

const SEEDS: &[&str] = &[
    "\
func @0x401000 isa=test form=reg {
set s0 = {r0, r1, r2, r3, zf, cf, sf, of, v0, v1, v2, v3}
b0:
  v0:64 = getreg r1 ; @0x401000
  v1:64 = getreg r2
  v2:64 = const 0x10
  v3:64 = add v0, v1 ; @0x401004
  v4:8 = const 3
  v5:64 = shl v3, v4
  v6:64 = sdiv v5, v1
  v7:1 = slt v6, v2
  v8:32 = trunc v0
  v9:64 = sext v8
  v10:16 = extract v0, 8
  v11:64 = insert v0, v10, 48
  v12:128 = concat v0, v1
  v13:64 = select v7, v0, v1
  v14:32 = fadd v8, v8
  v15:1 = fcmp.olt v0, v1
  v16:32 = ftosi.rtz v0
  v17:128 = getreg v0
  v18:128 = add.x32 v17, v12
  v19:128 = shuffle.x32 v18, v17, [0, 4, z, 7]
  v20:64 = truncsats.x8 v19
  v21:256 = const 0x123456789abcdef00112233445566778899aabbccddeeff
  v22:64 = load v0
  store v0, v19 ; @0x401018
  setreg r0, v22
  setreg zf, v7
  v23 = call v0 direct=0x402000 [r1, r2, sp] -> s0
  v24 = unknown unlifted mem=rw [r1, zf] -> {r0, zf}
  v25 = intrinsic cpuid(v8, v8)
  v26:32 = result v25, 0
  trapif.de v7
  branch v7, b1, b2
b1:
  switch v0, 0 => b2, 5 => b3, default => b4
b2:
  return [r0, r4, sp] ; @0x401030
b3:
  tailcall v0 direct=0x403000 [r1, sp]
b4:
  ijump v0 [r0]
}
",
    "\
func @0x500000 isa=test form=ssa {
b0:
  v0:64 = entryreg r1
  v1:64 = entryreg sp
  v2:1 = entryreg zf
  v3:128 = entryreg v0
  v4:64 = const 0
  jump b1(v4, v3)
b1(v5:64, v6:128):
  v7:64 = const 1
  v8:64 = add v5, v7
  v9:1 = ult v8, v0
  v10 = call v0 [r1=v8, v0=v6, sp=v1] -> {r0, zf, v0}
  v11:64 = calldef v10, r0
  v12:128 = calldef v10, v0
  v13 = unknown unlifted mem=read [r1=v11] -> {r2, cf}
  v14:64 = effectdef v13, r2
  v15:1 = effectdef v13, cf
  branch v9, b1(v8, v12), b2(v14)
b2(v16:64):
  switch v16, 1 => b3(v16, v2), 2 => b4, default => b3(v0, v15)
b3(v17:64, v18:1):
  trapif.bp v18
  return [r0=v17, sp=v1]
b4:
  tailcall v16 [r1=v0, sp=v1]
}
",
];

struct Rng(u64);

impl Rng {
    fn below(&mut self, n: usize) -> usize {
        self.0 = self.0.wrapping_add(0x9e37_79b9_7f4a_7c15);
        let mut z = self.0;
        z = (z ^ (z >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
        ((z ^ (z >> 31)) % n.max(1) as u64) as usize
    }
}

/// Tokens a mutation may splice in: things that are meaningful somewhere in the grammar.
const TOKENS: &[&str] = &[
    "v0",
    "v1",
    "v7",
    "v99",
    "b0",
    "b1",
    "b9",
    "s0",
    "r0",
    "sp",
    "zf",
    "v0",
    "0",
    "1",
    "64",
    "128",
    "513",
    "0x",
    "0xffffffffffffffffffff",
    "18446744073709551616",
    ",",
    ":",
    "=",
    "=>",
    "->",
    "(",
    ")",
    "[",
    "]",
    "{",
    "}",
    ";",
    "@",
    ".x8",
    ".x32",
    ".x64",
    ".rtz",
    ".sat",
    "add",
    "sdiv",
    "shl",
    "load",
    "store",
    "const",
    "undef.flag",
    "select",
    "extract",
    "insert",
    "concat",
    "zext",
    "trunc",
    "call",
    "return",
    "jump",
    "branch",
    "switch",
    "default",
    "trap.ud",
    "unreachable",
    "shuffle",
    "calldef",
    "entryreg",
    "getreg",
    "setreg",
    "intrinsic",
    "result",
    "mem=",
    "direct=",
    "noreturn",
    "func",
    "isa=",
    "form=ssa",
    "form=reg",
    "entry=b1",
    "\n",
    " ",
    "é",
    "\t",
];

fn mutate(text: &str, rng: &mut Rng) -> String {
    let mut out = text.to_owned();
    for _ in 0..1 + rng.below(3) {
        let boundaries: Vec<usize> = out.char_indices().map(|(i, _)| i).chain([out.len()]).collect();
        let at = boundaries[rng.below(boundaries.len())];
        match rng.below(6) {
            // Insert a token.
            0 | 1 => out.insert_str(at, TOKENS[rng.below(TOKENS.len())]),
            // Delete a few characters.
            2 => {
                let end = boundaries[(boundaries.iter().position(|&b| b == at).unwrap() + 1 + rng.below(6))
                    .min(boundaries.len() - 1)];
                out.replace_range(at..end, "");
            }
            // Replace the token that starts here.
            3 => {
                let rest = &out[at..];
                let len =
                    rest.find(|c: char| c.is_whitespace() || ",()[]{}".contains(c)).unwrap_or(rest.len());
                out.replace_range(at..at + len, TOKENS[rng.below(TOKENS.len())]);
            }
            // Duplicate or drop a whole line.
            4 => {
                let lines: Vec<&str> = out.lines().collect();
                let line = rng.below(lines.len());
                let mut kept: Vec<&str> = lines.clone();
                if rng.below(2) == 0 {
                    kept.insert(line, lines[line]);
                } else {
                    kept.remove(line);
                }
                out = kept.join("\n") + "\n";
            }
            // Swap two lines.
            _ => {
                let mut lines: Vec<&str> = out.lines().collect();
                let (a, b) = (rng.below(lines.len()), rng.below(lines.len()));
                lines.swap(a, b);
                out = lines.join("\n") + "\n";
            }
        }
    }
    out
}

#[test]
fn mutated_text_never_panics_any_layer() {
    let mut rng = Rng(0xfd);
    let mut interp = Interp::new();
    let mut trace = Trace::new();
    let (mut parsed, mut verified) = (0, 0);
    for round in 0..6000 {
        let text = mutate(SEEDS[round % SEEDS.len()], &mut rng);
        let func = match parse(&text, &ISA) {
            Ok(func) => func,
            Err(error) => {
                // Errors point into the text.
                assert!(
                    error.line >= 1 && error.line as usize <= text.lines().count() + 1,
                    "{error}\n{text}"
                );
                assert!(error.column >= 1 && !error.message.is_empty());
                continue;
            }
        };
        parsed += 1;
        // Whatever parses prints, and the printout parses to the same function.
        let printed = func.to_string();
        let again = parse(&printed, &ISA).unwrap_or_else(|error| panic!("{error}\n{printed}"));
        assert!(again.structural_eq(&func), "round trip changed the function:\n{text}\n{printed}");
        let mut canonical = String::new();
        print_canonical(&func, &mut canonical);
        assert!(parse(&canonical, &ISA).is_ok_and(|f| f.structural_eq(&func)), "{canonical}");
        let mut compact = Function::new(&ISA);
        func.compact_into(&mut compact);
        assert!(compact.structural_eq(&func));
        // The verifier never panics; what it accepts, the interpreter executes without ever
        // meeting a malformed state.
        if verify(&func).is_err() {
            continue;
        }
        verified += 1;
        for seed in 0..3 {
            let regs = RegState::random(&ISA, seed);
            interp.run(&func, &regs, &mut Memory::new(seed), &mut HashOracle::new(seed), 500, &mut trace);
            let end = trace.end().expect("every run ends with a terminating event");
            assert_ne!(*end, EventKind::Malformed, "verified IR ran into a malformed state:\n{printed}");
            for event in &trace.events {
                assert!(!trace.describe(event, &ISA).is_empty());
            }
        }
    }
    // The mutations are mild enough that a fair share still parses and verifies.
    assert!(parsed > 500 && verified > 100, "parsed {parsed}, verified {verified}");
}

/// Builds a random straight-line register-form function: candidate instructions with random op,
/// kind, lane, type, operands and aux are kept exactly when `check_inst` accepts them.
fn random_program(rng: &mut Rng) -> Function {
    const WIDTHS: [u32; 18] = [1, 7, 8, 16, 17, 24, 32, 33, 48, 64, 65, 80, 96, 128, 200, 256, 384, 512];
    const LANES: [u32; 6] = [8, 16, 32, 64, 128, 256];
    let pure: Vec<Op> =
        Op::ALL.iter().copied().filter(|op| op.is_pure() && matches!(op.shape(), Shape::Fixed(_))).collect();
    let mut func = Function::new(&ISA);
    let block = func.add_block();
    let mut values = Vec::new();
    // Leaves: registers, constants of every width (edge values included), undefs.
    let mut b = Builder::new(&mut func);
    b.switch_to(block);
    for reg in 0..ISA.regs.len() {
        values.push(b.get_reg(RegId(reg as u16)));
    }
    for &width in &WIDTHS {
        let ty = Ty::new(width).unwrap();
        let random =
            Value::from_limbs(ty, &core::array::from_fn::<u64, 8, _>(|_| rng.below(usize::MAX) as u64));
        for value in [
            Value::zero(ty),
            Value::ones(ty),
            Value::new(ty, 1).shl(width - 1),
            Value::new(ty, rng.below(70) as u64),
            random,
        ] {
            values.push(b.const_value(&value));
        }
        values.push(b.undef(ty, UndefReason::Value));
    }
    let mut accepted = 0;
    for _ in 0..40_000 {
        if accepted == 400 {
            break;
        }
        let op = pure[rng.below(pure.len())];
        let Shape::Fixed(arity) = op.shape() else { unreachable!() };
        let pick = |rng: &mut Rng| values[rng.below(values.len())];
        let (a, mut b_, mut c) = (pick(rng), pick(rng), pick(rng));
        // Bias towards operands of the same type, which most ops want.
        let same_type: Vec<Inst> = values.iter().copied().filter(|&v| func.ty(v) == func.ty(a)).collect();
        if rng.below(3) != 0 {
            b_ = same_type[rng.below(same_type.len())];
        }
        if rng.below(3) != 0 {
            c = same_type[rng.below(same_type.len())];
        }
        let ty = match rng.below(4) {
            0 => func.ty(a),
            1 => Ty::I1,
            2 => func.ty(c),
            _ => Ty::new(WIDTHS[rng.below(WIDTHS.len())]).unwrap(),
        };
        let lane = if rng.below(3) == 0 {
            Lane::from_bits(LANES[rng.below(LANES.len())]).unwrap()
        } else {
            Lane::SCALAR
        };
        let sub = Sub::new(if op.sub_kind() == SubKind::None { 0 } else { rng.below(14) as u8 }, lane);
        let aux = if matches!(op, Op::Extract | Op::Insert) {
            [0, 1, 7, 8, 31, 32, 64, 100, 255][rng.below(9)]
        } else {
            0
        };
        let data = match (op, arity) {
            (Op::Shuffle, _) => {
                let lanes = if lane.is_scalar() { 1 } else { ty.bits() / lane.bits() };
                let table: Vec<u8> = (0..lanes)
                    .map(|_| if rng.below(8) == 0 { 0xff } else { rng.below(2 * lanes as usize) as u8 })
                    .collect();
                let index = func.new_shuffle_table(&table);
                InstData::binary(op, sub, ty, a, b_, index)
            }
            (Op::X87StoreM32 | Op::X87MulM32 | Op::X87AddM32, _) => {
                let pick_width = |rng: &mut Rng, width| {
                    let candidates: Vec<_> =
                        values.iter().copied().filter(|&v| func.ty(v).bits() == width).collect();
                    candidates[rng.below(candidates.len())]
                };
                let (ty, b, c) = if op == Op::X87StoreM32 { (Ty::I64, 16, 1) } else { (Ty::I128, 32, 17) };
                InstData::ternary(
                    op,
                    Sub::NONE,
                    ty,
                    pick_width(rng, 80),
                    pick_width(rng, b),
                    pick_width(rng, c),
                )
            }
            (_, 1) => InstData::unary(op, sub, ty, a, aux),
            (_, 2) => InstData::binary(op, sub, ty, a, b_, aux),
            _ => InstData::ternary(op, sub, ty, a, b_, c),
        };
        let inst = func.push_inst(block, data, SYNTHETIC);
        if check_inst(&func, inst).is_ok() {
            values.push(inst);
            accepted += 1;
        } else {
            func.remove(inst);
        }
    }
    func.push_inst(
        block,
        InstData::nullary(Op::Trap, Sub::kind_only(TrapKind::Halt as u8), Ty::VOID, 0),
        SYNTHETIC,
    );
    func
}

#[test]
fn random_well_typed_programs_evaluate_without_panicking() {
    let mut rng = Rng(0x1234);
    let mut interp = Interp::new();
    let mut trace = Trace::new();
    let mut seen = vec![0u32; Op::ALL.len()];
    let mut lane_wise = 0;
    for round in 0..60 {
        let func = random_program(&mut rng);
        verify(&func).unwrap_or_else(|violations| panic!("{violations:?}"));
        let text = func.to_string();
        let reparsed = parse(&text, &ISA).unwrap_or_else(|error| panic!("{error}\n{text}"));
        if !reparsed.structural_eq(&func) {
            let (mut left, mut right) = (String::new(), String::new());
            print_canonical(&func, &mut left);
            print_canonical(&reparsed, &mut right);
            let line = left.lines().zip(right.lines()).find(|(l, r)| l != r);
            panic!("round trip changed the function; first differing line: {line:?}");
        }
        let block = func.entry();
        for inst in func.block_insts(block) {
            seen[func.op(inst) as usize] += 1;
            lane_wise += u32::from(!func.inst(inst).lane().is_scalar());
        }
        // Divisions may trap and cut a run short: remove them one at a time until the program
        // runs to its end, so that everything after them is evaluated too.
        let mut func = func;
        for seed in 0..4 {
            let regs = RegState::random(&ISA, round * 10 + seed);
            loop {
                interp.run(
                    &func,
                    &regs,
                    &mut Memory::new(seed),
                    &mut HashOracle::new(seed),
                    10_000,
                    &mut trace,
                );
                let event = *trace.events.last().unwrap();
                match event.kind {
                    EventKind::Trap(TrapKind::Halt) => break,
                    EventKind::Trap(TrapKind::DivideError) => {
                        // The trapping instruction is the last one executed; later instructions
                        // may use its value, so replace it by a constant of its type.
                        let trapped = func
                            .block_insts(block)
                            .find(|&i| func.op(i).may_trap() && division_traps(&func, &interp, i))
                            .unwrap();
                        let ty = func.ty(trapped);
                        func.replace(trapped, InstData::konst(ty, 1));
                    }
                    other => panic!("unexpected end {other:?}"),
                }
            }
            // Every value is normalised to its type: no bit above the width is ever set.
            for inst in func.block_insts(block) {
                let ty = func.ty(inst);
                if !ty.is_void() {
                    let value = interp.value(&func, inst);
                    assert_eq!(value.zext(ty), value, "{inst} of {:?}", func.inst(inst));
                    assert_eq!(value.ty(), ty);
                }
            }
        }
    }
    // The generator reaches every pure op with operands, and plenty of lane-wise instances.
    for &op in Op::ALL {
        if op.is_pure() && matches!(op.shape(), Shape::Fixed(_)) {
            assert!(seen[op as usize] > 0, "{op:?} was never generated");
        }
    }
    assert!(lane_wise > 500, "{lane_wise}");
}

/// Whether the division `inst` traps on the operand values of the last run.
fn division_traps(func: &Function, interp: &Interp, inst: Inst) -> bool {
    let args: Vec<Value> = func.args(inst).iter().map(|&a| interp.value(func, a)).collect();
    eval(func.op(inst), func.inst(inst).sub, func.ty(inst), 0, &args, &[]).is_err()
}
