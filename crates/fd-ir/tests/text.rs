//! Text form: every construct parses, verifies and round-trips; parse errors are precise.

use fd_ir::test_isa::{self, ISA};
use fd_ir::*;

/// Register form, every op and every spelling.
const ALL_OPS_REG: &str = "\
; leading comments and blank lines are fine

func @0x401000 isa=test form=reg {
set s0 = {r0, r1, r2, r3, zf, cf, sf, of, v0, v1, v2, v3}
b0:
  v0:64 = getreg r1 ; @0x401000
  v1:64 = getreg r2 ; @0x401000
  v2:64 = const 0x10 ; a comment that is not provenance
  v3:64 = add v0, v1 ; @0x401004
  v4:64 = sub v3, v2
  v5:64 = mul v4, v0
  v6:64 = mulhiu v5, v0
  v7:64 = mulhis v5, v0
  v8:64 = and v6, v7
  v9:64 = or v8, v0
  v10:64 = xor v9, v1
  v11:8 = const 3
  v12:64 = shl v10, v11
  v13:64 = lshr v12, v11
  v14:64 = ashr v13, v11
  v15:64 = rol v14, v11
  v16:64 = ror v15, v11
  v17:64 = umin v16, v0
  v18:64 = umax v17, v0
  v19:64 = smin v18, v0
  v20:64 = smax v19, v0
  v21:64 = addsatu v20, v0
  v22:64 = addsats v21, v0
  v23:64 = subsatu v22, v0
  v24:64 = subsats v23, v0
  v25:64 = not v24
  v26:64 = neg v25
  v27:64 = clz v26
  v28:64 = ctz v27
  v29:64 = popcnt v28
  v30:64 = bswap v29
  v31:1 = parity v30
  v32:1 = addcarry v0, v1, v31
  v33:1 = addoverflow v0, v1, v32
  v34:1 = subborrow v0, v1, v33
  v35:1 = suboverflow v0, v1, v34
  v36:1 = eq v0, v1
  v37:1 = ne v0, v1
  v38:1 = ult v0, v1
  v39:1 = ule v0, v1
  v40:1 = ugt v0, v1
  v41:1 = uge v0, v1
  v42:1 = slt v0, v1
  v43:1 = sle v0, v1
  v44:1 = sgt v0, v1
  v45:1 = icmp.sge v0, v1
  v46:32 = trunc v0
  v47:64 = zext v46
  v48:64 = sext v46
  v49:8 = truncsatu v46
  v50:8 = truncsats v46
  v51:8 = truncsatsu v46
  v52:16 = extract v0, 8
  v53:64 = insert v0, v52, 48
  v54:128 = concat v0, v1
  v55:64 = select v36, v0, v1
  v56:64 = udiv v0, v1
  v57:64 = sdiv v0, v1
  v58:64 = urem v0, v1
  v59:64 = srem v0, v1
  v60:64 = undef.flag
  v61:1 = undef.value
  v62:32 = fadd v46, v46
  v63:32 = fsub v62, v46
  v64:32 = fmul v63, v46
  v65:32 = fdiv v64, v46
  v66:32 = fmin.x86 v65, v46
  v67:32 = fmax.ieee v66, v46
  v68:64 = fmin.num v0, v1
  v69:64 = fsqrt v68
  v70:64 = fneg v69
  v71:64 = fabs v70
  v72:64 = fround.rne v71
  v73:64 = fround.rtz v72
  v74:64 = fround.rdn v73
  v75:64 = fround.rup v74
  v76:64 = fround.rna v75
  v77:64 = fmuladd v76, v0, v1
  v78:1 = fcmp.oeq v0, v1
  v79:1 = fcmp.ogt v0, v1
  v80:1 = fcmp.oge v0, v1
  v81:1 = fcmp.olt v0, v1
  v82:1 = fcmp.ole v0, v1
  v83:1 = fcmp.one v0, v1
  v84:1 = fcmp.ord v0, v1
  v85:1 = fcmp.uno v0, v1
  v86:1 = fcmp.ueq v0, v1
  v87:1 = fcmp.ugt v0, v1
  v88:1 = fcmp.uge v0, v1
  v89:1 = fcmp.ult v0, v1
  v90:1 = fcmp.ule v0, v1
  v91:1 = fcmp.une v46, v46
  v92:32 = fconvert v0
  v93:64 = fconvert v92
  v94:64 = sitof v46
  v95:32 = uitof v0
  v96:32 = ftosi.rtz v0
  v97:64 = ftosi.rne.sat v46
  v98:16 = ftoui.rup v0
  v99:64 = ftoui.rna.sat v0
  v100:128 = getreg v0
  v101:128 = getreg v1
  v102:128 = add.x32 v100, v101
  v103:128 = ult.x8 v102, v101
  v104:128 = fadd.x64 v103, v101
  v105:128 = fcmp.olt.x32 v104, v101
  v106:128 = fmin.x86.x32 v105, v101
  v107:128 = shl.x16 v106, v11
  v108:128 = shl.x64 v107, v101
  v109:128 = select.x32 v105, v108, v101
  v110:128 = zext.x32 v46
  v111:64 = truncsats.x8 v110
  v112:128 = shuffle.x32 v110, v101, [0, 4, z, 7]
  v113:128 = ftosi.rtz.x32 v112
  v114:128 = fround.rdn.x64 v113
  v115:256 = const 0x123456789abcdef00112233445566778899aabbccddeeff
  v116:256 = const 7
  v117:256 = add.x128 v115, v116
  v118:64 = load v0 ; @0x401010
  v119:128 = load v118
  store v0, v119 ; @0x401018
  setreg r0, v118
  setreg v2, v114
  setreg zf, v36
  v123 = call v0 direct=0x402000 [r1, r2, r3, v0, v1, sp] -> s0 ; @0x401020
  v124 = call v1 mem=read [r1] -> {r0}
  v125 = call v1 mem=none [] -> {}
  v126 = unknown unlifted mem=rw [r1, zf] -> {r0, zf}
  v127 = unknown syscall mem=none [] -> s0
  v128 = intrinsic cpuid(v46, v46)
  v129:32 = result v128, 0
  v130:32 = result v128, 3
  v131 = intrinsic rdtsc()
  v132:64 = result v131, 0
  v133 = intrinsic crc32(v129, v49)
  v134:80 = const 0x3fff8000000000000000
  v135:16 = const 0x037f
  v136:64 = x87storem32 v134, v135, v36
  v137:17 = concat v36, v135
  v138:128 = x87mulm32 v134, v46, v137
  v139:128 = x87addm32 v134, v46, v137
  storecheckedif v0, v129, v36 ; @0x401028
  trapif.de v36
  trapif.of v37
  branch v38, b1, b2
b1:
  switch v0, 0 => b2, 5 => b3, 18446744073709551615 => b3, default => b4
b2:
  return [r0, r4, r5, r6, r7, sp] ; @0x401030
b3:
  tailcall v0 direct=0x403000 [r1, sp]
b4:
  ijump v0 [r0]
b5:
  trap.ud
b6:
  v140 = call v0 noreturn [sp] -> s0
  unreachable
b7:
  jump b7
}
";

/// SSA form: parameters, edge arguments, snapshots as operands, projections.
const ALL_OPS_SSA: &str = "\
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
";

fn round_trip(text: &str) -> Function {
    let func = parse(text, &ISA).unwrap_or_else(|error| panic!("{error}"));
    if let Err(violations) = verify(&func) {
        panic!("{}", violations.iter().map(|v| v.to_string()).collect::<Vec<_>>().join("\n"));
    }
    // Printing with ids, with canonical numbers, and after compaction all parse back to the same
    // function; canonical text is a fixed point.
    let reparsed = parse(&func.to_string(), &ISA).unwrap();
    assert!(reparsed.structural_eq(&func));
    assert!(func.structural_eq(&reparsed));
    let mut canonical = String::new();
    print_canonical(&func, &mut canonical);
    let from_canonical = parse(&canonical, &ISA).unwrap();
    assert!(from_canonical.structural_eq(&func));
    assert_eq!(from_canonical.to_string(), canonical);
    let mut compact = Function::new(&ISA);
    func.compact_into(&mut compact);
    assert!(compact.structural_eq(&func));
    assert_eq!(compact.to_string(), canonical);
    func
}

#[test]
fn every_op_round_trips_in_register_form() {
    let func = round_trip(ALL_OPS_REG);
    assert_eq!(func.form, Form::Register);
    assert_eq!(func.va, Va(0x401000));
    assert_eq!(func.num_live_blocks(), 8);
    // Every op except the tombstone and the SSA-only ones appears.
    let mut seen = vec![false; Op::ALL.len()];
    for block in func.blocks() {
        for inst in func.block_insts(block) {
            seen[func.op(inst) as usize] = true;
        }
    }
    let missing: Vec<Op> = Op::ALL.iter().copied().filter(|&op| !seen[op as usize]).collect();
    assert_eq!(missing, [Op::Nop, Op::Param, Op::EntryReg, Op::CallDef, Op::EffectDef]);
    // Details the structural comparison relies on.
    let b0 = func.entry();
    let insts: Vec<Inst> = func.block_insts(b0).collect();
    assert_eq!(func.inst_va(insts[0]), Va(0x401000));
    assert_eq!(func.inst_va(insts[2]), SYNTHETIC);
    assert_eq!(func.const_u64(insts[2]), Some(0x10));
    let wide = func.block_insts(b0).find(|&i| func.op(i) == Op::ConstWide).unwrap();
    assert_eq!(
        func.const_value(wide).unwrap().to_string(),
        "0x123456789abcdef00112233445566778899aabbccddeeff"
    );
    let shuffle = func.block_insts(b0).find(|&i| func.op(i) == Op::Shuffle).unwrap();
    assert_eq!(func.shuffle_table(shuffle), [0, 4, 0xff, 7]);
    let call = func.block_insts(b0).find(|&i| func.op(i) == Op::Call).unwrap();
    let site = func.site(func.inst(call).site());
    assert_eq!(site.target, Some(Va(0x402000)));
    assert_eq!(site.writes, test_isa::ABI.call_clobbers);
    assert_eq!(site.mem, MemEffect::ReadWrite);
    assert_eq!(func.site_reads(func.inst(call).site()).len(), 6);
}

#[test]
fn every_ssa_construct_round_trips() {
    let func = round_trip(ALL_OPS_SSA);
    assert_eq!(func.form, Form::Ssa);
    let b1 = func.blocks().nth(1).unwrap();
    assert_eq!(func.num_params(b1), 2);
    let params: Vec<Ty> = func.block_params(b1).map(|p| func.ty(p)).collect();
    assert_eq!(params, [Ty::I64, Ty::I128]);
    let switch = func.terminator(func.blocks().nth(2).unwrap()).unwrap();
    let edges: Vec<Edge> = func.succ_edges(switch).collect();
    assert_eq!(edges.len(), 3);
    assert_eq!((func.edge(edges[0]).case, func.edge(edges[1]).case), (1, 2));
    assert_eq!(func.edge_args(edges[0]).len(), 2);
    assert!(func.edge_args(edges[1]).is_empty());
}

#[test]
fn printed_text_is_readable_and_stable() {
    let text = "\
func @0x401000 isa=test form=reg {
b0:
  v0:64 = getreg r1 ; @0x401234
  v1:64 = const 0x2a
  v2:64 = add v0, v1 ; @0x401238
  v3:1 = ult v2, v0
  branch v3, b1, b2
b1:
  jump b2
b2:
  return [r0, sp]
}
";
    // Values are numbered as the parser numbers them here, so the text is its own printout.
    assert_eq!(parse(text, &ISA).unwrap().to_string(), text);
}

#[test]
fn large_write_sets_are_named_once() {
    let func = parse(ALL_OPS_REG, &ISA).unwrap();
    let text = func.to_string();
    assert_eq!(text.matches("set s0 = {r0, r1, r2, r3, zf, cf, sf, of, v0, v1, v2, v3}").count(), 1);
    assert_eq!(text.matches("-> s0").count(), 3);
    assert!(text.contains("-> {r0, zf}"));
    assert!(text.contains("-> {}"));
}

#[test]
fn entry_block_can_be_named() {
    let text = "\
func @0x10 isa=test form=reg entry=b1 {
b0:
  jump b1
b1:
  jump b0
}
";
    let func = parse(text, &ISA).unwrap();
    assert_eq!(func.entry(), func.blocks().nth(1).unwrap());
    assert_eq!(func.to_string(), text);
    assert!(parse(&func.to_string(), &ISA).unwrap().structural_eq(&func));
}

#[test]
fn value_and_block_names_are_arbitrary_and_may_be_used_before_their_definition() {
    let text = "\
func @0x0 isa=test form=ssa {
b7:
  v900:64 = entryreg r1
  jump b3(v900)
b3(v5:64):
  v2:64 = add v5, v41
  v41:64 = const 1
  jump b3(v2)
}
";
    // Parses (references resolve regardless of order); the verifier then rejects the use of
    // `v41` before its definition.
    let func = parse(text, &ISA).unwrap();
    let violations = verify(&func).unwrap_err();
    assert_eq!(violations.len(), 1);
    assert_eq!(violations[0].rule, Rule::UseBeforeDef);
    assert!(parse(&func.to_string(), &ISA).unwrap().structural_eq(&func));
}

#[test]
fn parse_into_reuses_a_function() {
    let mut func = parse(ALL_OPS_SSA, &ISA).unwrap();
    parse_into(ALL_OPS_REG, &ISA, &mut func).unwrap();
    assert!(func.structural_eq(&parse(ALL_OPS_REG, &ISA).unwrap()));
    // Parsing the same text again needs no new memory.
    let capacity = func.allocated_bytes();
    parse_into(ALL_OPS_REG, &ISA, &mut func).unwrap();
    assert_eq!(func.allocated_bytes(), capacity);
    assert!(func.structural_eq(&parse(ALL_OPS_REG, &ISA).unwrap()));
}

#[test]
fn structural_equality_sees_every_kind_of_difference() {
    let base = parse(ALL_OPS_SSA, &ISA).unwrap();
    let variants = [
        ("form=ssa", "form=ssa entry=b1"),
        ("@0x500000", "@0x500001"),
        ("v8:64 = add v5, v7", "v8:64 = sub v5, v7"),
        ("v8:64 = add v5, v7", "v8:64 = add v7, v5"),
        ("v8:64 = add v5, v7", "v8:64 = add v5, v7 ; @0x1"),
        ("v7:64 = const 1", "v7:64 = const 2"),
        ("b1(v5:64, v6:128)", "b1(v5:64, v6:64)"),
        ("branch v9, b1(v8, v12), b2(v14)", "branch v9, b1(v8, v6), b2(v14)"),
        ("branch v9, b1(v8, v12), b2(v14)", "branch v9, b2(v14), b1(v8, v12)"),
        ("1 => b3(v16, v2)", "3 => b3(v16, v2)"),
        ("[r1=v8, v0=v6, sp=v1] -> {r0, zf, v0}", "[r1=v8, v0=v6, sp=v1] -> {r0, zf, v0, cf}"),
        ("[r1=v8, v0=v6, sp=v1] -> {r0, zf, v0}", "[r2=v8, v0=v6, sp=v1] -> {r0, zf, v0}"),
        ("v10 = call v0 [", "v10 = call v0 direct=0x10 ["),
        ("v10 = call v0 [", "v10 = call v0 noreturn ["),
        ("v10 = call v0 [", "v10 = call v0 mem=read ["),
        ("unknown unlifted mem=read", "unknown syscall mem=read"),
        ("unknown unlifted mem=read", "unknown unlifted mem=rw"),
        ("calldef v10, r0", "calldef v10, r1"),
        ("trapif.bp v18", "trapif.de v18"),
        ("  trapif.bp v18\n", ""),
        ("tailcall v16 [", "tailcall v16 direct=0x77 ["),
    ];
    for (from, to) in variants {
        assert!(ALL_OPS_SSA.contains(from), "{from}");
        let changed = parse(&ALL_OPS_SSA.replacen(from, to, 1), &ISA).unwrap_or_else(|e| panic!("{to}: {e}"));
        assert!(!changed.structural_eq(&base), "`{from}` -> `{to}` should differ");
        assert!(!base.structural_eq(&changed), "`{from}` -> `{to}` should differ");
    }
    let lanes = parse("func @0x0 isa=test form=reg {\nb0:\n  v0:128 = getreg v0\n  v1:128 = shuffle.x32 v0, v0, [0, 1, 2, 3]\n  v2:128 = add.x8 v1, v0\n  v3:128 = extract v2, 0\n  trap.ud\n}\n", &ISA).unwrap();
    for (from, to) in [
        ("[0, 1, 2, 3]", "[0, 1, 2, z]"),
        ("add.x8", "add.x16"),
        ("extract v2, 0", "insert v2, v2, 0"),
        ("trap.ud", "trap.bp"),
    ] {
        let text = lanes.to_string().replacen(from, to, 1);
        assert!(!parse(&text, &ISA).unwrap().structural_eq(&lanes), "{to}");
    }
}

fn error(text: &str) -> ParseError {
    match parse(text, &ISA) {
        Ok(_) => panic!("parsed: {text}"),
        Err(error) => error,
    }
}

/// Parses a function whose single block contains `line` (starting at line 3 of the text) before a
/// `trap.ud`; the error must be on the last line of `line`.
fn line_error(line: &str) -> ParseError {
    let text = format!("func @0x0 isa=test form=reg {{\nb0:\n{line}\n  trap.ud\n}}\n");
    let e = error(&text);
    assert_eq!(e.line, 2 + line.lines().count() as u32, "{e}");
    e
}

thread_local! {
    static MISMATCHES: std::cell::RefCell<Vec<String>> = const { std::cell::RefCell::new(Vec::new()) };
}

/// Records a mismatch instead of panicking, so that one run shows every wrong expectation.
#[track_caller]
fn expect(e: ParseError, column: u32, message: &str) {
    if !e.message.contains(message) || e.column != column {
        let line = std::panic::Location::caller().line();
        MISMATCHES.with_borrow_mut(|m| {
            m.push(format!("test line {line}: got `{e}`, expected column {column}: {message}"))
        });
    }
}

#[track_caller]
fn no_mismatches() {
    let mismatches = MISMATCHES.take();
    assert!(mismatches.is_empty(), "\n{}", mismatches.join("\n"));
}

#[test]
fn header_errors() {
    expect(error(""), 1, "expected `func`, found end of input");
    expect(error("\n\nb0:\n"), 1, "expected `func`, found `b0`");
    assert_eq!(error("\n\nb0:\n").line, 3);
    expect(error("func 0x10 isa=test form=reg {\n}\n"), 6, "expected `@`, found `0x10`");
    expect(error("func @zz isa=test form=reg {\n}\n"), 7, "expected the function address, found `zz`");
    expect(error("func @0x10 form=reg {\n}\n"), 12, "expected `isa=<name>`, found `form`");
    expect(
        error("func @0x10 isa=x86 form=reg {\n}\n"),
        16,
        "the function is for isa `x86`, the parser was given `test`",
    );
    // Isa names may contain `-` (`x86-64`, the name the printer writes for fd-x86).
    expect(
        error("func @0x10 isa=x86-64 form=reg {\n}\n"),
        16,
        "the function is for isa `x86-64`, the parser was given `test`",
    );
    expect(error("func @0x10 isa=test {\n}\n"), 21, "expected `form=reg` or `form=ssa`, found `{`");
    expect(error("func @0x10 isa=test form=cfg {\n}\n"), 26, "expected `reg` or `ssa`, found `cfg`");
    expect(error("func @0x10 isa=test form=reg\nb0:\n}\n"), 29, "expected `{`, found end of line");
    expect(error("func @0x10 isa=test form=reg { b0:\n}\n"), 32, "expected end of line, found `b0`");
    let e = error("func @0x10 isa=test form=reg {\nb0:\n  trap.ud\n");
    assert_eq!((e.line, e.column), (4, 1));
    assert!(e.message.contains("expected `}`, found end of input"));
    expect(
        error("func @0x10 isa=test form=reg entry=b9 {\nb0:\n  trap.ud\n}\n"),
        36,
        "entry block `b9` is not defined",
    );
    let e = error("func @0x10 isa=test form=reg {\nb0:\n  trap.ud\n}\nb1:\n");
    assert_eq!((e.line, e.column), (5, 1));
    assert!(e.message.contains("expected end of input after `}`"));
    let e = error("func @0x10 isa=test form=reg {\n  trap.ud\n}\n");
    assert_eq!((e.line, e.column), (2, 3));
    assert!(e.message.contains("expected a block header"));
    no_mismatches();
}

#[test]
fn instruction_errors_name_the_line_the_column_and_the_expectation() {
    expect(line_error("  v0:64 = frobnicate v1"), 11, "unknown instruction `frobnicate`");
    expect(line_error("  v0:64 = add.x33 v1, v1"), 11, "`add` takes no `.x33` suffix");
    expect(line_error("  v0:64 = udiv.x32 v1, v1"), 11, "`udiv` cannot be lane-wise");
    expect(line_error("  v0:1 = fcmp v1, v1"), 10, "`fcmp` needs a kind suffix");
    expect(line_error("  v0:1 = fcmp.wat v1, v1"), 10, "`wat` is not a kind of `fcmp`");
    expect(line_error("  v0:64 = add.foo v1, v1"), 11, "`add` takes no `.foo` suffix");
    expect(line_error("  v0:64 = param"), 11, "unknown instruction `param`");
    expect(line_error("  v0 = add v1, v1"), 8, "`add` produces a value: the value name needs `:<type>`");
    expect(
        line_error("  add v1, v1"),
        3,
        "`add` produces a value: the line must start with `v<number>:<type> =`",
    );
    expect(
        line_error("  v0:64 = store v1, v1"),
        11,
        "`store` produces no value but the line gives it a type",
    );
    expect(line_error("  v0:64 add v1, v1"), 9, "expected `=`, found `add`");
    expect(line_error("  v0 add v1, v1"), 6, "expected `:<type> =` or `=` after the value name, found `add`");
    expect(line_error("  v0:0 = const 1"), 6, "type width must be between 1 and 512");
    expect(line_error("  v0:513 = const 1"), 6, "type width must be between 1 and 512");
    expect(line_error("  v0:x = const 1"), 6, "expected a type (a bit width), found `x`");
    expect(line_error("  v0:64 = const"), 16, "expected a number, found end of line");
    expect(line_error("  v0:8 = const 0x100"), 16, "constant does not fit 8 bits");
    expect(line_error("  v0:64 = const 99999999999999999999"), 17, "decimal number does not fit 64 bits");
    expect(line_error("  v0:64 = const 0x"), 17, "expected a number");
    expect(line_error("  v0:64 = const 1 2"), 19, "expected end of line, found `2`");
    expect(line_error("  v0:64 = const 1 ; @zz"), 22, "expected an address after `@`");
    expect(line_error("  v0:64 = getreg rax"), 18, "unknown register `rax`");
    expect(line_error("  v0:64 = getreg 5"), 18, "expected a register name, found `5`");
    expect(line_error("  v0:64 = add v7, v7"), 15, "value `v7` is not defined");
    expect(line_error("  v0:64 = getreg r0\n  v1:64 = add v0"), 17, "expected `,`, found end of line");
    expect(
        line_error("  v0:64 = getreg r0\n  v1:64 = add v0, x"),
        19,
        "expected a value (`v<number>`), found `x`",
    );
    expect(line_error("  v0:64 = getreg r0\n  v1:8 = extract v0"), 20, "expected `,`");
    expect(line_error("  v0:64 = getreg r0\n  v1:8 = extract v0, q"), 22, "expected a bit offset, found `q`");
    expect(line_error("  v0:64 = getreg r0\n  setreg q9, v0"), 10, "unknown register `q9`");
    expect(line_error("  v0:64 = getreg r0\n  v0:64 = getreg r1"), 3, "value `v0` is defined twice");
    expect(
        line_error("  v0:128 = getreg v0\n  v1:128 = shuffle.x32 v0, v0, [0, 1]"),
        32,
        "the shuffle table has 2 entries, the result has 4 lanes",
    );
    expect(
        line_error("  v0:128 = getreg v0\n  v1:128 = shuffle.x32 v0, v0, [0, 1, 2, 255]"),
        42,
        "lane index out of range",
    );
    expect(
        line_error("  v0:128 = getreg v0\n  v1:128 = shuffle.x32 v0, v0, [0 1]"),
        35,
        "expected `,` or `]`, found `1`",
    );
    expect(line_error("  v0 = intrinsic nope()"), 18, "unknown intrinsic `nope`");
    expect(line_error("  v0 = intrinsic rdtsc"), 23, "expected `(`");
    expect(line_error("  jump b9"), 8, "block `b9` is not defined");
    expect(line_error("  jump"), 7, "expected a block (`b<number>`), found end of line");
    expect(line_error("  v0:1 = const 1\n  branch v0, b0"), 16, "expected `,`, found end of line");
    expect(line_error("  v0:64 = const 1\n  switch v0, 1 => b0"), 21, "expected `,`, found end of line");
    expect(
        line_error("  v0:64 = const 1\n  switch v0, x => b0, default => b0"),
        14,
        "expected a case value or `default`, found `x`",
    );
    expect(
        line_error("  v0:64 = const 1\n  switch v0, 1 b0, default => b0"),
        16,
        "expected `=>`, found `b0`",
    );
    expect(line_error("  v0:64 = const 1\n  jump b0(v0"), 13, "expected `,` or `)`, found end of line");
    no_mismatches();
}

#[test]
fn site_errors() {
    expect(
        line_error("  v0:64 = const 1\n  v1 = call v0"),
        15,
        "expected `[` (the register read list), found end of line",
    );
    expect(line_error("  v0:64 = const 1\n  v1 = call v0 [r1"), 19, "expected `,` or `]`, found end of line");
    expect(line_error("  v0:64 = const 1\n  v1 = call v0 [r1]"), 20, "expected `->`, found end of line");
    expect(line_error("  v0:64 = const 1\n  v1 = call v0 [r1] -> s4"), 24, "set `s4` is not defined");
    expect(
        line_error("  v0:64 = const 1\n  v1 = call v0 [r1] -> r0"),
        24,
        "expected a register set (`{...}` or `s<number>`), found `r0`",
    );
    expect(
        line_error("  v0:64 = const 1\n  v1 = call v0 [r1] -> {r0 r1}"),
        28,
        "expected `,` or `}`, found `r1`",
    );
    expect(
        line_error("  v0:64 = const 1\n  v1 = call v0 [r1=v0, r2] -> {}"),
        24,
        "either every register of the list has a value",
    );
    expect(
        line_error("  v0:64 = const 1\n  v1 = call v0 mem=sometimes [r1] -> {}"),
        20,
        "expected `none`, `read` or `rw`",
    );
    expect(
        line_error("  v0:64 = const 1\n  v1 = call v0 direct=q [r1] -> {}"),
        23,
        "expected an address, found `q`",
    );
    expect(line_error("  v1 = unknown [r1] -> {}"), 16, "expected the reason of the unknown effect");
    expect(line_error("  return r0"), 10, "expected `[` (the register read list), found `r0`");
    let e = error("func @0x0 isa=test form=reg {\nset s0 = {r0}\nset s0 = {r1}\nb0:\n  trap.ud\n}\n");
    assert_eq!((e.line, e.column), (3, 5));
    assert!(e.message.contains("set `s0` is defined twice"));
    let e = error("func @0x0 isa=test form=reg {\nset s0 = {bogus}\nb0:\n  trap.ud\n}\n");
    assert_eq!((e.line, e.column), (2, 11));
    assert!(e.message.contains("unknown register `bogus`"));
    no_mismatches();
}

#[test]
fn block_errors() {
    let e = error("func @0x0 isa=test form=ssa {\nb0:\n  trap.ud\nb0:\n  trap.ud\n}\n");
    assert_eq!((e.line, e.column), (4, 1));
    assert!(e.message.contains("block `b0` is defined twice"));
    let e = error("func @0x0 isa=test form=ssa {\nb0(v0:64, v0:64):\n  trap.ud\n}\n");
    assert_eq!((e.line, e.column), (2, 11));
    assert!(e.message.contains("value `v0` is defined twice"));
    let e = error("func @0x0 isa=test form=ssa {\nb0(v0):\n  trap.ud\n}\n");
    assert_eq!((e.line, e.column), (2, 6));
    assert!(e.message.contains("expected `:`"));
    let e = error("func @0x0 isa=test form=ssa {\nb0(v0:64) trap\n}\n");
    assert_eq!((e.line, e.column), (2, 11));
    assert!(e.message.contains("expected `:`, found `trap`"));
    assert_eq!(e.to_string(), "line 2, column 11: expected `:`, found `trap`");
}

#[test]
fn clobber_sets_and_clobbered_values_round_trip() {
    let reg = "\
func @0x1000 isa=test form=reg {
set s0 = {r1, r2, r3, zf, cf, sf, of, v1, v2, v3}
b0:
  v0:64 = const 0x2000
  v1 = call v0 direct=0x2000 [r1, r2, sp] -> {r0, v0} clobbers s0
  v2 = unknown unlifted mem=none [r3] -> {r3} clobbers {zf}
  v3 = call v0 [r1, sp] -> {} clobbers s0
  return [r0, sp]
}
";
    let func = round_trip(reg);
    let call = func.block_insts(func.entry()).find(|&i| func.op(i) == Op::Call).unwrap();
    let site = func.site(func.inst(call).site());
    assert_eq!(site.writes, RegSet::from_regs(&[test_isa::R0, test_isa::V0]));
    assert_eq!(site.clobbers.len(), 10);
    // One named set serves both calls; a site without clobbers prints no clause.
    let text = func.to_string();
    assert_eq!(text.matches("clobbers s0").count(), 2);
    assert!(text.contains("-> {r3} clobbers {zf}"));
    let plain = round_trip(
        "func @0x0 isa=test form=reg {\nb0:\n  v0:64 = const 1\n  v1 = call v0 [] -> {r0}\n  return []\n}\n",
    );
    assert!(!plain.to_string().contains("clobbers"));

    let ssa = "\
func @0x1000 isa=test form=ssa {
b0:
  v0:64 = entryreg sp
  v1:64 = undef.clobber r1
  v2:128 = undef.clobber v1
  v3:1 = undef.clobber zf
  v4:64 = const 0x2000
  v5 = call v4 [r1=v1, sp=v0] -> {r0} clobbers {r1, v1, zf}
  v6:64 = calldef v5, r0
  return [r0=v6, r1=v1, sp=v0]
}
";
    let func = round_trip(ssa);
    let undef = func.block_insts(func.entry()).nth(2).unwrap();
    assert_eq!(func.inst(undef).undef_reason(), UndefReason::Clobber);
    assert_eq!(func.inst(undef).reg(), test_isa::V1);
    assert_eq!(func.ty(undef), Ty::I128);
    assert!(func.to_string().contains("v2:128 = undef.clobber v1"));
    // A clobbered value of another register is another value.
    let other = parse(&ssa.replace("v2:128 = undef.clobber v1", "v2:128 = undef.clobber v2"), &ISA).unwrap();
    assert!(!other.structural_eq(&func));
}

#[test]
fn clobber_clause_errors() {
    let call = |clause: &str| line_error(&format!("  v0:64 = const 1\n  v1 = call v0 [] -> {{r0}}{clause}"));
    expect(call(" clobbers"), 35, "expected a register set (`{...}` or `s<number>`), found end of line");
    expect(call(" clobbers s7"), 36, "set `s7` is not defined");
    expect(call(" clobbers {r0, q}"), 41, "unknown register `q`");
    expect(line_error("  v1:64 = undef.clobber"), 24, "expected a register name, found end of line");
    no_mismatches();
}

/// Instruction set names may contain `-` (x86's is `x86-64`): the printed header parses back.
#[test]
fn isa_names_with_a_dash_round_trip() {
    static DASHED: IsaDesc = IsaDesc { name: "test-64", ..test_isa::ISA };
    let func = parse("func @0x10 isa=test-64 form=ssa {\nb0:\n  return []\n}\n", &DASHED).unwrap();
    assert_eq!(func.isa().name, "test-64");
    assert_eq!(parse(&func.to_string(), &DASHED).map(|f| f.isa().name), Ok("test-64"));
}
