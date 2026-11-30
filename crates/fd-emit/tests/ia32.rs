//! Pointer-width and stack presentation on the IA-32 ISA.

mod support;

use fd_emit::{
    AstChecker, CallFact, EmitOptions, EmitScratch, Facts, NoNames, ParamFact, ParamLoc, ResultFact, TypeHint,
};
use fd_ir::{Inst, RegSet};
use fd_x86::{
    ISA32, WIN32,
    regs::{RAX, RSI},
};

fn emit(body: &str, facts: &Facts<'_>) -> String {
    let func = fd_ir::parse(&format!("func @0x1000 isa=x86 form=ssa {{\n{body}\n}}"), &ISA32).unwrap();
    fd_ir::verify(&func).unwrap();
    let prepared = support::prepare(func);
    let input = prepared.input(&WIN32, facts, &NoNames, EmitOptions::default());
    let mut scratch = EmitScratch::new();
    let mut out = String::new();
    fd_emit::emit(&input, &mut out, &mut scratch);
    fd_emit::check_frame(&scratch.ast).unwrap_or_else(|error| panic!("{error}\n{out}"));
    AstChecker::new()
        .check(&input, &mut scratch, support::SEEDS)
        .unwrap_or_else(|error| panic!("{error}\n{out}"));
    out
}

fn param(offset: i64, name: &'static str, ty: TypeHint) -> ParamFact<'static> {
    ParamFact { loc: ParamLoc::Stack(offset), ty: Some(ty), name: Some(name), likely: false }
}

#[test]
fn pointer_arithmetic_uses_signed_32_bit_displacement() {
    let ptr = TypeHint::Ptr { pointee: None };
    let params = [param(4, "p", ptr)];
    let result = ResultFact { regs: &[RAX], ty: Some(ptr), bits: 32, likely: false };
    let facts = Facts { params: Some(&params), result: Some(result), ..Facts::default() };
    let out = emit(
        "
        b0:
          v0:32 = entryreg esp
          v1:32 = const 4
          v2:32 = add v0, v1
          v3:32 = load v2
          v4:32 = const 0xfffffffc
          v5:32 = add v3, v4
          return [eax=v5, esp=v2]
    ",
        &facts,
    );
    assert!(out.contains("void *sub_1000(void *p)"), "{out}");
    assert!(out.contains("return p - 4;"), "{out}");
}

#[test]
fn declared_wide_parameter_uses_two_words_before_the_next_parameter() {
    let params = [param(4, "wide", TypeHint::Bits(64)), param(12, "next", TypeHint::Bits(32))];
    let out = emit(
        "
        b0:
          v0:32 = entryreg esp
          v1:32 = const 4
          v2:32 = add v0, v1
          v3:64 = load v2
          v4:32 = trunc v3
          v5:32 = const 12
          v6:32 = add v0, v5
          v7:32 = load v6
          v8:32 = add v4, v7
          return [eax=v8, esp=v2]
    ",
        &Facts { params: Some(&params), ..Facts::default() },
    );
    assert!(out.contains("uint64_t wide, uint32_t next"), "{out}");
    assert!(out.contains("(uint32_t)wide + next"), "{out}");
    assert!(!out.contains("stack_arg_"), "{out}");
}

#[test]
fn address_of_an_incoming_word_prints_through_its_parameter() {
    let params = [
        param(4, "dest", TypeHint::Bits(32)),
        param(8, "dest_len", TypeHint::Bits(32)),
        param(12, "source", TypeHint::Bits(32)),
        param(16, "source_len", TypeHint::Bits(32)),
    ];
    let out = emit(
        "
        b0:
          v0:32 = entryreg esp
          v1:32 = const 16
          v2:32 = add v0, v1
          v3:32 = const 0x2000
          v4 = call v3 direct=0x2000 [ecx=v2, esp=v0] -> {eax}
          v5:32 = calldef v4, eax
          v6:32 = const 4
          v7:32 = add v0, v6
          return [eax=v5, esp=v7]
        ",
        &Facts { params: Some(&params), ..Facts::default() },
    );
    assert!(out.contains("uint32_t source_len)"), "{out}");
    assert!(out.contains("sub_2000(/*ecx*/ &source_len)"), "{out}");
    assert!(!out.contains("stack_arg_"), "{out}");
}

#[test]
fn addressed_adjacent_locals_share_storage_up_to_a_gap_or_private_slot() {
    for (private_frame, bytes) in [(&[][..], 12), (&[(-16, 4)][..], 8)] {
        let out = emit(
            "
        b0:
          v0:32 = entryreg esp
          v1:32 = const 0xffffffe8
          v2:32 = add v0, v1
          v3:32 = const 0xffffffec
          v4:32 = add v0, v3
          v5:32 = const 0xfffffff0
          v6:32 = add v0, v5
          v7:32 = const 0xfffffff8
          v8:32 = add v0, v7
          v9:32 = const 0
          store v2, v9
          store v4, v9
          store v6, v9
          store v8, v9
          v10:32 = const 0x2000
          v11 = call v10 direct=0x2000 [ecx=v2, esp=v0] -> {}
          v12:32 = load v4
          v13:32 = const 4
          v14:32 = add v0, v13
          return [eax=v12, esp=v14]
        ",
            &Facts { private_frame, ..Facts::default() },
        );
        assert!(out.contains(&format!("uint8_t local_18[{bytes}];")), "{out}");
        assert!(out.contains("sub_2000(/*ecx*/ local_18)"), "{out}");
        assert!(out.contains("*(uint32_u *)&local_18[4] = 0;"), "{out}");
        assert!(!out.contains("local_14"), "{out}");
        assert!(out.contains("local_8 = 0;"), "{out}");
        assert_eq!(out.contains("local_10 = 0;"), bytes == 8, "{out}");
    }
}

#[test]
fn call_register_input_is_labelled_separately_from_an_equal_argument() {
    let calls = [CallFact {
        call: Inst::from_u32(3),
        args: &[Inst::from_u32(1)],
        results: &[],
        likely: false,
        open: false,
        unset: &[],
        removable_stores: &[],
        narrow: &[],
        narrow_likely: &[],
        vcall: None,
        this_cast: None,
    }];
    let inputs = [(calls[0].call, RegSet::from_regs(&[RSI]))];
    let out = emit(
        "
        b0:
          v0:32 = entryreg esp
          v1:32 = const 7
          v2:32 = const 0x2000
          v3 = call v2 direct=0x2000 [esi=v1, esp=v0] -> {esi, esp}
          v4:32 = calldef v3, esi
          v5:32 = calldef v3, esp
          v6:32 = const 4
          v7:32 = add v0, v6
          return [eax=v4, esp=v7]
    ",
        &Facts { calls: &calls, call_register_inputs: &inputs, ..Facts::default() },
    );
    assert!(out.contains("sub_2000(7, /*in esi*/ 7, /*out esi*/"), "{out}");
    assert!(out.contains("/* stack effect unknown */"), "{out}");
}

#[test]
fn one_call_result_supplies_a_positional_and_register_input() {
    let body = "
        b0:
          v0:32 = entryreg esp
          v1:32 = const 0x2000
          v2 = call v1 direct=0x2000 [esp=v0] -> {eax}
          v3:32 = calldef v2, eax
          v4:32 = const 0x3000
          v5 = call v4 direct=0x3000 [eax=v3, esp=v0] -> {}
          v6:32 = const 4
          v7:32 = add v0, v6
          return [esp=v7]
    ";
    let calls = [CallFact {
        call: Inst::from_u32(5),
        args: &[Inst::from_u32(3)],
        results: &[],
        likely: false,
        open: false,
        unset: &[],
        removable_stores: &[],
        narrow: &[],
        narrow_likely: &[],
        vcall: None,
        this_cast: None,
    }];
    let inputs = [(calls[0].call, RegSet::from_regs(&[RAX]))];
    for (custom, implicit) in [(&inputs[..], &[][..]), (&[][..], &inputs[..])] {
        let facts = Facts {
            calls: &calls,
            call_custom_gprs: custom,
            call_register_inputs: implicit,
            ..Facts::default()
        };
        let out = emit(body, &facts);
        assert_eq!(out.matches("sub_2000()").count(), 1, "{out}");
        assert!(out.contains("sub_3000(v1, /*in eax*/ v1)"), "{out}");
    }
}

#[test]
fn cleanup_immediate_and_unknown_call_stack_effect_are_visible() {
    let out = emit(
        "
        b0:
          v0:32 = entryreg esp
          v1:32 = const 0x2000
          v2 = call v1 direct=0x2000 [esp=v0] -> {eax, esp}
          v3:32 = calldef v2, eax
          v4:32 = calldef v2, esp
          v5:32 = const 12
          v6:32 = add v0, v5
          return pop=8 [eax=v3, esp=v6]
    ",
        &Facts::default(),
    );
    assert!(out.contains("sub_2000() /* stack effect unknown */"), "{out}");
    assert!(out.contains("/* ret pops 8 argument bytes */ return"), "{out}");
}

#[test]
fn call_sp_word_lowers_as_a_load_without_showing_esp_as_an_argument() {
    let func = fd_ir::parse(
        "func @0x1000 isa=x86 form=ssa {
        b0:
          v0:32 = entryreg esp
          v1:32 = entryreg edx
          v2:32 = const 0x2000
          v3 = call v2 direct=0x2000 [esp=v1] -> {eax}
          v4:32 = calldef v3, eax
          v5:32 = const 4
          v6:32 = add v0, v5
          return [eax=v4, esp=v6]
    }",
        &ISA32,
    )
    .unwrap();
    fd_ir::verify(&func).unwrap();
    let prepared = support::prepare(func);
    let unset = [fd_emit::UnsetArg {
        position: 0,
        loc: ParamLoc::Stack(8),
        noarg: false,
        stack_load: Some(fd_emit::StackArgLoad::CallSpWord { offset: 4 }),
    }];
    let calls = [CallFact {
        call: Inst::from_u32(3),
        args: &[],
        results: &[RAX],
        likely: false,
        open: false,
        unset: &unset,
        removable_stores: &[],
        narrow: &[],
        narrow_likely: &[],
        vcall: None,
        this_cast: None,
    }];
    let facts = Facts { calls: &calls, ..Facts::default() };
    let input = prepared.input(&WIN32, &facts, &NoNames, EmitOptions::default());
    let mut scratch = EmitScratch::new();
    let mut out = String::new();
    fd_emit::emit(&input, &mut out, &mut scratch);

    use fd_emit::{EffectKind, Expr, NO_REG};
    let ast = &scratch.ast;
    let effect = ast.effects.iter().find(|e| e.kind == EffectKind::Call).expect("call");
    let [arg] = ast.effect_args(effect) else { panic!("expected one operand\n{out}") };
    assert_eq!(ast.effect_shown(effect), &[0], "{out}");
    assert_eq!(arg.reg, NO_REG, "{out}");
    assert_eq!(ast.ty(arg.value), fd_ir::Ty::I32, "{out}");
    let Expr::Load(addr) = ast.expr(arg.value) else { panic!("expected a load\n{out}") };
    let Expr::Op { op: fd_ir::Op::Add, args: [base, disp, _], .. } = ast.expr(addr) else {
        panic!("expected call ESP plus displacement\n{out}");
    };
    assert!(matches!(ast.expr(base), Expr::Var(_)), "{out}");
    assert!(matches!(ast.expr(disp), Expr::Const(4)), "{out}");
    fd_emit::check_frame(ast).unwrap_or_else(|err| panic!("{err}\n{out}"));
    AstChecker::new()
        .check(&input, &mut scratch, support::SEEDS)
        .unwrap_or_else(|err| panic!("{err}\n{out}"));
}

#[test]
fn storecheckedif_keeps_its_check_and_order_through_optimization_and_ast_lowering() {
    use fd_ir::{
        Access, Event, EventKind, HashOracle, Interp, Memory, Op, RegState, Trace, TrapKind, Ty, Va, Value,
    };

    const DEST: u64 = 0x1ffe;
    const BOUNDARY: u64 = 0x2000;
    const EARLIER: u64 = 0x1100;
    const LATER: u64 = 0x1104;
    const CHECK_VA: Va = Va(0x1002);
    const BEFORE: u32 = 0xa5a5a5a5;
    const VALUE: u32 = 0x12345678;
    for commit in [false, true] {
        let func = fd_ir::parse(
            &format!(
                "func @0x1000 isa=x86 form=ssa {{
        b0:
          v0:32 = const {DEST}
          v1:32 = const {VALUE}
          v2:1 = const {}
          v3:32 = const {EARLIER}
          v4:32 = const {LATER}
          v5:1 = entryreg zf
          store v3, v1 ; @0x1000
          trapif.mf v5 ; @0x1001
          v6:32 = load v0
          storecheckedif v0, v1, v2 ; @0x1002
          store v4, v6 ; @0x1003
          return [] ; @0x1004
        }}",
                u8::from(commit)
            ),
            &ISA32,
        )
        .unwrap();
        fd_ir::verify(&func).unwrap();
        let mut optimized = func.clone();
        fd_opt::optimize(&mut optimized, &mut fd_opt::OptScratch::new());
        fd_ir::verify(&optimized).unwrap();
        assert_eq!(
            optimized
                .blocks()
                .flat_map(|b| optimized.block_insts(b))
                .filter(|&i| optimized.op(i) == Op::StoreCheckedIf)
                .count(),
            1
        );
        let prepared = support::prepare(optimized);
        let facts = Facts::default();
        let input = prepared.input(&WIN32, &facts, &NoNames, EmitOptions::default());
        let mut scratch = EmitScratch::new();
        let mut out = String::new();
        fd_emit::emit(&input, &mut out, &mut scratch);
        assert_eq!(out.matches("__store_checked_if32(").count(), 1, "{out}");
        fd_emit::check_frame(&scratch.ast).unwrap();
        fd_emit::check_ast(&input, support::SEEDS).unwrap();
        for (pending, allow) in [(false, false), (false, true), (true, false)] {
            let new_memory = || {
                let mut mem = Memory::new(0);
                mem.write(DEST, &BEFORE.to_le_bytes());
                mem.write(LATER, &[0; 4]);
                let ranges = [0x1000..BOUNDARY, BOUNDARY..0x3000];
                mem.set_write_ranges(ranges.into_iter().take(1 + usize::from(allow)));
                mem.record_accesses(true);
                mem
            };
            let mut regs = RegState::zeroed(&ISA32);
            let zf = ISA32.reg_by_name("zf").unwrap();
            regs.set_u64(zf, pending as u64);
            let [mut ir, mut opt, mut ast] = std::array::from_fn(|_| (new_memory(), Trace::new()));
            let mut oracle = HashOracle::new(0);
            let mut interp = Interp::new();
            interp.run(&func, &regs, &mut ir.0, &mut oracle, 100, &mut ir.1);
            interp.run(&prepared.func, &regs, &mut opt.0, &mut oracle, 100, &mut opt.1);
            fd_emit::AstInterp::new().run(
                &scratch.ast,
                &ISA32,
                WIN32.sp,
                &regs,
                &mut ast.0,
                &mut oracle,
                100,
                &mut ast.1,
            );
            for (mem, trace) in [&mut ir, &mut opt, &mut ast] {
                let store = |addr, v| EventKind::Store { addr, value: Value::new(Ty::I32, u64::from(v)) };
                assert_eq!(trace.events[0], Event { va: Va(0x1000), kind: store(EARLIER, VALUE) });
                let mut accesses = vec![Access { addr: EARLIER, len: 4, write: true }];
                if pending {
                    assert_eq!(
                        trace.events[1..],
                        [Event { va: Va(0x1001), kind: EventKind::Trap(TrapKind::X87FloatingPoint) }]
                    );
                } else {
                    accesses.push(Access { addr: DEST, len: 4, write: false }); // The earlier, ordinary load.
                    assert_eq!(
                        trace.events[1],
                        Event { va: CHECK_VA, kind: EventKind::WriteCheck { addr: DEST, len: 4 } }
                    );
                    if allow {
                        if commit {
                            accesses.push(Access { addr: DEST, len: 4, write: true });
                            assert_eq!(trace.events[2], Event { va: CHECK_VA, kind: store(DEST, VALUE) });
                        }
                        accesses.push(Access { addr: LATER, len: 4, write: true });
                        assert_eq!(trace.events.len(), 4 + usize::from(commit));
                        assert_eq!(trace.events[2 + usize::from(commit)].kind, store(LATER, BEFORE));
                        assert!(matches!(trace.end(), Some(EventKind::Return { .. })));
                    } else {
                        assert_eq!(
                            trace.events[2..],
                            [Event { va: CHECK_VA, kind: EventKind::WriteFault { addr: BOUNDARY } }]
                        );
                    }
                }
                assert_eq!(mem.accesses(), accesses);
                assert_eq!(mem.load(EARLIER, Ty::I32).low_u64(), u64::from(VALUE));
                assert_eq!(
                    mem.load(DEST, Ty::I32).low_u64(),
                    u64::from(if allow && commit { VALUE } else { BEFORE })
                );
                assert_eq!(mem.load(LATER, Ty::I32).low_u64(), u64::from(if allow { BEFORE } else { 0 }));
            }
            for (_, trace) in [&opt, &ast] {
                assert_eq!(ir.1.first_difference(trace, &Default::default(), &ISA32), None);
            }
        }
    }
}
