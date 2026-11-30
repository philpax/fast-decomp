//! IA-32 stack and interface contracts exercised with deterministic SSA, independent of decoding.

use fd_analysis::check::{FrameCheckOptions, FrameChecker};
use fd_analysis::interface::{
    Callee, CalleeFacts, Evidence, InterfaceContext, Loc, ParamShape, Proto, ProtoParam, Summary, ValueClass,
};
use fd_analysis::stack::{Balance, MemoryReason, SlotKind};
use fd_analysis::{AnalysisScratch, Context, Facts, analyze};
use fd_ir::{AbiDesc, Function, RegSet, Va, parse, verify};
use fd_x86::{ISA32, SYSV32, WIN32};

fn run(body: &str, abi: &AbiDesc, callees: Option<&dyn CalleeFacts>) -> (Function, Facts) {
    let mut func = parse(&format!("func @0x1000 isa=x86 form=ssa {{\n{body}\n}}"), &ISA32).unwrap();
    verify(&func).unwrap();
    let before = func.clone();
    let ctx = Context { interface: InterfaceContext { callees, ..Default::default() }, ..Default::default() };
    let mut facts = Facts::default();
    analyze(&mut func, abi, &ctx, &mut facts, &mut AnalysisScratch::new());
    verify(&func).unwrap();
    FrameChecker::new()
        .check(
            &before,
            &func,
            &FrameCheckOptions {
                runs: 8,
                seed: 7,
                step_limit: 1000,
                sp: abi.sp,
                shadow_space: abi.shadow_space,
                object_bytes: 64,
                escape_rule: Default::default(),
                frame: &facts.frame,
                is_check: None,
                canary: &[],
                independent_answers: false,
            },
        )
        .unwrap();
    (func, facts)
}

#[test]
fn incoming_words_and_pointer_types_on_both_abis() {
    for abi in [&SYSV32, &WIN32] {
        let (_, facts) = run(
            "
        b0:
          v0:32 = entryreg esp
          v1:32 = entryreg ebp
          v2:32 = const 0xfffffffc
          v3:32 = add v0, v2
          store v3, v1
          v4:32 = const 8
          v5:32 = add v3, v4
          v6:32 = load v5
          v7:32 = load v6
          v8:32 = const 16
          v9:32 = add v3, v8
          v10:32 = load v9
          v11:32 = add v7, v10
          v12:32 = load v3
          v13:32 = const 4
          v14:32 = add v0, v13
          return [eax=v11, ebp=v12, esp=v14]
        ",
            abi,
            None,
        );
        assert_eq!(facts.frame.frame_size, 4);
        assert!(facts.frame.preserved.contains(fd_x86::regs::RBP));
        assert_eq!(facts.summary.stack_bytes, 12);
        assert_eq!(facts.summary.stack_cleanup, Some(0));
        let params: Vec<_> =
            facts.interface.params.iter().map(|p| (p.loc, p.bits, p.class, p.used)).collect();
        assert_eq!(
            params,
            [
                (Loc::Stack(4), 32, ValueClass::Pointer, true),
                (Loc::Stack(8), 32, ValueClass::Int, false),
                (Loc::Stack(12), 32, ValueClass::Int, true),
            ]
        );
    }
}

#[test]
fn address_only_stack_word_is_an_input_until_definitely_written() {
    let entry = "
    b0:
      v0:32 = entryreg esp
      v1:32 = entryreg ecx
      v2:32 = const 16
      v3:32 = add v0, v2
      v4:32 = const 0xfffffffc
      v5:32 = add v0, v4
      v6:32 = const 4
      v7:32 = add v0, v6
      v8:32 = const 0x2000
      v9:16 = const 0x1234
      v10:32 = const 2
      v11:32 = add v3, v10
      v12:32 = const 0
      v13:1 = icmp.eq v1, v12
    ";
    let escape = "
      store v5, v3
      v18 = call v8 direct=0x2000 [esp=v5] -> {eax}
      v19:32 = calldef v18, eax
      return [eax=v19, esp=v7]
    ";
    for (prefix, expected) in [
        ("", true),
        ("store v3, v9", true),
        ("store v3, v8", false),
        ("store v3, v9\nstore v11, v9", false),
        ("branch v13, b1, b2\nb1:\nstore v3, v8\njump b2\nb2:", true),
        ("branch v13, b1, b2\nb1:\nstore v3, v8\njump b3\nb2:\nstore v3, v8\njump b3\nb3:", false),
    ] {
        let (_, facts) = run(&format!("{entry}{prefix}{escape}"), &SYSV32, None);
        let input = facts.frame.inputs.first();
        assert_eq!(
            input.map(|i| (i.offset, i.size, i.address_only)),
            expected.then_some((16, 4, true)),
            "{prefix}"
        );
        assert_eq!(facts.summary.stack_bytes, if expected { 16 } else { 0 }, "{prefix}");
        let param = facts.interface.params.iter().find(|p| p.loc == Loc::Stack(16));
        assert_eq!(
            param.map(|p| (p.bits, p.evidence, p.used)),
            expected.then_some((32, Evidence::Likely, true)),
            "{prefix}"
        );
        if expected {
            assert_eq!(facts.summary.params.stack_unread & 0xf, 0x7);
        }
    }
}

#[test]
fn uncertain_stack_escape_preserves_known_width_and_does_not_infer_an_indexed_word() {
    let entry = "
    b0:
      v0:32 = entryreg esp
      v1:32 = entryreg ecx
      v2:32 = const 16
      v3:32 = add v0, v2
      v4:32 = const 0xfffffffc
      v5:32 = add v0, v4
      v6:32 = const 0x2000
      v7:32 = const 4
      v8:32 = add v0, v7
      v9:32 = add v3, v1
      v14:32 = const 2
      v15:32 = add v3, v14
    ";
    for (arg, result, expected) in [
        ("v3", "v12:8 = load v3\nv13:32 = zext v12", Some((8, Evidence::Proven))),
        ("v9", "v13:32 = calldef v11, eax", None),
        ("v15", "v13:32 = calldef v11, eax", Some((32, Evidence::Likely))),
    ] {
        let (_, facts) = run(
            &format!(
                "{entry}\nstore v5, {arg}\nv11 = call v6 direct=0x2000 [esp=v5] -> {{eax}}\n{result}\nreturn [eax=v13, esp=v8]"
            ),
            &SYSV32,
            None,
        );
        let param = facts.interface.params.iter().find(|p| p.loc == Loc::Stack(16));
        assert_eq!(param.map(|p| (p.bits, p.evidence)), expected);
    }
}

struct Direct(Summary);

impl CalleeFacts for Direct {
    fn callee(&self, _site: Va, target: Option<Va>, _tail: bool) -> Callee<'_> {
        if target == Some(Va(0x2000)) { Callee::Summary(&self.0, Evidence::Proven) } else { Callee::Unknown }
    }
}

const INIT_CLOBBERS_FRAME: &str = "
    v10 = call v2 [esp=v4] -> {ebp, esp}
    v11:32 = calldef v10, ebp
    jump b3(v11)
";

fn merged_frame_read(bypass: &str, init: &str, before_load: &str) -> (Function, Facts) {
    run(
        &format!(
            "
    b0:
      v0:32 = entryreg esp
      v1:32 = entryreg ebp
      v2:32 = entryreg ecx
      v3:32 = const 4
      v4:32 = sub v0, v3
      v5:32 = add v0, v3
      v6:32 = const 8
      v7:32 = const 0
      v8:32 = load v2
      v9:1 = icmp.ne v8, v7
      store v4, v1
      branch v9, b1, b2
    b1:
      {bypass}
      jump b3(v4)
    b2:
      {init}
    b3(v12:32):
      {before_load}
      v13:32 = add v12, v6
      v14:32 = load v13
      v15:32 = add v13, v3
      return pop=4 [eax=v14, esp=v15]
    "
        ),
        &WIN32,
        None,
    )
}

#[test]
fn first_stack_read_witness_binds_only_definitely_prepared_word() {
    let (func, callee) = merged_frame_read("", INIT_CLOBBERS_FRAME, "");
    let witness = callee.frame.first_stack_read_witness.expect("the non-initialization path loads it");
    assert_eq!(func.op(witness), fd_ir::Op::Load);
    assert_eq!(callee.frame.unclassified_accesses, 1, "the joined load stays unclassified");
    assert_eq!(callee.summary.stack_cleanup, None, "ret 4 does not prove cleanup");
    assert_eq!(callee.summary.stack_bytes, 0, "do not publish a global read extent");
    assert!(!callee.summary.balanced);
    assert!(callee.summary.params.first_stack_witness);
    assert_eq!(callee.summary.params.stack_slots, 1);
    assert_eq!(callee.interface.params_evidence, Evidence::Likely);
    let param = callee.interface.params.iter().find(|p| p.loc == Loc::Stack(4)).unwrap();
    assert_eq!((param.bits, param.evidence, param.used), (32, Evidence::Likely, true));

    let direct = Direct(callee.summary);
    for (after_push, expected) in [("", Some(0x78)), ("store v1, v2", None)] {
        let (func, caller) = run(
            &format!(
                "
    b0:
      v0:32 = entryreg esp
      v1:32 = entryreg eax
      v2:32 = entryreg ecx
      v3:32 = const 4
      v4:32 = sub v0, v3
      v5:32 = const 0x78
      v6:32 = const 0x2000
      store v4, v5
      {after_push}
      v7 = call v6 direct=0x2000 [ecx=v2, esp=v4] -> {{eax, esp}}
      v8:32 = calldef v7, esp
      v9:32 = calldef v7, eax
      v10:32 = add v8, v3
      return [eax=v9, esp=v10]
    "
            ),
            &WIN32,
            Some(&direct),
        );
        let call = &caller.interface.calls[0];
        assert_eq!(call.evidence, Evidence::Likely);
        assert!(call.open);
        let stack = caller.interface.call_args(call).iter().find(|a| a.loc == Loc::Stack(4));
        assert_eq!(stack.and_then(|a| a.value).and_then(|v| func.const_u64(v)), expected);
        assert_eq!(stack.is_some(), expected.is_some());
        assert!(stack.is_none_or(|a| !a.unread && !a.store_removable));
    }
}

#[test]
fn first_stack_read_witness_rejects_alias_write_clobber_and_false_join() {
    for (bypass, init, before_load) in [
        ("store v2, v7", INIT_CLOBBERS_FRAME, ""), // could alias the word
        ("", INIT_CLOBBERS_FRAME, "store v5, v7"), // overwritten on both paths
        ("v16 = unknown unlifted mem=rw [] -> {}", INIT_CLOBBERS_FRAME, ""),
        // The intact frame exists only on the already-written edge. The other edge has
        // no call or write to disqualify it, but its frame parameter is not entry-relative.
        ("store v5, v7", "jump b3(v2)", ""),
        // The write address itself depends on the same incoming edge as the load address.
        ("", INIT_CLOBBERS_FRAME, "v17:32 = add v12, v6\nstore v17, v7"),
    ] {
        let (_, facts) = merged_frame_read(bypass, init, before_load);
        assert_eq!(facts.frame.first_stack_read_witness, None, "{bypass} / {before_load}");
        assert!(!facts.summary.params.first_stack_witness);
        assert!(!facts.interface.params.iter().any(|p| p.loc == Loc::Stack(4)));
        assert_eq!(facts.summary.stack_cleanup, None);
    }
}

#[test]
fn ret_pop_summary_and_post_call_frame() {
    let (_, callee) = run(
        "
    b0:
      v0:32 = entryreg esp
      v1:32 = const 4
      v2:32 = add v0, v1
      v3:32 = load v2
      v4:32 = const 8
      v5:32 = add v0, v4
      v6:32 = load v5
      v7:32 = add v3, v6
      v8:32 = const 12
      v9:32 = add v0, v8
      return pop=8 [eax=v7, esp=v9]
    ",
        &WIN32,
        None,
    );
    assert_eq!(callee.summary.stack_cleanup, Some(8));
    assert!(callee.frame.balanced);
    assert_eq!(callee.frame.exits[0].balance, Balance::Balanced);
    let direct = Direct(callee.summary);
    // The call's Add is the lifter contract for an established cleanup. The caller then reads
    // the local above the two argument words, and subsequently calls another function.
    let bytes = direct.0.stack_cleanup.unwrap();
    let caller = format!(
        "
    b0:
      v0:32 = entryreg esp
      v1:32 = const 0xfffffff4
      v2:32 = add v0, v1
      v3:32 = const 7
      store v2, v3
      v4:32 = const 4
      v5:32 = add v2, v4
      v6:32 = const 8
      store v5, v6
      v7:32 = add v2, v6
      v8:32 = const 99
      store v7, v8
      v9:32 = const 0x2000
      v10 = call v9 direct=0x2000 [esp=v2] -> {{eax}}
      v11:32 = calldef v10, eax
      v12:32 = const {bytes}
      v13:32 = add v2, v12
      v14:32 = load v13
      v15:32 = add v11, v14
      v16 = call v9 direct=0x3000 [esp=v13] -> {{}}
      v17:32 = add v0, v4
      return [eax=v15, esp=v17]
    "
    );
    let (func, facts) = run(&caller, &WIN32, Some(&direct));
    assert_eq!(facts.summary.stack_cleanup, Some(0));
    assert_eq!(facts.frame.calls.iter().map(|c| c.sp).collect::<Vec<_>>(), [Some(-12), Some(-4)]);
    let args = facts.interface.call_args(&facts.interface.calls[0]);
    assert_eq!(args.iter().map(|a| a.loc).collect::<Vec<_>>(), [Loc::Stack(4), Loc::Stack(8)]);
    assert_eq!(
        args.iter().map(|a| a.value.and_then(|v| func.const_u64(v))).collect::<Vec<_>>(),
        [Some(7), Some(8)]
    );
}

#[test]
fn ret_pop_requires_all_exits_and_the_expected_height() {
    let entry = "
    b0:
      v0:32 = entryreg esp
      v1:32 = entryreg ecx
      v2:32 = const 0
      v3:1 = icmp.eq v1, v2
      v4:32 = const 12
      v5:32 = add v0, v4
      branch v3, b1, b2
    b1:
      return pop=8 [esp=v5]
    b2:
    ";
    for (end, cleanup) in [
        ("return pop=8 [esp=v5]", Some(8)),
        ("v6:32 = const 4\nv7:32 = add v0, v6\nreturn [esp=v7]", None),
        ("return pop=8 [esp=v0]", None),
        ("ijump v1 [esp=v0]", None),
        ("tailcall v1 [esp=v0]", None),
    ] {
        let (_, facts) = run(&format!("{entry}{end}"), &WIN32, None);
        assert_eq!(facts.summary.stack_cleanup, cleanup, "{end}");
    }
}

#[test]
fn tail_cleanup_requires_a_proven_summary_and_entry_height() {
    struct Tail<'a>(Callee<'a>);
    impl CalleeFacts for Tail<'_> {
        fn callee(&self, _site: Va, _target: Option<Va>, tail: bool) -> Callee<'_> {
            if tail { self.0 } else { Callee::Unknown }
        }
    }

    let entry = "
    b0:
      v0:32 = entryreg esp
      v1:32 = const 0x2000
      v2:32 = entryreg ecx
      v3:32 = const 4
      v4:32 = add v0, v3
      v5:1 = icmp.eq v2, v3
      branch v5, b1, b2
    b1:
      return [esp=v4]
    b2:
    ";
    let cdecl = Summary { known: true, stack_cleanup: Some(0), ..Default::default() };
    let noreturn = Summary { known: true, noreturn: true, ..Default::default() };
    let missing = Summary { known: true, ..Default::default() };
    let unknown = Summary { known: false, ..cdecl };
    let proven = Callee::Summary(&cdecl, Evidence::Proven);
    for (callee, target, sp, expected) in [
        (proven, "v1 direct=0x2000", "v0", Some(0)),
        (proven, "v1 direct=0x2000", "v2", None),
        (proven, "v1 direct=0x2000", "v4", None),
        (proven, "v2", "v0", None),
        (Callee::Summary(&cdecl, Evidence::Likely), "v1 direct=0x2000", "v0", None),
        (Callee::Opaque(&cdecl), "v1 direct=0x2000", "v0", None),
        (Callee::Summary(&unknown, Evidence::Proven), "v1 direct=0x2000", "v0", None),
        (Callee::Summary(&missing, Evidence::Proven), "v1 direct=0x2000", "v0", None),
        (Callee::Summary(&noreturn, Evidence::Proven), "v1 direct=0x2000", "v0", Some(0)),
        (Callee::Summary(&noreturn, Evidence::Likely), "v1 direct=0x2000", "v0", None),
    ] {
        let (_, facts) = run(&format!("{entry}tailcall {target} [esp={sp}]"), &WIN32, Some(&Tail(callee)));
        assert_eq!(facts.summary.stack_cleanup, expected, "{callee:?}: {target} with SP {sp}");
    }
}

#[test]
fn unknown_post_call_esp_is_not_an_entry_offset() {
    let (_, facts) = run(
        "
    b0:
      v0:32 = entryreg esp
      v1:32 = const 0x2000
      v7:32 = const 0xfffffffc
      v8:32 = add v0, v7
      store v8, v1
      v2 = call v1 [esp=v8] -> {esp}
      v3:32 = calldef v2, esp
      v4:32 = load v3
      v5:32 = const 4
      v6:32 = add v3, v5
      return [eax=v4, esp=v6]
    ",
        &WIN32,
        None,
    );
    assert!(facts.frame.dynamic);
    assert_eq!(facts.frame.unclassified_accesses, 1);
    assert_eq!(facts.frame.exits[0].balance, Balance::Unknown);
    assert_eq!(facts.summary.stack_cleanup, None);
    assert!(facts.interface.calls[0].open);
    let args = facts.interface.call_args(&facts.interface.calls[0]);
    assert_eq!(args.len(), 1);
    assert!(args[0].store.is_some() && !args[0].store_removable);
}

#[test]
fn adjacent_pushes_on_realigned_esp() {
    let direct = stack_callee(3);
    let (func, facts) = run(
        "
    b0:
      v0:32 = entryreg esp
      v1:32 = const 0xfffffff8
      v2:32 = and v0, v1
      v3:32 = const 0xfffffff4
      v4:32 = add v2, v3
      v5:32 = const 0xfffffff0
      v6:32 = add v2, v5
      v7:32 = const 0xffffffec
      v8:32 = add v2, v7
      v9:32 = add v2, v1
      v10:32 = const 0
      store v4, v10
      store v6, v9
      store v8, v0
      v11:32 = const 0x2000
      v14:32 = const 4
      v15:32 = add v0, v14
      v16:32 = load v15
      v12 = call v11 direct=0x2000 [esp=v8] -> {esp}
      v13:32 = calldef v12, esp
      return [eax=v16, esp=v13]
    ",
        &WIN32,
        Some(&direct),
    );
    let frame = &facts.frame.calls[0];
    assert_eq!(frame.sp, None);
    assert!(frame.relative);
    let stack_args = facts.frame.call_args(frame);
    assert_eq!(stack_args.iter().map(|a| a.offset).collect::<Vec<_>>(), [0, 4, 8]);
    assert!(
        facts
            .frame
            .slots
            .iter()
            .any(|s| { s.area == fd_analysis::stack::Area::Incoming && s.offset == 4 && !s.outgoing })
    );
    let args = facts.interface.call_args(&facts.interface.calls[0]);
    assert_eq!(
        args.iter().map(|a| a.loc).collect::<Vec<_>>(),
        [Loc::Stack(4), Loc::Stack(8), Loc::Stack(12)]
    );
    assert!(args.iter().zip(stack_args).all(|(arg, stack)| {
        arg.value == Some(stack.value) && arg.store == Some(stack.store) && !arg.store_removable
    }));
    assert_eq!(func.const_u64(args[2].value.unwrap()), Some(0));
    assert_eq!(facts.summary.stack_cleanup, None);
}

#[test]
fn adjacent_pushes_on_loop_esp_after_calls_with_unknown_cleanup() {
    let direct = stack_callee(2);
    let (func, facts) = run(
        "
    b0:
      v0:32 = entryreg esp
      v1:32 = const 0x3000
      v2 = call v1 direct=0x3000 [esp=v0] -> {esp}
      v3:32 = calldef v2, esp
      v4:32 = const 4
      v5:32 = add v3, v4
      jump b1(v5)
    b1(v6:32):
      v7:32 = const 0xfffffffc
      v8:32 = add v6, v7
      v9:32 = const 0xfffffff8
      v10:32 = add v9, v6
      v11:32 = const 0
      store v8, v11
      store v10, v0
      v12:32 = const 0x2000
      v13 = call v12 direct=0x2000 [esp=v10] -> {eax, esp}
      v14:32 = calldef v13, esp
      v15:32 = calldef v13, eax
      v16:32 = sub v14, v9
      v17:1 = icmp.eq v11, v15
      branch v17, b1(v16), b2
    b2:
      return [eax=v15, esp=v16]
    ",
        &WIN32,
        Some(&direct),
    );
    let frame = &facts.frame.calls[1];
    assert_eq!(frame.sp, None);
    assert!(frame.relative);
    let args = facts.interface.call_args(&facts.interface.calls[1]);
    assert_eq!(args.iter().map(|a| a.loc).collect::<Vec<_>>(), [Loc::Stack(4), Loc::Stack(8)]);
    assert!(args.iter().all(|a| a.value.is_some() && a.store.is_some() && !a.store_removable));
    assert_eq!(func.const_u64(args[1].value.unwrap()), Some(0));
    assert_eq!(facts.summary.stack_cleanup, None);
}

fn stack_callee(words: u8) -> Direct {
    Direct(Summary {
        known: true,
        params: ParamShape { stack_slots: words, ..Default::default() },
        ..Default::default()
    })
}

#[test]
fn relative_esp_reaching_stores_respect_writes_and_effects() {
    let direct = stack_callee(2);
    for (intervening, expected_second) in [
        ("v14:32 = add v3, v10\nstore v14, v4", None), // overlaps the second word at ESP + 5
        ("v14:32 = const 0xfffffff4\nv15:32 = sub v3, v14\nstore v15, v4", Some(4)),
        ("store v6, v4", None),    // could alias either position
        ("store v3, v7", Some(8)), // a newer exact store wins
        ("v14 = unknown unlifted mem=rw [] -> {}", None),
        ("v14 = call v13 direct=0x3000 [esp=v5] -> {}", None),
        ("jump b1\nb1:", None), // no walk before the call's own block
    ] {
        let caller = format!(
            "
    b0:
      v0:32 = entryreg esp
      v1:32 = const 0xfffffff8
      v2:32 = and v0, v1
      v4:32 = const 4
      v3:32 = sub v2, v4
      v5:32 = add v2, v1
      v6:32 = entryreg edx
      v7:32 = const 8
      v10:32 = const 1
      v13:32 = const 0x2000
      store v3, v4
      {intervening}
      store v5, v7
      v16 = call v13 direct=0x2000 [esp=v5] -> {{esp}}
      v17:32 = calldef v16, esp
      return [esp=v17]
    "
        );
        let (func, facts) = run(&caller, &WIN32, Some(&direct));
        let call = facts.interface.calls.last().unwrap();
        let args = facts.interface.call_args(call);
        assert_eq!(args[0].value.and_then(|v| func.const_u64(v)), Some(8), "{intervening}");
        assert_eq!(args[1].value.and_then(|v| func.const_u64(v)), expected_second, "{intervening}");
        assert!(!args[0].store_removable && !args[1].store_removable);
    }
}

struct WideProto;

impl CalleeFacts for WideProto {
    fn callee(&self, _site: Va, _target: Option<Va>, _tail: bool) -> Callee<'_> {
        Callee::Proto(
            Proto {
                name: "wide",
                params: &[
                    ProtoParam { loc: Loc::Stack(4), bits: 64, class: ValueClass::Int, name: "wide" },
                    ProtoParam { loc: Loc::Stack(12), bits: 32, class: ValueClass::Int, name: "next" },
                ],
                variadic: false,
                rule: None,
                result: None,
                noreturn: false,
                lifted: false,
                reads: RegSet::EMPTY,
                writes: RegSet::EMPTY,
                clobbers: RegSet::EMPTY,
            },
            Evidence::Proven,
        )
    }
}

#[test]
fn multiword_stack_accesses_do_not_reuse_a_value_as_two_arguments() {
    let (_, callee) = run(
        "
    b0:
      v0:32 = entryreg esp
      v1:32 = const 4
      v2:32 = add v0, v1
      store v2, v1
      v3:64 = load v2
      v4:32 = extract v3, 32
      return [eax=v4, esp=v2]
    ",
        &SYSV32,
        None,
    );
    assert_eq!(callee.frame.slots[0].kind, SlotKind::Memory(MemoryReason::Shape));
    assert_eq!(callee.summary.stack_bytes, 8, "a partial store cannot kill the whole input");
    assert_eq!(callee.summary.params.stack_slots, 2);
    let direct = Direct(callee.summary);
    let caller = "
    b0:
      v0:32 = entryreg esp
      v1:32 = const 0xfffffff4
      v2:32 = add v0, v1
      v3:64 = const 0x0000000800000007
      store v2, v3
      v4:32 = const 8
      v5:32 = add v2, v4
      v6:32 = const 9
      store v5, v6
      v7:32 = const 0x2000
      v8 = call v7 direct=0x2000 [esp=v2] -> {eax}
      v9:32 = calldef v8, eax
      v10:32 = const 4
      v11:32 = add v0, v10
      return [eax=v9, esp=v11]
    ";
    let (_, facts) = run(caller, &SYSV32, Some(&direct));
    assert_eq!(
        facts.frame.stack_args.iter().map(|a| (a.offset, a.size)).collect::<Vec<_>>(),
        [(-12, 8), (-4, 4)]
    );
    use fd_analysis::interface::StackArgLoad;
    let args = facts.interface.call_args(&facts.interface.calls[0]);
    assert_eq!(
        args.iter().map(|a| (a.loc, a.value, a.stack_load)).collect::<Vec<_>>(),
        [
            (Loc::Stack(4), None, Some(StackArgLoad::Frame { offset: -12, size: 4 })),
            (Loc::Stack(8), None, Some(StackArgLoad::Frame { offset: -8, size: 4 })),
        ]
    );
    let (_, guessed) = run(caller, &SYSV32, None);
    let call = &guessed.interface.calls[0];
    assert_eq!(call.evidence, Evidence::Likely);
    assert_eq!(
        guessed.interface.call_args(call).iter().map(|a| a.loc).collect::<Vec<_>>(),
        [Loc::Stack(4), Loc::Stack(12)]
    );
    let (func, explicit) = run(caller, &SYSV32, Some(&WideProto));
    let args = explicit.interface.call_args(&explicit.interface.calls[0]);
    assert_eq!(args.iter().map(|a| a.loc).collect::<Vec<_>>(), [Loc::Stack(4), Loc::Stack(12)]);
    assert_eq!(func.ty(args[0].value.unwrap()).bits(), 64);
    // A later store to the high word invalidates recovery of the earlier wide value, but
    // the explicit prototype can still take the two words from memory at the call.
    let overwrite = caller.replace(
        "v7:32 = const 0x2000",
        "v12:32 = const 4\nv13:32 = add v2, v12\nstore v13, v6\nv7:32 = const 0x2000",
    );
    let (_, explicit) = run(&overwrite, &SYSV32, Some(&WideProto));
    let args = explicit.interface.call_args(&explicit.interface.calls[0]);
    assert_eq!(
        (args[0].value, args[0].stack_load),
        (None, Some(StackArgLoad::Frame { offset: -12, size: 8 }))
    );
}

const PREPUSH_CALLEE: &str = "
    b0:
      v0:32 = entryreg esp
      v1:32 = entryreg ecx
      v2:32 = const 4
      v3:32 = add v0, v2
      v4:32 = sub v0, v2
";

struct PrepushCallees<'a> {
    intervening: Callee<'a>,
    consumer: &'a Summary,
}

impl CalleeFacts for PrepushCallees<'_> {
    fn callee(&self, _site: Va, target: Option<Va>, _tail: bool) -> Callee<'_> {
        match target {
            Some(Va(0x3000)) => self.intervening,
            Some(Va(0x2000)) => Callee::Summary(self.consumer, Evidence::Proven),
            _ => Callee::Unknown,
        }
    }
}

fn prepush_values(
    intervening: Callee<'_>,
    before_call: &str,
    call: &str,
    after_call: &str,
    consumer_sp: &str,
) -> Vec<Option<u64>> {
    let direct = stack_callee(2);
    let callees = PrepushCallees { intervening, consumer: &direct.0 };
    let body = format!(
        "
    b0:
      v0:32 = entryreg esp
      v1:32 = const 4
      v2:32 = sub v0, v1
      v3:32 = sub v2, v1
      v4:32 = const 17
      v5:32 = const 42
      v6:32 = const 0x3000
      v7:32 = const 0x2000
      v8:32 = add v0, v1
      v14:32 = entryreg ecx
      store v2, v5
      store v3, v4
      {before_call}
      {call}
      {after_call}
      v10 = call v7 direct=0x2000 [esp={consumer_sp}] -> {{}}
      return [esp=v8]
    "
    );
    let (func, facts) = run(&body, &WIN32, Some(&callees));
    let consumer = facts.interface.calls.last().unwrap();
    facts
        .interface
        .call_args(consumer)
        .iter()
        .map(|arg| {
            assert_eq!(arg.store.is_some(), arg.value.is_some());
            arg.value.and_then(|v| func.const_u64(v))
        })
        .collect()
}

const PREPUSH_CALL: &str = "v9 = call v6 direct=0x3000 [ecx=v14, esp=v3] -> {eax}";

#[test]
fn prepush_words_cross_one_proven_stack_neutral_leaf_at_the_same_esp() {
    let (_, leaf) =
        run(&format!("{PREPUSH_CALLEE}v5:32 = load v1\nstore v4, v5\nreturn [eax=v5, esp=v3]"), &WIN32, None);
    assert!(leaf.summary.stack_neutral_leaf);
    let leaf = Callee::Summary(&leaf.summary, Evidence::Proven);
    assert_eq!(prepush_values(leaf, "", PREPUSH_CALL, "", "v3"), [Some(17), Some(42)]);
    // The overlap kills just the second word; one remaining pending word still crosses the call.
    let partial = "v11:8 = const 3\nv12:32 = const 1\nv13:32 = add v2, v12\nstore v13, v11";
    assert_eq!(prepush_values(leaf, "", PREPUSH_CALL, partial, "v3"), [Some(17), None]);
    assert_eq!(prepush_values(leaf, "", PREPUSH_CALL, "store v3, v5", "v3"), [Some(42), Some(42)]);

    let Callee::Summary(summary, _) = leaf else { unreachable!() };
    for (facts, before_call, call, after_call, sp) in [
        (Callee::Unknown, "", PREPUSH_CALL, "", "v3"),
        (Callee::Summary(summary, Evidence::Likely), "", PREPUSH_CALL, "", "v3"),
        (leaf, "", "v9 = call v6 [esp=v3] -> {}", "", "v3"),
        (leaf, "", "v9 = call v6 direct=0x3000 [esp=v3] -> {esp}", "", "v3"),
        (leaf, "", PREPUSH_CALL, "", "v2"),
        (leaf, "v11:32 = entryreg edx\nstore v11, v2", PREPUSH_CALL, "", "v3"),
        (leaf, "v11:32 = entryreg edx\nv12:32 = add v2, v11\nstore v12, v4", PREPUSH_CALL, "", "v3"),
        (leaf, "", "v9 = call v6 direct=0x3000 [ecx=v3, esp=v3] -> {}", "", "v3"),
        (leaf, "", PREPUSH_CALL, "v11 = unknown unlifted mem=rw [] -> {}", "v3"),
        (leaf, "", PREPUSH_CALL, "jump b1\nb1:", "v3"),
    ] {
        assert_eq!(
            prepush_values(facts, before_call, call, after_call, sp),
            [None, None],
            "{facts:?}: {before_call} {call} {after_call} {sp}"
        );
    }
}

#[test]
fn prepush_leaf_proof_checks_writes_escapes_and_cleanup_not_just_read_bytes() {
    for (body, cleanup, stack_bytes) in [
        ("v5:32 = load v3\nreturn [eax=v5, esp=v3]", Some(0), 4),
        ("store v3, v2\nreturn [esp=v3]", Some(0), 0), // write-only incoming word
        ("store v1, v2\nreturn [esp=v3]", Some(0), 0), // writes through a foreign pointer
        ("return [eax=v3, esp=v3]", Some(0), 0),       // returning an incoming address
        ("v5 = unknown unlifted mem=rw [] -> {}\nreturn [esp=v3]", Some(0), 0),
        ("v5:32 = add v3, v2\nreturn pop=4 [esp=v5]", Some(4), 0),
        ("return [esp=v0]", None, 0),
        (
            "v5:1 = icmp.eq v1, v2\nbranch v5, b1, b2\nb1:\nreturn [esp=v3]\n\
             b2:\nv6:32 = add v3, v2\nreturn pop=4 [esp=v6]",
            None,
            0,
        ),
    ] {
        let (_, facts) = run(&format!("{PREPUSH_CALLEE}{body}"), &WIN32, None);
        assert_eq!(facts.summary.stack_cleanup, cleanup, "{body}");
        assert_eq!(facts.summary.stack_bytes, stack_bytes, "{body}");
        assert!(!facts.summary.stack_neutral_leaf, "{body}");
        let leaf = Callee::Summary(&facts.summary, Evidence::Proven);
        // Even when the caller uses the same ESP again (e.g. reserving a popped word again),
        // these summaries cannot justify recovering a pre-call value.
        assert_eq!(prepush_values(leaf, "", PREPUSH_CALL, "", "v3"), [None, None], "{body}");
    }
}

#[test]
fn storecheckedif_blocks_promotion_and_keeps_its_operands_live() {
    for (addr, roots) in [
        ("v2", vec![fd_x86::regs::RAX, fd_x86::regs::RCX]),
        ("v5", vec![fd_x86::regs::RAX, fd_x86::regs::RCX, fd_x86::regs::RDX]),
    ] {
        let (_, facts) = run(
            &format!(
                "
        b0:
          v0:32 = entryreg esp
          v1:32 = const 0xfffffffc
          v2:32 = add v0, v1
          v3:32 = entryreg eax
          v4:32 = entryreg ecx
          v5:32 = entryreg edx
          v6:1 = trunc v4
          v7:32 = const 5
          store v2, v7
          storecheckedif {addr}, v3, v6
          v8:32 = load v2
          v9:32 = const 4
          v10:32 = add v0, v9
          return [eax=v8, esp=v10]
        "
            ),
            &WIN32,
            None,
        );
        assert_eq!(facts.frame.slots[0].kind, SlotKind::Memory(MemoryReason::CheckedWrite));
        for reg in roots {
            assert!(facts.summary.reads.contains(reg), "missing checked store input {reg:?}");
        }
    }
}

#[test]
fn storecheckedif_call_facts_distinguish_suppression_overlap_and_unknown_cleanup() {
    let (_, consumer) = run(
        "
        b0:
          v0:32 = entryreg esp
          v1:32 = const 4
          v2:32 = add v0, v1
          v3:32 = add v2, v1
          v4:32 = load v2
          v5:32 = load v3
          v6:32 = add v4, v5
          v7:32 = add v3, v1
          return pop=8 [eax=v6, esp=v7]
        ",
        &WIN32,
        None,
    );
    assert_eq!(consumer.summary.stack_bytes, 8);
    assert_eq!(consumer.summary.params.stack_unread, 0);
    assert_eq!(consumer.summary.stack_cleanup, Some(8));
    let callees = PrepushCallees { intervening: Callee::Unknown, consumer: &consumer.summary };
    for (addr, commit, intervening, sp, expected) in [
        ("v3", "v10", "", "v3", [Some(17), Some(42)]), // suppressed even when overlapping
        ("v3", "v12", "", "v3", [None, Some(42)]),     // exact possible overwrite
        ("v15", "v12", "", "v3", [None, None]),        // partial overlap with both words
        (
            "v2",
            "v10",
            "v16 = call v6 direct=0x3000 [esp=v3] -> {esp}\n\
             v17:32 = calldef v16, esp\n\
             v18:32 = sub v17, v1\n\
             store v18, v4",
            "v18",
            [Some(17), None], // the fresh push is independent of the earlier call's cleanup
        ),
    ] {
        let caller = format!(
            "
        b0:
          v0:32 = entryreg esp
          v1:32 = const 4
          v2:32 = sub v0, v1
          v3:32 = sub v2, v1
          v4:32 = const 17
          v5:32 = const 42
          v6:32 = const 0x3000
          v7:32 = const 0x2000
          v8:32 = add v0, v1
          v9:32 = const 99
          v10:1 = const 0
          v11:32 = entryreg edx
          v12:1 = trunc v11
          v14:32 = const 3
          v15:32 = add v3, v14
          store v2, v5
          store v3, v4
          storecheckedif {addr}, v9, {commit}
          {intervening}
          v19 = call v7 direct=0x2000 [esp={sp}] -> {{eax}}
          return [esp=v8]
        "
        );
        let (func, facts) = run(&caller, &WIN32, Some(&callees));
        assert!(func.block_insts(func.entry()).any(|inst| func.op(inst) == fd_ir::Op::StoreCheckedIf));
        let call = facts.interface.calls.last().unwrap();
        let args = facts.interface.call_args(call);
        assert_eq!(args.len(), 2);
        for (k, (arg, value)) in args.iter().zip(expected).enumerate() {
            assert!(!arg.unread, "{addr} {commit} {sp}, word {k}");
            assert_eq!(arg.value.and_then(|v| func.const_u64(v)), value, "{addr} {commit} {sp}, word {k}");
            if sp == "v18" {
                assert_eq!(arg.stack_load, None, "no new read based on a store before unknown cleanup");
            } else if value.is_none() {
                assert_eq!(
                    arg.stack_load,
                    Some(fd_analysis::interface::StackArgLoad::Frame { offset: -8 + 4 * k as i64, size: 4 })
                );
            }
        }
        if commit == "v10" && sp == "v3" {
            assert!(!args[0].store_removable, "the checked-write slot stays in memory");
        }
        assert_eq!(facts.frame.calls.last().unwrap().sp, (sp == "v3").then_some(-8));
    }
}

#[test]
fn storecheckedif_is_not_a_definite_incoming_overwrite_or_outgoing_store() {
    let (_, facts) = run(
        "
        b0:
          v0:32 = entryreg esp
          v1:32 = const 4
          v2:32 = add v0, v1
          v3:32 = const 5
          v4:1 = const 0
          storecheckedif v2, v3, v4
          v5:32 = load v2
          return [eax=v5, esp=v2]
    ",
        &WIN32,
        None,
    );
    assert!(facts.frame.inputs.iter().any(|i| i.offset == 4 && !i.address_only));

    for checked_before_call in [false, true] {
        let (before, after) = if checked_before_call {
            ("storecheckedif v2, v4, v5", "")
        } else {
            ("", "storecheckedif v2, v4, v5")
        };
        let (_, facts) = run(
            &format!(
                "
        b0:
          v0:32 = entryreg esp
          v1:32 = const 0xfffffff8
          v2:32 = add v0, v1
          v3:64 = const 5
          v4:32 = const 6
          v10:32 = entryreg edx
          v5:1 = trunc v10
          v6:32 = const 0x2000
          store v2, v3
          {before}
          v7 = call v6 direct=0x2000 [esp=v2] -> {{}}
          {after}
          v8:32 = const 4
          v9:32 = add v0, v8
          return [esp=v9]
        "
            ),
            &WIN32,
            // An untyped IA-32 argument is one word and would reject the eight-byte store
            // on width alone. The explicit prototype makes this a reaching-store test.
            Some(&WideProto),
        );
        let args = facts.frame.call_args(&facts.frame.calls[0]);
        let arg = &facts.interface.call_args(&facts.interface.calls[0])[0];
        assert!(!arg.store_removable);
        if checked_before_call {
            assert!(args.is_empty(), "the possible overwrite invalidates the reaching store: {args:?}");
            assert_eq!(arg.store, None);
            assert_eq!(
                arg.stack_load,
                Some(fd_analysis::interface::StackArgLoad::Frame { offset: -8, size: 8 })
            );
        } else {
            assert_eq!(args.len(), 1);
            assert!(!args[0].only_argument, "the checked write's slot must keep its stores");
            assert_eq!(arg.store, Some(args[0].store));
        }
    }
}
