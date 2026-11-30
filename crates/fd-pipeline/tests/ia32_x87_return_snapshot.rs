//! Physical x87 exit state and conditional logical ST(0) evidence from linked code.

#![cfg(all(target_os = "linux", target_arch = "x86_64"))]

use std::process::Command;

use fd_ir::{
    EventKind, Function, HashOracle, Interp, Memory, Op, RegId, RegSet, RegState, Trace, TrapKind, Value,
};
use fd_pipeline::{FuncOptions, IrStage, Options, Selector, Session, State, TextOptions, VerifyOptions};
use fd_testkit::cc::{cc_available, compile_c};
use fd_x86::regs::{self, FPCW, FPR_ALL, FPSW, FPTW, RCX, RSP, XMM0};

fn fixture(mode: &str) -> Option<Session> {
    if !cc_available()
        || (mode == "-m32"
            && !Command::new("ld")
                .arg("-V")
                .output()
                .is_ok_and(|o| o.status.success() && String::from_utf8_lossy(&o.stdout).contains("elf_i386")))
    {
        eprintln!("skipped: needs a host C compiler and a linker for {mode}");
        return None;
    }
    let path = compile_c(
        include_str!("fixtures/ia32_x87_return_snapshot.s"),
        &[mode, "-x", "assembler-with-cpp", "-shared", "-nostdlib", "-Wl,-Bsymbolic"],
    )
    .expect("link the return snapshot fixture");
    Some(fd_pipeline::open(path, &Options { jobs: 2, ..Options::default() }).expect("open fixture"))
}

fn ir(session: &Session, name: &str, stage: IrStage) -> Function {
    let id = session.select(Selector::Name(name)).expect(name);
    let mut text = String::new();
    session.ir_text(id, stage, TextOptions::default(), &mut session.new_worker(), &mut text).unwrap();
    let func = fd_ir::parse(&text, session.isa()).unwrap_or_else(|e| panic!("{e}\n{text}"));
    fd_ir::verify(&func).unwrap();
    func
}

fn returns(func: &Function) -> Vec<RegSet> {
    func.blocks()
        .filter_map(|b| func.terminator(b))
        .filter(|&t| func.op(t) == Op::Return)
        .map(|t| RegSet::from_regs(func.site_reads(func.inst(t).site())))
        .collect()
}

fn interpret(func: &Function, top: u32, occupied: u8, control: u16, status: u16, input: u32) -> Trace {
    let isa = func.isa();
    let mut state = RegState::zeroed(isa);
    let mut tags = 0xffff;
    for i in 0..8 {
        // Distinct valid payload encodings, even in empty slots.
        let reg = regs::fpr(i);
        state.set(reg, Value::from_u128(isa.reg_ty(reg).unwrap(), entry_payload(i)));
        if occupied & (1 << i) != 0 {
            tags &= !(3 << (2 * i));
        }
    }
    state.set_u64(RSP, 0x8000);
    state.set_u64(FPCW, u64::from(control));
    state.set_u64(FPSW, u64::from(top << 11) | u64::from(status));
    state.set_u64(FPTW, tags);
    state.set_u64(RCX, 0x2000);
    let mut mem = Memory::new(1);
    mem.write(0x8004, &0x2000u32.to_le_bytes());
    // The aligned MOVAPS loads all 16 bytes; only its low word reaches FLD.
    let mut vector = [0xa5; 16];
    vector[..4].copy_from_slice(&input.to_le_bytes());
    mem.write(0x2000, &vector);
    let mut trace = Trace::new();
    Interp::new().run(func, &state, &mut mem, &mut HashOracle::new(7), 1000, &mut trace);
    trace
}

const fn entry_payload(i: u32) -> u128 {
    (0x3fffu128 << 64) | (1 << 63) | i as u128
}

fn physical(trace: &Trace, reg: RegId) -> &Value {
    let Some(&EventKind::Return { snapshot }) = trace.end() else {
        panic!("not a return: {:?}", trace.end())
    };
    trace.regs(snapshot).iter().zip(trace.values(snapshot)).find(|&(&r, _)| r == reg).unwrap().1
}

const DEFINED_STACK_STATUS: u64 = 0xbaff; // All but C0, C2, C3 after a push/pop.

#[test]
fn ia32_x87_exit_snapshots_keep_top_tags_and_all_payloads() {
    let Some(session) = fixture("-m32") else { return };
    let x87 = FPR_ALL.union(RegSet::from_regs(&[FPSW, FPTW]));
    for stage in [IrStage::Lifted, IrStage::Ssa, IrStage::Optimized, IrStage::Analyzed] {
        for (name, count) in [("spill_return", 1), ("scratch_pop", 1), ("mixed_return", 2)] {
            let snapshots = returns(&ir(&session, name, stage));
            assert_eq!(snapshots.len(), count, "{name} in {stage:?}");
            for snapshot in snapshots {
                assert_eq!(snapshot.intersection(x87), x87, "{name} in {stage:?}");
                assert!(!snapshot.contains(FPCW));
            }
        }
    }

    let spill = ir(&session, "spill_return", IrStage::Analyzed);
    for top in 0..8 {
        let next = (top + 7) & 7;
        let slot = 1 << next;
        // The pushed value is in the new TOP slot, not FPR0. Leave other physical slots distinct.
        let trace = interpret(&spill, top, !slot, 0x037f, 0, 0xc030_0000); // -2.75
        assert_eq!(physical(&trace, FPSW).low_u64() & DEFINED_STACK_STATUS, u64::from(next << 11));
        assert_eq!(physical(&trace, FPTW).low_u64(), 0);
        for i in 0..8 {
            let expected = if i == next { 0xc000_b000_0000_0000_0000 } else { entry_payload(i) };
            assert_eq!(physical(&trace, regs::fpr(i)).low_u128(), expected, "TOP {top}, slot {i}");
        }

        // Masked stack overflow pushes indefinite, not the value from memory.
        let trace = interpret(&spill, top, slot, 0x037f, 0, 0xc030_0000);
        assert_eq!(physical(&trace, FPSW).low_u64() & DEFINED_STACK_STATUS, u64::from(next << 11) | 0x0241);
        assert_eq!(physical(&trace, FPTW).low_u64(), 0xffff & !(1 << (next * 2)));
        assert_eq!(physical(&trace, regs::fpr(next)).low_u128(), 0xffff_c000_0000_0000_0000);

        // Unmasked invalid on a signaling NaN with a free slot: RET still executes, but no push
        // occurred. ES is pending and even the slot selected by TOP still has its entry state.
        let trace = interpret(&spill, top, 1 << top, 0x037e, 0, 0x7f80_0001);
        assert_eq!(physical(&trace, FPSW).low_u64() & DEFINED_STACK_STATUS, u64::from(top << 11) | 0x8081);
        assert_eq!(physical(&trace, FPTW).low_u64(), 0xffff & !(3 << (top * 2)));
        assert_eq!(physical(&trace, regs::fpr(top)).low_u128(), entry_payload(top));
        assert_eq!(physical(&trace, regs::fpr(next)).low_u128(), entry_payload(next));

        let trace = interpret(&spill, top, 0, 0x037e, 0x8081, 0xc030_0000);
        assert_eq!(trace.end(), Some(&EventKind::Trap(TrapKind::X87FloatingPoint)));
    }

    let scratch = ir(&session, "scratch_pop", IrStage::Analyzed);
    let trace = interpret(&scratch, 0, 0, 0x037f, 0, 0x3f80_0000); // 1.0
    // Balanced scratch use can write a stale physical payload without returning anything in ST(0).
    assert_eq!(physical(&trace, FPSW).low_u64() & DEFINED_STACK_STATUS, 0);
    assert_eq!(physical(&trace, FPTW).low_u64(), 0xffff);
    assert_eq!(physical(&trace, regs::fpr(7)).low_u128(), 0x3fff_8000_0000_0000_0000);

    let mixed = ir(&session, "mixed_return", IrStage::Analyzed);
    let unchanged = interpret(&mixed, 1, 0, 0x037f, 0, 0);
    let pushed = interpret(&mixed, 1, 0, 0x037f, 0, 1);
    assert_eq!(physical(&unchanged, FPSW).low_u64(), 1 << 11);
    assert_eq!(physical(&unchanged, FPTW).low_u64(), 0xffff);
    assert_eq!(physical(&unchanged, regs::fpr(0)).low_u128(), entry_payload(0));
    assert_eq!(physical(&pushed, FPSW).low_u64() & DEFINED_STACK_STATUS, 0);
    assert_eq!(physical(&pushed, FPTW).low_u64(), 0xfffd);
    assert_eq!(physical(&pushed, regs::fpr(0)).low_u128(), 0);

    let options = FuncOptions { verify: Some(VerifyOptions::default()), ..FuncOptions::default() };
    for name in ["spill_return", "scratch_pop", "mixed_return"] {
        let id = session.select(Selector::Name(name)).expect(name);
        let mut worker = session.new_worker();
        let result = session.decompile_one(id, &mut worker, &options);
        assert_eq!(result.state, State::Ok, "{}", result.text);
        assert_eq!(result.summary.writes.intersection(x87), x87);
        assert!(result.summary.result.reg.is_none(), "{}", result.text);
    }

    let id = session.select(Selector::Name("observe_status")).unwrap();
    let mut worker = session.new_worker();
    let caller = session.decompile_one(id, &mut worker, &options);
    assert_eq!(caller.state, State::Ok, "{}", caller.text);
    assert_eq!(caller.text.matches("spill_return(").count(), 1, "{}", caller.text);
    assert!(caller.text.contains("/*out fpsw*/"), "{}", caller.text);
}

#[test]
fn ia32_x87_st0_evidence_distinguishes_return_store_and_scratch() {
    let Some(session) = fixture("-m32") else { return };
    let options = FuncOptions { verify: Some(VerifyOptions::default()), ..FuncOptions::default() };
    let id = |name| session.select(Selector::Name(name)).unwrap();
    let entry = |name| session.program().function(id(name)).entry().0;
    let load = entry("spill_return") + 0xf;
    let call = entry("consume_return") + 4;
    let store = call + 5;
    let mut worker = session.new_worker();
    let mut render = |name| {
        let result = session.decompile_one(id(name), &mut worker, &options);
        assert_eq!(result.state, State::Ok, "{}", result.text);
        (result.text.to_owned(), result.summary)
    };
    let (spill, summary) = render("spill_return");
    assert!(spill.contains(&format!("x87 ST(0) result (conditional): FLD m32 at {load:#x}")), "{spill}");
    assert!(spill.contains("(entry TOP - 1) & 7, with a nonempty tag"), "{spill}");
    assert!(spill.contains("an empty destination tag, no pending #MF and no unmasked invalid/denormal"));
    assert!(spill.contains(
        "Masked stack overflow can supply the indefinite; a deferred exception can prevent the push"
    ));
    assert!(spill.contains("The C signature does not represent this conditional x87 result"));
    assert!(summary.result.reg.is_none(), "{spill}");

    let (caller, _) = render("consume_return");
    assert!(caller.contains(&format!("x87 ST(0) use (conditional): FSTP m32 at {store:#x}")), "{caller}");
    assert!(
        caller.contains(&format!(
            "stores and pops the result of CALL at {call:#x} to {:#x} (FLD m32 at {load:#x})",
            entry("spill_return")
        )),
        "{caller}"
    );
    assert!(caller.contains("FLD to supply the value (empty destination tag, successful read, no pending or unmasked load exception)"));
    assert!(caller.contains(
        "no pending #MF, a writable destination and no store exception that suppresses the write/pop"
    ));
    assert_eq!(caller.matches("spill_return(").count(), 1, "{caller}");
    assert!(caller.contains("/*out fpsw*/"), "{caller}");
    assert!(caller.contains("/*out fptw*/"), "{caller}");

    for name in ["scratch_pop", "mixed_return", "observe_status", "store_after_scratch"] {
        let (text, _) = render(name);
        assert!(!text.contains("x87 ST(0)"), "{text}");
    }
}

#[test]
fn x64_vector_return_does_not_gain_ia32_x87_snapshots() {
    let Some(session) = fixture("-m64") else { return };
    let func = ir(&session, "vector_return", IrStage::Optimized);
    let snapshots = returns(&func);
    assert_eq!(snapshots.len(), 1);
    assert!(snapshots[0].contains(XMM0));
    assert!(snapshots[0].intersection(regs::X87_ALL).is_empty());
}
