//! A linked PE32 split frame is a pair of caller-local transfers, not two cdecl calls.

use fd_ir::{EventKind, HashOracle, Interp, Memory, Op, RegState, Trace, Ty};
use fd_pipeline::{FuncOptions, IrStage, Options, Selector, Session, State, TextOptions, VerifyOptions};
use fd_x86::ISA32;
use fd_x86::regs::{FS_BASE, RAX, RBP, RBX, RCX, RDI, RSI, RSP};

const PE32: &[u8] = include_bytes!("fixtures/pe32-split-frame.exe");

fn open(bytes: Vec<u8>) -> Session {
    let image = fd_image::Image::parse(bytes).expect("PE32 fixture");
    Session::from_image(image, &Options { jobs: 1, ..Options::default() }, Default::default())
        .expect("open fixture")
}

fn options() -> FuncOptions {
    FuncOptions { verify: Some(VerifyOptions::default()), ..FuncOptions::default() }
}

fn unknown_cleanup(diagnostics: &[fd_core::Diagnostic]) -> bool {
    diagnostics.iter().any(|d| d.message == "callee stack cleanup is unknown")
}

fn assert_unproven(session: &Session, name: &str, expects_call_warning: bool) {
    let id = session.select(Selector::Name(name)).expect(name);
    let mut worker = session.new_worker();
    let result = session.decompile_one(id, &mut worker, &options());
    assert_eq!(result.state, State::Ok, "{name}: {}", result.text);
    assert_eq!(result.summary.stack_cleanup, None, "{name}: {}", result.text);
    assert!(!result.summary.balanced, "{name}: {}", result.text);
    assert_eq!(unknown_cleanup(result.diagnostics), expects_call_warning, "{name}: {:?}", result.diagnostics);
}

#[test]
fn ia32_split_frame_publishes_outer_cleanup_separately_from_incoming_reads() {
    let session = open(PE32.to_vec());
    let mut worker = session.new_worker();
    for (name, stack_bytes) in [("plain_zero", 0), ("reads_one", 4), ("caller", 0)] {
        let id = session.select(Selector::Name(name)).expect(name);
        let result = session.decompile_one(id, &mut worker, &options());
        assert_eq!(result.state, State::Ok, "{name}: {}", result.text);
        assert!(result.summary.balanced, "{name}: {}", result.text);
        assert_eq!(result.summary.stack_cleanup, Some(0), "{name}: {}", result.text);
        assert_eq!(result.summary.stack_bytes, stack_bytes, "{name}: {}", result.text);
        assert!(!unknown_cleanup(result.diagnostics), "{name}: {:?}", result.diagnostics);
    }
}

#[test]
fn ia32_split_frame_replays_both_helpers_across_a_proven_join() {
    let session = open(PE32.to_vec());
    let id = session.select(Selector::Name("multi_block")).unwrap();
    let mut worker = session.new_worker();
    let result = session.decompile_one(id, &mut worker, &options());
    assert_eq!(result.state, State::Ok, "{}", result.text);
    assert!(result.summary.balanced, "{}", result.text);
    assert_eq!(result.summary.stack_cleanup, Some(4), "{}", result.text);
    assert_eq!(result.summary.stack_bytes, 4, "{}", result.text);
    assert!(!unknown_cleanup(result.diagnostics), "{:?}", result.diagnostics);
}

#[test]
fn ia32_split_frame_does_not_restore_unknown_anchor_state_across_a_join() {
    let session = open(PE32.to_vec());
    let id = session.select(Selector::Name("multi_opaque")).unwrap();
    let mut worker = session.new_worker();
    let result = session.decompile_one(id, &mut worker, &options());
    assert_eq!(result.state, State::Ok, "{}", result.text);
    assert_eq!(result.summary.stack_bytes, 4, "prologue makes the incoming read visible");
    assert!(!result.summary.balanced, "{}", result.text);
    assert_eq!(result.summary.stack_cleanup, None, "{}", result.text);
    let mut ir = String::new();
    session.ir_text(id, IrStage::Lifted, TextOptions::default(), &mut worker, &mut ir).unwrap();
    let function = fd_ir::parse(&ir, &ISA32).unwrap_or_else(|error| panic!("{error}\n{ir}"));
    fd_ir::verify(&function).unwrap();
    let calls: Vec<_> = function
        .blocks()
        .flat_map(|b| function.block_insts(b))
        .filter(|&i| function.op(i) == Op::Call)
        .map(|i| function.site(function.inst(i).site()))
        .collect();
    let frame_off = session.select(Selector::Name("frame_off")).unwrap();
    let leave_va = session.program().function(frame_off).entry();
    let [callback, leave] = calls.as_slice() else { panic!("expected only callback and opaque leave\n{ir}") };
    assert_eq!(callback.target, None, "{ir}");
    assert!(callback.writes.contains(RSP) && callback.clobbers.contains(RCX), "{ir}");
    assert_eq!(leave.target, Some(leave_va), "{ir}");
    assert!(leave.writes.contains(RBP) && leave.writes.contains(RSP), "{ir}");
}

#[test]
fn ia32_split_frame_requires_framing_at_the_entry_and_at_every_return() {
    let session = open(PE32.to_vec());
    let mut worker = session.new_worker();
    for name in ["unframed_entry", "alternate_return"] {
        let id = session.select(Selector::Name(name)).unwrap();
        let enter = session.program().function(id).entry().0 + if name == "unframed_entry" { 11 } else { 7 };
        let result = session.decompile_one(id, &mut worker, &options());
        assert_eq!(result.state, State::Ok, "{name}: {}", result.text);
        assert!(
            result.diagnostics.iter().any(|d| {
                d.va == Some(fd_core::Va(enter)) && d.message == "callee stack cleanup is unknown"
            }),
            "{name}: {:?}",
            result.diagnostics
        );
        assert!(!result.summary.balanced, "{name}: {}", result.text);
        assert_eq!(result.summary.stack_cleanup, None, "{name}: {}", result.text);
    }
}

#[test]
fn ia32_split_frame_replays_both_continuations_and_restores_the_original_outer_stack() {
    let session = open(PE32.to_vec());
    let id = session.select(Selector::Name("plain_zero")).unwrap();
    let mut ir = String::new();
    let text = TextOptions { addresses: true };
    session.ir_text(id, IrStage::Lifted, text, &mut session.new_worker(), &mut ir).unwrap();
    let function = fd_ir::parse(&ir, &ISA32).unwrap_or_else(|error| panic!("{error}\n{ir}"));
    fd_ir::verify(&function).expect("valid lifted IR");

    let entry = session.program().function(id).entry().0;
    let scope = u64::from(session.image().read_u32(entry + 3).unwrap());
    let enter_resume = entry + 0xc;
    let leave_resume = entry + 0x13;
    let frame_on = session.select(Selector::Name("frame_on")).unwrap();
    let cookie_va = session.program().function(frame_on).entry().0 + 30;
    let cookie_va = u64::from(session.image().read_u32(cookie_va).unwrap());
    let cookie = session.image().read_u32(cookie_va).unwrap();
    let (sp, fs, fs_head, outer_pc) = (0x1234_5670_u64, 0x0080_0000, 0x1122_3344_u32, 0x2233_4455_u32);
    let saves = [(RBP, 0x600f), (RBX, 0x700f), (RSI, 0x800f), (RDI, 0x900f)];
    let mut regs = RegState::zeroed(&ISA32);
    for (reg, value) in saves.into_iter().chain([(RSP, sp), (FS_BASE, fs)]) {
        regs.set_u64(reg, value);
    }
    let mut memory = Memory::new(1);
    for (addr, word) in [(sp, outer_pc), (fs, fs_head), (cookie_va, cookie)] {
        memory.write(addr, &word.to_le_bytes());
    }
    let mut trace = Trace::new();
    let mut interp = Interp::new();
    interp.run(&function, &regs, &mut memory, &mut HashOracle::new(1), 1000, &mut trace);
    let end = trace.events.last().unwrap();
    assert!(matches!(end.kind, EventKind::Return { .. }), "{ir}");
    assert_eq!(end.va.0, leave_resume);
    assert!(
        !trace.events.iter().any(|e| matches!(e.kind, EventKind::Call { .. } | EventKind::Unknown { .. }))
    );
    let result_reg = |reg: fd_ir::RegId| interp.regs()[reg.index()].low_u64();
    assert_eq!(result_reg(RAX), sp - 0x44, "ESP observed after prologue");
    assert_eq!(result_reg(RCX), leave_resume, "epilogue popped its actual PC");
    assert_eq!(result_reg(RSP), sp + 4, "after outer return");
    for (reg, value) in saves {
        assert_eq!(result_reg(reg), value);
    }
    assert_eq!(memory.load(sp, Ty::I32).low_u64(), u64::from(outer_pc));
    assert_eq!(memory.load(sp - 0xc, Ty::I32).low_u64(), scope ^ u64::from(cookie));
    assert_eq!(memory.load(sp - 0x44, Ty::I32).low_u64(), u64::from(cookie) ^ (sp - 4));
    let stored = |address, expected| {
        trace.events.iter().any(|e| {
            matches!(&e.kind, EventKind::Store { addr, value } if *addr == address && value.low_u64() == expected)
        })
    };
    assert!(stored(sp - 0x48, enter_resume), "prologue moved its real PC before replacing the scope");
    assert!(stored(fs, sp - 0x14), "SEH record was linked");
    assert_eq!(memory.load(fs, Ty::I32).low_u64(), u64::from(fs_head), "SEH record was unlinked");
}

#[test]
fn ia32_split_frame_leaves_shifted_return_and_unknown_callback_unproven() {
    let session = open(PE32.to_vec());
    for name in ["shifted_return", "unknown_callback"] {
        assert_unproven(&session, name, true);
    }
    for name in ["frame_on", "frame_off"] {
        assert_unproven(&session, name, false);
    }
}

#[test]
fn ia32_split_frame_requires_the_original_continuation_and_ebp_anchor() {
    let session = open(PE32.to_vec());
    // Mutate the prologue's continuation copy, move the epilogue's FS store to [FS:4],
    // or change the caller body to destroy the established EBP.
    for (name, offset, before, after, enter_opaque) in [
        ("frame_on", 45, 0xf8, 0xfc, true),
        ("frame_off", 6, 0x00, 0x04, true),
        ("plain_zero", 13, 0xe0, 0xe5, false),
    ] {
        let id = session.select(Selector::Name(name)).unwrap();
        let va = session.program().function(id).entry().0 + offset;
        let at = session.image().va_to_file_offset(va).unwrap() as usize;
        let mut changed = PE32.to_vec();
        assert_eq!(changed[at], before);
        changed[at] = after;
        let changed = open(changed);
        assert_unproven(&changed, "plain_zero", true);
        let caller = changed.select(Selector::Name("plain_zero")).unwrap();
        let mut ir = String::new();
        changed
            .ir_text(caller, IrStage::Lifted, TextOptions::default(), &mut changed.new_worker(), &mut ir)
            .unwrap();
        assert_eq!(ir.matches(" = call ").count(), if enter_opaque { 2 } else { 1 }, "{name}: {ir}");
    }
}
