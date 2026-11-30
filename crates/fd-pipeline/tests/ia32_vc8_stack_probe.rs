//! The VC8 allocating probe is an effectful EAX-input call, not an ABI cleanup.

use fd_ir::{EventKind, Function, HashOracle, Interp, MemEffect, Memory as IrMemory, Op, RegState, Trace};
use fd_pipeline::{FuncOptions, IrStage, Options, Selector, Session, State, TextOptions, VerifyOptions};
use fd_testkit::mem::{Memory, PAGE_SIZE, Perm};
use fd_testkit::native::{Error, Signal};
use fd_testkit::state::gpr;
use fd_testkit::{CpuState, Layout, NativeRunner, Outcome};
use fd_x86::ISA32;
use fd_x86::regs::{RAX, RCX, RDX, RSP};

const PE32: &[u8] = include_bytes!("fixtures/pe32-vc8-stack-probe.exe");

fn open(bytes: Vec<u8>) -> Session {
    let image = fd_image::Image::parse(bytes).expect("PE32 fixture");
    Session::from_image(image, &Options { jobs: 1, ..Options::default() }, Default::default()).unwrap()
}

fn ir(session: &Session, name: &str, stage: IrStage) -> Function {
    let id = session.select(Selector::Name(name)).unwrap();
    let mut text = String::new();
    session.ir_text(id, stage, TextOptions::default(), &mut session.new_worker(), &mut text).unwrap();
    let func = fd_ir::parse(&text, &ISA32).unwrap_or_else(|e| panic!("{e}\n{text}"));
    fd_ir::verify(&func).unwrap();
    func
}

fn check_probe_call(func: &Function, body: fd_core::Va, recognised: bool) {
    let calls: Vec<_> =
        func.blocks().flat_map(|b| func.block_insts(b)).filter(|&i| func.op(i) == Op::Call).collect();
    let [call] = *calls else { panic!("expected one real call: {calls:?}") };
    let site = func.inst(call).site();
    let data = func.site(site);
    assert_eq!(data.target, Some(body));
    assert_eq!(data.mem, MemEffect::ReadWrite);
    assert_eq!(func.site_reads(site) == [RAX, RCX, RSP], recognised);
    if recognised {
        assert!(!data.noreturn && data.writes.contains(RSP) && data.writes.contains(RAX));
        for reg in [RCX, RDX] {
            assert!(!data.writes.contains(reg) && !data.clobbers.contains(reg));
        }
    }
}

#[test]
fn ia32_vc8_stack_probe_retains_the_effect_and_refines_the_normal_continuation() {
    let session = open(PE32.to_vec());
    let body = session.program().function(session.select(Selector::Name("probe")).unwrap()).entry();
    for (name, site_offset) in [("fixed", 10), ("dynamic", 6)] {
        check_probe_call(&ir(&session, name, IrStage::Lifted), body, true);
        let opt = ir(&session, name, IrStage::Optimized);
        check_probe_call(&opt, body, true);
        let id = session.select(Selector::Name(name)).unwrap();
        let mut worker = session.new_worker();
        let options = FuncOptions { verify: Some(VerifyOptions::default()), ..FuncOptions::default() };
        let result = session.decompile_one(id, &mut worker, &options);
        let site = session.program().function(id).entry().checked_add(site_offset).unwrap();
        let continuation = site.checked_add(5).unwrap();
        assert_eq!(result.state, State::Ok, "{}", result.text);
        assert!(
            result.text.contains(&format!(
                " *   {site} probe\n *     VC8 stack probe, normal return: ESP = subsat_u32(S - 4, N) + 4; EAX = {continuation} (continuation)"
            )),
            "{}",
            result.text
        );
        assert!(result.text.contains("S = pre-call ESP, N = pre-call EAX; arithmetic is u32"));
        assert!(result.text.contains("ESP = S - N if (S - 4) >= N unsigned, otherwise 4"));
        assert!(
            result.text.contains("Ordered page reads and return-slot accesses can fault inside the call")
        );
        assert!(
            !result
                .diagnostics
                .iter()
                .any(|d| d.va == Some(site) && d.message == "callee stack cleanup is unknown")
        );
        if name == "fixed" {
            let line =
                result.text.lines().find(|line| line.contains("/*in eax*/ 0x2728")).expect(result.text);
            assert!(line.contains("(/*in eax*/ 0x2728, /*in ecx*/ "), "{line}");
            assert!(!line.contains("0x11223344"), "{line}");
            assert!(!line.contains("/*out esp*/") && !line.contains("/* stack effect unknown */"), "{line}");
            assert!(opt.blocks().flat_map(|b| opt.block_insts(b)).any(|i| opt.op(i) == Op::SubSatU));
            assert!(!result.summary.balanced);
            assert_eq!(result.summary.stack_cleanup, None);
            assert_eq!(
                result.summary.stack_bytes, 0,
                "the post-probe load is an entry argument only on the no-borrow branch"
            );
        } else {
            let ret =
                opt.blocks().flat_map(|b| opt.block_insts(b)).find(|&i| opt.op(i) == Op::Return).unwrap();
            let pos = opt.site_reads(opt.inst(ret).site()).iter().position(|&reg| reg == RAX).unwrap();
            let value = opt.args(ret)[pos];
            assert_eq!(opt.op(value), Op::EntryReg);
            assert_eq!(opt.inst(value).reg(), RCX, "the entry value in ECX reaches the result");
            assert_eq!(result.summary.stack_bytes, 4);
        }
    }
}

#[test]
fn ia32_vc8_stack_probe_checks_the_loop_and_the_relocated_return() {
    let session = open(PE32.to_vec());
    let body = session.program().function(session.select(Selector::Name("probe")).unwrap()).entry();
    let at = session.image().va_to_file_offset(body.0).unwrap() as usize;
    // Same setup, but either let the loop skip its read or swap the RET for a NOP.
    for (offset, before, after) in [(0x28, 0x00, 0xc0), (0x21, 0xc3, 0x90)] {
        let mut bytes = PE32.to_vec();
        assert_eq!(bytes[at + offset], before);
        bytes[at + offset] = after;
        let unrecognised = open(bytes);
        let opt = ir(&unrecognised, "fixed", IrStage::Optimized);
        check_probe_call(&opt, body, false);
        assert!(!opt.blocks().flat_map(|b| opt.block_insts(b)).any(|i| opt.op(i) == Op::SubSatU));
        let id = unrecognised.select(Selector::Name("fixed")).unwrap();
        let mut worker = unrecognised.new_worker();
        let result = unrecognised.decompile_one(id, &mut worker, &FuncOptions::default());
        assert!(!result.text.contains("VC8 stack probe, normal return"), "{}", result.text);
    }
}

fn probe_return_ir() -> (Function, u64) {
    let mut bytes = PE32.to_vec();
    let session = open(bytes.clone());
    let entry = session.program().function(session.select(Selector::Name("dynamic")).unwrap()).entry();
    let at = session.image().va_to_file_offset(entry.0).unwrap() as usize;
    // Observe the probe results as return operands instead of overwriting them in the epilogue.
    // Start the probe with entry EAX and ESP to control both operands in the IR interpreter.
    bytes[at..at + 6].fill(0x90);
    bytes[at + 11..at + 17].fill(0xcc);
    bytes[at + 11] = 0xc3;
    let func = ir(&open(bytes), "dynamic", IrStage::Optimized);
    (func, entry.0 + 11)
}

fn ir_normal_return(func: &Function, sp: u64, size: u32) -> (u64, u64) {
    let mut regs = RegState::zeroed(&ISA32);
    regs.set_u64(RSP, sp);
    regs.set_u64(RAX, u64::from(size));
    regs.set_u64(RCX, 0x8765_4321);
    let mut mem = IrMemory::new(0);
    mem.record_accesses(true);
    let mut trace = Trace::new();
    Interp::new().run(func, &regs, &mut mem, &mut HashOracle::new(0), 64, &mut trace);
    let [call, ret] = trace.events.as_slice() else { panic!("unexpected effects: {trace:?}") };
    let EventKind::Call { snapshot, .. } = call.kind else { panic!("{call:?}") };
    assert_eq!(trace.regs(snapshot), [RAX, RCX, RSP]);
    assert_eq!(
        trace.values(snapshot).iter().map(|v| v.low_u64()).collect::<Vec<_>>(),
        [u64::from(size), 0x8765_4321, sp]
    );
    assert!(mem.accesses().is_empty(), "the probe's accesses must stay opaque in IR");
    let EventKind::Return { snapshot } = ret.kind else { panic!("{ret:?}") };
    let get = |reg| {
        let at = trace.regs(snapshot).iter().position(|&r| r == reg).unwrap();
        trace.values(snapshot)[at].low_u64() as u32
    };
    // The test wrapper's own `ret` advances the stack by another four bytes.
    (u64::from(get(RSP).wrapping_sub(4)), u64::from(get(RAX)))
}

#[test]
fn ia32_vc8_stack_probe_ssa_keeps_wrapping_call_slot_and_saturating_subtraction() {
    let (func, continuation) = probe_return_ir();
    for (sp, size, wanted) in [
        (0x1234, 0, 0x1234),
        (0x1234, 0x122f, 5),
        (0x1234, 0x1230, 4),
        (0x1234, 0x1231, 4),
        (0x1234, u32::MAX, 4),
        (0, 0, 0),
        (0, 1, u32::MAX),
        (3, u32::MAX, 4),
    ] {
        // These are conditional values, not promises that the call succeeds for these inputs.
        assert_eq!(ir_normal_return(&func, sp, size), (u64::from(wanted), continuation));
    }
}

fn fixture_code(call: u64) -> (u64, Vec<u8>) {
    let image = fd_image::Image::parse(PE32.to_vec()).unwrap();
    let probe = image.exports().find(|e| e.name == "probe").unwrap().va.unwrap();
    let fd_image::Bytes::Mapped(code) = image.bytes_at(call, probe + 0x2b - call) else {
        panic!("probe code")
    };
    (probe, code.to_vec())
}

#[derive(Debug, PartialEq, Eq)]
enum ProbeAccess {
    CallPush,
    SaveEcx,
    Page(u64),
    RestoreEcx,
    ReadContinuation,
    RelocateContinuation,
    Return,
}

fn run_probe(
    runner: &mut NativeRunner,
    call: u64,
    probe: u64,
    code: &[u8],
    sp: u64,
    size: u32,
    pages: &[(u64, Perm)],
) -> (Outcome, Vec<ProbeAccess>, Memory) {
    let mut mem = Memory::new();
    mem.map(call & !(PAGE_SIZE - 1), PAGE_SIZE, Perm::Rx).unwrap();
    assert!(mem.write(call, code));
    for &(page, perm) in pages {
        mem.map(page, PAGE_SIZE, perm).unwrap();
    }
    let mut state = CpuState { rip: call, ..CpuState::default() };
    state.gpr[gpr::RSP] = sp;
    state.gpr[gpr::RAX] = u64::from(size);
    state.gpr[gpr::RCX] = 0x8765_4321;
    state.gpr[gpr::RDX] = 0x2456_7890;
    let mut accesses = Vec::new();
    for _ in 0..96 {
        // Observe the machine at each memory-touching instruction, including the faulting one.
        if state.rip == call {
            accesses.push(ProbeAccess::CallPush);
        } else if let Some(access) = match state.rip.checked_sub(probe) {
            Some(0x00) => Some(ProbeAccess::SaveEcx),
            Some(0x1a) => Some(ProbeAccess::RestoreEcx),
            Some(0x1c) => Some(ProbeAccess::ReadContinuation),
            Some(0x1e) => Some(ProbeAccess::RelocateContinuation),
            Some(0x21) => Some(ProbeAccess::Return),
            Some(0x27) => Some(ProbeAccess::Page(state.gpr[gpr::RAX])),
            _ => None,
        } {
            accesses.push(access);
        }
        let outcome = runner.run(&state, &mem).unwrap();
        for ch in outcome.mem() {
            assert!(mem.write(ch.addr, &[ch.new]));
        }
        if outcome.fault().is_some() || outcome.state().rip == call + 5 {
            return (outcome, accesses, mem);
        }
        assert!(outcome.is_stepped(), "{outcome:?}");
        state = outcome.state().clone();
    }
    panic!("fixture did not return or fault; {accesses:x?}");
}

fn expected_accesses(pages: Vec<u64>, relocates: bool, returns: bool) -> Vec<ProbeAccess> {
    let mut accesses = vec![ProbeAccess::CallPush, ProbeAccess::SaveEcx];
    accesses.extend(pages.into_iter().map(ProbeAccess::Page));
    if relocates {
        accesses.extend([
            ProbeAccess::RestoreEcx,
            ProbeAccess::ReadContinuation,
            ProbeAccess::RelocateContinuation,
        ]);
    }
    if returns {
        accesses.push(ProbeAccess::Return);
    }
    accesses
}

#[test]
fn ia32_vc8_stack_probe_native_reads_in_order_and_relocates_the_call_continuation() {
    let mut runner = match NativeRunner::new_ia32() {
        Ok(runner) => runner,
        Err(Error::Unsupported) => {
            eprintln!("skipped: native IA-32 unavailable");
            return;
        }
        Err(e) => panic!("native IA-32 runner: {e}"),
    };
    let (func, continuation) = probe_return_ir();
    let call = continuation - 5;
    let (probe, code) = fixture_code(call);
    let top = Layout::default().stack + 8 * PAGE_SIZE;
    let sp = top + 0x200;
    let page = |n: u64| top - n * PAGE_SIZE;
    let pages: Vec<_> = (0..=8).map(|n| (page(n), Perm::Rw)).collect();
    let destination = |sp: u64, size| (sp as u32).wrapping_sub(4).saturating_sub(size);
    for (sp, size, wanted) in [
        (sp, 0, vec![]),
        (sp, 1, vec![]),
        (sp, 4, vec![]),            // The final store overwrites the just-read ECX save slot.
        (sp, 0x1fc, vec![]),        // Destination exactly at the loop's starting page.
        (sp, 0x1fd, vec![page(1)]), // One byte lower: probe the preceding page, then store across both.
        (sp, 0x2728, vec![page(1), page(2), page(3)]),
        (sp, 0x8000, (1..=8).map(page).collect()),
        (top + 4, 4, vec![]), // The saved ECX, not the call's slot, sets the initial page.
    ] {
        let (out, accesses, mem) = run_probe(&mut runner, call, probe, &code, sp, size, &pages);
        assert!(out.is_stepped(), "{out:?}");
        let slot = destination(sp, size);
        let new_sp = u64::from(slot.wrapping_add(4));
        assert_eq!(new_sp, sp - u64::from(size), "no-borrow case");
        assert_eq!(out.state().rip, continuation);
        assert_eq!(accesses, expected_accesses(wanted, true, true));
        assert_eq!(out.state().gpr[gpr::RSP], new_sp);
        assert_eq!(out.state().gpr[gpr::RAX], continuation);
        assert_eq!(ir_normal_return(&func, sp, size), (out.state().gpr[gpr::RSP], out.state().gpr[gpr::RAX]));
        assert_eq!(out.state().gpr[gpr::RCX], 0x8765_4321);
        assert_eq!(out.state().gpr[gpr::RDX], 0x2456_7890);
        // Read individual bytes: the write can straddle independently mapped pages.
        let stored = std::array::from_fn(|i| mem.read(u64::from(slot) + i as u64, 1).unwrap()[0]);
        assert_eq!(stored, (continuation as u32).to_le_bytes());
        if size >= 8 {
            assert_eq!(mem.read(sp - 8, 4).unwrap(), &0x8765_4321_u32.to_le_bytes());
        }
    }
    // Missing intermediate page even though the destination is writable. Likewise, successful
    // reads of a read-only destination page do not make the final return-slot store succeed.
    let cases = [
        (
            0x2728,
            vec![(top, Perm::Rw), (page(1), Perm::Rw), (page(3), Perm::Rw)],
            vec![page(1), page(2)],
            0x27,
            page(2),
            sp - 8,
        ),
        (
            0x2728,
            vec![(top, Perm::Rw), (page(1), Perm::Rw), (page(2), Perm::Rw), (page(3), Perm::R)],
            vec![page(1), page(2), page(3)],
            0x1e,
            sp - 4 - 0x2728,
            sp - 4 - 0x2728,
        ),
        // One past the largest non-borrowing request: unsigned wrapping subtraction would
        // skip the page loop, but saturation to zero starts it and faults here.
        (sp as u32 - 3, vec![(top, Perm::Rw)], vec![page(1)], 0x27, page(1), sp - 8),
        (u32::MAX, vec![(top, Perm::Rw)], vec![page(1)], 0x27, page(1), sp - 8),
    ];
    for (size, pages, wanted, ip, address, fault_sp) in cases {
        let (out, accesses, mem) = run_probe(&mut runner, call, probe, &code, sp, size, &pages);
        let fault = out.fault().expect("fixture must fault");
        assert_eq!(fault.signal, Signal::Segv);
        assert_eq!(fault.addr, Some(address));
        assert_eq!(out.state().rip, probe + ip);
        assert_eq!(out.state().gpr[gpr::RSP], fault_sp);
        assert_eq!(accesses, expected_accesses(wanted, ip == 0x1e, false));
        assert_eq!(mem.read(sp - 4, 4).unwrap(), &(continuation as u32).to_le_bytes());
        assert_eq!(mem.read(sp - 8, 4).unwrap(), &0x8765_4321_u32.to_le_bytes());
        let slot = u64::from(destination(sp, size));
        if ip == 0x27 {
            assert_eq!(out.state().gpr[gpr::RCX], slot, "destination before any relocation");
        } else {
            assert_eq!(out.state().gpr[gpr::RAX], continuation);
            assert_eq!(out.state().gpr[gpr::RCX], 0x8765_4321);
        }
        if slot != 0 {
            assert_eq!(mem.read(slot, 4).unwrap(), &[0; 4], "no completed relocation on fault");
        }
    }
}
