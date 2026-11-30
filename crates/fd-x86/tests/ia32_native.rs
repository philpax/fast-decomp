//! Native IA-32 V1 checks. The instructions run in the same execution child used for V1 in
//! long mode. The comparisons reuse that test's graph builder, lifter and outcome checker.

mod common;

use common::{Counts, Lifted, V1, print_ir, reg_state};
use fd_core::Va;
use fd_ir::{Builder, Op, TrapKind, Ty};
use fd_testkit::generate::{Generator, Instance, Scenario, host_codes_ia32};
use fd_testkit::iced_x86::{Decoder, DecoderOptions};
use fd_testkit::mem::{PAGE_SIZE, Perm};
use fd_testkit::native::Error;
use fd_testkit::state::{flag, gpr};
use fd_testkit::{CpuState, Layout, NativeRunner, Outcome, Signal, flags};
use fd_x86::{Mode, eval_x87_store_m32, regs};

const SEED: u64 = 0x1a32_5eed;
const VARIANTS: u32 = 4;

fn ia32_v1() -> Option<V1> {
    match NativeRunner::new_ia32() {
        Ok(runner) => {
            let generator = Generator::new_ia32(Layout::default(), SEED);
            Some(V1::with_mode(runner, Mode::Ia32, generator, SEED))
        }
        Err(Error::Unsupported) => {
            eprintln!("skipped: native IA-32 execution needs Linux with IA-32 compatibility");
            None
        }
        Err(error) => panic!("IA-32 native runner: {error}"),
    }
}

#[test]
fn generated_ia32_cases_match_the_cpu() {
    let Some(mut v1) = ia32_v1() else { return };
    let codes = host_codes_ia32();
    assert!(!codes.is_empty(), "no IA-32 instructions selected");
    let mut counts = Counts::default();
    for &code in codes {
        let forms = v1.generator.form_count(code);
        assert!(forms > 0, "no operand forms for {code:?}");
        for index in 0..forms.max(4) {
            let instance = v1.generator.instance(code, index).expect("encodable IA-32 form");
            let result = v1.check(&instance, VARIANTS, &mut counts).unwrap_or_else(|error| panic!("{error}"));
            assert_eq!(result, Lifted::Exact, "{instance}");
        }
    }
    println!(
        "{} IA-32 codes, {} instances, {} completed, {} faults, {} skipped",
        codes.len(),
        counts.instances,
        counts.completed,
        counts.faults,
        counts.skipped,
    );
    assert_eq!(counts.skipped, 0);
    assert!(counts.completed > 0 && counts.faults > 0);
    assert_eq!(counts.completed + counts.faults, counts.runs);
}

fn instance(layout: Layout, bytes: &[u8]) -> Instance {
    let instruction = Decoder::with_ip(32, bytes, layout.rip(), DecoderOptions::NONE).decode();
    assert!(!instruction.is_invalid());
    Instance {
        code: instruction.code(),
        index: 0,
        bytes: bytes[..instruction.len()].to_vec(),
        instruction,
        constraints: Vec::new(),
        mem_targets: Vec::new(),
    }
}

fn scenario(layout: Layout, bytes: &[u8]) -> Scenario {
    let mut state = CpuState { rip: layout.rip(), ..CpuState::default() };
    state.gpr[gpr::RSP] = layout.rsp();
    Scenario { state, mem: layout.memory(bytes) }
}

fn assert_same(v1: &mut V1, instance: &Instance, scenario: &Scenario, mut native: Outcome, flags: u64) {
    assert!(native.is_stepped(), "{instance}: {native:?}");
    let mut model = v1.run_model(instance, scenario).unwrap_or_else(|error| panic!("{instance}: {error}"));
    if let Some(diff) = v1.mismatch(&mut native, &mut model, flags) {
        panic!("{instance}\nCPU differs from the model\n{diff}\n{}", print_ir(&v1.func));
    }
}

fn check_step(v1: &mut V1, bytes: &[u8], set_up: impl FnOnce(&mut Scenario, Layout)) {
    let layout = v1.layout();
    let instance = instance(layout, bytes);
    assert_eq!(instance.bytes, bytes);
    let mut scenario = scenario(layout, bytes);
    set_up(&mut scenario, layout);
    assert_eq!(v1.lift(&instance, false), Lifted::Exact, "{instance}");
    let native = v1.runner.run(&scenario.state, &scenario.mem).expect("single-step");
    let undefined = flags::undefined_after(&instance.instruction, &scenario.state);
    assert_same(v1, &instance, &scenario, native, undefined);
}

#[test]
fn ia32_pusha_popa_match_the_cpu() {
    let Some(mut v1) = ia32_v1() else { return };
    let layout = v1.layout();
    let stack_order = [gpr::RDI, gpr::RSI, gpr::RBP, gpr::RSP, gpr::RBX, gpr::RDX, gpr::RCX, gpr::RAX];
    for (push_bytes, pop_bytes, width) in [
        (&[0x60][..], &[0x61][..], 4),
        (&[0x66, 0x60], &[0x66, 0x61], 2),
        // An address-size override does not change the implicit 32-bit stack address size.
        (&[0x67, 0x60], &[0x67, 0x61], 4),
        (&[0x67, 0x66, 0x60], &[0x67, 0x66, 0x61], 2),
    ] {
        let push = instance(layout, push_bytes);
        let pop = instance(layout, pop_bytes);
        for original_sp in [layout.rsp() as u32, 0] {
            let bottom = u64::from(original_sp.wrapping_sub(8 * width as u32));
            let mut s = scenario(layout, push_bytes);
            for (reg, value) in s.state.gpr[..8].iter_mut().enumerate() {
                *value = 0x1234_5678 + reg as u64 * 0x0102_0304;
            }
            s.state.gpr[gpr::RSP] = u64::from(original_sp);
            s.state.rflags = flag::CF | flag::OF | flag::DF;
            if original_sp == 0 {
                s.mem.map((1 << 32) - PAGE_SIZE, PAGE_SIZE, Perm::Rw).unwrap();
            }

            assert_eq!(v1.lift(&push, false), Lifted::Exact, "{push}");
            let native = v1.runner.run(&s.state, &s.mem).expect("push all registers");
            let mut expected = CpuState { rip: push.instruction.next_ip(), ..s.state.clone() };
            expected.gpr[gpr::RSP] = bottom;
            assert_eq!(native.state(), &expected);
            let mut stack = s.mem.clone();
            for (slot, &reg) in stack_order.iter().enumerate() {
                assert!(
                    stack.write(bottom + (slot * width) as u64, &s.state.gpr[reg].to_le_bytes()[..width])
                );
            }
            assert_eq!(native.mem(), s.mem.changes_to(&stack));
            assert_same(&mut v1, &push, &s, native, 0);

            // Use different register values and poison the saved-SP slot before popping.
            let saved = s.state.gpr;
            for value in &mut s.state.gpr[..8] {
                *value ^= 0xffff_ffff;
            }
            s.state.gpr[gpr::RSP] = bottom;
            s.mem = stack;
            assert!(s.mem.write(bottom + (3 * width) as u64, &[0xff; 4][..width]));
            assert!(s.mem.write(layout.rip(), pop_bytes));
            assert_eq!(v1.lift(&pop, false), Lifted::Exact, "{pop}");
            let native = v1.runner.run(&s.state, &s.mem).expect("pop all registers");
            let mut expected = CpuState { rip: pop.instruction.next_ip(), ..s.state.clone() };
            let mask = if width == 2 { 0xffff } else { 0xffff_ffff };
            for reg in stack_order {
                expected.gpr[reg] = (s.state.gpr[reg] & !mask) | (saved[reg] & mask);
            }
            expected.gpr[gpr::RSP] = u64::from(original_sp);
            assert_eq!(native.state(), &expected);
            assert!(native.mem().is_empty());
            assert_same(&mut v1, &pop, &s, native, 0);
        }
    }
}

#[test]
fn long_mode_pusha_popa_raise_invalid_opcode_on_the_cpu() {
    let mut runner = fd_testkit::skip_without_native!();
    let layout = Layout::default();
    for bytes in [&[0x60][..], &[0x61], &[0x66, 0x60], &[0x66, 0x61]] {
        let s = scenario(layout, bytes);
        let native = runner.run(&s.state, &s.mem).expect("single-step illegal opcode");
        assert_eq!(native.fault().map(|f| f.signal), Some(Signal::Ill), "{bytes:02x?}");
        assert_eq!(native.state(), &s.state);
        assert!(native.mem().is_empty());
    }
}

#[test]
fn ia32_registers_and_addresses_match_the_cpu() {
    let Some(mut v1) = ia32_v1() else { return };
    for eax in [0x7fff_ffff, 0xffff_ffff] {
        check_step(&mut v1, &[0x40], |s, _| {
            s.state.gpr[gpr::RAX] = eax;
            s.state.set_flag(flag::CF, true);
        });
    }
    // xchg ah, al
    check_step(&mut v1, &[0x86, 0xc4], |s, _| {
        s.state.gpr[gpr::RAX] = 0x12ab_cd34;
    });
    // mov edx,[eax+ecx], where the address wraps past 4 GiB into the data region.
    check_step(&mut v1, &[0x8b, 0x14, 0x08], |s, l| {
        s.state.gpr[gpr::RAX] = 0xffff_ffff;
        s.state.gpr[gpr::RCX] = l.data_mid() + 1;
        assert!(s.mem.write(l.data_mid(), &0x7654_3210u32.to_le_bytes()));
    });
    // addr16 lea eax,[bx+si]. The low 16 bits wrap, then the result is zero-extended.
    check_step(&mut v1, &[0x67, 0x8d, 0x00], |s, _| {
        s.state.gpr[gpr::RBX] = 0xaaaa_ffff;
        s.state.gpr[gpr::RSI] = 0xbbbb_0002;
    });
    // movq xmm0,[ecx] uses an eight-byte operand at a four-byte address.
    check_step(&mut v1, &[0xf3, 0x0f, 0x7e, 0x01], |s, l| {
        s.state.gpr[gpr::RCX] = l.data_mid();
        assert!(s.mem.write(l.data_mid(), &0x8877_6655_4433_2211u64.to_le_bytes()));
    });
}

#[test]
fn ia32_control_transfers_match_the_cpu() {
    let Some(mut v1) = ia32_v1() else { return };
    for zero in [false, true] {
        check_step(&mut v1, &[0x75, 0x04], |s, _| s.state.set_flag(flag::ZF, zero));
    }
    // The call changes EIP and pushes a four-byte return address. Call-to-next also pushes.
    for offset in [0, 16] {
        check_step(&mut v1, &[0xe8, offset, 0, 0, 0], |_, _| {});
    }
    for bytes in [&[0xc3][..], &[0xc2, 8, 0]] {
        check_step(&mut v1, bytes, |s, l| {
            assert!(s.mem.write(l.rsp(), &((l.rip() + 64) as u32).to_le_bytes()));
        });
    }
    // FF 25 disp32 is absolute in IA-32.
    let mut jump = vec![0xff, 0x25];
    jump.extend_from_slice(&(v1.layout().data_mid() as u32).to_le_bytes());
    check_step(&mut v1, &jump, |s, l| {
        assert!(s.mem.write(l.data_mid(), &((l.rip() - 64) as u32).to_le_bytes()));
    });
}

#[test]
fn ia32_fnstcw_and_fnstsw_ax_match_the_cpu_without_waiting() {
    let Some(mut v1) = ia32_v1() else { return };
    let layout = v1.layout();
    let sw_bytes = [0xdf, 0xe0]; // fnstsw ax
    let mut s = scenario(layout, &sw_bytes);
    s.state.gpr[gpr::RAX] = 0xface_1234;
    s.state.gpr[gpr::RBP] = layout.data_mid() - 1;
    s.state.gpr[gpr::RCX] = 3;
    s.state.rflags = flag::CF | flag::PF | flag::ZF;
    for (i, st) in s.state.x87.st.iter_mut().enumerate() {
        st[0] = i as u8;
        st[7..].copy_from_slice(&[0x80, 0xff, 0x3f]); // distinct finite 80-bit payloads
    }
    for (fcw, fsw, ftw) in [
        (0x037f, 0x0000, 0x00), // default environment, empty stack
        (0x0e7f, 0x6d00, 0xf1), // nondefault PC/RC, condition codes, nonzero TOP, sparse stack
        (0x037e, 0x8d81, 0x10), // pending unmasked invalid-operation, nonzero TOP
    ] {
        s.state.x87.fcw = fcw;
        s.state.x87.fsw = fsw;
        s.state.x87.ftw = ftw;
        let sw = instance(layout, &sw_bytes);
        assert_eq!(v1.lift(&sw, false), Lifted::Exact);
        s.mem = layout.memory(&sw_bytes);
        let native = v1.runner.run(&s.state, &s.mem).expect("fnstsw ax");
        let mut expected = s.state.clone();
        expected.rip += sw_bytes.len() as u64;
        expected.gpr[gpr::RAX] = 0xface_0000 | u64::from(fsw);
        assert_eq!(native.state(), &expected);
        assert!(native.mem().is_empty());
        assert_same(&mut v1, &sw, &s, native, 0);

        for (bytes, addr) in [
            ([0xd9, 0x7c, 0x24, 12], layout.rsp() + 12), // fnstcw [esp+12]
            ([0xd9, 0x7c, 0x4d, 0xfc], layout.data_mid() + 1), // fnstcw [ebp+ecx*2-4]
        ] {
            let cw = instance(layout, &bytes);
            assert_eq!(v1.lift(&cw, false), Lifted::Exact);
            s.mem = layout.memory(&bytes);
            assert!(s.mem.write(addr - 1, &[0xa5; 4]));
            let native = v1.runner.run(&s.state, &s.mem).expect("fnstcw m16");
            let expected = CpuState { rip: s.state.rip + bytes.len() as u64, ..s.state.clone() };
            assert_eq!(native.state(), &expected);
            assert_eq!(native.mem().len(), 2);
            let mut after = s.mem.clone();
            after.apply(native.mem());
            let [lo, hi] = fcw.to_le_bytes();
            assert_eq!(after.read(addr - 1, 4).unwrap(), &[0xa5, lo, hi, 0xa5]);
            assert_same(&mut v1, &cw, &s, native, 0);
        }
    }
}

const WAIT_FNSTSW: [u8; 3] = [0x9b, 0xdf, 0xe0];

fn assert_wait_matches_cpu(v1: &mut V1, s: &Scenario, pending: bool) {
    // The leading 9B of the assembler's FSTSW AX is a separate instruction.
    let wait = instance(v1.layout(), &WAIT_FNSTSW);
    assert_eq!(wait.bytes, [0x9b]);
    assert_eq!(v1.lift(&wait, false), Lifted::Exact);
    let mut native = v1.runner.run(&s.state, &s.mem).expect("wait before fnstsw ax");
    let mut model = v1.run_model(&wait, s).expect("modeled wait");
    let mut expected = s.state.clone();
    if pending {
        assert_eq!(native.fault().map(|f| f.signal), Some(Signal::Fpe));
    } else {
        assert!(native.is_stepped(), "{native:?}");
        expected.rip += 1;
        // C0..C3 are undefined only when WAIT completes, not when it faults.
        const CONDITION_CODES: u16 = 0x4700;
        expected.x87.fsw &= !CONDITION_CODES;
        for outcome in [&mut native, &mut model] {
            outcome.state_mut().x87.fsw &= !CONDITION_CODES;
        }
    }
    assert_eq!(native.state(), &expected);
    assert!(native.mem().is_empty());
    if let Some(diff) = v1.mismatch(&mut native, &mut model, 0) {
        panic!("{wait}\nCPU differs from the model\n{diff}\n{}", print_ir(&v1.func));
    }
}

#[test]
fn ia32_wait_matches_the_cpu_for_pending_and_masked_sticky_exceptions() {
    let Some(mut v1) = ia32_v1() else { return };
    let mut s = x87_stack_scenario(v1.layout(), &WAIT_FNSTSW);
    s.state.gpr[gpr::RAX] = 0xface_1234;
    s.state.rflags = flag::CF | flag::OF | flag::DF;
    for (top, ftw) in [(0, 0x00), (7, 0x87), (3, 0xff)] {
        s.state.x87.ftw = ftw;
        for bit in 0..6 {
            let sticky = 1 << bit;
            let other = 1 << ((bit + 1) % 6);
            for (mask, status, pending) in [
                (0x3f, sticky, false),                  // all masked
                (0x3f ^ other, sticky, false),          // unmasked and sticky types differ
                (0x3f ^ sticky, 0, false),              // unmasked but not sticky
                (0x3f ^ sticky, sticky | 0x8080, true), // unmasked sticky, ES and B set
            ] {
                s.state.x87.fcw = 0x0e40 | mask;
                s.state.x87.fsw = (top << 11) | 0x4700 | status;
                assert_wait_matches_cpu(&mut v1, &s, pending);
            }
        }
    }
}

#[test]
fn ia32_wait_delivers_a_deferred_fsqrt_exception() {
    let Some(mut v1) = ia32_v1() else { return };
    let layout = v1.layout();
    for pending in [false, true] {
        let mut s = x87_stack_scenario(layout, &WAIT_FNSTSW);
        s.state.rip -= 2;
        assert!(s.mem.write(s.state.rip, &[0xd9, 0xfa])); // fsqrt immediately before WAIT
        s.state.x87.st[0] = [0, 0, 0, 0, 0, 0, 0, 0x80, 0xff, 0xbf]; // -1.0
        if pending {
            s.state.x87.fcw &= !1; // unmask invalid operation
        }
        let native = v1.runner.run(&s.state, &s.mem).expect("fsqrt of -1.0");
        assert!(native.is_stepped(), "{native:?}");
        assert_eq!(native.state().rip, layout.rip());
        assert_eq!(native.state().x87.fsw & 0x8081, if pending { 0x8081 } else { 1 });
        s.state = native.state().clone();
        assert_wait_matches_cpu(&mut v1, &s, pending);
    }
}

#[test]
fn ia32_fnstcw_unmapped_destination_fault_matches_the_cpu() {
    let Some(mut v1) = ia32_v1() else { return };
    let bytes = [0xd9, 0x38]; // fnstcw [eax]; EAX is zero
    let layout = v1.layout();
    let mut s = scenario(layout, &bytes);
    // No-wait ignores the pending x87 exception, but the ordinary memory access still faults.
    s.state.x87.fcw = 0x037e;
    s.state.x87.fsw = 0x8d81;
    let cw = instance(layout, &bytes);
    assert_eq!(v1.lift(&cw, false), Lifted::Exact);
    let mut native = v1.runner.run(&s.state, &s.mem).expect("fnstcw to unmapped address");
    assert_eq!(native.fault().map(|f| (f.signal, f.addr)), Some((Signal::Segv, Some(0))));
    assert_eq!(native.state(), &s.state);
    assert!(native.mem().is_empty());
    let mut model = v1.run_model(&cw, &s).expect("modeled fnstcw");
    assert_eq!(v1.mismatch(&mut native, &mut model, 0), None);
}

// A verified, test-only register-form model for a single fixture, not a lifter implementation.
fn check_x87_model(
    v1: &mut V1,
    ins: &Instance,
    s: &Scenario,
    undefined_fsw: u16,
    emit: impl FnOnce(&mut Builder<'_>),
) -> Outcome {
    v1.func.clear();
    let mut b = Builder::new(&mut v1.func);
    let entry = b.new_block();
    b.switch_to(entry);
    b.set_va(Va(ins.instruction.ip()));
    emit(&mut b);
    b.set_va(Va(ins.instruction.next_ip()));
    b.trap(TrapKind::Breakpoint);
    fd_ir::verify(&v1.func).expect("test model verifies");

    let native = v1.runner.run(&s.state, &s.mem).expect("single-step x87 fixture");
    assert!(native.is_stepped(), "{ins}: {native:?}");
    let mut observed = native.clone();
    let mut model = v1.run_model(ins, s).expect("test model runs");
    for outcome in [&mut observed, &mut model] {
        outcome.state_mut().x87.fsw &= !undefined_fsw;
    }
    if let Some(diff) = v1.mismatch(&mut observed, &mut model, 0) {
        panic!("{ins}\nCPU differs from the test model\n{diff}\n{}", print_ir(&v1.func));
    }
    native
}

fn x87_stack_scenario(layout: Layout, bytes: &[u8]) -> Scenario {
    let mut s = scenario(layout, bytes);
    s.state.x87.fsw = 7 << 11;
    s.state.x87.ftw = 0x87; // Physical R7, R0, R1 and R2 are occupied.
    for (i, st) in s.state.x87.st.iter_mut().enumerate() {
        st[0] = i as u8 + 1;
        st[7..].copy_from_slice(&[0x80, 0xff, 0x3f]);
    }
    s.state.x87.st[2] = [0, 0, 0, 0, 0, 0, 0, 0, 0, 0x80]; // -0 in R1
    s.state.x87.st[3] = [0, 0, 0, 0, 0, 0, 0, 0x80, 0xff, 0x7f]; // +inf in R2
    s
}

#[test]
fn ia32_fincstp_wraps_top_without_physical_payload_writes() {
    let Some(mut v1) = ia32_v1() else { return };
    let layout = v1.layout();
    const C0_C2_C3: u16 = 0x4500;

    let bytes = [0xd9, 0xf7]; // fincstp: TOP wraps from 7 to 0 without changing physical registers.
    let s = x87_stack_scenario(layout, &bytes);
    let native = check_x87_model(&mut v1, &instance(layout, &bytes), &s, C0_C2_C3, |b| {
        let sw = b.get_reg(regs::FPSW);
        let keep = b.iconst(Ty::I16, !0x3a00u16 as u64); // Clear TOP and C1 for this fixture.
        let sw = b.and(sw, keep);
        b.set_reg(regs::FPSW, sw);
    });
    let mut st = s.state.x87.st;
    st.rotate_left(1);
    assert_eq!(native.state().x87.top(), 0);
    assert_eq!(native.state().x87.st, st);
    assert_eq!(native.state().x87.ftw, 0x87);
}

#[test]
fn ia32_x87_tag_seed_and_occupancy_match_the_cpu() {
    let Some(mut v1) = ia32_v1() else { return };
    let layout = v1.layout();
    let bytes = [0xd9, 0x30]; // fnstenv [eax], 28-byte legacy environment (full tag at +8).
    let mut s = x87_stack_scenario(layout, &bytes);
    let addr = layout.data_mid();
    s.state.gpr[gpr::RAX] = addr;
    let native = v1.runner.run(&s.state, &s.mem).expect("read the fixture's full tags");
    assert!(native.is_stepped(), "{native:?}");
    s.mem.apply(native.mem());
    let tags = u16::from_le_bytes(s.mem.read(addr + 8, 2).unwrap().try_into().unwrap());
    assert_eq!(tags, 0x3fe4);
    assert_eq!(reg_state(Mode::Ia32, &s.state).get(regs::FPTW).low_u64(), u64::from(tags));

    let bytes = [0xdd, 0xc2]; // ffree st(2): mark physical R1 empty, without writing its payload.
    let s = x87_stack_scenario(layout, &bytes);
    let native = check_x87_model(&mut v1, &instance(layout, &bytes), &s, 0x4700, |b| {
        let tags = b.get_reg(regs::FPTW);
        let empty = b.iconst(Ty::bits_of(2), 3);
        let tags = b.insert(tags, empty, 2);
        b.set_reg(regs::FPTW, tags);
    });
    assert_eq!(native.state().x87.ftw, 0x85);
    assert_eq!(native.state().x87.st, s.state.x87.st);
}

#[test]
fn ia32_fldcw_output_and_pending_exception_order_on_the_cpu() {
    let Some(mut v1) = ia32_v1() else { return };
    let layout = v1.layout();
    let bytes = [0xd9, 0x28, 0x9b]; // fldcw [eax]; wait
    let ins = instance(layout, &bytes);
    let mut s = x87_stack_scenario(layout, &bytes);
    let addr = layout.data_mid();
    s.state.gpr[gpr::RAX] = addr;
    assert!(s.mem.write(addr, &0x077eu16.to_le_bytes())); // Round down, unmask invalid operation.
    assert_eq!(v1.lift(&ins, false), Lifted::Unknown);
    // For a canonical word and no sticky exceptions the test model only writes FCW. This is
    // not valid for arbitrary operands or starting states.
    let native = check_x87_model(&mut v1, &ins, &s, 0x4700, |b| {
        let addr = b.get_reg(regs::RAX);
        let cw = b.load(Ty::I16, addr);
        b.set_reg(regs::FPCW, cw);
    });
    assert_eq!(native.state().x87.fcw, 0x077e);

    s.state.x87.fsw |= 1; // Sticky invalid operation, masked in the old control word.
    let native = v1.runner.run(&s.state, &s.mem).expect("fldcw unmasks the sticky exception");
    assert!(native.is_stepped(), "{native:?}");
    assert_eq!(native.state().x87.fcw, 0x077e);
    let wait = v1.runner.run(native.state(), &s.mem).expect("wait checks the newly unmasked exception");
    assert_eq!(wait.fault().map(|f| f.signal), Some(Signal::Fpe));

    // Re-execute FLDCW with the now pending exception and an unmapped operand. #MF wins over
    // the memory fault; in particular FLDCW cannot simply load a new word to mask the exception.
    s.state = native.state().clone();
    s.state.rip = layout.rip();
    s.state.gpr[gpr::RAX] = 0;
    let pending = v1.runner.run(&s.state, &s.mem).expect("fldcw with already pending exception");
    assert_eq!(pending.fault().map(|f| f.signal), Some(Signal::Fpe));
    assert_eq!(pending.state(), &s.state);
    assert!(pending.mem().is_empty());
}

// FPU condition codes C0, C2 and C3 are undefined after FLD and FSTP.
const X87_C0_C2_C3: u16 = 0x4500;

fn assert_x87_load_matches_cpu(v1: &mut V1, ins: &Instance, s: &Scenario) -> Outcome {
    let native = v1.runner.run(&s.state, &s.mem).expect("single-step x87 load");
    let mut observed = native.clone();
    let mut model = v1.run_model(ins, s).expect("modeled x87 load");
    if native.is_stepped() {
        for outcome in [&mut observed, &mut model] {
            outcome.state_mut().x87.fsw &= !X87_C0_C2_C3;
        }
    }
    if let Some(diff) = v1.mismatch(&mut observed, &mut model, 0) {
        panic!("{ins}\nCPU differs from the model\n{diff}\n{}", print_ir(&v1.func));
    }
    native
}

#[test]
fn ia32_fld_m32_converts_exact_payloads_and_full_tags() {
    let Some(mut v1) = ia32_v1() else { return };
    let layout = v1.layout();
    let bytes = [0xd9, 0x45, 0xf0, 0xd9, 0x31]; // fld [ebp-16]; fnstenv [ecx]
    let fld = instance(layout, &bytes);
    assert_eq!(v1.lift(&fld, false), Lifted::Exact);
    let mut s = x87_stack_scenario(layout, &bytes);
    let addr = layout.data_mid() + 1; // An unaligned but mapped operand.
    s.state.gpr[gpr::RBP] = addr + 16;
    s.state.gpr[gpr::RCX] = layout.data_mid() + 64;
    s.state.rflags = flag::CF | flag::OF | flag::DF;
    s.state.mxcsr |= (1 << 6) | (1 << 15); // DAZ and FTZ do not affect x87.
    let cases: [(u32, u16, u64, u16); _] = [
        // Binary32, extended sign/exponent, extended significand, newly raised sticky flags.
        (0x0000_0000, 0x0000, 0x0000_0000_0000_0000, 0),
        (0x8000_0000, 0x8000, 0x0000_0000_0000_0000, 0),
        (0x3f80_0001, 0x3fff, 0x8000_0100_0000_0000, 0),
        (0xbfab_cdef, 0xbfff, 0xabcd_ef00_0000_0000, 0),
        (0x0080_0000, 0x3f81, 0x8000_0000_0000_0000, 0),
        (0x7f7f_ffff, 0x407e, 0xffff_ff00_0000_0000, 0),
        (0x0000_0001, 0x3f6a, 0x8000_0000_0000_0000, 2),
        (0x807f_ffff, 0xbf80, 0xffff_fe00_0000_0000, 2),
        (0x7f80_0000, 0x7fff, 0x8000_0000_0000_0000, 0),
        (0xff80_0000, 0xffff, 0x8000_0000_0000_0000, 0),
        (0x7fc0_0001, 0x7fff, 0xc000_0100_0000_0000, 0),
        (0xffc0_2001, 0xffff, 0xc020_0100_0000_0000, 0),
        (0x7f80_2001, 0x7fff, 0xc020_0100_0000_0000, 1),
        (0xffbf_ffff, 0xffff, 0xffff_ff00_0000_0000, 1),
    ];
    for (input, exponent, significand, raised) in cases {
        assert!(s.mem.write(addr, &input.to_le_bytes()));
        for top in 0u16..8 {
            let new_top = top.wrapping_sub(1) & 7;
            s.state.x87.ftw = 0x95 & !(1 << new_top);
            s.state.x87.fsw = (top << 11) | 0x4728; // Masked OE/PE and all condition codes seeded.
            // Vary both PC and RC; the widening is exact in every mode.
            s.state.x87.fcw = 0x007f | ((top & 3) << 10) | ((top & 2) << 8);
            let native = assert_x87_load_matches_cpu(&mut v1, &fld, &s);
            assert!(native.is_stepped(), "{native:?}");
            let x87 = &native.state().x87;
            assert_eq!(x87.fsw & !X87_C0_C2_C3, (new_top << 11) | 0x28 | raised);
            assert_eq!(x87.ftw, s.state.x87.ftw | (1 << new_top));
            assert_eq!(x87.st[0][..8], significand.to_le_bytes(), "input {input:08x}");
            assert_eq!(x87.st[0][8..], exponent.to_le_bytes(), "input {input:08x}");

            // FXSAVE only reports occupancy. Read the hardware's full tags with FNSTENV.
            let env = v1.runner.run(native.state(), &s.mem).expect("snapshot post-fld tags");
            assert!(env.is_stepped(), "{env:?}");
            let mut mem = s.mem.clone();
            mem.apply(env.mem());
            let tags = mem.read(s.state.gpr[gpr::RCX] + 8, 2).unwrap();
            let tags = u16::from_le_bytes(tags.try_into().unwrap());
            assert_eq!(v1.result_register(regs::FPTW).low_u64(), u64::from(tags));
        }
    }
}

#[test]
fn ia32_fild_m32_preserves_the_full_signed_integer_at_every_top() {
    let Some(mut v1) = ia32_v1() else { return };
    let layout = v1.layout();
    let bytes = [0xdb, 0x04, 0x24, 0xd9, 0x31]; // fild [esp]; fnstenv [ecx]
    let fild = instance(layout, &bytes);
    assert_eq!(v1.lift(&fild, false), Lifted::Exact);
    let mut s = x87_stack_scenario(layout, &bytes);
    s.state.gpr[gpr::RCX] = layout.data_mid();
    let cases: [(i32, u16, u64); _] = [
        (0, 0, 0),
        (1, 0x3fff, 0x8000_0000_0000_0000),
        (-3, 0xc000, 0xc000_0000_0000_0000),
        (16_777_217, 0x4017, 0x8000_0080_0000_0000),
        (i32::MAX, 0x401d, 0xffff_fffe_0000_0000),
        (i32::MIN, 0xc01e, 0x8000_0000_0000_0000),
    ];
    for (input, exponent, significand) in cases {
        assert!(s.mem.write(layout.rsp(), &input.to_le_bytes()));
        for top in 0u16..8 {
            let new_top = top.wrapping_sub(1) & 7;
            s.state.x87.fsw = (top << 11) | 0x4728;
            s.state.x87.ftw = 0x95 & !(1 << new_top);
            // Vary precision and rounding. Integer loading is exact even at single precision.
            s.state.x87.fcw = 0x007f | ((top & 3) << 10) | ((top & 2) << 8);
            let native = assert_x87_load_matches_cpu(&mut v1, &fild, &s);
            assert!(native.is_stepped(), "{native:?}");
            let x87 = &native.state().x87;
            assert_eq!(x87.fsw & !X87_C0_C2_C3, (new_top << 11) | 0x28);
            assert_eq!(x87.st[0][..8], significand.to_le_bytes(), "input {input}");
            assert_eq!(x87.st[0][8..], exponent.to_le_bytes(), "input {input}");

            let env = v1.runner.run(native.state(), &s.mem).expect("snapshot post-fild tags");
            assert!(env.is_stepped(), "{env:?}");
            let mut mem = s.mem.clone();
            mem.apply(env.mem());
            let tags = mem.read(s.state.gpr[gpr::RCX] + 8, 2).unwrap();
            let tags = u16::from_le_bytes(tags.try_into().unwrap());
            assert_eq!(v1.result_register(regs::FPTW).low_u64(), u64::from(tags));
        }
    }

    s.state.x87.ftw = 0xff;
    s.state.x87.fsw = 0;
    for cw in [0x037e, 0x037f] {
        s.state.x87.fcw = cw;
        assert!(assert_x87_load_matches_cpu(&mut v1, &fild, &s).is_stepped());
    }
}

#[test]
fn ia32_fld_m32_stack_overflow_takes_precedence_over_operand_exceptions() {
    let Some(mut v1) = ia32_v1() else { return };
    let layout = v1.layout();
    let bytes = [0xd9, 0x44, 0x24, 8]; // fld [esp+8]
    let fld = instance(layout, &bytes);
    assert_eq!(v1.lift(&fld, false), Lifted::Exact);
    let mut s = x87_stack_scenario(layout, &bytes);
    for (top, ftw) in [(0u16, 0x80), (7, 0xff), (4, 0x08)] {
        s.state.x87.fsw = (top << 11) | 0x4524; // C1 starts clear; masked ZE and PE already sticky.
        s.state.x87.ftw = ftw; // The destination is occupied even if other slots are empty.
        for input in [0x3f80_0000u32, 0x7f80_0001, 0x0000_0001] {
            assert!(s.mem.write(layout.rsp() + 8, &input.to_le_bytes()));
            for unmask in 0..4 {
                s.state.x87.fcw = 0x037f & !unmask;
                let native = assert_x87_load_matches_cpu(&mut v1, &fld, &s);
                assert!(native.is_stepped(), "{native:?}");
                let x87 = &native.state().x87;
                let old_tags = reg_state(Mode::Ia32, &s.state).get(regs::FPTW).low_u64();
                let new_top = top.wrapping_sub(1) & 7;
                let (top, pending, tags) = if unmask & 1 == 0 {
                    assert_eq!(x87.st[0], [0, 0, 0, 0, 0, 0, 0, 0xc0, 0xff, 0xff]);
                    let shift = 2 * new_top;
                    (new_top, 0, (old_tags & !(3 << shift)) | (2 << shift))
                } else {
                    assert_eq!(x87.st, s.state.x87.st);
                    (top, 0x8080, old_tags)
                };
                assert_eq!(x87.fsw & !X87_C0_C2_C3, (top << 11) | 0x0265 | pending);
                assert_eq!(x87.ftw, ftw);
                assert_eq!(v1.result_register(regs::FPTW).low_u64(), tags);
            }
        }
    }
}

#[test]
fn ia32_fld_m32_defers_new_unmasked_exceptions_until_wait() {
    let Some(mut v1) = ia32_v1() else { return };
    let layout = v1.layout();
    let bytes = [0xd9, 0x00, 0x9b]; // fld [eax]; wait
    let fld = instance(layout, &bytes);
    let mut s = x87_stack_scenario(layout, &bytes);
    s.state.gpr[gpr::RAX] = layout.data_mid();
    for (input, exception, overflow, pushed) in [
        (0x7f80_0001u32, 1, false, false), // Unmasked signaling NaN suppresses the push.
        (0x0000_0001, 2, false, true),     // Unmasked denormal still pushes a normalized value.
        (0x3f80_0000, 1, true, false),     // Unmasked overflow suppresses the push.
    ] {
        assert!(s.mem.write(layout.data_mid(), &input.to_le_bytes()));
        s.state.x87.fsw = (7 << 11) | 0x4700;
        s.state.x87.ftw = if overflow { 0xc7 } else { 0x87 };
        s.state.x87.fcw = 0x037f & !exception;
        assert_eq!(v1.lift(&fld, false), Lifted::Exact);
        let first = assert_x87_load_matches_cpu(&mut v1, &fld, &s);
        assert!(first.is_stepped(), "{first:?}");
        let top = if pushed { 6 } else { 7 };
        let overflow_bits = if overflow { 0x0240 } else { 0 };
        assert_eq!(first.state().x87.fsw & !X87_C0_C2_C3, (top << 11) | 0x8080 | exception | overflow_bits);
        if !pushed {
            assert_eq!(first.state().x87.st, s.state.x87.st);
        }

        let mut native = v1.runner.run(first.state(), &s.mem).expect("deferred fld exception");
        assert_eq!(native.fault().map(|f| f.signal), Some(Signal::Fpe));
        assert_eq!(native.state(), first.state());
        assert_eq!(native.state().rip, layout.rip() + 2);
        v1.lift_sequence(&bytes);
        let mut model = v1.run_model(&fld, &s).expect("modeled fld followed by wait");
        for outcome in [&mut native, &mut model] {
            outcome.state_mut().x87.fsw &= !X87_C0_C2_C3; // Undefined by the earlier successful FLD.
        }
        assert_eq!(v1.mismatch(&mut native, &mut model, 0), None);
    }
}

#[test]
fn ia32_fld_m32_orders_pending_exception_and_operand_fault_before_the_push() {
    let Some(mut v1) = ia32_v1() else { return };
    let layout = v1.layout();
    let bytes = [0xd9, 0x00]; // fld [eax]
    let fld = instance(layout, &bytes);
    assert_eq!(v1.lift(&fld, false), Lifted::Exact);
    let mut s = x87_stack_scenario(layout, &bytes);
    for (pending, addr, signal) in [
        (true, layout.data_mid(), Signal::Fpe),
        (true, 0, Signal::Fpe),
        (false, 0, Signal::Segv),
        (false, layout.data + layout.data_len - 2, Signal::Segv), // Only two bytes are mapped.
    ] {
        s.state.gpr[gpr::RAX] = addr;
        s.state.x87.fcw = 0x037e;
        s.state.x87.fsw = (7 << 11) | 0x4700 | if pending { 0x8081 } else { 0 };
        for ftw in [0x87, 0xc7] {
            // Neither a possible successful push nor overflow may happen on fault.
            s.state.x87.ftw = ftw;
            let native = assert_x87_load_matches_cpu(&mut v1, &fld, &s);
            assert_eq!(native.fault().map(|f| f.signal), Some(signal));
            assert_eq!(native.state(), &s.state);
            assert!(native.mem().is_empty());
        }
    }
}

// FXSAVE reports occupancy only. Restore V1's post-FLD CPU snapshot and use FNSTENV to read the
// full tag word without delivering a pending exception or replacing the V1 model result.
fn assert_fld_m64_full_tags(v1: &mut V1, s: &Scenario, native: &Outcome) -> u16 {
    let mut snapshot = native.state().clone();
    snapshot.rip += 1; // Skip WAIT to reach FNSTENV.
    let env = v1.runner.run(&snapshot, &s.mem).expect("read post-fld full tags");
    assert!(env.is_stepped(), "{env:?}");
    let mut mem = s.mem.clone();
    mem.apply(env.mem());
    let tags = mem.read(s.state.gpr[gpr::RCX] + 8, 2).unwrap();
    let tags = u16::from_le_bytes(tags.try_into().unwrap());
    assert_eq!(v1.result_register(regs::FPTW).low_u64(), u64::from(tags));
    tags
}

#[test]
fn ia32_fld_m64_converts_exact_payloads_and_full_tags() {
    let Some(mut v1) = ia32_v1() else { return };
    let layout = v1.layout();
    let bytes = [0xdd, 0x45, 0xf0, 0x9b, 0xd9, 0x31]; // fld [ebp-16]; wait; fnstenv [ecx]
    let fld = instance(layout, &bytes);
    assert_eq!(v1.lift(&fld, false), Lifted::Exact);
    let mut s = x87_stack_scenario(layout, &bytes);
    let addr = layout.data_mid() + 1;
    s.state.gpr[gpr::RBP] = addr + 16;
    s.state.gpr[gpr::RCX] = layout.data_mid() + 64;
    s.state.rflags = flag::CF | flag::OF | flag::DF;
    s.state.mxcsr |= (1 << 6) | (1 << 15); // DAZ and FTZ do not affect x87.
    let cases: [(u64, u16, u64, u16, u16); _] = [
        // Binary64, extended sign/exponent and significand, sticky flags, full tag class.
        (0x0000_0000_0000_0000, 0x0000, 0x0000_0000_0000_0000, 0, 1),
        (0x8000_0000_0000_0000, 0x8000, 0x0000_0000_0000_0000, 0, 1),
        (0x3ff0_0000_0000_0001, 0x3fff, 0x8000_0000_0000_0800, 0, 0),
        (0xbffa_bcde_f012_3456, 0xbfff, 0xd5e6_f780_91a2_b000, 0, 0),
        (0x0010_0000_0000_0000, 0x3c01, 0x8000_0000_0000_0000, 0, 0),
        (0x7fef_ffff_ffff_ffff, 0x43fe, 0xffff_ffff_ffff_f800, 0, 0),
        (0x0000_0000_0000_0001, 0x3bcd, 0x8000_0000_0000_0000, 2, 0),
        (0x0000_0000_0000_0003, 0x3bce, 0xc000_0000_0000_0000, 2, 0),
        (0x800f_ffff_ffff_ffff, 0xbc00, 0xffff_ffff_ffff_f000, 2, 0),
        (0x7ff0_0000_0000_0000, 0x7fff, 0x8000_0000_0000_0000, 0, 2),
        (0xfff0_0000_0000_0000, 0xffff, 0x8000_0000_0000_0000, 0, 2),
        (0x7ff8_0000_0000_0001, 0x7fff, 0xc000_0000_0000_0800, 0, 2),
        (0xfff8_0001_2345_6789, 0xffff, 0xc000_091a_2b3c_4800, 0, 2),
        (0x7ff0_0001_2345_6789, 0x7fff, 0xc000_091a_2b3c_4800, 1, 2),
        (0xfff7_ffff_ffff_ffff, 0xffff, 0xffff_ffff_ffff_f800, 1, 2),
    ];
    for (input, exponent, significand, raised, tag) in cases {
        assert!(s.mem.write(addr, &input.to_le_bytes()));
        for top in 0u16..8 {
            let new_top = top.wrapping_sub(1) & 7;
            s.state.x87.ftw = 0x95 & !(1 << new_top);
            s.state.x87.fsw = (top << 11) | 0x4728;
            // Vary both PC and RC; the widening is exact in every mode.
            let precision = [0, 2, 3][usize::from(top) % 3];
            s.state.x87.fcw = 0x007f | ((top & 3) << 10) | (precision << 8);
            let native = assert_x87_load_matches_cpu(&mut v1, &fld, &s);
            assert!(native.is_stepped(), "{native:?}");
            let x87 = &native.state().x87;
            assert_eq!(x87.fsw & !X87_C0_C2_C3, (new_top << 11) | 0x28 | raised);
            assert_eq!(x87.ftw, s.state.x87.ftw | (1 << new_top));
            assert_eq!(x87.st[0][..8], significand.to_le_bytes(), "input {input:016x}");
            assert_eq!(x87.st[0][8..], exponent.to_le_bytes(), "input {input:016x}");
            let tags = assert_fld_m64_full_tags(&mut v1, &s, &native);
            assert_eq!((tags >> (2 * new_top)) & 3, tag, "input {input:016x}");
        }
    }
}

#[test]
fn ia32_fld_m64_stack_overflow_precedes_operand_exceptions_and_wait_delivers_them() {
    let Some(mut v1) = ia32_v1() else { return };
    let layout = v1.layout();
    let bytes = [0xdd, 0x00, 0x9b, 0xd9, 0x31]; // fld [eax]; wait; fnstenv [ecx]
    let fld = instance(layout, &bytes);
    let mut s = x87_stack_scenario(layout, &bytes);
    s.state.gpr[gpr::RAX] = layout.data_mid();
    s.state.gpr[gpr::RCX] = layout.data_mid() + 64;
    let top = 7;
    let new_top = 6;
    for (input, operand_exception) in
        [(0x3ff0_0000_0000_0000u64, 0), (0x7ff0_0000_0000_0001, 1), (0x0000_0000_0000_0001, 2)]
    {
        assert!(s.mem.write(layout.data_mid(), &input.to_le_bytes()));
        for overflow in [false, true] {
            s.state.x87.ftw = if overflow { 0xc7 } else { 0x87 };
            s.state.x87.fsw = (top << 11) | 0x4524; // Masked ZE/PE already sticky.
            for unmask in 0..4 {
                s.state.x87.fcw = 0x037f & !unmask;
                assert_eq!(v1.lift(&fld, false), Lifted::Exact);
                let first = assert_x87_load_matches_cpu(&mut v1, &fld, &s);
                assert!(first.is_stepped(), "{first:?}");
                let raised = if overflow { 1 } else { operand_exception };
                let pending = raised & unmask != 0;
                let pushed = !(pending && raised == 1);
                let expected_top = if pushed { new_top } else { top };
                let overflow_status = if overflow { 0x0240 } else { 0 };
                let pending_status = if pending { 0x8080 } else { 0 };
                let x87 = &first.state().x87;
                assert_eq!(
                    x87.fsw & !X87_C0_C2_C3,
                    (expected_top << 11) | 0x24 | overflow_status | pending_status | raised
                );
                if pushed && overflow {
                    assert_eq!(x87.st[0], X87_INDEFINITE);
                } else if !pushed {
                    assert_eq!(x87.st, s.state.x87.st);
                }
                let tags = assert_fld_m64_full_tags(&mut v1, &s, &first);
                let old_tags = reg_state(Mode::Ia32, &s.state).get(regs::FPTW).low_u64() as u16;
                let expected_tags = if pushed {
                    let tag = if overflow || operand_exception == 1 { 2 } else { 0 };
                    let shift = 2 * new_top;
                    (old_tags & !(3 << shift)) | (tag << shift)
                } else {
                    old_tags
                };
                assert_eq!(tags, expected_tags);

                if pending {
                    let mut native = v1.runner.run(first.state(), &s.mem).expect("deferred fld exception");
                    assert_eq!(native.fault().map(|f| f.signal), Some(Signal::Fpe));
                    assert_eq!(native.state(), first.state());
                    assert_eq!(native.state().rip, layout.rip() + 2);
                    v1.lift_sequence(&bytes[..3]);
                    let mut model = v1.run_model(&fld, &s).expect("modeled fld followed by wait");
                    for outcome in [&mut native, &mut model] {
                        outcome.state_mut().x87.fsw &= !X87_C0_C2_C3;
                    }
                    assert_eq!(v1.mismatch(&mut native, &mut model, 0), None);
                }
            }
        }
    }
}

#[test]
fn ia32_fld_m64_orders_pending_exception_and_eight_byte_operand_fault_before_the_push() {
    let Some(mut v1) = ia32_v1() else { return };
    let layout = v1.layout();
    let bytes = [0xdd, 0x00]; // fld [eax]
    let fld = instance(layout, &bytes);
    assert_eq!(v1.lift(&fld, false), Lifted::Exact);
    let mut s = x87_stack_scenario(layout, &bytes);
    let partial = layout.data + layout.data_len - 4; // Would succeed for a four-byte load.
    for (pending, addr, signal) in [
        (true, layout.data_mid(), Signal::Fpe),
        (true, partial, Signal::Fpe),
        (false, partial, Signal::Segv),
        (false, 0, Signal::Segv),
    ] {
        s.state.gpr[gpr::RAX] = addr;
        s.state.x87.fcw = 0x037e;
        s.state.x87.fsw = (7 << 11) | 0x4700 | if pending { 0x8081 } else { 0 };
        for ftw in [0x87, 0xc7] {
            s.state.x87.ftw = ftw;
            let native = assert_x87_load_matches_cpu(&mut v1, &fld, &s);
            assert_eq!(native.fault().map(|f| f.signal), Some(signal));
            assert_eq!(native.state(), &s.state);
            assert!(native.mem().is_empty());
        }
    }
}

const X87_INDEFINITE: [u8; 10] = [0, 0, 0, 0, 0, 0, 0, 0xc0, 0xff, 0xff];

// The following WAIT observes newly deferred exceptions; the no-wait FNSTENV reads the full tag
// word even at fault. It is stepped separately and is not included in the modeled instruction.
fn x87_register_form_scenario(layout: Layout, bytes: [u8; 2]) -> Scenario {
    let mut s = scenario(layout, &[bytes[0], bytes[1], 0x9b, 0xd9, 0x31]); // op; wait; fnstenv [ecx]
    s.state.gpr[gpr::RCX] = layout.data_mid();
    s.state.gpr[gpr::RAX] = 0xface_1234;
    s.state.rflags = flag::CF | flag::OF | flag::DF;
    s
}

fn seed_x87_register_form(s: &mut Scenario, top: u16, ftw: u8, fcw: u16, status: u16) {
    const PAYLOADS: [[u8; 10]; 8] = [
        [0x12, 0x34, 0x56, 0x78, 0x9a, 0xbc, 0xde, 0xf0, 0x12, 0xc0], // finite normal
        [0, 0, 0, 0, 0, 0, 0, 0, 0, 0x80],                            // -0
        [0, 0, 0, 0, 0, 0, 0, 0x80, 0xff, 0x7f],                      // infinity
        [0xf8, 0x76, 0x54, 0x32, 0x10, 0xab, 0xcd, 0xde, 0xff, 0xff], // quiet NaN
        [0x87, 0x65, 0x43, 0x21, 0x0f, 0xba, 0xdc, 0x81, 0xff, 0x7f], // signaling NaN
        [0xab, 0xcc, 0x09, 0x70, 0xdf, 0x91, 0x39, 0x05, 0, 0],       // denormal
        [0xe3, 0x9a, 0x67, 0x20, 0x08, 0x91, 0x23, 0x4a, 0xf0, 0x3f], // unsupported unnormal
        [0xc6, 0x32, 0x8a, 0x76, 0x07, 0xd5, 0x14, 0x88, 0, 0],       // pseudo-denormal
    ];
    s.state.x87.st = PAYLOADS;
    s.state.x87.st.rotate_left(usize::from(top));
    s.state.x87.ftw = ftw;
    s.state.x87.fcw = fcw;
    s.state.x87.fsw = (top << 11) | status;
}

// Exception masks and extra sticky status bits, including two distinct pending exceptions.
const X87_REGISTER_FORM_EXCEPTIONS: [(u16, u16); 6] =
    [(0x3f, 0), (0x3f, 0x0041), (0x3e, 0), (0x3d, 0), (0x3e, 0x8081), (0x3d, 0x8082)];

fn assert_x87_form_matches_cpu(
    v1: &mut V1,
    ins: &Instance,
    s: &Scenario,
    mut expected: CpuState,
    undefined_status: u16,
    uncertain_flags: u64,
) {
    let mut native = v1.runner.run(&s.state, &s.mem).expect("single-step x87 form");
    let mut snapshot = native.state().clone();
    let mut model = v1.run_model(ins, s).expect("modeled x87 form");
    let input = &s.state.x87;
    let stepped = expected.rip != s.state.rip;
    assert_eq!(native.is_stepped(), stepped, "{ins}, input {input:?}");
    if stepped {
        // Ignore undefined status bits only if the instruction executed.
        expected.x87.fsw &= !undefined_status;
        for outcome in [&mut native, &mut model] {
            outcome.state_mut().x87.fsw &= !undefined_status;
        }
    } else {
        assert_eq!(native.fault().map(|f| f.signal), Some(Signal::Fpe), "{ins}, input {input:?}");
    }
    let diff = native.state().diff(&expected).ignoring_flags(uncertain_flags);
    assert!(diff.is_empty(), "{ins}, input {input:?}: {diff}");
    assert!(native.mem().is_empty(), "{ins}, input {input:?}");
    if let Some(diff) = v1.mismatch(&mut native, &mut model, uncertain_flags) {
        panic!("{ins}, input {input:?}\nCPU differs from the model\n{diff}\n{}", print_ir(&v1.func));
    }

    // FXSAVE only reports occupancy. Read the CPU's full physical tag word with FNSTENV.
    snapshot.rip = ins.instruction.next_ip() + 1; // Skip WAIT, even when an exception is pending.
    let env = v1.runner.run(&snapshot, &s.mem).expect("read full tags with fnstenv");
    assert!(env.is_stepped(), "{ins}, input {input:?}: {env:?}");
    let mut mem = s.mem.clone();
    mem.apply(env.mem());
    let tags = mem.read(s.state.gpr[gpr::RCX] + 8, 2).unwrap();
    let tags = u16::from_le_bytes(tags.try_into().unwrap());
    assert_eq!(v1.result_register(regs::FPTW).low_u64(), u64::from(tags), "{ins}, input {input:?}");
}

// ST(i) is encoded by adding i to the second byte. DF F1 is the JC2 anchor at 0x00b05cd1.
const X87_COMPARE_FORMS: [([u8; 2], bool, bool); 4] = [
    ([0xdf, 0xf0], false, true),  // FCOMIP
    ([0xdb, 0xf0], false, false), // FCOMI
    ([0xdb, 0xe8], true, false),  // FUCOMI
    ([0xdf, 0xe8], true, true),   // FUCOMIP
];
const X87_COMPARE_UNORDERED: u64 = flag::CF | flag::PF | flag::ZF;
const X87_J: u64 = 1 << 63;

fn binary80((sign_exponent, significand): (u16, u64)) -> [u8; 10] {
    let mut payload = [0; 10];
    payload[..8].copy_from_slice(&significand.to_le_bytes());
    payload[8..].copy_from_slice(&sign_exponent.to_le_bytes());
    payload
}

fn assert_x87_compare_matches_cpu(
    v1: &mut V1,
    ins: &Instance,
    s: &Scenario,
    pop: bool,
    relation: u64,
    raised: u16,
) {
    let mut expected = s.state.clone();
    let mut uncertain_status = 0;
    let mut uncertain_flags = 0;
    if expected.x87.fsw & 0x0080 == 0 {
        expected.rip += 2;
        if raised & 0x0040 == 0 {
            uncertain_status = expected.x87.fsw & 0x0200; // Old C1=1 without underflow.
        }
        expected.x87.fsw = (expected.x87.fsw & !0x0200) | raised;
        expected.rflags = (expected.rflags & !flag::STATUS) | relation;
        if raised & !expected.x87.fcw & 3 != 0 {
            expected.x87.fsw |= 0x8080; // ES/B; no pop.
            // Intel and AMD do not guarantee the same comparison flags on these paths.
            uncertain_flags = X87_COMPARE_UNORDERED;
        } else if pop {
            let old_top = expected.x87.top();
            let new_top = ((old_top + 1) & 7) as u16;
            expected.x87.fsw = (expected.x87.fsw & !0x3800) | (new_top << 11);
            expected.x87.ftw &= !(1 << old_top);
            expected.x87.st.rotate_left(1); // Old payloads stay in their physical slots.
        }
    }
    assert_x87_form_matches_cpu(v1, ins, s, expected, uncertain_status, uncertain_flags);
}

#[test]
fn ia32_fcomi_forms_compare_pre_pop_logical_operands_and_handle_empty_slots() {
    let Some(mut v1) = ia32_v1() else { return };
    let layout = v1.layout();
    for ([opcode, base], _, pop) in X87_COMPARE_FORMS {
        for i in 0u8..8 {
            let bytes = [opcode, base + i];
            let ins = instance(layout, &bytes);
            assert_eq!(v1.lift(&ins, false), Lifted::Exact, "{ins}");
            let mut s = x87_register_form_scenario(layout, bytes);
            for top in 0u16..8 {
                let st0 = 1 << top;
                let sti = 1 << ((top + u16::from(i)) & 7);
                let other = 0xa5 & !(st0 | sti);
                for ftw in [other, other | st0, other | sti, other | st0 | sti] {
                    let occupied = ftw & (st0 | sti) == (st0 | sti);
                    for (masks, exceptions) in X87_REGISTER_FORM_EXCEPTIONS {
                        seed_x87_register_form(&mut s, top, ftw, 0x0340 | masks, 0x4728 | exceptions);
                        // Compare a denormal in the occupied slot against an empty slot to
                        // test that stack underflow wins, regardless of which operand is empty.
                        let (relation, raised) = if occupied {
                            s.state.x87.st[0] = binary80((0x3fff, X87_J));
                            if i == 0 {
                                (flag::ZF, 0)
                            } else {
                                s.state.x87.st[usize::from(i)] = binary80((0x3fff, X87_J + 1));
                                (flag::CF, 0)
                            }
                        } else {
                            s.state.x87.st[0] = binary80((0, 1));
                            s.state.x87.st[usize::from(i)] = binary80((0x8000, 2));
                            (X87_COMPARE_UNORDERED, 0x0041)
                        };
                        assert_x87_compare_matches_cpu(&mut v1, &ins, &s, pop, relation, raised);
                    }
                }
            }
        }
    }
}

#[test]
fn ia32_fcomi_forms_compare_binary80_edges() {
    let Some(mut v1) = ia32_v1() else { return };
    let layout = v1.layout();
    const J: u64 = X87_J;
    const ONE: (u16, u64) = (0x3fff, J);
    const INF: (u16, u64) = (0x7fff, J);
    const QNAN: (u16, u64) = (0xffff, J | (J >> 1));
    const SNAN: (u16, u64) = (0x7fff, J + 1);
    const DENORMAL: (u16, u64) = (0, 1);
    const POS_ZERO: (u16, u64) = (0, 0);
    const NEG_ZERO: (u16, u64) = (0x8000, 0);
    const GT: u64 = 0;
    const LT: u64 = flag::CF;
    const EQ: u64 = flag::ZF;
    const UN: u64 = X87_COMPARE_UNORDERED;
    for ([opcode, base], quiet, pop) in X87_COMPARE_FORMS {
        let bytes = [opcode, base + 1];
        let ins = instance(layout, &bytes);
        assert_eq!(v1.lift(&ins, false), Lifted::Exact, "{ins}");
        let mut s = x87_register_form_scenario(layout, bytes);
        s.state.mxcsr |= (1 << 6) | (1 << 15); // DAZ and FTZ do not affect x87.
        let qnan_ie = u16::from(!quiet);
        for (a, b, relation, raised) in [
            (ONE, ONE, EQ, 0),
            (ONE, (0x3fff, J + 1), LT, 0), // The bottom significand bit must participate.
            ((0xbfff, J + 1), (0xbfff, J), LT, 0),
            ((0xbfff, J), (0xbfff, J + 1), GT, 0),
            ((0xbfff, J), ONE, LT, 0),
            (ONE, (0xbfff, J), GT, 0),
            ((0x4000, J), (0x3fff, u64::MAX), GT, 0),
            (INF, (0x7ffe, u64::MAX), GT, 0),
            ((0xffff, J), (0xfffe, u64::MAX), LT, 0),
            (INF, INF, EQ, 0),
            (POS_ZERO, NEG_ZERO, EQ, 0),
            (NEG_ZERO, POS_ZERO, EQ, 0),
            (NEG_ZERO, NEG_ZERO, EQ, 0),
            (NEG_ZERO, ONE, LT, 0),
            (POS_ZERO, (0x8000, 1), GT, 2),
            (DENORMAL, POS_ZERO, GT, 2),
            (DENORMAL, DENORMAL, EQ, 2),
            ((0, J - 1), (1, J), LT, 2),
            ((0, J + 1), (1, J + 1), EQ, 2), // Pseudo-denormal equals its normal alias.
            ((0x8000, J + 1), (0x8001, J), LT, 2),
            (QNAN, ONE, UN, qnan_ie),
            (ONE, SNAN, UN, 1),
            (QNAN, DENORMAL, UN, qnan_ie),
            (DENORMAL, QNAN, UN, qnan_ie),
            (SNAN, DENORMAL, UN, 1),
            (QNAN, SNAN, UN, 1),
            ((0x1234, J - 1), ONE, UN, 1),   // Unnormal.
            (ONE, (0x4321, 0), UN, 1),       // Not a signed zero.
            (DENORMAL, (0x7fff, 0), UN, 1),  // Pseudo-infinity.
            ((0xffff, J >> 1), QNAN, UN, 1), // Pseudo-NaN, even with the quiet bit set.
        ] {
            for top in 0u16..8 {
                for unmask in [0, 1, 2, 3] {
                    let fcw = (0x007f & !unmask) | ((top & 3) << 10) | ([0, 2, 3][usize::from(top) % 3] << 8);
                    let status = 0x0028 | ((top & 1) * 0x0300) | ((top & 2) << 9) | ((top & 4) << 12);
                    seed_x87_register_form(&mut s, top, 0xff, fcw, status);
                    s.state.rflags = flag::STATUS | if top & 1 == 0 { flag::DF } else { 0 };
                    if top & 2 == 0 {
                        s.state.rflags &= !UN;
                    }
                    s.state.x87.st[0] = binary80(a);
                    s.state.x87.st[1] = binary80(b);
                    assert_x87_compare_matches_cpu(&mut v1, &ins, &s, pop, relation, raised);
                }
            }
        }
    }
}

#[test]
fn ia32_fcomi_forms_defer_unmasked_comparison_exceptions_until_wait() {
    let Some(mut v1) = ia32_v1() else { return };
    let layout = v1.layout();
    for ([opcode, base], _, _) in X87_COMPARE_FORMS {
        let bytes = [opcode, base + 1];
        let ins = instance(layout, &bytes);
        // LAHF and SETO are unreachable on fault but keep all six flags live at WAIT.
        let sequence = [bytes[0], bytes[1], 0x9b, 0x9f, 0x0f, 0x90, 0xc0];
        let mut s = scenario(layout, &sequence);
        s.state.rflags = flag::STATUS | flag::DF;
        v1.lift_sequence(&sequence);
        for (ftw, exception, operand) in [
            (0xff, 1, (0x7fff, X87_J + 1)), // Signaling NaN.
            (0xff, 2, (0, 1)),              // Denormal.
            (0x80, 1, (0, 1)),              // Empty ST(1), underflow takes priority.
        ] {
            seed_x87_register_form(&mut s, 7, ftw, 0x037f & !exception, 0x4528);
            s.state.x87.st[0] = binary80(operand);
            s.state.x87.st[1] = binary80((0x3fff, X87_J));
            let first = v1.runner.run(&s.state, &s.mem).expect("single-step comparison");
            assert!(first.is_stepped(), "{ins}: {first:?}");
            assert_eq!(first.state().rip, ins.instruction.next_ip());
            let mut native = v1.runner.run(first.state(), &s.mem).expect("deliver deferred x87 exception");
            assert_eq!(native.fault().map(|f| f.signal), Some(Signal::Fpe), "{ins}");
            assert_eq!(native.state(), first.state(), "{ins}");
            assert!(native.mem().is_empty(), "{ins}");
            let mut model = v1.run_model(&ins, &s).expect("modeled comparison followed by wait");
            assert_eq!(v1.mismatch(&mut native, &mut model, X87_COMPARE_UNORDERED), None, "{ins}");
        }
    }
}

const X87_GREATER: u16 = 0;
const X87_LESS: u16 = 0x0100;
const X87_EQUAL: u16 = 0x4000;
const X87_UNORDERED: u16 = X87_C0_C2_C3;

fn assert_x87_status_compare_matches_cpu(
    v1: &mut V1,
    ins: &Instance,
    s: &Scenario,
    relation: u16,
    raised: u16,
    pops: u16,
) {
    let mut expected = s.state.clone();
    let mut uncertain_status = 0;
    if expected.x87.fsw & 0x0080 == 0 {
        expected.rip = ins.instruction.next_ip();
        expected.x87.fsw = (expected.x87.fsw & !0x4700) | relation | raised;
        if raised & !expected.x87.fcw & 3 != 0 {
            expected.x87.fsw |= 0x8080;
            // Intel and AMD do not guarantee the same x87 comparison bits here.
            uncertain_status = X87_C0_C2_C3;
        } else {
            let top = (expected.x87.fsw >> 11) & 7;
            for i in 0..pops {
                expected.x87.ftw &= !(1 << ((top + i) & 7));
            }
            expected.x87.fsw = (expected.x87.fsw & !0x3800) | (((top + pops) & 7) << 11);
            expected.x87.st.rotate_left(usize::from(pops));
        }
    }
    assert_x87_form_matches_cpu(v1, ins, s, expected, uncertain_status, 0);
}

// DE D9 is used immediately before FNSTSW AX at JC2 0x00ba3747 and 0x00bcd239.
const FCOMPP: [u8; 2] = [0xde, 0xd9];
// JC2 0x00bd01f2: fcom dword [esp+4].
const FCOM_M32: [u8; 4] = [0xd8, 0x54, 0x24, 0x04];

#[test]
fn ia32_fcom_and_fcomp_sti_compare_pre_pop_operands_and_preserve_eflags() {
    let Some(mut v1) = ia32_v1() else { return };
    let layout = v1.layout();
    let one = (0x3fff, X87_J);
    let next = (0x3fff, X87_J + 1);
    let denormal = (0, 1);
    let qnan = (0x7fff, X87_J | (X87_J >> 1));
    let empty = 0x0041;
    // D8 D1 is the FCOM ST(1) at JC2 0x00bd0216. Also exercise aliasing ST(0) and wraparound.
    for (opcode, pops) in [(0xd0, 0), (0xd8, 1)] {
        for i in [0, 1, 4, 7] {
            let bytes = [0xd8, opcode + i];
            let ins = instance(layout, &bytes);
            assert_eq!(v1.lift(&ins, false), Lifted::Exact, "{ins}");
            let mut s = x87_register_form_scenario(layout, bytes);
            for top in 0..8 {
                let st0 = 1 << top;
                let sti = 1 << ((top + u16::from(i)) & 7);
                let other = 0xa5 & !(st0 | sti);
                let pair = st0 | sti;
                let cases = [
                    (pair, one, next, if i == 0 { X87_EQUAL } else { X87_LESS }, 0),
                    (pair, next, one, if i == 0 { X87_EQUAL } else { X87_GREATER }, 0),
                    (pair, denormal, one, if i == 0 { X87_EQUAL } else { X87_LESS }, 2),
                    (pair, qnan, denormal, X87_UNORDERED, 1),
                    (pair & !sti, denormal, one, X87_UNORDERED, empty),
                    (pair & !st0, one, denormal, X87_UNORDERED, empty),
                ];
                for (occupied, a, b, relation, raised) in cases {
                    for (masks, exceptions) in X87_REGISTER_FORM_EXCEPTIONS {
                        seed_x87_register_form(
                            &mut s,
                            top,
                            other | occupied,
                            0x0340 | masks,
                            0x4328 | exceptions,
                        );
                        s.state.x87.st[0] = binary80(a);
                        if i != 0 {
                            s.state.x87.st[usize::from(i)] = binary80(b);
                        }
                        s.state.rflags =
                            if top & 1 == 0 { flag::STATUS } else { flag::CF | flag::OF } | flag::DF;
                        assert_x87_status_compare_matches_cpu(&mut v1, &ins, &s, relation, raised, pops);
                    }
                }
            }
        }
    }
}

#[test]
fn ia32_fcom_m32_compares_exact_values_and_classifies_source_denormals() {
    let Some(mut v1) = ia32_v1() else { return };
    let layout = v1.layout();
    let bytes = [0xd8, 0x54, 0x24, 0x04, 0x9b, 0xd9, 0x31]; // fcom [esp+4]; wait; fnstenv [ecx]
    let ins = instance(layout, &FCOM_M32);
    assert_eq!(v1.lift(&ins, false), Lifted::Exact, "{ins}");
    let mut s = scenario(layout, &bytes);
    s.state.gpr[gpr::RCX] = layout.data_mid();
    s.state.gpr[gpr::RSP] += 1; // Unaligned but mapped.
    s.state.mxcsr |= (1 << 6) | (1 << 15); // DAZ and FTZ do not apply to x87.
    let addr = s.state.gpr[gpr::RSP] + 4;
    let one = (0x3fff, X87_J);
    let denormal80 = (0, 1);
    let qnan80 = (0x7fff, X87_J | (X87_J >> 1));
    let min_subnormal32 = 1;
    let snan32 = 0x7f80_0001;
    let cases: [(_, u32, _, _, _); _] = [
        // Binary80 ST(0), binary32 memory, empty ST(0), relation, sticky bits raised.
        ((0, 0), 0x8000_0000, false, X87_EQUAL, 0),
        ((0x3fff, X87_J + 1), 0x3f80_0000, false, X87_GREATER, 0),
        ((0x3fff, X87_J + (1 << 40)), 0x3f80_0001, false, X87_EQUAL, 0),
        ((0xbfff, X87_J + (1 << 40)), 0xbf80_0000, false, X87_LESS, 0),
        ((0x7fff, X87_J), 0x7f80_0000, false, X87_EQUAL, 0),
        (one, 0xff80_0000, false, X87_GREATER, 0),
        ((0, 0), min_subnormal32, false, X87_LESS, 2),
        ((0x3f6a, X87_J), min_subnormal32, false, X87_EQUAL, 2),
        ((0xbf80, 0x7fffff << 41), 0x807f_ffff, false, X87_EQUAL, 2),
        ((0x3f81, X87_J), 0x0080_0000, false, X87_EQUAL, 0),
        (denormal80, min_subnormal32, false, X87_LESS, 2),
        (denormal80, 0, false, X87_GREATER, 2),
        (denormal80, 0x7fc0_0000, false, X87_UNORDERED, 1),
        (one, snan32, false, X87_UNORDERED, 1),
        (qnan80, min_subnormal32, false, X87_UNORDERED, 1),
        ((1, X87_J - 1), min_subnormal32, false, X87_UNORDERED, 1),
        (one, min_subnormal32, true, X87_UNORDERED, 0x0041),
        (one, snan32, true, X87_UNORDERED, 0x0041),
    ];
    for top in 0..8 {
        let st0 = 1 << top;
        for (a, raw, empty, relation, raised) in cases {
            assert!(s.mem.write(addr, &raw.to_le_bytes()));
            for (masks, exceptions) in X87_REGISTER_FORM_EXCEPTIONS.into_iter().chain([(0x3c, 0)]) {
                let ftw = if empty { 0xa5 & !st0 } else { 0xa5 | st0 };
                seed_x87_register_form(&mut s, top, ftw, 0x0340 | masks, 0x4328 | exceptions);
                s.state.x87.st[0] = binary80(a);
                s.state.rflags = if top & 1 == 0 { flag::STATUS } else { flag::CF | flag::OF } | flag::DF;
                assert_x87_status_compare_matches_cpu(&mut v1, &ins, &s, relation, raised, 0);
            }
        }
    }
}

#[test]
fn ia32_fcom_m32_orders_pending_exception_and_operand_fault_before_compare() {
    let Some(mut v1) = ia32_v1() else { return };
    let layout = v1.layout();
    let ins = instance(layout, &FCOM_M32);
    assert_eq!(v1.lift(&ins, false), Lifted::Exact, "{ins}");
    let mut s = scenario(layout, &FCOM_M32);
    s.state.rflags = flag::STATUS | flag::DF;
    for (pending, addr, signal) in [
        (true, layout.data_mid(), Signal::Fpe),
        (true, layout.data + layout.data_len - 2, Signal::Fpe),
        (false, 0, Signal::Segv),
        (false, layout.data + layout.data_len - 2, Signal::Segv),
    ] {
        s.state.gpr[gpr::RSP] = u64::from((addr as u32).wrapping_sub(4));
        for ftw in [0x00, 0x80] {
            // A successful load would expose either stack underflow or an unsupported ST(0).
            seed_x87_register_form(&mut s, 7, ftw, 0x037e, 0x4728 | if pending { 0x8081 } else { 0 });
            s.state.x87.st[0] = binary80((0x3fff, X87_J - 1));
            let mut native = v1.runner.run(&s.state, &s.mem).expect("faulting fcom m32");
            assert_eq!(native.fault().map(|f| f.signal), Some(signal));
            assert_eq!(native.state(), &s.state);
            assert!(native.mem().is_empty());
            let mut model = v1.run_model(&ins, &s).expect("modeled fcom m32 fault");
            assert_eq!(v1.mismatch(&mut native, &mut model, 0), None, "{ins}, operand at {addr:#x}");
        }
    }
}

#[test]
fn ia32_fcompp_sets_x87_condition_bits_and_pops_both_physical_slots() {
    let Some(mut v1) = ia32_v1() else { return };
    let layout = v1.layout();
    let ins = instance(layout, &FCOMPP);
    assert_eq!(v1.lift(&ins, false), Lifted::Exact, "{ins}");
    let mut s = x87_register_form_scenario(layout, FCOMPP);
    const ONE: (u16, u64) = (0x3fff, X87_J);
    const DENORMAL: (u16, u64) = (0, 1);
    const QNAN: (u16, u64) = (0x7fff, X87_J | (X87_J >> 1));
    for top in 0u16..8 {
        let st0 = 1 << top;
        let st1 = 1 << ((top + 1) & 7);
        let other = 0xa5 & !(st0 | st1);
        for (occupied, a, b, relation, raised) in [
            (st0 | st1, ONE, (0x3fff, X87_J + 1), X87_LESS, 0),
            (st0 | st1, (0xbfff, X87_J), (0xbfff, X87_J + 1), X87_GREATER, 0),
            (st0 | st1, (0, 0), (0x8000, 0), X87_EQUAL, 0),
            (st0 | st1, (0x7fff, X87_J), ONE, X87_GREATER, 0),
            (st0 | st1, DENORMAL, ONE, X87_LESS, 2),
            (st0 | st1, ONE, DENORMAL, X87_GREATER, 2),
            (st0 | st1, (0, X87_J + 1), (1, X87_J + 1), X87_EQUAL, 2),
            (st0 | st1, QNAN, DENORMAL, X87_UNORDERED, 1),
            (st0 | st1, ONE, (0x7fff, X87_J + 1), X87_UNORDERED, 1),
            (st0 | st1, (0x4321, X87_J - 1), ONE, X87_UNORDERED, 1),
            (st0, DENORMAL, ONE, X87_UNORDERED, 0x0041),
            (st1, ONE, DENORMAL, X87_UNORDERED, 0x0041),
            (0, ONE, ONE, X87_UNORDERED, 0x0041),
        ] {
            for (masks, exceptions) in X87_REGISTER_FORM_EXCEPTIONS {
                // C1 starts set even when not underflowing; C0/C2/C3 and EFLAGS start with mixed values.
                let fcw = 0x0340 | masks;
                let fsw = 0x0228 | ((top & 1) << 8) | ((top & 2) << 9) | ((top & 4) << 12) | exceptions;
                seed_x87_register_form(&mut s, top, other | occupied, fcw, fsw);
                s.state.x87.st[0] = binary80(a);
                s.state.x87.st[1] = binary80(b);
                s.state.rflags = if top & 1 == 0 { flag::STATUS } else { flag::CF | flag::OF } | flag::DF;

                assert_x87_status_compare_matches_cpu(&mut v1, &ins, &s, relation, raised, 2);
            }
        }
    }
}

#[test]
fn ia32_fcompp_fnstsw_test_ah_drives_the_linked_branch() {
    let Some(mut v1) = ia32_v1() else { return };
    let layout = v1.layout();
    // JC2 0x00ba3747: fcompp; fnstsw ax; test ah,0x41; jne, leading to two fixture breakpoints.
    let bytes = [0xde, 0xd9, 0xdf, 0xe0, 0xf6, 0xc4, 0x41, 0x75, 0x04, 0xcc, 0x90, 0x90, 0x90];
    let ins = instance(layout, &FCOMPP);
    let mut s = scenario(layout, &bytes);
    s.state.gpr[gpr::RAX] = 0xface_1234;
    v1.lift_sequence(&bytes);
    let one = (0x3fff, X87_J);
    let next = (0x3fff, X87_J + 1);
    let qnan = (0x7fff, X87_J | (X87_J >> 1));
    for (a, b, expected_fsw, taken) in [
        (next, one, 0x0828u16, false),
        (one, next, 0x0928, true),
        (one, one, 0x4828, true),
        (qnan, one, 0x4d29, true),
    ] {
        seed_x87_register_form(&mut s, 7, 0xff, 0x037f, 0x4728);
        s.state.x87.st[0] = binary80(a);
        s.state.x87.st[1] = binary80(b);
        let mut state = s.state.clone();
        for _ in 0..3 {
            let step = v1.runner.run(&state, &s.mem).expect("step FCOMPP, FNSTSW and TEST");
            assert!(step.is_stepped(), "{step:?}");
            state = step.state().clone();
        }
        let mut native = v1.runner.run(&state, &s.mem).expect("step JNE");
        assert!(native.is_stepped(), "{native:?}");
        let state = native.state();
        assert_eq!(state.rip, layout.rip() + if taken { 13 } else { 9 });
        assert_eq!(state.x87.fsw, expected_fsw);
        assert_eq!(state.gpr[gpr::RAX], 0xface_0000 | u64::from(expected_fsw));
        let mut model = v1.run_model(&ins, &s).expect("model FCOMPP status branch");
        // TEST's ZF is consumed by JNE; the sequence need not materialize integer status flags.
        assert_eq!(v1.mismatch(&mut native, &mut model, flag::STATUS), None, "result {expected_fsw:#06x}");
    }
}

#[test]
fn ia32_fcom_m32_fnstsw_test_ah_drives_the_linked_branch() {
    let Some(mut v1) = ia32_v1() else { return };
    let layout = v1.layout();
    // JC2 0x00bd01f2: fcom [esp+4]; fnstsw ax; test ah,0x41; jne 0x00bd0212.
    let mut bytes = vec![0xd8, 0x54, 0x24, 0x04, 0xdf, 0xe0, 0xf6, 0xc4, 0x41, 0x75, 0x15];
    bytes.resize(33, 0xcc); // Both linked branch destinations are fixture breakpoints.
    let ins = instance(layout, &FCOM_M32);
    let mut s = scenario(layout, &bytes);
    s.state.gpr[gpr::RAX] = 0xface_1234;
    v1.lift_sequence(&bytes);
    let addr = s.state.gpr[gpr::RSP] + 4;
    for (raw, expected_fsw, taken) in [
        (0xbf80_0000u32, 0x3828u16, false),
        (0x3f80_0000, 0x3928, true),
        (0x8000_0000, 0x7828, true),
        (0x7fc0_0000, 0x7d29, true),
    ] {
        seed_x87_register_form(&mut s, 7, 0xff, 0x037f, 0x4728);
        s.state.x87.st[0] = binary80((0, 0));
        assert!(s.mem.write(addr, &raw.to_le_bytes()));
        let mut state = s.state.clone();
        for _ in 0..3 {
            let step = v1.runner.run(&state, &s.mem).expect("step FCOM m32, FNSTSW and TEST");
            assert!(step.is_stepped(), "{step:?}");
            state = step.state().clone();
        }
        let mut native = v1.runner.run(&state, &s.mem).expect("step JNE");
        assert!(native.is_stepped(), "{native:?}");
        assert_eq!(native.state().rip, layout.rip() + if taken { 32 } else { 11 });
        assert_eq!(native.state().x87.fsw, expected_fsw);
        assert_eq!(native.state().gpr[gpr::RAX], 0xface_0000 | u64::from(expected_fsw));
        let mut model = v1.run_model(&ins, &s).expect("model FCOM m32 status branch");
        // TEST's ZF is consumed by JNE; the sequence need not materialize integer status flags.
        assert_eq!(v1.mismatch(&mut native, &mut model, flag::STATUS), None, "result {expected_fsw:#06x}");
    }
}

#[test]
fn ia32_fcom_status_forms_fnstsw_observes_new_pending_exceptions_before_wait_faults() {
    let Some(mut v1) = ia32_v1() else { return };
    let layout = v1.layout();
    for opcode in [&FCOMPP[..], &[0xd8, 0xd1], &[0xd8, 0xd9], &FCOM_M32] {
        let bytes = [opcode, &[0xdf, 0xe0, 0x9b]].concat(); // compare; fnstsw ax; wait
        let ins = instance(layout, opcode);
        let mut s = scenario(layout, &bytes);
        s.state.gpr[gpr::RAX] = 0xface_1234;
        let addr = s.state.gpr[gpr::RSP] + 4;
        v1.lift_sequence(&bytes);
        for (ftw, raised, operand, raw) in [
            (0xff, 1, (0x7fff, X87_J + 1), 0x3f80_0000u32), // Signaling NaN.
            (0xff, 2, (0, 1), 0x3f80_0000),                 // Binary80 denormal.
            (0x7f, 0x0041, (0, 1), 0x0000_0001),            // Empty ST(0) before denormal.
            (0xff, 2, (0x3fff, X87_J), 0x0000_0001),        // Binary32 subnormal.
        ] {
            if opcode != FCOM_M32 && operand == (0x3fff, X87_J) {
                continue;
            }
            assert!(s.mem.write(addr, &raw.to_le_bytes()));
            seed_x87_register_form(&mut s, 7, ftw, 0x037f & !(raised & 3), 0x4328);
            s.state.x87.st[0] = binary80(operand);
            s.state.x87.st[1] = binary80((0x3fff, X87_J));
            let first = v1.runner.run(&s.state, &s.mem).expect("single-step FCOM");
            assert!(first.is_stepped(), "{first:?}");
            assert_eq!(first.state().rip, ins.instruction.next_ip());
            let status = v1.runner.run(first.state(), &s.mem).expect("no-wait status snapshot");
            assert!(status.is_stepped(), "{status:?}");
            assert_eq!(status.state().rip, ins.instruction.next_ip() + 2);
            let sw = status.state().x87.fsw;
            assert_eq!(sw & !X87_C0_C2_C3, 0xb8a8 | raised);
            assert_eq!(status.state().gpr[gpr::RAX], 0xface_0000 | u64::from(sw));
            let mut native = v1.runner.run(status.state(), &s.mem).expect("deliver deferred x87 exception");
            assert_eq!(native.fault().map(|f| f.signal), Some(Signal::Fpe));
            assert_eq!(native.state(), status.state());
            let mut model = v1.run_model(&ins, &s).expect("model FCOM, FNSTSW and WAIT");
            assert_eq!(model.state().gpr[gpr::RAX] as u16, model.state().x87.fsw);
            for outcome in [&mut native, &mut model] {
                outcome.state_mut().x87.fsw &= !X87_C0_C2_C3;
                outcome.state_mut().gpr[gpr::RAX] &= !u64::from(X87_C0_C2_C3);
            }
            assert_eq!(v1.mismatch(&mut native, &mut model, 0), None, "{ins}, exception {raised:#06x}");
        }
    }
}

#[test]
fn ia32_fldz_and_fld1_match_the_cpu() {
    let Some(mut v1) = ia32_v1() else { return };
    let layout = v1.layout();
    for (bytes, payload) in [([0xd9, 0xee], [0; 10]), ([0xd9, 0xe8], [0, 0, 0, 0, 0, 0, 0, 0x80, 0xff, 0x3f])]
    {
        let ins = instance(layout, &bytes);
        assert_eq!(v1.lift(&ins, false), Lifted::Exact, "{ins}");
        let mut s = x87_register_form_scenario(layout, bytes);
        for top in 0u16..8 {
            let new_top = top.wrapping_sub(1) & 7;
            let slot = 1 << new_top;
            for ftw in [0, 0xff, 0x95 & !slot, 0x6a | slot] {
                for (masks, exceptions) in X87_REGISTER_FORM_EXCEPTIONS {
                    // Vary both PC and RC; +0 and +1 are exact in every mode.
                    let fcw = 0x0040 | masks | ((top & 3) << 10) | ([0, 2, 3][usize::from(top) % 3] << 8);
                    let overflow = ftw & slot != 0;
                    // Start C1 opposite the expected result, with masked ZE/PE already sticky.
                    let status = (if overflow { 0x4524 } else { 0x4724 }) | exceptions;
                    seed_x87_register_form(&mut s, top, ftw, fcw, status);
                    let mut expected = s.state.clone();
                    if exceptions & 0x0080 == 0 {
                        expected.rip += 2;
                        expected.x87.fsw &= !0x3a00; // TOP and C1
                        if overflow {
                            expected.x87.fsw |= 0x0241; // C1, SF, IE
                        }
                        if overflow && masks & 1 == 0 {
                            expected.x87.fsw |= (top << 11) | 0x8080;
                        } else {
                            expected.x87.fsw |= new_top << 11;
                            expected.x87.ftw |= slot;
                            expected.x87.st.rotate_right(1);
                            expected.x87.st[0] = if overflow { X87_INDEFINITE } else { payload };
                        }
                    }
                    assert_x87_form_matches_cpu(&mut v1, &ins, &s, expected, X87_C0_C2_C3, 0);
                }
            }
        }
    }
}

#[test]
fn ia32_fstp_st0_matches_the_cpu() {
    let Some(mut v1) = ia32_v1() else { return };
    let layout = v1.layout();
    let bytes = [0xdd, 0xd8]; // fstp st(0)
    let ins = instance(layout, &bytes);
    assert_eq!(v1.lift(&ins, false), Lifted::Exact, "{ins}");
    let mut s = x87_register_form_scenario(layout, bytes);
    for top in 0u16..8 {
        let slot = 1 << top;
        for ftw in [0, 0xff, 0xa5 & !slot, 0x5a | slot] {
            for (masks, exceptions) in X87_REGISTER_FORM_EXCEPTIONS {
                // C1 starts set. OE/PE are already sticky but masked.
                seed_x87_register_form(&mut s, top, ftw, 0x0340 | masks, 0x4728 | exceptions);
                let mut expected = s.state.clone();
                if exceptions & 0x0080 == 0 {
                    expected.rip += 2;
                    expected.x87.fsw &= !0x3a00; // TOP and C1
                    let underflow = ftw & slot == 0;
                    if underflow {
                        expected.x87.fsw |= 0x0041; // SF, IE
                    }
                    if underflow && masks & 1 == 0 {
                        expected.x87.fsw |= (top << 11) | 0x8080;
                    } else {
                        if underflow {
                            expected.x87.st[0] = X87_INDEFINITE;
                        }
                        expected.x87.st.rotate_left(1);
                        expected.x87.ftw &= !slot;
                        expected.x87.fsw |= ((top + 1) & 7) << 11;
                    }
                }
                assert_x87_form_matches_cpu(&mut v1, &ins, &s, expected, X87_C0_C2_C3, 0);
            }
        }
    }
}

#[test]
fn ia32_fld_sti_copies_the_pre_push_source_and_handles_stack_faults() {
    let Some(mut v1) = ia32_v1() else { return };
    let layout = v1.layout();
    for i in 0u8..8 {
        let bytes = [0xd9, 0xc0 + i]; // D9 C0 is the JC2 FLD ST(0) at 0x00b05cc5.
        let ins = instance(layout, &bytes);
        assert_eq!(v1.lift(&ins, false), Lifted::Exact, "{ins}");
        let mut s = x87_register_form_scenario(layout, bytes);
        for top in 0u16..8 {
            let new_top = top.wrapping_sub(1) & 7;
            let source = 1 << ((top + u16::from(i)) & 7);
            let dest = 1 << new_top;
            let other = 0xa5 & !(source | dest);
            // ST(7) aliases the push destination: only both empty or both occupied is possible.
            for ftw in [other, other | source, other | dest, other | source | dest] {
                let underflow = ftw & source == 0;
                let overflow = !underflow && ftw & dest != 0;
                let stack_fault = underflow || overflow;
                for (masks, exceptions) in X87_REGISTER_FORM_EXCEPTIONS {
                    let fcw = 0x0040 | masks | ((top & 3) << 10) | ([0, 2, 3][usize::from(top) % 3] << 8);
                    let status = (if overflow { 0x4524 } else { 0x4724 }) | exceptions;
                    seed_x87_register_form(&mut s, top, ftw, fcw, status);
                    let mut expected = s.state.clone();
                    if exceptions & 0x0080 == 0 {
                        expected.rip += 2;
                        expected.x87.fsw &= !0x0200;
                        if stack_fault {
                            expected.x87.fsw |= 0x0041;
                        }
                        if overflow {
                            expected.x87.fsw |= 0x0200;
                        }
                        if stack_fault && masks & 1 == 0 {
                            expected.x87.fsw |= 0x8080;
                        } else {
                            expected.x87.fsw = (expected.x87.fsw & !0x3800) | (new_top << 11);
                            expected.x87.ftw |= dest;
                            expected.x87.st.rotate_right(1);
                            expected.x87.st[0] =
                                if stack_fault { X87_INDEFINITE } else { s.state.x87.st[usize::from(i)] };
                        }
                    }
                    assert_x87_form_matches_cpu(&mut v1, &ins, &s, expected, X87_C0_C2_C3, 0);
                }
            }
        }
    }
}

#[test]
fn ia32_fxch_sti_swaps_payloads_and_handles_empty_operands() {
    let Some(mut v1) = ia32_v1() else { return };
    let layout = v1.layout();
    for i in 0u8..8 {
        let bytes = [0xd9, 0xc8 + i];
        let ins = instance(layout, &bytes);
        assert_eq!(v1.lift(&ins, false), Lifted::Exact, "{ins}");
        let mut s = x87_register_form_scenario(layout, bytes);
        for top in 0u16..8 {
            let st0 = 1 << top;
            let sti = 1 << ((top + u16::from(i)) & 7);
            let other = 0x5a & !(st0 | sti);
            for ftw in [other, other | st0, other | sti, other | st0 | sti] {
                let stack_fault = ftw & (st0 | sti) != (st0 | sti);
                for (masks, exceptions) in X87_REGISTER_FORM_EXCEPTIONS {
                    seed_x87_register_form(&mut s, top, ftw, 0x0340 | masks, 0x4728 | exceptions);
                    let mut expected = s.state.clone();
                    if exceptions & 0x0080 == 0 {
                        expected.rip += 2;
                        expected.x87.fsw &= !0x0200;
                        if stack_fault {
                            expected.x87.fsw |= 0x0041;
                        }
                        if stack_fault && masks & 1 == 0 {
                            expected.x87.fsw |= 0x8080;
                        } else {
                            if ftw & st0 == 0 {
                                expected.x87.st[0] = X87_INDEFINITE;
                            }
                            if ftw & sti == 0 {
                                expected.x87.st[usize::from(i)] = X87_INDEFINITE;
                            }
                            expected.x87.st.swap(0, usize::from(i));
                            expected.x87.ftw |= st0 | sti;
                        }
                    }
                    assert_x87_form_matches_cpu(&mut v1, &ins, &s, expected, X87_C0_C2_C3, 0);
                }
            }
        }
    }
}

#[test]
fn ia32_x87_register_forms_defer_unmasked_stack_faults_until_wait() {
    let Some(mut v1) = ia32_v1() else { return };
    let layout = v1.layout();
    for (bytes, ftw) in [
        ([0xd9, 0xee], 0x80), // fldz overflow
        ([0xd9, 0xe8], 0xff), // fld1 overflow
        ([0xd9, 0xc0], 0x00), // fld st(0) underflow
        ([0xd9, 0xc0], 0x81), // fld st(0) overflow
        ([0xd9, 0xc7], 0x80), // fld st(7) overflow (source aliases destination)
        ([0xd9, 0xc8], 0x00), // fxch st(0) with an empty slot
        ([0xd9, 0xc9], 0x01), // fxch st(1) with one empty slot
        ([0xdd, 0xd8], 0x80), // fstp st(0) underflow
    ] {
        let ins = instance(layout, &bytes);
        let mut s = x87_register_form_scenario(layout, bytes);
        seed_x87_register_form(&mut s, 0, ftw, 0x037e, 0x4700);
        let first = v1.runner.run(&s.state, &s.mem).expect("single-step x87 stack fault");
        assert!(first.is_stepped(), "{ins}: {first:?}");
        assert_eq!(first.state().rip, ins.instruction.next_ip());
        let mut native = v1.runner.run(first.state(), &s.mem).expect("deliver deferred x87 exception");
        assert_eq!(native.fault().map(|f| f.signal), Some(Signal::Fpe), "{ins}");
        assert_eq!(native.state(), first.state(), "{ins}");
        assert!(native.mem().is_empty(), "{ins}");

        v1.lift_sequence(&[bytes[0], bytes[1], 0x9b]);
        let mut model = v1.run_model(&ins, &s).expect("modeled x87 stack fault followed by wait");
        for outcome in [&mut native, &mut model] {
            outcome.state_mut().x87.fsw &= !X87_C0_C2_C3; // Undefined by the first instruction.
        }
        assert_eq!(v1.mismatch(&mut native, &mut model, 0), None, "{ins}");
    }
}

const X87_SIGN_FORMS: [([u8; 2], bool); 2] = [([0xd9, 0xe1], false), ([0xd9, 0xe0], true)]; // FABS, FCHS

#[test]
fn ia32_fabs_and_fchs_preserve_raw_payload_and_full_tags() {
    let Some(mut v1) = ia32_v1() else { return };
    let layout = v1.layout();
    let payloads: [(u16, u64); _] = [
        (0x0000, 0),                     // zero
        (0x3fff, 0x89ab_cdef_0123_4567), // normal
        (0x0000, 0x0123_4567_89ab_cdef), // denormal
        (0x7fff, 0x8000_0000_0000_0000), // infinity
        (0x7fff, 0xc123_4567_89ab_cdef), // quiet NaN
        (0x7fff, 0x8123_4567_89ab_cdef), // signaling NaN
        (0x0000, 0x8123_4567_89ab_cdef), // pseudo-denormal
        (0x3fff, 0x0123_4567_89ab_cdef), // unnormal
        (0x7fff, 0),                     // pseudo-infinity
        (0x7fff, 0x4000_0000_0000_0001), // pseudo-NaN
    ];
    for (bytes, negate) in X87_SIGN_FORMS {
        let ins = instance(layout, &bytes);
        assert_eq!(v1.lift(&ins, false), Lifted::Exact, "{ins}");
        let mut s = x87_register_form_scenario(layout, bytes);
        for top in 0u16..8 {
            for (exponent, significand) in payloads {
                for sign in [0, 0x8000] {
                    for masks in [0x3c, 0x3f] {
                        // Nonempty operands never raise IE or DE.
                        let fcw = 0x0040 | masks | ((top & 3) << 10) | ([0, 2, 3][usize::from(top) % 3] << 8);
                        seed_x87_register_form(&mut s, top, 0xa5 | (1 << top), fcw, 0x4728);
                        s.state.x87.st[0][..8].copy_from_slice(&significand.to_le_bytes());
                        s.state.x87.st[0][8..].copy_from_slice(&(sign | exponent).to_le_bytes());
                        let mut expected = s.state.clone();
                        expected.rip += 2;
                        expected.x87.fsw &= !0x0200; // C1 clears, sticky flags stay set.
                        let new_sign = if negate { sign ^ 0x8000 } else { 0 };
                        expected.x87.st[0][8..].copy_from_slice(&(new_sign | exponent).to_le_bytes());
                        assert_x87_form_matches_cpu(&mut v1, &ins, &s, expected, X87_C0_C2_C3, 0);
                    }
                }
            }
        }
    }
}

#[test]
fn ia32_fabs_and_fchs_match_the_cpu_on_empty_st0_and_pending_exceptions() {
    let Some(mut v1) = ia32_v1() else { return };
    let layout = v1.layout();
    for (bytes, _) in X87_SIGN_FORMS {
        let ins = instance(layout, &bytes);
        assert_eq!(v1.lift(&ins, false), Lifted::Exact, "{ins}");
        let mut s = x87_register_form_scenario(layout, bytes);
        for top in 0u16..8 {
            let slot = 1 << top;
            for ftw in [0, 0xa5 & !slot, 0x5a | slot] {
                for (masks, exceptions) in X87_REGISTER_FORM_EXCEPTIONS {
                    seed_x87_register_form(&mut s, top, ftw, 0x0340 | masks, 0x4728 | exceptions);
                    let mut expected = s.state.clone();
                    if exceptions & 0x0080 == 0 {
                        if ftw & slot != 0 {
                            continue; // Non-pending occupied ST(0) is exercised above.
                        }
                        expected.rip += 2;
                        expected.x87.fsw = (expected.x87.fsw & !0x0200) | 0x0041; // Clear C1, set SF/IE.
                        if masks & 1 == 0 {
                            expected.x87.fsw |= 0x8080; // Defer; do not write ST(0).
                        } else {
                            expected.x87.ftw |= slot;
                            expected.x87.st[0] = X87_INDEFINITE;
                        }
                    }
                    assert_x87_form_matches_cpu(&mut v1, &ins, &s, expected, X87_C0_C2_C3, 0);
                }
            }
        }

        seed_x87_register_form(&mut s, 7, 0x7f, 0x037e, 0x4700);
        let first = v1.runner.run(&s.state, &s.mem).expect("single-step empty ST(0)");
        assert!(first.is_stepped(), "{ins}: {first:?}");
        assert_eq!(first.state().rip, ins.instruction.next_ip());
        let mut native = v1.runner.run(first.state(), &s.mem).expect("deliver deferred x87 exception");
        assert_eq!(native.fault().map(|f| f.signal), Some(Signal::Fpe), "{ins}");
        assert_eq!(native.state(), first.state(), "{ins}");

        v1.lift_sequence(&[bytes[0], bytes[1], 0x9b]);
        let mut model = v1.run_model(&ins, &s).expect("modeled sign operation followed by wait");
        for outcome in [&mut native, &mut model] {
            outcome.state_mut().x87.fsw &= !X87_C0_C2_C3; // Undefined by the first instruction.
        }
        assert_eq!(v1.mismatch(&mut native, &mut model, 0), None, "{ins}");
    }
}

// Standalone instructions from the read-only disassembly of 0x0075f0c0 and 0x00b05cc0.
const FST_EBP_M32: &[u8] = &[0xd9, 0x55, 0xc8]; // 0x0075f946  fst [ebp-0x38]
const FSTP_ESP_M32: &[u8] = &[0xd9, 0x1c, 0x24]; // 0x0075f95c  fstp [esp]
const FSTP_FLD_ESP8_M32: &[u8] = &[0xd9, 0x5c, 0x24, 8, 0xd9, 0x44, 0x24, 8]; // 0x00b05d00 / 0x00b05d04
const FST_UNDEFINED_FSW: u16 = 0x4500; // C0, C2, C3

fn assert_fst_m32_matches_model(
    v1: &mut V1,
    ins: &Instance,
    scenario: &Scenario,
    native: &Outcome,
    undefined_fsw: u16,
) {
    let mut observed = native.clone();
    let mut model = v1.run_model(ins, scenario).expect("modeled fst/fstp m32");
    for outcome in [&mut observed, &mut model] {
        outcome.state_mut().x87.fsw &= !undefined_fsw;
    }
    if let Some(diff) = v1.mismatch(&mut observed, &mut model, 0) {
        panic!("{ins}\nCPU differs from the model\n{diff}\n{}", print_ir(&v1.func));
    }
}

#[test]
fn ia32_x87_store_m32_conversion_matches_the_cpu_on_game_address_forms() {
    let Some(mut v1) = ia32_v1() else { return };
    let layout = v1.layout();
    let cases: [(u16, u64); _] = [
        (0, 0), // signed zeros (both signs tested below)
        (0x3fff, 0x8000_0000_0000_0000),
        (0x3fff, 0x8000_007f_ffff_ffff), // below a midpoint
        (0x3fff, 0x8000_0080_0000_0000), // tie to even, rounds down
        (0x3fff, 0x8000_0080_0000_0001), // direct binary80 rounding differs from via binary64
        (0x3fff, 0x8000_0180_0000_0000), // tie to even, rounds up
        (0x3fff, u64::MAX),              // significand carry
        (0x7fff, 0x8000_0000_0000_0000), // infinity
        (0x7fff, 0xc000_0123_4567_8900), // quiet NaN, payload truncation
        (0x7fff, 0xa123_4567_8901_2345), // signaling NaN, quiet and keep high payload
        (0x7fff, 0x8000_0000_0000_0001), // signaling NaN, discard low payload
        (0x3fff, 0x7fff_ffff_ffff_ffff), // unnormal
        (0x7fff, 0),                     // pseudo-infinity
        (0x7fff, 0x4000_0123_4567_8900), // pseudo-NaN
        (0, 1),                          // binary80 subnormal
        (0, 0x8fff_ffff_ffff_ffff),      // pseudo-denormal
        (0x3f69, 0x8000_0000_0000_0000), // half the smallest binary32 subnormal
        (0x3f69, 0x8000_0000_0000_0001),
        (0x3f6a, 0x8000_0000_0000_0000), // exact smallest binary32 subnormal
        (0x3f80, 0xffff_fe00_0000_0000), // exact largest binary32 subnormal
        (0x3f80, 0xffff_feff_ffff_ffff), // direct, not two-stage, subnormal rounding
        (0x3f80, 0xffff_ff00_0000_0000), // tiny, but nearest stores the smallest normal
        (0x3f80, 0xffff_ff00_0000_0001),
        (0x3f80, 0xffff_ff7f_ffff_ffff),
        (0x3f80, 0xffff_ff80_0000_0000), // no longer tiny under nearest
        (0x3f81, 0x8000_0000_0000_0000), // exact smallest binary32 normal
        (0x407e, 0xffff_ff00_0000_0000), // exact largest binary32 normal
        (0x407e, 0xffff_ff7f_ffff_ffff), // not overflow under nearest
        (0x407e, 0xffff_ff80_0000_0000), // overflow under nearest
        (0x407f, 0x8000_0000_0000_0000), // overflow under all RC modes
    ];
    for (bytes, addr, pop) in [
        (FST_EBP_M32, layout.data_mid() + 1, false),
        (FSTP_ESP_M32, layout.rsp(), true),
        (FSTP_FLD_ESP8_M32, layout.rsp() + 8, true),
    ] {
        let ins = instance(layout, bytes);
        assert_eq!(v1.lift(&ins, false), Lifted::Exact, "{ins}");
        let mut s = x87_stack_scenario(layout, bytes);
        s.state.gpr[gpr::RBP] = addr + 0x38;
        s.state.mxcsr |= (1 << 6) | (1 << 15); // DAZ and FTZ do not affect x87.
        for (index, st0) in cases.into_iter().map(Some).chain([None]).enumerate() {
            for negative in [false, true] {
                let st0 = st0.map(|(exp, sig)| binary80((exp | (u16::from(negative) << 15), sig)));
                // All RC modes; vary the physical TOP and PC independently of the payload.
                for rc in 0..4 {
                    let top = (index as u16 + rc * 2 + u16::from(negative)) % 8;
                    for unmask in [0, 1, 2, 8, 16, 32, 0x3f] {
                        let pc = [0, 2, 3][index % 3];
                        s.state.x87.fcw = (0x007f & !unmask) | (rc << 10) | (pc << 8);
                        // Seed all condition bits, plus an unrelated old sticky flag if masked.
                        s.state.x87.fsw = (top << 11) | 0x4700 | (4 & !unmask);
                        s.state.x87.ftw = (0x96 & !(1 << top)) | (u8::from(st0.is_some()) << top);
                        s.state.x87.st[0] = st0.unwrap_or(binary80((0x7fff, 0xa123_4567_8901_2345)));
                        let conversion = eval_x87_store_m32(st0, s.state.x87.fcw);
                        let input = &s.state.x87;
                        let native = v1.runner.run(&s.state, &s.mem).expect("single-step fst/fstp m32");
                        assert!(native.is_stepped(), "{ins}: {native:?}");
                        let mut expected = s.state.clone();
                        expected.rip += ins.bytes.len() as u64;
                        let x87 = &mut expected.x87;
                        x87.fsw = (input.fsw & !0x0200) | conversion.raised;
                        x87.fsw |= u16::from(conversion.rounded_up) << 9;
                        if conversion.raised & !input.fcw & 0x3f != 0 {
                            x87.fsw |= 0x8080;
                        }
                        let mut expected_mem = s.mem.clone();
                        if let Some(bits) = conversion.bits {
                            assert!(expected_mem.write(addr, &bits.to_le_bytes()));
                            if pop {
                                x87.ftw &= !(1 << top);
                                x87.fsw = (x87.fsw & !0x3800) | (((top + 1) & 7) << 11);
                                x87.st.rotate_left(1); // No physical payload is overwritten.
                            }
                        }
                        let mut actual = native.state().clone();
                        actual.x87.fsw &= !FST_UNDEFINED_FSW;
                        expected.x87.fsw &= !FST_UNDEFINED_FSW;
                        let context = || format!("{ins} raw={st0:02x?} FCW={:04x} TOP={top}", input.fcw);
                        assert_eq!(actual, expected, "{}", context());
                        assert_eq!(native.mem(), s.mem.changes_to(&expected_mem), "{}", context());
                        assert_fst_m32_matches_model(&mut v1, &ins, &s, &native, FST_UNDEFINED_FSW);
                        let tags = reg_state(Mode::Ia32, &s.state).get(regs::FPTW).low_u64();
                        let expected_tags =
                            if conversion.bits.is_some() && pop { tags | (3 << (2 * top)) } else { tags };
                        assert_eq!(v1.result_register(regs::FPTW).low_u64(), expected_tags, "{}", context());
                    }
                }
            }
        }
    }
}

#[test]
fn ia32_fstp_m32_then_fld_m32_reloads_the_narrowed_value() {
    let Some(mut v1) = ia32_v1() else { return };
    let layout = v1.layout();
    let mut s = x87_stack_scenario(layout, FSTP_FLD_ESP8_M32);
    s.state.x87.st[0] = binary80((0x3fff, 0x8000_0080_0000_0001));
    let fstp = instance(layout, FSTP_FLD_ESP8_M32);
    assert_eq!(v1.lift_sequence(FSTP_FLD_ESP8_M32), 3); // Includes the trailing INT3.
    let store = v1.runner.run(&s.state, &s.mem).expect("fstp [esp+8]");
    assert!(store.is_stepped());
    assert_eq!(store.state().x87.top(), 0);
    let mut after = s.mem.clone();
    after.apply(store.mem());
    assert_eq!(after.read(layout.rsp() + 8, 4), Some(&0x3f80_0001u32.to_le_bytes()[..]));
    let reload = v1.runner.run(store.state(), &after).expect("fld [esp+8]");
    assert!(reload.is_stepped());
    assert_eq!(reload.state().x87.top(), 7);
    assert_eq!(reload.state().x87.ftw, s.state.x87.ftw);
    assert_eq!(reload.state().x87.st[0], binary80((0x3fff, 0x8000_0100_0000_0000)));
    let combined = Outcome::Stepped { state: reload.state().clone(), mem: s.mem.changes_to(&after) };
    assert_fst_m32_matches_model(&mut v1, &fstp, &s, &combined, X87_C0_C2_C3);
}

#[test]
fn ia32_fst_m32_fault_checks_precede_even_a_suppressed_store() {
    let Some(mut v1) = ia32_v1() else { return };
    let layout = v1.layout();
    let read_only = layout.rip() + 64; // Layout's text page is executable and not writable.
    let end_of_data = layout.data + layout.data_len - 2; // The write crosses into an unmapped page.
    for (bytes, addr_bias, base) in [(FST_EBP_M32, 0x38, gpr::RBP), (FSTP_ESP_M32, 0, gpr::RSP)] {
        let mut code = bytes.to_vec();
        code.push(0x9b); // WAIT checks delivery at the next waiting instruction.
        let fst = instance(layout, bytes);
        let mut s = x87_stack_scenario(layout, &code);
        for (exception, raw) in [
            (1, None),                                             // stack underflow
            (1, Some(binary80((0x7fff, 0x8000_0000_0000_0001)))),  // invalid
            (8, Some(binary80((0x407f, 0x8000_0000_0000_0000)))),  // overflow
            (16, Some(binary80((0x3f6a, 0x8000_0000_0000_0000)))), // even exact underflow if unmasked
            (32, Some(binary80((0x3fff, 0x8000_0080_0000_0001)))), // precision does not suppress
        ] {
            s.state.x87.fcw = 0x037f & !exception;
            s.state.x87.ftw = (0x87 & !0x80) | (u8::from(raw.is_some()) << 7);
            s.state.x87.st[0] = raw.unwrap_or([0; 10]);
            for (addr, pending, signal) in [
                (0, false, Some(Signal::Segv)),
                (read_only, false, Some(Signal::Segv)),
                (end_of_data, false, Some(Signal::Segv)),
                (read_only, true, Some(Signal::Fpe)),
                (layout.data_mid(), false, None),
            ] {
                s.state.gpr[base] = addr + addr_bias;
                s.state.x87.fsw = (7 << 11) | 0x4700 | if pending { 0x8080 | exception } else { 0 };
                let native = v1.runner.run(&s.state, &s.mem).expect("fst/fstp destination check");
                assert_eq!(v1.lift(&fst, false), Lifted::Exact);
                assert_fst_m32_matches_model(
                    &mut v1,
                    &fst,
                    &s,
                    &native,
                    if native.is_stepped() { FST_UNDEFINED_FSW } else { 0 },
                );
                if let Some(signal) = signal {
                    assert_eq!(native.fault().map(|f| f.signal), Some(signal), "{addr:#x} {exception:#x}");
                    assert_eq!(native.state(), &s.state);
                    assert!(native.mem().is_empty());
                } else {
                    assert!(native.is_stepped());
                    assert_eq!(native.state().x87.fsw & 0x80bf, 0x8080 | exception);
                    let mut after = s.mem.clone();
                    after.apply(native.mem());
                    let wait = v1.runner.run(native.state(), &after).expect("following wait");
                    assert_eq!(native.state().rip, layout.rip() + bytes.len() as u64);
                    assert_eq!(wait.fault().map(|f| f.signal), Some(Signal::Fpe));
                    assert_eq!(wait.state(), native.state());
                    assert!(wait.mem().is_empty());
                    let combined = Outcome::Fault {
                        fault: wait.fault().unwrap(),
                        state: wait.state().clone(),
                        mem: s.mem.changes_to(&after),
                    };
                    v1.lift_sequence(&code);
                    assert_fst_m32_matches_model(&mut v1, &fst, &s, &combined, FST_UNDEFINED_FSW);
                }
            }
        }
    }
}

#[test]
fn ia32_fst_m32_checks_the_whole_destination_even_when_the_store_is_suppressed() {
    let Some(mut v1) = ia32_v1() else { return };
    let layout = v1.layout();
    let boundary = layout.data + layout.data_len;
    let addr = boundary - 2;
    // fst/fstp dword ptr [eax]
    for (bytes, pop) in [([0xd9, 0x10], false), ([0xd9, 0x18], true)] {
        let fst = instance(layout, &bytes);
        assert_eq!(v1.lift(&fst, false), Lifted::Exact);
        for right_page in [None, Some(Perm::R), Some(Perm::Rw)] {
            let mut s = x87_stack_scenario(layout, &bytes);
            s.state.gpr[gpr::RAX] = addr;
            assert!(s.mem.write(addr, &[0xa5; 2]));
            if let Some(perm) = right_page {
                s.mem.map(boundary, PAGE_SIZE, perm).unwrap();
                assert!(s.mem.write(boundary, &[0xa5; 2]));
            }
            for (pending, empty) in [(true, true), (true, false), (false, true), (false, false)] {
                s.state.x87.fcw = 0x037e; // Unmask invalid operation.
                s.state.x87.fsw = (7 << 11) | if pending { 0x8081 } else { 0 };
                s.state.x87.ftw = if empty { 0x07 } else { 0x87 };
                s.state.x87.st[0] = [0, 0, 0, 0, 0, 0, 0, 0x80, 0xff, 0x3f]; // +1.0
                let native = v1.runner.run(&s.state, &s.mem).expect("single-step fst/fstp m32");
                assert_fst_m32_matches_model(
                    &mut v1,
                    &fst,
                    &s,
                    &native,
                    if native.is_stepped() { FST_UNDEFINED_FSW } else { 0 },
                );
                let case = format!("pop={pop} right_page={right_page:?} pending={pending} empty={empty}");
                if pending || right_page != Some(Perm::Rw) {
                    let fault = native.fault().unwrap_or_else(|| panic!("expected a fault: {case}"));
                    if pending {
                        assert_eq!(fault.signal, Signal::Fpe, "{case}");
                    } else {
                        assert_eq!(fault.signal, Signal::Segv, "{case}");
                        assert_eq!(fault.addr, Some(boundary), "{case}");
                    }
                    assert_eq!(native.state(), &s.state, "{case}");
                    assert!(native.mem().is_empty(), "{case}");
                    continue;
                }

                assert!(native.is_stepped(), "{case}: {native:?}");
                let mut expected = s.state.clone();
                expected.rip += bytes.len() as u64;
                if empty {
                    expected.x87.fsw |= 0x80c1; // ES, B, SF and IE; no store and no pop.
                    assert!(native.mem().is_empty(), "{case}");
                } else {
                    let mut after = s.mem.clone();
                    assert!(after.write(addr, &[0x00, 0x00]));
                    assert!(after.write(boundary, &[0x80, 0x3f]));
                    assert_eq!(native.mem(), s.mem.changes_to(&after), "{case}");
                    if pop {
                        expected.x87.fsw &= !0x3800; // TOP wraps from 7 to 0.
                        expected.x87.ftw &= !0x80;
                        expected.x87.st.rotate_left(1); // The physical payloads are unchanged.
                    }
                }
                let mut actual = native.state().clone();
                actual.x87.fsw &= !0x4500; // C0, C2 and C3 are undefined.
                assert_eq!(actual, expected, "{case}");
            }
        }
    }
}

#[test]
fn ia32_v1_checked_write_fault_keeps_the_earlier_state_and_store() {
    let Some(mut v1) = ia32_v1() else { return };
    let layout = v1.layout();
    let ins = instance(layout, &[0x90]); // An address/length fixture, not a lifted instruction.
    let mut b = Builder::new(&mut v1.func);
    let entry = b.new_block();
    b.switch_to(entry);
    let check_va = ins.instruction.next_ip();
    b.set_va(Va(ins.instruction.ip()));
    let prior = b.iconst(Ty::I16, 0x3800);
    b.set_reg(regs::FPSW, prior);
    let scratch = b.iconst(Ty::I32, layout.data);
    let value = b.iconst(Ty::I32, 0x3f800000);
    b.store(scratch, value);
    b.set_va(Va(check_va));
    let addr = b.get_reg(regs::RAX);
    let commit = b.get_reg(regs::ZF);
    b.store_checked_if(addr, value, commit);
    let later = b.iconst(Ty::I16, 0x0041);
    b.set_reg(regs::FPSW, later);
    b.set_va(Va(check_va + 1));
    b.trap(TrapKind::Breakpoint);
    fd_ir::verify(&v1.func).unwrap();

    let boundary = layout.data + layout.data_len;
    let addr = boundary - 2;
    for right_page in [None, Some(Perm::R), Some(Perm::Rw)] {
        for commit in [false, true] {
            let mut s = scenario(layout, &ins.bytes);
            s.state.gpr[gpr::RAX] = addr;
            s.state.set_flag(flag::ZF, commit);
            assert!(s.mem.write(addr, &[0xa5; 2]));
            if let Some(perm) = right_page {
                s.mem.map(boundary, PAGE_SIZE, perm).unwrap();
                assert!(s.mem.write(boundary, &[0xa5; 2]));
            }
            let allowed = right_page == Some(Perm::Rw);
            let result = v1.run_model(&ins, &s).unwrap();
            let mut expected = s.state.clone();
            expected.x87.fsw = if allowed { 0x0041 } else { 0x3800 };
            expected.rip = if allowed { check_va + 1 } else { check_va };
            let mut after = s.mem.clone();
            assert!(after.write(layout.data, &0x3f800000u32.to_le_bytes()));
            if allowed {
                assert!(result.is_stepped(), "{result:?}");
                if commit {
                    assert!(after.write(addr, &[0, 0]));
                    assert!(after.write(boundary, &[0x80, 0x3f]));
                }
            } else {
                let fault = result.fault().expect("write fault");
                assert_eq!((fault.signal, fault.addr), (Signal::Segv, Some(boundary)));
            }
            assert_eq!(result.state(), &expected);
            assert_eq!(result.mem(), s.mem.changes_to(&after));
        }
    }
}

#[test]
fn ia32_stack_frame_and_branch_sequence_match_the_cpu() {
    let Some(mut v1) = ia32_v1() else { return };
    // push ebp; mov ebp,esp; mov eax,[ebp+8]; inc eax; je leave;
    // mov ah,0x42; leave; ret 8
    let bytes = [0x55, 0x89, 0xe5, 0x8b, 0x45, 8, 0x40, 0x74, 2, 0xb4, 0x42, 0xc9, 0xc2, 8, 0];
    let layout = v1.layout();
    let first = instance(layout, &bytes);
    v1.lift_sequence(&bytes);
    assert!(
        v1.func.blocks().all(|b| v1.func.block_insts(b).all(|i| v1.func.op(i) != Op::Unknown)),
        "{}",
        print_ir(&v1.func)
    );
    for arg in [0x1234_5600u32, u32::MAX] {
        let mut scenario = scenario(layout, &bytes);
        let return_to = layout.rip() + 64;
        scenario.state.gpr[gpr::RBP] = 0x1357_2468;
        assert!(scenario.mem.write(layout.rsp(), &(return_to as u32).to_le_bytes()));
        assert!(scenario.mem.write(layout.rsp() + 4, &arg.to_le_bytes()));
        let mut memory = scenario.mem.clone();
        let mut state = scenario.state.clone();
        for _ in 0..8 {
            let Outcome::Stepped { state: next, mem } = v1.runner.run(&state, &memory).expect("step frame")
            else {
                panic!("IA-32 stack frame faulted at {:#x}", state.rip)
            };
            memory.apply(&mem);
            state = next;
            if state.rip == return_to {
                break;
            }
        }
        assert_eq!(state.rip, return_to);
        let native = Outcome::Stepped { state, mem: scenario.mem.changes_to(&memory) };
        // The lift uses real liveness. The branch tests ZF, and the status flags are dead at exit.
        assert_same(&mut v1, &first, &scenario, native, flag::STATUS);
    }
}
