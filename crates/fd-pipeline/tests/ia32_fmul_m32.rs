//! Native IA-32 `FMUL m32` compared with lifted IR, optimized IR and the emitted AST.

#[path = "fixtures/x87_arithmetic_m32.rs"]
mod fixture;

use fd_core::Va;
use fd_ir::{Access, EventKind, Op, TrapKind, Ty, Value};
use fd_testkit::state::gpr;
use fd_testkit::{Layout, Signal};
use fd_x86::regs;
use fixture::{
    C1, J, Model, QNAN_CLASS, UNDEFINED_FSW, assert_native_stack, binary80, check, full_tags, raw80,
    returned, runner, state,
};

// 0x0046efec in JC2: fmul dword ptr [ecx+0x6c]. Follow with WAIT.
const CODE: [u8; 4] = [0xd8, 0x49, 0x6c, 0x9b];

#[test]
fn ia32_fmul_m32_finite_rounding_and_range_match_native() {
    let Some(mut runner) = runner() else { return };
    let mut model = Model::new(Layout::default(), &[0xd8, 0x49, 0x6c, 0xc3], Op::X87MulM32);
    // Exact products, ties, carry into the next binade, min/max boundaries, deep underflow,
    // denormal and pseudo-denormal operands, and a product with nonzero bits below binary80.
    let cases = [
        (0x3fff, J, 0x3fc0_0000),
        (0x3fff, J + 1, 0x3fc0_0000),
        (0x3fff, J + 0x401, 0x3f80_0000),
        (0x3fff, J + 0x400, 0x3f80_0000),
        (0x3fff, J + (1 << 39), 0x3f80_0000),
        (0x3fff, J + (1 << 39) + 1, 0x3f80_0000),
        (0x3fff, u64::MAX, 0x3f80_0000),
        (0x3fff, 0xf0ff_1234_5678_9090, 0x3fbc_a982),
        (0x3fff, 0xf0ff_1234_5678_9090, 0xbfbc_a982),
        (0x7ffe, J, 0x4000_0000),
        (0x7ffe, u64::MAX, 0x3f80_0000),
        (0x7ffe, u64::MAX, 0x3f80_0001),
        (0x7ffe, u64::MAX, 0x7f7f_ffff),
        (0x0001, J, 0x3f00_0000),
        (0x0001, J + 1, 0x3f00_0000),
        (0x0001, J + 3, 0x3f00_0000),
        (0x0001, J + (1 << 39) + 1, 0x3f00_0000),
        (0x0001, J, 0x3f7f_ffff),
        (0x0001, J, 1),
        (0, 1, 0x3f00_0000),
        (0, 1, 0x7f7f_ffff),
        (0, J - 1, 0x3f80_0000),
        (0, J + 1, 0x3f80_0000),
        (0x3fff, J, 0x007f_ffff),
    ];
    for pc in [0, 2, 3] {
        for rc in 0..4 {
            for unmask in [0, 2, 8, 16, 32, 8 | 32, 16 | 32] {
                let fcw = (0x007f & !unmask) | (pc << 8) | (rc << 10);
                for (i, (exp, significand, m32)) in cases.into_iter().enumerate() {
                    for sign in [0, 0x8000] {
                        check(
                            &mut runner,
                            &mut model,
                            Some(binary80(exp | sign, significand)),
                            m32,
                            fcw,
                            (i as u16) & 7,
                            C1,
                        );
                    }
                }
            }
        }
    }
}

#[test]
fn ia32_fmul_m32_operand_classes_and_exception_priority_match_native() {
    let Some(mut runner) = runner() else { return };
    let mut model = Model::new(Layout::default(), &[0xd8, 0x49, 0x6c, 0xc3], Op::X87MulM32);
    let lhs = [
        None,
        Some(binary80(0x3fff, J)),
        Some(binary80(0x8000, 0)),
        Some(binary80(0, 1)),
        Some(binary80(0, J)),
        Some(binary80(1, J - 1)),
        Some(binary80(0x7fff, 0)),
        Some(binary80(0xffff, J - 1)),
        Some(binary80(0x7fff, J)),
        Some(binary80(0x7fff, J | (1 << 62) | 9)),
        Some(binary80(0xffff, 0xe111_1111_1111_1111)),
        Some(binary80(0x7fff, J | 9)),
        Some(binary80(0x7fff, 0xb111_1111_1111_1111)),
        // Equal payloads of both signs, corresponding to the binary32 NaNs with low bit 1.
        Some(binary80(0x7fff, 0xc000_0100_0000_0000)),
        Some(binary80(0xffff, 0xc000_0100_0000_0000)),
        Some(binary80(0x7fff, 0x8000_0100_0000_0000)),
        Some(binary80(0xffff, 0x8000_0100_0000_0000)),
    ];
    let rhs = [
        0,
        0x8000_0000,
        1,
        0x807f_ffff,
        0x3f80_0000,
        0x7f80_0000,
        0xff80_0000,
        0x7fc0_0001,
        0xffc0_0001,
        0xffe0_0000,
        0x7f80_0001,
        0xff80_0001,
        0xffb0_0000,
    ];
    for unmask in [0, 1, 2, 3, 32] {
        for (i, st0) in lhs.into_iter().enumerate() {
            for m32 in rhs {
                for c1 in [0, C1] {
                    check(&mut runner, &mut model, st0, m32, 0x037f & !unmask, i as u16 & 7, c1);
                }
            }
        }
    }
}

#[test]
fn ia32_fmul_m32_defers_new_exceptions_until_wait() {
    let Some(mut runner) = runner() else { return };
    let layout = Layout::default();
    let mut model = Model::new(layout, &[0xd8, 0x49, 0x6c, 0xc3], Op::X87MulM32);
    let mut with_wait = Model::new(layout, &[0xd8, 0x49, 0x6c, 0x9b, 0xc3], Op::X87MulM32);
    for (st0, m32, unmask) in [
        (None, 0x7f80_0001, 1), // Stack underflow beats signaling NaN.
        (Some(binary80(0x3fff, J)), 0x7f80_0001, 1),
        (Some(binary80(0x3fff, J)), 1, 2),
        (Some(binary80(0x7ffe, J)), 0x4000_0000, 8),
        (Some(binary80(1, J)), 0x3f00_0000, 16),
        (Some(binary80(0x3fff, J + 1)), 0x3fc0_0000, 32),
    ] {
        let fcw = 0x037f & !unmask;
        let first = check(&mut runner, &mut model, st0, m32, fcw, 7, C1);
        assert_eq!(first.state().x87.fsw & (0x8080 | unmask), 0x8080 | unmask);
        let mut memory = layout.memory(&CODE);
        assert!(memory.write(layout.data_mid(), &m32.to_le_bytes()));
        let wait = runner.run(first.state(), &memory).expect("single-step WAIT");
        assert_eq!(wait.fault().map(|f| f.signal), Some(Signal::Fpe));
        assert_eq!(wait.state(), first.state()); // Includes the faulting WAIT's RIP.
        assert!(wait.mem().is_empty());
        with_wait.run(&state(layout, st0, fcw, 7, C1), &memory, 0, |stage, trace, accesses| {
            assert_eq!(accesses, [Access { addr: layout.data_mid(), len: 4, write: false }], "{stage}");
            assert_eq!(trace.end(), Some(&EventKind::Trap(TrapKind::X87FloatingPoint)), "{stage}");
            assert_eq!(trace.events.len(), 1, "{stage}");
            assert_eq!(trace.events[0].va, Va(wait.state().rip), "{stage}");
        });
    }
}

#[test]
fn ia32_fmul_m32_pending_exception_then_memory_fault_precede_new_exceptions() {
    let Some(mut runner) = runner() else { return };
    let layout = Layout::default();
    let cross_page = layout.data + layout.data_len - 2;
    let memory = layout.memory(&CODE);
    let mut model = Model::new(layout, &[0xd8, 0x49, 0x6c, 0xc3], Op::X87MulM32);
    for (pending, addr, signal) in [
        (true, layout.data_mid(), Signal::Fpe),
        (true, 0, Signal::Fpe),
        (true, cross_page, Signal::Fpe),
        (false, 0, Signal::Segv),
        (false, cross_page, Signal::Segv),
    ] {
        for st0 in [None, Some(binary80(0x7fff, J + 1))] {
            let mut input = state(layout, st0, 0x037e, 7, C1);
            if pending {
                input.x87.fsw |= 0x8081;
            }
            input.gpr[gpr::RCX] = u64::from((addr as u32).wrapping_sub(0x6c));
            let native = runner.run(&input, &memory).expect("single-step faulting FMUL");
            assert_eq!(native.fault().map(|f| f.signal), Some(signal), "{addr:#x} pending={pending}");
            if signal == Signal::Segv {
                let missing = if addr == cross_page { cross_page + 2 } else { addr };
                assert_eq!(native.fault().unwrap().addr, Some(missing));
            }
            assert_eq!(native.state(), &input);
            assert!(native.mem().is_empty());
            model.run(&input, &memory, 0, |stage, trace, accesses| {
                if pending {
                    assert!(accesses.is_empty(), "{stage}");
                    assert_eq!(trace.end(), Some(&EventKind::Trap(TrapKind::X87FloatingPoint)), "{stage}");
                    assert_eq!(trace.events[0].va, Va(native.state().rip), "{stage}");
                } else {
                    // Read faults are interpreted by the harness from the first unmapped byte.
                    assert_eq!(accesses, [Access { addr, len: 4, write: false }], "{stage}");
                    let missing = (addr..addr + 4).find(|&at| memory.region_at(at).is_none());
                    assert_eq!(missing, native.fault().unwrap().addr, "{stage}");
                }
                assert_eq!(trace.events.len(), 1, "{stage}");
            });
        }
    }
}

#[test]
fn ia32_fmul_m32_reserved_pc_keeps_pre_rounding_results_exact() {
    let Some(mut runner) = runner() else { return };
    let mut model = Model::new(Layout::default(), &[0xd8, 0x49, 0x6c, 0xc3], Op::X87MulM32);
    let reserved = 0x017f;
    for (st0, m32, fcw) in [
        (None, 1, reserved),
        (None, 1, reserved & !1),
        (Some(binary80(0x7fff, 0)), 1, reserved),
        (Some(binary80(0x7fff, J)), 0, reserved),
        (Some(binary80(0x3fff, J)), 1, reserved & !2),
        (Some(binary80(0x8000, 0)), 0x3f80_0000, reserved),
        (Some(binary80(0x7fff, J)), 0xbf80_0000, reserved),
        (Some(binary80(0x3fff, J)), 0xffc0_0001, reserved),
    ] {
        check(&mut runner, &mut model, st0, m32, fcw, 5, C1);
    }
}

#[test]
fn ia32_fmul_m32_opacity_is_local_to_rounding_or_nan_payload() {
    // These are IR uncertainty checks, not predictions about native reserved PC behaviour.
    let layout = Layout::default();
    let mut model = Model::new(layout, &[0xd8, 0x49, 0x6c, 0xc3], Op::X87MulM32);
    for (st0, m32, fcw, known_mask, known_payload, known_fsw_mask, known_fsw) in [
        (binary80(0xbfff, J), 1u32, 0x017f, 1 << 79, 1 << 79, 0xb8c7, (7 << 11) | 6),
        (
            binary80(0xffff, 0xc000_0100_0000_0000),
            0x7fc0_0001,
            0x037f,
            QNAN_CLASS,
            QNAN_CLASS,
            !UNDEFINED_FSW,
            (7 << 11) | 4,
        ),
    ] {
        let input = state(layout, Some(st0), fcw, 7, C1);
        let mut memory = layout.memory(&CODE);
        assert!(memory.write(layout.data_mid(), &m32.to_le_bytes()));
        let mut payloads = Vec::new();
        for seed in [1, 2, 3, 4] {
            model.run(&input, &memory, seed, |stage, trace, _| {
                let sign_and_payload = returned(trace, regs::fpr(7)).low_u128();
                assert_eq!(sign_and_payload & known_mask, known_payload, "{stage}");
                assert_eq!(
                    returned(trace, regs::FPSW).low_u64() as u16 & known_fsw_mask,
                    known_fsw,
                    "{stage}"
                );
                for (i, &raw) in input.x87.st.iter().enumerate().skip(1) {
                    assert_eq!(returned(trace, regs::fpr((7 + i) as u32)).low_u128(), raw80(raw), "{stage}");
                }
                let tags = returned(trace, regs::FPTW).low_u64();
                assert_eq!(tags & 0x3fff, full_tags(&input) & 0x3fff, "{stage}");
                if known_mask == QNAN_CLASS {
                    assert_eq!(tags >> 14, 2, "{stage}");
                } else {
                    assert_ne!(tags >> 14, 3, "{stage}");
                }
                if stage == "AST" {
                    payloads.push(sign_and_payload);
                }
            });
        }
        assert!(payloads.windows(2).any(|p| p[0] != p[1]), "not opaque: {payloads:x?}");
    }
}

#[test]
fn ia32_fmul_m32_then_fstp_checks_destination_and_preserves_pop_order() {
    let Some(mut runner) = runner() else { return };
    let layout = Layout::default();
    let code = [0xd8, 0x49, 0x6c, 0xd9, 0x1a, 0xc3]; // FMUL [ecx+0x6c]; FSTP [edx]; RET
    let mut model = Model::new(layout, &code, Op::X87MulM32);
    let mut memory = layout.memory(&code);
    let addr = layout.data_mid();
    let read_only = layout.rip() + 64;
    for (st0, m32, fcw, dst, fault) in [
        // Both stores would suppress the destination write on overflow; only checked permissions differ.
        (binary80(0x407f, J), 0x3f80_0000u32, 0x0377, read_only, Some(Signal::Segv)),
        (binary80(0x407f, J), 0x3f80_0000, 0x0377, addr, None),
        // FMUL itself overflows and commits a wrapped result. FSTP takes #MF before the write check.
        (binary80(0x7ffe, J), 0x4000_0000, 0x0377, read_only, Some(Signal::Fpe)),
        // A successful store can alias the source already read by FMUL, then pop.
        (binary80(0x4000, J), 0x3fc0_0000, 0x037f, addr, None),
    ] {
        assert!(memory.write(addr, &m32.to_le_bytes()));
        let mut input = state(layout, Some(st0), fcw, 7, C1);
        input.gpr[gpr::RDX] = dst;
        let mul = runner.run(&input, &memory).unwrap();
        assert!(mul.is_stepped() && mul.mem().is_empty());
        let store = runner.run(mul.state(), &memory).unwrap();
        assert_eq!(store.fault().map(|f| f.signal), fault);
        if fault.is_some() {
            assert_eq!(store.state(), mul.state());
        }
        model.run(&input, &memory, 0, |stage, trace, accesses| {
            assert_eq!(accesses[0], Access { addr, len: 4, write: false }, "{stage}");
            let events = trace.events.iter().map(|event| event.kind).collect::<Vec<_>>();
            match fault {
                Some(Signal::Fpe) => {
                    assert_eq!(events, [EventKind::Trap(TrapKind::X87FloatingPoint)], "{stage}");
                    assert_eq!(trace.events[0].va, Va(store.state().rip), "{stage}");
                    assert_eq!(accesses.len(), 1, "{stage}");
                }
                Some(Signal::Segv) => {
                    assert_eq!(
                        events,
                        [EventKind::WriteCheck { addr: dst, len: 4 }, EventKind::WriteFault { addr: dst }],
                        "{stage}"
                    );
                    assert_eq!(store.fault().unwrap().addr, Some(dst));
                    assert_eq!(accesses.len(), 1, "{stage}");
                }
                None => {
                    assert_eq!(events[0], EventKind::WriteCheck { addr: dst, len: 4 }, "{stage}");
                    assert_native_stack(stage, trace, store.state(), false);
                    if store.mem().is_empty() {
                        assert_eq!(events.len(), 2, "{stage}");
                        assert_eq!(accesses.len(), 1, "{stage}");
                    } else {
                        assert_eq!(events.len(), 3, "{stage}");
                        let expected = 0x4040_0000u32;
                        assert_eq!(
                            events[1],
                            EventKind::Store { addr: dst, value: Value::new(Ty::I32, u64::from(expected)) },
                            "{stage}"
                        );
                        assert_eq!(accesses[1..], [Access { addr: dst, len: 4, write: true }], "{stage}");
                        let mut after = memory.clone();
                        after.apply(store.mem());
                        assert_eq!(after.read(dst, 4), Some(expected.to_le_bytes().as_slice()));
                    }
                }
                _ => unreachable!(),
            }
        });
    }
}

#[test]
fn ia32_fild_push_feeds_fmul_or_defers_before_its_memory_read() {
    let Some(mut runner) = runner() else { return };
    let layout = Layout::default();
    // FILD [ecx+0x68]; FMUL [ecx+0x6c]; FSTP [edx]; RET
    let code = [0xdb, 0x41, 0x68, 0xd8, 0x49, 0x6c, 0xd9, 0x1a, 0xc3];
    let mut model = Model::new(layout, &code, Op::X87MulM32);
    let mut memory = layout.memory(&code);
    let addr = layout.data_mid();
    let dst = addr + 16;
    assert!(memory.write(addr - 4, &(-3i32).to_le_bytes()));
    assert!(memory.write(addr, &0x3f00_0000u32.to_le_bytes()));
    for overflow in [false, true] {
        let mut input = state(layout, Some(binary80(0x3fff, J)), 0x037e, 0, C1);
        input.gpr[gpr::RDX] = dst;
        input.x87.ftw = (input.x87.ftw & 0x7f) | (u8::from(overflow) << 7);
        let load = runner.run(&input, &memory).unwrap();
        assert!(load.is_stepped() && load.mem().is_empty());
        let mul = runner.run(load.state(), &memory).unwrap();
        let reads = [Access { addr: addr - 4, len: 4, write: false }, Access { addr, len: 4, write: false }];
        if overflow {
            assert_eq!(mul.fault().map(|f| f.signal), Some(Signal::Fpe));
            assert_eq!(mul.state(), load.state());
            model.run(&input, &memory, 0, |stage, trace, accesses| {
                assert_eq!(accesses, &reads[..1], "{stage}");
                assert_eq!(trace.end(), Some(&EventKind::Trap(TrapKind::X87FloatingPoint)), "{stage}");
                assert_eq!(trace.events[0].va, Va(mul.state().rip), "{stage}");
            });
        } else {
            assert_eq!(mul.state().x87.top(), 7);
            let store = runner.run(mul.state(), &memory).unwrap();
            assert!(mul.is_stepped() && store.is_stepped());
            let native = store.state();
            assert_eq!(native.x87.top(), 0);
            assert_eq!(native.x87.ftw, input.x87.ftw);
            let mut after = memory.clone();
            after.apply(store.mem());
            assert_eq!(after.read(dst, 4), Some(0xbfc0_0000u32.to_le_bytes().as_slice()));
            model.run(&input, &memory, 0, |stage, trace, accesses| {
                assert_eq!(accesses[..2], reads, "{stage}");
                assert_eq!(accesses[2..], [Access { addr: dst, len: 4, write: true }], "{stage}");
                assert_eq!(
                    trace.events[1].kind,
                    EventKind::Store { addr: dst, value: Value::new(Ty::I32, 0xbfc0_0000) },
                    "{stage}"
                );
                assert_native_stack(stage, trace, native, false);
            });
        }
    }
}
