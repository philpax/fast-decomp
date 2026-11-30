//! Native IA-32 `FADD m32` compared with lifted IR, optimized IR and the emitted AST.

#[path = "fixtures/x87_arithmetic_m32.rs"]
mod fixture;

use fd_core::Va;
use fd_ir::{Access, EventKind, Op, TrapKind};
use fd_testkit::state::gpr;
use fd_testkit::{Layout, Signal};
use fd_x86::regs;
use fixture::{
    C1, J, Model, QNAN_CLASS, UNDEFINED_FSW, assert_native_stack, binary80, check, full_tags, raw80,
    returned, runner, state,
};

// Register-based source for the operand matrix and page-boundary fault tests.
const CODE: [u8; 4] = [0xd8, 0x41, 0x6c, 0x9b];
const RETURN: [u8; 4] = [0xd8, 0x41, 0x6c, 0xc3];

const fn power_of_two(exponent: i32) -> u32 {
    ((exponent + 127) as u32) << 23
}

#[test]
fn ia32_fadd_m32_finite_rounding_cancellation_and_range_match_native() {
    let Some(mut runner) = runner() else { return };
    let mut model = Model::new(Layout::default(), &RETURN, Op::X87AddM32);
    let cases = [
        (0x3fff, J, 0x3f80_0000),
        (0x3fff, J, 0xbf80_0000), // Exact cancellation, not positive zero in RC=down.
        (0x3fff, J + 1, 0xbf80_0000),
        (0x3ffe, u64::MAX, 0xbf80_0000), // Memory operand wins by just 2^-64.
        (0x4000, J - 1, 0xbf80_0000),    // Unsupported binary80 encoding.
        (0x3fff, J, power_of_two(-24)),
        (0x3fff, J + 1, power_of_two(-24)),
        (0x3fff, J, power_of_two(-53)),
        (0x3fff, J + 1, power_of_two(-53)),
        (0x3fff, J, power_of_two(-64)),
        (0x3fff, J + 1, power_of_two(-64)),
        (0x3fff, J, power_of_two(-65) | 0x8000_0000), // Tie just below the binade boundary.
        (0x3fff, J, (power_of_two(-65) + 1) | 0x8000_0000),
        (0x3fff, u64::MAX, power_of_two(-64)),
        (0x3fff, u64::MAX, 0), // Adding zero still rounds the binary80 operand under PC.
        (0x4000, 0x9463_126f_ac56_b9a5, 0x3f7f_ffff),
        (0x4000, 0x9463_126f_ac56_b9a5, 0xbf80_0001),
        (0x433f, J, 0x3f80_0000),
        (0x433f, J, 0xbf80_0000),
        (0x433f, J + (1 << 39), 0x3f80_0000), // Far addend disambiguates a PC=24 halfway value.
        (0x433f, J + (1 << 39), 0xbf80_0000),
        (0x3b0f, J, 0x3f80_0000), // Tiny binary80, not a widened binary32 source.
        (0x7ffe, u64::MAX, 0x7f7f_ffff), // Directed rounding can overflow despite the exponent gap.
        (0x7ffe, u64::MAX, 0xff7f_ffff),
        (0x7ffe, u64::MAX, 0),
        (1, J, 1),
        (0, 1, 0),     // True binary80 subnormal at the bottom of the format.
        (0, J - 1, 0), // At PC<64 it can round into the normal range.
        (0, J + 1, 0), // Pseudo-denormal is canonicalized (and reports DE).
        (0, 1, 1),     // Both inputs are subnormal in their respective formats.
    ];
    for pc in [0, 2, 3] {
        for rc in 0..4 {
            for unmask in [0, 2, 8, 16, 32, 8 | 32, 16 | 32] {
                let fcw = (0x007f & !unmask) | (pc << 8) | (rc << 10);
                for (i, (exp, significand, m32)) in cases.into_iter().enumerate() {
                    for sign in [0, 0x8000u16] {
                        check(
                            &mut runner,
                            &mut model,
                            Some(binary80(exp | sign, significand)),
                            m32 ^ (u32::from(sign) << 16),
                            fcw,
                            i as u16 & 7,
                            C1,
                        );
                    }
                }
            }
        }
    }
}

#[test]
fn ia32_fadd_m32_operand_classes_and_exception_priority_match_native() {
    let Some(mut runner) = runner() else { return };
    let mut model = Model::new(Layout::default(), &RETURN, Op::X87AddM32);
    let lhs = [
        None,
        Some(binary80(0, 0)),
        Some(binary80(0x8000, 0)),
        Some(binary80(0x3fff, J)),
        Some(binary80(0, 1)),
        Some(binary80(1, J - 1)),
        Some(binary80(0x7fff, 0)),
        Some(binary80(0x7fff, J)),
        Some(binary80(0xffff, J)),
        Some(binary80(0xffff, 0xc000_0100_0000_0000)),
        Some(binary80(0x7fff, 0xc000_0100_0000_0000)),
        Some(binary80(0xffff, 0x8000_0100_0000_0000)),
        Some(binary80(0x7fff, 0x8000_0100_0000_0000)),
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
    for unmask in [0, 1, 2, 3] {
        for (i, st0) in lhs.into_iter().enumerate() {
            for m32 in rhs {
                check(&mut runner, &mut model, st0, m32, 0x037f & !unmask, i as u16 & 7, C1);
            }
        }
    }
    for pc in [0, 1, 2, 3] {
        for rc in 0..4 {
            let fcw = 0x007f | (pc << 8) | (rc << 10);
            for (st0, m32) in [(0, 0), (0, 0x8000_0000), (0x8000, 0), (0x8000, 0x8000_0000)] {
                check(&mut runner, &mut model, Some(binary80(st0, 0)), m32, fcw, 3, 0);
            }
            check(&mut runner, &mut model, Some(binary80(0xbfff, J)), 0x3f80_0000, fcw, 3, C1);
        }
    }
}

#[test]
fn ia32_fadd_m32_defers_new_exceptions_until_wait() {
    let Some(mut runner) = runner() else { return };
    let layout = Layout::default();
    let mut model = Model::new(layout, &RETURN, Op::X87AddM32);
    let mut with_wait = Model::new(layout, &[0xd8, 0x41, 0x6c, 0x9b, 0xc3], Op::X87AddM32);
    for (st0, m32, unmask, fcw) in [
        (None, 0x7f80_0001, 1, 0x037f),
        (Some(binary80(0x7fff, J)), 0xff80_0000, 1, 0x037f),
        (Some(binary80(0x3fff, J)), 1, 2, 0x037f),
        (Some(binary80(0x7ffe, u64::MAX)), 0x3f80_0000, 8, 0x0b7f),
        (Some(binary80(0, 1)), 0, 16, 0x037f),
        (Some(binary80(0x3fff, J + 1)), power_of_two(-64), 32, 0x037f),
    ] {
        let fcw = fcw & !unmask;
        let first = check(&mut runner, &mut model, st0, m32, fcw, 7, C1);
        assert_eq!(first.state().x87.fsw & (0x8080 | unmask), 0x8080 | unmask);
        let mut memory = layout.memory(&CODE);
        let addr = layout.data_mid();
        assert!(memory.write(addr, &m32.to_le_bytes()));
        let wait = runner.run(first.state(), &memory).expect("single-step WAIT");
        assert_eq!(wait.fault().map(|f| f.signal), Some(Signal::Fpe));
        assert_eq!(wait.state(), first.state());
        assert!(wait.mem().is_empty());
        with_wait.run(&state(layout, st0, fcw, 7, C1), &memory, 0, |stage, trace, accesses| {
            assert_eq!(accesses, [Access { addr, len: 4, write: false }], "{stage}");
            assert_eq!(trace.end(), Some(&EventKind::Trap(TrapKind::X87FloatingPoint)), "{stage}");
            assert_eq!(trace.events.len(), 1, "{stage}");
            assert_eq!(trace.events[0].va, Va(wait.state().rip), "{stage}");
        });
    }
}

#[test]
fn ia32_fadd_m32_pending_exception_then_memory_fault_precede_new_invalid() {
    let Some(mut runner) = runner() else { return };
    let layout = Layout::default();
    let cross_page = layout.data + layout.data_len - 2;
    let memory = layout.memory(&CODE);
    let mut model = Model::new(layout, &RETURN, Op::X87AddM32);
    for addr in [0, cross_page] {
        for pending in [false, true] {
            let mut input = state(layout, None, 0x037e, 7, C1);
            if pending {
                input.x87.fsw |= 0x8081;
            }
            input.gpr[gpr::RCX] = u64::from((addr as u32).wrapping_sub(0x6c));
            let native = runner.run(&input, &memory).expect("single-step faulting FADD");
            let signal = if pending { Signal::Fpe } else { Signal::Segv };
            assert_eq!(native.fault().map(|f| f.signal), Some(signal));
            assert_eq!(native.state(), &input);
            assert!(native.mem().is_empty());
            model.run(&input, &memory, 0, |stage, trace, accesses| {
                assert_eq!(trace.events.len(), 1, "{stage}");
                if pending {
                    assert!(accesses.is_empty(), "{stage}");
                    assert_eq!(trace.end(), Some(&EventKind::Trap(TrapKind::X87FloatingPoint)), "{stage}");
                    assert_eq!(trace.events[0].va, Va(native.state().rip), "{stage}");
                } else {
                    // General IR reads do not fault; the first unmapped byte identifies the fault.
                    assert_eq!(accesses, [Access { addr, len: 4, write: false }], "{stage}");
                    let missing = (addr..addr + 4).find(|&at| memory.region_at(at).is_none());
                    assert_eq!(missing, native.fault().unwrap().addr, "{stage}");
                }
            });
        }
    }
}

#[test]
fn ia32_fadd_m32_exact_site_encoding_reads_only_its_absolute_source() {
    let Some(mut runner) = runner() else { return };
    let layout = Layout { data: 0xe1d000, ..Layout::default() };
    // Synthetic operands; only the instruction encoding at 0x0046efbb is shared with the game.
    let code = [0xd8, 0x05, 0x90, 0xd3, 0xe1, 0x00, 0xc3];
    let addr = 0xe1d390;
    let input = state(layout, Some(binary80(0xbfff, J + 1)), 0x037f, 4, C1);
    let mut memory = layout.memory(&code);
    assert!(memory.write(addr, &0x3f80_0000u32.to_le_bytes()));
    let native = runner.run(&input, &memory).expect("single-step absolute FADD");
    assert!(native.is_stepped() && native.mem().is_empty());
    assert_eq!(native.state().x87.st[0], binary80(0xbfc0, J)); // -2^-63, not a binary64 cancellation.
    let mut model = Model::new(layout, &code, Op::X87AddM32);
    model.run(&input, &memory, 0, |stage, trace, accesses| {
        assert_eq!(accesses, [Access { addr, len: 4, write: false }], "{stage}");
        assert_native_stack(stage, trace, native.state(), false);
    });
}

#[test]
fn ia32_fadd_m32_reserved_precision_and_nan_tie_opacity_is_local() {
    let layout = Layout::default();
    let mut model = Model::new(layout, &RETURN, Op::X87AddM32);
    for (st0, m32, fcw, known_mask, known_payload, known_fsw_mask, known_fsw) in [
        // Negative nonzero sum with a masked input DE. No claim about native rounding with PC=01.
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
        let mut observed = Vec::new();
        for seed in [1, 2, 3, 4] {
            model.run(&input, &memory, seed, |stage, trace, _| {
                let payload = returned(trace, regs::fpr(7)).low_u128();
                assert_eq!(payload & known_mask, known_payload, "{stage}");
                assert_eq!(
                    returned(trace, regs::FPSW).low_u64() as u16 & known_fsw_mask,
                    known_fsw,
                    "{stage}"
                );
                for (i, &raw) in input.x87.st.iter().enumerate().skip(1) {
                    assert_eq!(returned(trace, regs::fpr((7 + i) as u32)).low_u128(), raw80(raw));
                }
                let tags = returned(trace, regs::FPTW).low_u64();
                assert_eq!(tags & 0x3fff, full_tags(&input) & 0x3fff, "{stage}");
                assert_ne!(tags >> 14, 3, "{stage}");
                if known_mask == QNAN_CLASS {
                    assert_eq!(tags >> 14, 2, "{stage}");
                }
                if stage == "AST" {
                    observed.push(payload);
                }
            });
        }
        assert!(observed.windows(2).any(|p| p[0] != p[1]), "not opaque: {observed:x?}");
    }
}
