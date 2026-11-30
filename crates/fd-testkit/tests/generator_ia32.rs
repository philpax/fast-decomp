//! The bounded IA-32 generator contract, independent of native runner availability.

use std::collections::BTreeSet;

use fd_testkit::generate::{Constraint, GenError, Generator, Instance, Scenario, host_codes_ia32, refusal};
use fd_testkit::iced_x86::{Code, CodeSize, Decoder, DecoderOptions, EncodingKind, Instruction, Mnemonic};
use fd_testkit::iced_x86::{OpKind, Register};
use fd_testkit::state::{X87State, flag, gpr};
use fd_testkit::{Layout, x86};

const SEED: u64 = 0xFD_0032;

fn raw_address(ins: &Instruction, scenario: &Scenario) -> u64 {
    let value = |reg| {
        if reg == Register::None { 0 } else { x86::gpr_value(&scenario.state, reg).unwrap() }
    };
    value(ins.memory_base())
        + value(ins.memory_index()) * u64::from(ins.memory_index_scale())
        + u64::from(ins.memory_displacement32())
}

#[test]
fn ia32_baseline_round_trips_and_reproduces_scenarios() {
    let layout = Layout::default();
    let generator = Generator::new_ia32(layout, SEED);
    let same = Generator::new_ia32(layout, SEED);
    let other = Generator::new_ia32(layout, SEED + 1);
    let codes = host_codes_ia32();
    assert_eq!(codes.iter().collect::<BTreeSet<_>>().len(), codes.len());
    assert!(codes.contains(&Code::Inc_r32), "an IA-32-only opcode");
    let mut different = 0;
    for &code in codes {
        assert_eq!(refusal(code), None, "{code:?}");
        assert_eq!(code.encoding(), EncodingKind::Legacy);
        assert!(code.op_code().mode32());
        assert!(generator.form_count(code) > 0);
        for index in 0..generator.form_count(code) {
            let instance = generator.instance(code, index).unwrap();
            assert_eq!(same.instance(code, index).unwrap(), instance);
            different += u32::from(other.instance(code, index).unwrap().bytes != instance.bytes);
            let decoded = Decoder::with_ip(32, &instance.bytes, layout.rip(), DecoderOptions::NONE).decode();
            assert_eq!(decoded, instance.instruction);
            assert_eq!(decoded.len(), instance.bytes.len());
            assert_eq!(decoded.code(), code);
            assert_eq!(decoded.code_size(), CodeSize::Code32);
            assert_eq!(decoded.segment_prefix(), Register::None);
            assert!(!decoded.is_stack_instruction() && !decoded.is_string_instruction());
            assert!(!decoded.has_lock_prefix() && !decoded.has_rep_prefix() && !decoded.has_repne_prefix());
            for op in 0..decoded.op_count() {
                if decoded.op_kind(op) == OpKind::Register {
                    let reg = decoded.op_register(op);
                    assert!(reg.is_gpr() && reg.size() <= 4 && reg.full_register().number() < 8);
                }
            }

            let scenario = generator.scenario(&instance, 0);
            assert_eq!(same.scenario(&instance, 0), scenario);
            assert_ne!(same.scenario(&instance, 7), scenario);
            assert_eq!(scenario.mem.read(layout.rip(), instance.bytes.len()), Some(&instance.bytes[..]));
            let state = &scenario.state;
            assert_eq!(state.rip, layout.rip());
            assert!(state.gpr[..8].iter().all(|&reg| u32::try_from(reg).is_ok()));
            assert_eq!(state.gpr[8..], [0; 8]);
            assert_eq!((state.fs_base, state.gs_base), (0, 0));
            assert_eq!(state.xmm, [0; 16]);
            assert_eq!(state.ymm_hi, [0; 16]);
            assert_eq!(state.x87, X87State::default());
            assert_eq!(state.mxcsr, fd_testkit::state::MXCSR_DEFAULT);
            assert_eq!(state.rflags & !flag::ALL, 0);
            assert!(instance.constraints.iter().all(|c| c.holds(state)), "{instance}");
            for c in &instance.constraints {
                assert!(matches!(*c, Constraint::Gpr { reg: 0..8, mask: 0xFFFF_FFFF, .. }));
            }
            for &reg in &[decoded.memory_base(), decoded.memory_index()] {
                assert!(reg == Register::None || (reg.is_gpr32() && reg.number() < 8));
            }
            let mem_ops = (0..decoded.op_count()).filter(|&op| decoded.op_kind(op) == OpKind::Memory);
            assert_eq!(mem_ops.count(), instance.mem_targets.len());
            if let [target] = instance.mem_targets[..] {
                assert_eq!(target, u64::from(raw_address(&decoded, &scenario) as u32), "{instance}");
                let len = decoded.memory_size().size().max(1);
                assert!(target >= layout.data && target + len as u64 <= layout.data + layout.data_len);
                assert!(scenario.mem.read(target, len).is_some());
            }
        }
    }
    assert!(different > 100, "different seeds only changed {different} encodings");
}

#[test]
fn ia32_deliberately_excludes_non_baseline_codes() {
    let generator = Generator::new_ia32(Layout::default(), SEED);
    for code in [
        Code::INVALID,
        Code::Add_rm64_r64,
        Code::Sysenter,
        Code::Int_imm8,
        Code::Hlt,
        Code::In_AL_DX,
        Code::Mov_Sreg_rm16,
        Code::Enterd_imm16_imm8,
        Code::Leaved,
        Code::Call_rel32_32,
        Code::Movsb_m8_m8,
        Code::Movaps_xmm_xmmm128,
    ] {
        assert!(!host_codes_ia32().contains(&code));
        assert_eq!(generator.form_count(code), 0);
        assert!(matches!(generator.instance(code, 0), Err(GenError::Excluded(_))), "{code:?}");
    }
}

#[test]
fn ia32_memory_shapes_include_scaled_aliases_and_wrap_modulo_32_bits() {
    let generator = Generator::new_ia32(Layout::default(), SEED);
    let code = Code::Mov_rm32_r32;
    let shapes = [
        (true, false, 0), // base
        (true, false, 1),
        (true, false, 4),
        (true, true, 0),
        (true, true, 1),
        (true, true, 4),
        (false, true, 4),  // index only
        (false, false, 4), // absolute
    ];
    let count = generator.form_count(code);
    assert_eq!(count as usize, 2 * shapes.len());
    let mut wrapped = false;
    let mut wrapped_alias = false;
    let mut aliased = false;
    let mut scales = BTreeSet::new();
    for index in 0..count * 20 {
        let instance = generator.instance(code, index).unwrap();
        let ins = &instance.instruction;
        if index % 2 == 0 {
            assert_eq!(ins.op0_kind(), OpKind::Register);
            continue;
        }
        assert_eq!(ins.op0_kind(), OpKind::Memory);
        let base = ins.memory_base();
        let idx = ins.memory_index();
        assert_eq!(
            (base != Register::None, idx != Register::None, ins.memory_displ_size()),
            shapes[(index as usize / 2) % shapes.len()],
            "{instance}"
        );
        assert_ne!(idx, Register::ESP);
        if idx != Register::None {
            scales.insert(ins.memory_index_scale());
        }
        let scenario = generator.scenario(&instance, 2);
        let raw = raw_address(ins, &scenario);
        let wraps = raw > u64::from(u32::MAX);
        wrapped |= wraps;
        if base != Register::None && base == idx {
            aliased = true;
            wrapped_alias |= wraps;
            assert_eq!(instance.constraints.len(), 1, "one register serves as both base and index");
        }
        assert!(instance.constraints.iter().all(|c| c.holds(&scenario.state)), "{instance}");
        assert_eq!(instance.mem_targets, [u64::from(raw as u32)], "{instance}");
    }
    assert_eq!(scales, [1, 2, 4, 8].into_iter().collect());
    assert!(aliased && wrapped && wrapped_alias);

    let bytes = generator.instances(Code::Mov_rm8_r8, 96).unwrap();
    for reg in [Register::AH, Register::CH, Register::DH, Register::BH] {
        assert!(bytes.iter().any(|i| i.instruction.op1_register() == reg));
    }
}

#[derive(Debug, PartialEq, Eq)]
enum Division {
    Quotient(i128),
    Zero,
    Overflow,
}

fn read_divisor(instance: &Instance, scenario: &Scenario, size: usize) -> u64 {
    if let [target] = instance.mem_targets[..] {
        let mut bytes = [0; 8];
        bytes[..size].copy_from_slice(scenario.mem.read(target, size).unwrap());
        u64::from_le_bytes(bytes)
    } else {
        x86::gpr_value(&scenario.state, instance.instruction.op0_register()).unwrap()
    }
}

fn division(signed: bool, bits: usize, dividend: u64, divisor: u64) -> Division {
    if divisor == 0 {
        return Division::Zero;
    }
    let extend = |v: u64, n| (i128::from(v) << (128 - n)) >> (128 - n);
    let (q, min, max) = if signed {
        let bound = 1 << (bits - 1);
        (extend(dividend, 2 * bits) / extend(divisor, bits), -bound, bound - 1)
    } else {
        (i128::from(dividend / divisor), 0, (1 << bits) - 1)
    };
    if (min..=max).contains(&q) { Division::Quotient(q) } else { Division::Overflow }
}

#[test]
fn ia32_divisions_cover_precise_zero_overflow_and_register_aliases() {
    let generator = Generator::new_ia32(Layout::default(), SEED);
    for (code, size, low, high) in [
        (Code::Div_rm8, 1, Register::AL, Register::AH),
        (Code::Div_rm16, 2, Register::AX, Register::DX),
        (Code::Div_rm32, 4, Register::EAX, Register::EDX),
        (Code::Idiv_rm8, 1, Register::AL, Register::AH),
        (Code::Idiv_rm16, 2, Register::AX, Register::DX),
        (Code::Idiv_rm32, 4, Register::EAX, Register::EDX),
    ] {
        let signed = code.mnemonic() == Mnemonic::Idiv;
        let bits = size * 8;
        let mut divisors = BTreeSet::new();
        let mut saw_address_alias = false;
        let mut saw_memory_edges = false;
        for index in 0..generator.form_count(code) * 8 {
            let instance = generator.instance(code, index).unwrap();
            let divisor = instance.instruction.op0_register();
            divisors.insert(divisor);
            let memory_alias = instance.constraints.iter().any(|c| {
                matches!(*c, Constraint::Gpr { reg, .. } if reg == gpr::RAX || (size > 1 && reg == gpr::RDX))
            });
            saw_address_alias |= memory_alias;
            saw_memory_edges |= !memory_alias && divisor == Register::None;
            for variant in 0..3 {
                let s = generator.scenario(&instance, variant);
                assert!(instance.constraints.iter().all(|c| c.holds(&s.state)), "{instance}");
                let d = read_divisor(&instance, &s, size);
                let lo = x86::gpr_value(&s.state, low).unwrap();
                let hi = x86::gpr_value(&s.state, high).unwrap();
                let numerator = (hi << bits) | lo;
                let actual = division(signed, bits, numerator, d);
                let expected = match variant {
                    1 => Division::Zero,
                    // An address that fixes part of the dividend can block an edge case;
                    // the address still must be exact in every variant.
                    _ if memory_alias => {
                        assert_eq!(
                            instance.mem_targets,
                            [u64::from(raw_address(&instance.instruction, &s) as u32)]
                        );
                        continue;
                    }
                    0 if !signed && divisor == high => Division::Overflow,
                    0 => Division::Quotient(1),
                    _ => Division::Overflow,
                };
                assert_eq!(actual, expected, "{instance} / {d:#x}, variant {variant}");
                if variant == 2 && signed && divisor != low && divisor != high {
                    assert_eq!(d, (1 << bits) - 1, "signed divisor is -1");
                    assert_eq!(lo, 1 << (bits - 1), "signed dividend is the quotient width's MIN");
                    assert_eq!(hi, d, "negative dividend is sign extended");
                }
            }
        }
        assert!(divisors.contains(&low) && divisors.contains(&high), "{code:?}");
        assert!(saw_address_alias && saw_memory_edges, "{code:?}");
    }
}
