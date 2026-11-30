//! Random values biased toward the cases that break instruction semantics.

use iced_x86::MemorySize;

use crate::rng::Rng;
use crate::state::{CpuState, FCW_DEFAULT, MXCSR_DEFAULT, flag};

/// 64-bit patterns that sit on a boundary for some operand width, shift count or conversion.
const EDGE_U64: [u64; 40] = [
    0,
    1,
    2,
    3,
    4,
    7,
    8,
    9,
    15,
    16,
    17,
    31,
    32,
    33,
    63,
    64,
    65,
    0x7F,
    0x80,
    0xFF,
    0x100,
    0x7FFF,
    0x8000,
    0xFFFF,
    0x1_0000,
    0x7FFF_FFFF,
    0x8000_0000,
    0xFFFF_FFFF,
    0x1_0000_0000,
    0x7FFF_FFFF_FFFF_FFFF,
    0x8000_0000_0000_0000,
    0x8000_0000_0000_0001,
    0xFFFF_FFFF_FFFF_FFFF,
    0xFFFF_FFFF_FFFF_FFFE,
    0xFFFF_FFFF_FFFF_FF80,
    0xFFFF_FFFF_FFFF_8000,
    0xFFFF_FFFF_8000_0000,
    0xFFFF_FFFF_7FFF_FFFF,
    0x5555_5555_5555_5555,
    0xAAAA_AAAA_AAAA_AAAA,
];

/// A general-purpose register value: an edge pattern, a small number, or random bits of a
/// random width (possibly complemented, so that long runs of ones are as common as of zeros).
pub fn gpr_value(rng: &mut Rng) -> u64 {
    match rng.below(8) {
        0 | 1 => rng.pick(&EDGE_U64),
        2 => rng.below(256),
        _ => {
            let v = rng.next_u64() >> rng.below(64);
            if rng.chance(1, 4) { !v } else { v }
        }
    }
}

/// An integer of `bits` bits (8, 16, 32 or 64), zero-extended: minimum, maximum, their
/// neighbours, a few small values, or random.
pub fn int_value(rng: &mut Rng, bits: u32) -> u64 {
    let mask = if bits >= 64 { u64::MAX } else { (1u64 << bits) - 1 };
    let sign = 1u64 << (bits.clamp(1, 64) - 1);
    let v = match rng.below(12) {
        0 => 0,
        1 => 1,
        2 => mask,
        3 => sign,
        4 => sign - 1,
        5 => sign + 1,
        6 => mask - 1,
        7 => rng.below(16),
        8 => rng.next_u64() >> rng.below(64),
        _ => rng.next_u64(),
    };
    v & mask
}

/// An `imm8`: shift counts and comparison predicates live at the low end, sign boundaries at
/// the high end.
pub fn imm8_value(rng: &mut Rng) -> u8 {
    const EDGE: [u8; 18] = [0, 1, 2, 3, 4, 7, 8, 15, 16, 17, 31, 32, 33, 63, 64, 0x7F, 0x80, 0xFF];
    if rng.bool() { rng.pick(&EDGE) } else { rng.next_u64() as u8 }
}

const F32_EDGE: [u32; 34] = [
    0x0000_0000, // +0
    0x8000_0000, // -0
    0x3F80_0000, // 1
    0xBF80_0000, // -1
    0x3F00_0000, // 0.5
    0xBF00_0000, // -0.5
    0x3FC0_0000, // 1.5
    0x4020_0000, // 2.5
    0xC020_0000, // -2.5
    0x3EFF_FFFF, // just below 0.5
    0x3DCC_CCCD, // 0.1
    0x0000_0001, // smallest subnormal
    0x807F_FFFF, // largest subnormal, negative
    0x0080_0000, // smallest normal
    0x7F7F_FFFF, // largest finite
    0xFF7F_FFFF, // most negative finite
    0x7F80_0000, // +inf
    0xFF80_0000, // -inf
    0x7FC0_0000, // quiet NaN
    0xFFC0_0000, // default NaN (negative quiet)
    0x7FA0_0000, // signalling NaN
    0x7F80_0001, // signalling NaN, smallest payload
    0xFFBF_FFFF, // signalling NaN, negative, largest payload
    0x7FC1_2345, // quiet NaN with payload
    0x4F00_0000, // 2^31: first value that does not fit an i32
    0x4EFF_FFFF, // largest float below 2^31
    0xCF00_0000, // -2^31: fits exactly
    0xCF00_0001, // just below -2^31
    0x4F80_0000, // 2^32
    0x5F00_0000, // 2^63
    0xDF00_0000, // -2^63
    0x5EFF_FFFF, // largest float below 2^63
    0x4B80_0000, // 2^24: integers stop being exact
    0x4B00_0001, // 2^23 + 1: halves no longer representable
];

const F64_EDGE: [u64; 38] = [
    0x0000_0000_0000_0000, // +0
    0x8000_0000_0000_0000, // -0
    0x3FF0_0000_0000_0000, // 1
    0xBFF0_0000_0000_0000, // -1
    0x3FE0_0000_0000_0000, // 0.5
    0xBFE0_0000_0000_0000, // -0.5
    0x3FF8_0000_0000_0000, // 1.5
    0x4004_0000_0000_0000, // 2.5
    0xC004_0000_0000_0000, // -2.5
    0x3FDF_FFFF_FFFF_FFFF, // just below 0.5
    0x3FB9_9999_9999_999A, // 0.1
    0x0000_0000_0000_0001, // smallest subnormal
    0x800F_FFFF_FFFF_FFFF, // largest subnormal, negative
    0x0010_0000_0000_0000, // smallest normal
    0x7FEF_FFFF_FFFF_FFFF, // largest finite
    0xFFEF_FFFF_FFFF_FFFF, // most negative finite
    0x7FF0_0000_0000_0000, // +inf
    0xFFF0_0000_0000_0000, // -inf
    0x7FF8_0000_0000_0000, // quiet NaN
    0xFFF8_0000_0000_0000, // default NaN
    0x7FF4_0000_0000_0000, // signalling NaN
    0x7FF0_0000_0000_0001, // signalling NaN, smallest payload
    0xFFF7_FFFF_FFFF_FFFF, // signalling NaN, negative, largest payload
    0x7FF8_0000_1234_5678, // quiet NaN with payload
    0x41E0_0000_0000_0000, // 2^31
    0x41DF_FFFF_FFC0_0000, // 2^31 - 1: largest i32
    0x41DF_FFFF_FFE0_0000, // 2^31 - 0.5: rounds either way
    0xC1E0_0000_0000_0000, // -2^31
    0xC1E0_0000_0010_0000, // -2^31 - 0.5
    0xC1E0_0000_0020_0000, // -2^31 - 1
    0x41F0_0000_0000_0000, // 2^32
    0x43E0_0000_0000_0000, // 2^63
    0xC3E0_0000_0000_0000, // -2^63
    0x43DF_FFFF_FFFF_FFFF, // largest double below 2^63
    0x4340_0000_0000_0000, // 2^53
    0x47EF_FFFF_F000_0000, // just above the largest f32: overflows on narrowing
    0x36A0_0000_0000_0000, // 2^-149: the smallest f32 subnormal
    0x3690_0000_0000_0000, // 2^-150: underflows on narrowing
];

/// A single-precision bit pattern: an edge value, an ordinary number, or random bits.
pub fn f32_value(rng: &mut Rng) -> u32 {
    match rng.below(4) {
        0 | 1 => rng.pick(&F32_EDGE),
        2 => {
            // Sign, an exponent within 2^±20, random significand.
            let exp = (127 + rng.range_i64(-20, 20)) as u32;
            (rng.next_u32() & 0x807F_FFFF) | (exp << 23)
        }
        _ => rng.next_u32(),
    }
}

/// A double-precision bit pattern, like [`f32_value`].
pub fn f64_value(rng: &mut Rng) -> u64 {
    match rng.below(4) {
        0 | 1 => rng.pick(&F64_EDGE),
        2 => {
            let exp = (1023 + rng.range_i64(-40, 40)) as u64;
            (rng.next_u64() & 0x800F_FFFF_FFFF_FFFF) | (exp << 52)
        }
        _ => rng.next_u64(),
    }
}

/// How the lanes of a vector value are chosen.
#[derive(Clone, Copy)]
enum Lanes {
    F32,
    F64,
    Int(u32),
    Bits,
}

fn lanes_value(rng: &mut Rng, lanes: Lanes) -> u128 {
    match lanes {
        Lanes::F32 => (0..4).fold(0, |v, i| v | u128::from(f32_value(rng)) << (32 * i)),
        Lanes::F64 => (0..2).fold(0, |v, i| v | u128::from(f64_value(rng)) << (64 * i)),
        Lanes::Int(bits) => {
            (0..128 / bits).fold(0, |v, i| v | u128::from(int_value(rng, bits)) << (bits * i))
        }
        Lanes::Bits => rng.next_u128(),
    }
}

fn random_lanes(rng: &mut Rng) -> Lanes {
    match rng.below(8) {
        0 | 1 => Lanes::F32,
        2 | 3 => Lanes::F64,
        4 => Lanes::Int(rng.pick(&[8, 16, 32, 64])),
        _ => Lanes::Bits,
    }
}

/// A 128-bit vector whose lanes are interesting as floats, as doubles, as integers of one width,
/// or plain random bits.
pub fn vector_value(rng: &mut Rng) -> u128 {
    let lanes = random_lanes(rng);
    lanes_value(rng, lanes)
}

/// Fills `bytes` (a memory operand of type `size`) with values that are interesting for that
/// type; types without a useful notion of "interesting" get random bytes.
pub fn fill_operand(rng: &mut Rng, size: MemorySize, bytes: &mut [u8]) {
    let element = size.element_type();
    let lanes = match element {
        MemorySize::Float32 => Lanes::F32,
        MemorySize::Float64 => Lanes::F64,
        MemorySize::UInt8 | MemorySize::Int8 => Lanes::Int(8),
        MemorySize::UInt16 | MemorySize::Int16 => Lanes::Int(16),
        MemorySize::UInt32 | MemorySize::Int32 => Lanes::Int(32),
        MemorySize::UInt64 | MemorySize::Int64 => Lanes::Int(64),
        _ => Lanes::Bits,
    };
    for chunk in bytes.chunks_mut(16) {
        let value = lanes_value(rng, lanes).to_le_bytes();
        chunk.copy_from_slice(&value[..chunk.len()]);
    }
}

/// The 80-bit extended-precision encoding of a double (exact).
fn f64_to_f80(bits: u64) -> [u8; 10] {
    let sign = (bits >> 63) as u16;
    let exp = ((bits >> 52) & 0x7FF) as i32;
    let frac = bits & 0x000F_FFFF_FFFF_FFFF;
    let (exp80, significand) = match exp {
        0 if frac == 0 => (0, 0),
        0 => {
            // Subnormal double: normalise.
            let shift = frac.leading_zeros();
            ((1 - 1023 + 16383) - (shift as i32 - 11), frac << shift)
        }
        0x7FF => (0x7FFF, (1 << 63) | (frac << 11)),
        _ => (exp - 1023 + 16383, (1 << 63) | (frac << 11)),
    };
    let mut out = [0u8; 10];
    out[..8].copy_from_slice(&significand.to_le_bytes());
    out[8..].copy_from_slice(&((sign << 15) | exp80 as u16).to_le_bytes());
    out
}

fn random_gprs_and_flags(state: &mut CpuState, rng: &mut Rng, gpr_count: usize) {
    for i in 0..gpr_count {
        state.gpr[i] =
            if i > 0 && rng.chance(1, 8) { state.gpr[rng.below(i as u64) as usize] } else { gpr_value(rng) };
    }
    state.rflags = rng.next_u64() & flag::STATUS;
    if rng.chance(1, 8) {
        state.rflags |= flag::DF;
    }
}

pub(super) fn random_state_ia32(rng: &mut Rng) -> CpuState {
    let mut state = CpuState::default();
    random_gprs_and_flags(&mut state, rng, 8);
    for reg in &mut state.gpr[..8] {
        *reg &= u64::from(u32::MAX);
    }
    state
}

/// A random initial 64-bit CPU state. RIP, RSP and the segment bases are left for the caller
/// (the scenario builder) to set.
///
/// - General registers: edge values, small numbers, random bits of random width; now and then two
///   registers hold the same value.
/// - Flags: the six status flags uniformly random; DF set one time in eight.
/// - XMM and upper YMM halves: see [`vector_value`].
/// - MXCSR: the ABI default, or (with `vary_mxcsr`) any rounding mode, DAZ, FTZ and sticky flags,
///   always with every exception masked.
/// - x87: half the time an empty stack whose registers hold MMX-style values, otherwise eight
///   valid registers holding doubles, with a random top of stack. Default control word.
pub fn random_state(rng: &mut Rng, vary_mxcsr: bool) -> CpuState {
    let mut s = CpuState::default();
    random_gprs_and_flags(&mut s, rng, 16);
    for i in 0..16 {
        s.xmm[i] = vector_value(rng);
        s.ymm_hi[i] = vector_value(rng);
    }
    s.mxcsr = MXCSR_DEFAULT;
    if vary_mxcsr {
        // Sticky exception flags (bits 0..=5), DAZ (6), rounding control (13..=14), FTZ (15).
        s.mxcsr |= rng.next_u32() & 0xE07F;
    }
    s.x87.fcw = FCW_DEFAULT;
    if rng.bool() {
        for k in 0..8 {
            let width = rng.pick(&[8, 16, 32, 64]);
            s.x87.set_mm(k, lanes_value(rng, Lanes::Int(width)) as u64);
        }
    } else {
        s.x87.fsw = (rng.below(8) as u16) << 11;
        s.x87.ftw = 0xFF;
        for st in &mut s.x87.st {
            *st = f64_to_f80(f64_value(rng));
        }
    }
    s
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn extended_precision_conversion_is_exact() {
        assert_eq!(f64_to_f80(1.0f64.to_bits()), [0, 0, 0, 0, 0, 0, 0, 0x80, 0xFF, 0x3F]);
        assert_eq!(f64_to_f80((-2.0f64).to_bits()), [0, 0, 0, 0, 0, 0, 0, 0x80, 0x00, 0xC0]);
        assert_eq!(f64_to_f80(0.0f64.to_bits()), [0; 10]);
        assert_eq!(f64_to_f80(f64::INFINITY.to_bits()), [0, 0, 0, 0, 0, 0, 0, 0x80, 0xFF, 0x7F]);
        // Smallest subnormal: 2^-1074 = significand 1.0 * 2^(-1074), exponent 16383 - 1074.
        let tiny = f64_to_f80(1);
        assert_eq!(tiny[..8], [0, 0, 0, 0, 0, 0, 0, 0x80]);
        assert_eq!(u16::from_le_bytes([tiny[8], tiny[9]]), 16383 - 1074);
        // 1.5 keeps its fraction bit.
        assert_eq!(f64_to_f80(1.5f64.to_bits())[7], 0xC0);
    }

    #[test]
    fn edge_tables_hold_what_their_comments_say() {
        assert_eq!(F32_EDGE[24], 2147483648.0f32.to_bits());
        assert_eq!(F32_EDGE[30], (-9223372036854775808.0f32).to_bits());
        assert_eq!(F32_EDGE[10], 0.1f32.to_bits());
        assert!(f32::from_bits(F32_EDGE[20]).is_nan() && F32_EDGE[20] & 0x0040_0000 == 0);
        assert_eq!(F64_EDGE[25], 2147483647.0f64.to_bits());
        assert_eq!(F64_EDGE[26], 2147483647.5f64.to_bits());
        assert_eq!(F64_EDGE[28], (-2147483648.5f64).to_bits());
        assert_eq!(F64_EDGE[29], (-2147483649.0f64).to_bits());
        assert_eq!(F64_EDGE[34], 9007199254740992.0f64.to_bits());
        assert_eq!(F64_EDGE[36], f64::from(f32::from_bits(1)).to_bits());
        assert!(f64::from_bits(F64_EDGE[35]) > f64::from(f32::MAX));
        assert!(f64::from_bits(F64_EDGE[20]).is_nan() && F64_EDGE[20] & (1 << 51) == 0);
    }

    #[test]
    fn values_respect_their_width() {
        let mut rng = Rng::new(9);
        for _ in 0..2000 {
            assert!(int_value(&mut rng, 8) <= 0xFF);
            assert!(int_value(&mut rng, 16) <= 0xFFFF);
            assert!(int_value(&mut rng, 32) <= 0xFFFF_FFFF);
            let _ = int_value(&mut rng, 64);
        }
    }

    #[test]
    fn random_states_are_installable_and_varied() {
        let mut rng = Rng::new(11);
        let states: Vec<CpuState> = (0..200).map(|_| random_state(&mut rng, true)).collect();
        for s in &states {
            assert_eq!(s.mxcsr & !0xFFFF, 0);
            assert_eq!(s.mxcsr & 0x1F80, 0x1F80, "exceptions stay masked");
            assert_eq!(s.rflags & !flag::ALL, 0);
        }
        assert!(states.iter().any(|s| s.rflags & flag::DF != 0));
        assert!(states.iter().any(|s| s.gpr.contains(&0)));
        assert!(states.iter().any(|s| s.x87.ftw == 0xFF) && states.iter().any(|s| s.x87.ftw == 0));
        let default_mxcsr = random_state(&mut rng, false);
        assert_eq!(default_mxcsr.mxcsr, MXCSR_DEFAULT);
    }

    #[test]
    fn operand_fill_follows_the_element_type() {
        let mut rng = Rng::new(5);
        let mut nan_or_inf = 0;
        for _ in 0..200 {
            let mut buf = [0u8; 16];
            fill_operand(&mut rng, MemorySize::Packed128_Float32, &mut buf);
            let lane = u32::from_le_bytes([buf[0], buf[1], buf[2], buf[3]]);
            nan_or_inf += u32::from(lane & 0x7F80_0000 == 0x7F80_0000);
        }
        // Random bits would give about 1 in 256.
        assert!(nan_or_inf > 20, "{nan_or_inf}");
        let mut odd = [0u8; 10];
        fill_operand(&mut rng, MemorySize::Float80, &mut odd);
    }
}
