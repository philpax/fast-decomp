//! Arithmetic of an x87 store to a binary32 destination, without memory or register effects.

const INVALID: u16 = 1 << 0;
const OVERFLOW: u16 = 1 << 3;
const UNDERFLOW: u16 = 1 << 4;
const PRECISION: u16 = 1 << 5;
const STACK_FAULT: u16 = 1 << 6;

const INTEGER_BIT: u64 = 1 << 63;
const INFINITY: u32 = 0x7f80_0000;
const QUIET_BIT: u32 = 1 << 22;
const INDEFINITE: u32 = 0xffc0_0000;
const NORMAL_SHIFT: u32 = 64 - 24;

/// Conversion result for `FST/FSTP m32` after the pending-exception and destination checks.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct X87StoreM32 {
    /// Binary32 bits to write. `None` suppresses both the write and an `FSTP` pop.
    pub bits: Option<u32>,
    /// Newly raised FSW exception bits, including SF for an empty stack slot. The caller must
    /// preserve old stickies and set ES/B when a raised exception is unmasked.
    pub raised: u16,
    /// The new C1 bit: whether the rounded store increased the magnitude.
    pub rounded_up: bool,
}

/// Evaluates the x87 conversion of a raw little-endian binary80 `ST(0)` to binary32, or
/// `None` for an empty slot. FCW controls masking and rounding (RC, not PC or MXCSR).
/// This does not read or update TOP, tags, or memory, or handle pending `#MF`.
pub fn eval_x87_store_m32(st0: Option<[u8; 10]>, fcw: u16) -> X87StoreM32 {
    let Some(raw) = st0 else {
        return invalid(INDEFINITE, fcw, STACK_FAULT);
    };
    let significand = u64::from_le_bytes(raw[..8].try_into().unwrap());
    let sign_exponent = u16::from_le_bytes([raw[8], raw[9]]);
    let sign = u32::from(sign_exponent & 0x8000) << 16;
    let exponent = sign_exponent & 0x7fff;

    if exponent == 0 && significand == 0 {
        return result(sign, 0, false);
    }
    if exponent != 0 && significand & INTEGER_BIT == 0 {
        // Unnormals and pseudo-infinity/NaN encodings are unsupported operands.
        return invalid(INDEFINITE, fcw, 0);
    }
    if exponent == 0x7fff {
        let bits = sign | INFINITY | ((significand & !INTEGER_BIT) >> NORMAL_SHIFT) as u32;
        return if significand != INTEGER_BIT && bits & QUIET_BIT == 0 {
            invalid(bits | QUIET_BIT, fcw, 0)
        } else {
            result(bits, 0, false)
        };
    }

    let rounding = match (fcw >> 10) & 3 {
        0 => MagnitudeRounding::NearestEven,
        1 if sign != 0 => MagnitudeRounding::Up,
        2 if sign == 0 => MagnitudeRounding::Up,
        _ => MagnitudeRounding::Down,
    };
    // Use the effective minimum exponent for binary80 subnormals and pseudo-denormals.
    // Neither raises DE on an x87 floating-point store.
    let exponent = i32::from(exponent.max(1)) - (16383 - 127);
    let normal = round(significand, NORMAL_SHIFT, rounding);
    let rounded_exponent = exponent + i32::from(normal.value == 1 << 24);
    if rounded_exponent >= 255 {
        if fcw & OVERFLOW == 0 {
            return suppressed(OVERFLOW);
        }
        let infinity = rounding != MagnitudeRounding::Down;
        let magnitude = if infinity { INFINITY } else { INFINITY - 1 };
        return result(sign | magnitude, OVERFLOW | PRECISION, infinity);
    }
    // Test tininess after rounding to 24 significand bits with unbounded exponent. The
    // final subnormal result can round to the smallest normal and still raise underflow.
    let tiny = rounded_exponent <= 0;
    if tiny && fcw & UNDERFLOW == 0 {
        return suppressed(UNDERFLOW);
    }

    let (magnitude, rounded) = if exponent > 0 {
        // Adding the explicit integer bit supplies the missing 1 in the biased exponent;
        // a significand carry supplies 2 and advances the exponent again.
        ((((exponent - 1) as u32) << 23) + normal.value, normal)
    } else {
        // Round the original payload directly to subnormal spacing, not the 24-bit
        // intermediate used for the range check. The latter can double round.
        let subnormal = round(significand, NORMAL_SHIFT + (1 - exponent) as u32, rounding);
        (subnormal.value, subnormal)
    };
    let raised = if rounded.inexact { PRECISION | if tiny { UNDERFLOW } else { 0 } } else { 0 };
    // Even unmasked precision reports an exception without canceling the store or pop.
    result(sign | magnitude, raised, rounded.incremented)
}

fn result(bits: u32, raised: u16, rounded_up: bool) -> X87StoreM32 {
    X87StoreM32 { bits: Some(bits), raised, rounded_up }
}

fn suppressed(raised: u16) -> X87StoreM32 {
    X87StoreM32 { bits: None, raised, rounded_up: false }
}

fn invalid(bits: u32, fcw: u16, stack_fault: u16) -> X87StoreM32 {
    let raised = INVALID | stack_fault;
    if fcw & INVALID == 0 { suppressed(raised) } else { result(bits, raised, false) }
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum MagnitudeRounding {
    NearestEven,
    Up,
    Down,
}

struct Rounded {
    value: u32,
    inexact: bool,
    incremented: bool,
}

fn round(significand: u64, shift: u32, rounding: MagnitudeRounding) -> Rounded {
    let truncated = significand.checked_shr(shift).unwrap_or(0);
    let remainder = significand - truncated.checked_shl(shift).unwrap_or(0);
    let incremented = match rounding {
        MagnitudeRounding::NearestEven => 1u64
            .checked_shl(shift - 1)
            .is_some_and(|half| remainder > half || (remainder == half && truncated & 1 != 0)),
        MagnitudeRounding::Up => remainder != 0,
        MagnitudeRounding::Down => false,
    };
    Rounded { value: truncated as u32 + u32::from(incremented), inexact: remainder != 0, incremented }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rounds_directly_from_binary80_under_all_rc_modes() {
        // +/- (1 + 2^-24 + 2^-63) is just beyond a binary32 midpoint. Its nearest binary64
        // value is exactly at the midpoint and would round to +/-1 in binary32.
        assert_eq!((f64::from_bits(0x3ff0_0000_1000_0000) as f32).to_bits(), 0x3f80_0000);
        for (negative, expected) in [(false, [1, 0, 1, 0]), (true, [1, 1, 0, 0])] {
            let mut raw = [0; 10];
            raw[..8].copy_from_slice(&0x8000_0080_0000_0001u64.to_le_bytes());
            let exponent = if negative { 0xbfffu16 } else { 0x3fff };
            raw[8..].copy_from_slice(&exponent.to_le_bytes());
            let sign = u32::from(negative) << 31;
            for (rc, bit) in expected.into_iter().enumerate() {
                assert_eq!(
                    eval_x87_store_m32(Some(raw), 0x037f | ((rc as u16) << 10)),
                    result(sign | 0x3f80_0000 | bit, PRECISION, bit != 0),
                );
            }
        }
    }
}
