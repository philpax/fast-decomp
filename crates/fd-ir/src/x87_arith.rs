//! Arithmetic of x87 `FADD m32` and `FMUL m32`, after pending-exception and memory checks.

const INVALID: u16 = 1 << 0;
const DENORMAL: u16 = 1 << 1;
const OVERFLOW: u16 = 1 << 3;
const UNDERFLOW: u16 = 1 << 4;
const PRECISION: u16 = 1 << 5;
const STACK_FAULT: u16 = 1 << 6;

const INTEGER_BIT: u64 = 1 << 63;
const QUIET_BIT: u64 = 1 << 62;
const EXPONENT_BIAS: i32 = 16383;
const MIN_EXPONENT: i32 = 1 - EXPONENT_BIAS;
const MAX_EXPONENT: i32 = EXPONENT_BIAS;
const EXPONENT_WRAP: i32 = 24576;

/// The arithmetic result of `FADD m32` or `FMUL m32`. The caller preserves old sticky bits and sets ES/B
/// for unmasked exceptions. C0, C2 and C3 are undefined; TOP does not change.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct X87ArithmeticM32 {
    /// A little-endian binary80 value to write to ST(0), or `None` if the write is suppressed.
    pub payload: Option<[u8; 10]>,
    /// Newly raised FSW exception bits, including SF for an empty ST(0).
    pub raised: u16,
    /// The new C1 bit, indicating rounding in the direction of increasing magnitude.
    pub rounded_up: bool,
}

/// Adds the raw binary32 memory operand to raw binary80 ST(0) (or an empty slot).
/// Otherwise follows the same FCW and NaN conventions as [`eval_x87_mul_m32`].
pub fn eval_x87_add_m32(st0: Option<[u8; 10]>, m32: u32, fcw: u16) -> Option<X87ArithmeticM32> {
    eval(Arithmetic::Add, st0, m32, fcw)
}

/// Multiplies raw binary80 ST(0) (or an empty slot) by the raw binary32 memory operand.
/// Returns `None` for the reserved PC encoding. FCW selects precision, rounding, and exception
/// masks; MXCSR is irrelevant. Equal-significand NaNs of opposite sign select the positive NaN
/// as observed on AMD Zen 2. This does not handle pending `#MF`, memory faults, or full tags.
pub fn eval_x87_mul_m32(st0: Option<[u8; 10]>, m32: u32, fcw: u16) -> Option<X87ArithmeticM32> {
    eval(Arithmetic::Mul, st0, m32, fcw)
}

#[derive(Clone, Copy)]
pub(crate) enum Arithmetic {
    Add,
    Mul,
}

fn eval(arithmetic: Arithmetic, st0: Option<[u8; 10]>, m32: u32, fcw: u16) -> Option<X87ArithmeticM32> {
    match evaluate(arithmetic, st0, m32, fcw, Some(precision(fcw)?)) {
        ArithmeticResult::Exact(result) | ArithmeticResult::NanTie(result) => Some(result),
        ArithmeticResult::ReservedPrecision { .. } => unreachable!(),
    }
}

fn precision(fcw: u16) -> Option<u32> {
    match (fcw >> 8) & 3 {
        0 => Some(24),
        2 => Some(53),
        3 => Some(64),
        _ => None,
    }
}

enum ArithmeticResult {
    Exact(X87ArithmeticM32),
    NanTie(X87ArithmeticM32),
    ReservedPrecision { negative: bool, raised: u16 },
}

/// The deterministic fields of `x87addm32` and `x87mulm32`; see `docs/internals/IR.md` for the layout.
pub(crate) fn pack_x87_arithmetic_m32(
    arithmetic: Arithmetic,
    st0: Option<[u8; 10]>,
    m32: u32,
    fcw: u16,
) -> u128 {
    let (result, nan_tie, reserved) = match evaluate(arithmetic, st0, m32, fcw, precision(fcw)) {
        ArithmeticResult::Exact(result) => (result, false, false),
        ArithmeticResult::NanTie(mut result) => {
            // AMD APM Table 6-7 leaves the NaN result undefined on a tie. Preserve the
            // quiet-NaN class but leave the sign and fraction payload unspecified in the lift.
            result.payload = Some(pack(false, 0x7fff, INTEGER_BIT | QUIET_BIT));
            (result, true, false)
        }
        ArithmeticResult::ReservedPrecision { negative, raised } => {
            (result(pack(negative, 0, 0), raised, false), false, true)
        }
    };
    let mut payload = [0; 16];
    payload[..10].copy_from_slice(&result.payload.unwrap_or_default());
    let status = result.raised | (u16::from(result.rounded_up) << 9);
    u128::from_le_bytes(payload)
        | (u128::from(status) << 80)
        | (u128::from(result.payload.is_some()) << 96)
        | (u128::from(reserved) << 97)
        | (u128::from(nan_tie) << 98)
}

fn evaluate(
    arithmetic: Arithmetic,
    st0: Option<[u8; 10]>,
    m32: u32,
    fcw: u16,
    precision: Option<u32>,
) -> ArithmeticResult {
    let exact = ArithmeticResult::Exact;
    let Some(st0) = st0 else {
        return exact(invalid(fcw, STACK_FAULT, indefinite()));
    };
    let Some(a) = Operand::binary80(st0) else {
        return exact(invalid(fcw, 0, indefinite()));
    };
    let b = Operand::binary32(m32);
    let invalid_arithmetic = match arithmetic {
        Arithmetic::Add => a.infinity() && b.infinity() && a.negative != b.negative,
        Arithmetic::Mul => (a.infinity() && b.zero()) || (b.infinity() && a.zero()),
    };
    if invalid_arithmetic {
        return exact(invalid(fcw, 0, indefinite()));
    }
    if a.nan() || b.nan() {
        // The quiet bit already ranks every QNaN above every SNaN. Compare before quieting.
        let both_nan = a.nan() && b.nan();
        let nan = match (a.nan(), b.nan()) {
            (true, true) if (a.significand, !a.negative) < (b.significand, !b.negative) => b,
            (true, _) => a,
            _ => b,
        };
        let payload = pack(nan.negative, 0x7fff, nan.significand | QUIET_BIT);
        let result =
            if a.signaling() || b.signaling() { invalid(fcw, 0, payload) } else { result(payload, 0, false) };
        return if result.payload.is_some()
            && both_nan
            && a.significand == b.significand
            && a.negative != b.negative
        {
            ArithmeticResult::NanTie(result)
        } else {
            exact(result)
        };
    }

    let raised = if a.denormal || b.denormal { DENORMAL } else { 0 };
    if raised & !fcw != 0 {
        return exact(X87ArithmeticM32 { payload: None, raised, rounded_up: false });
    }
    if a.infinity() || b.infinity() {
        let negative = match arithmetic {
            Arithmetic::Add => {
                if a.infinity() {
                    a.negative
                } else {
                    b.negative
                }
            }
            Arithmetic::Mul => a.negative ^ b.negative,
        };
        return exact(result(pack(negative, 0x7fff, INTEGER_BIT), raised, false));
    }
    let (magnitude, scale, negative) = match arithmetic {
        Arithmetic::Add => sum(a, b, fcw),
        Arithmetic::Mul => {
            // Both finite operands are significand * 2^(exponent - 63).
            let product = u128::from(a.significand) * u128::from(b.significand);
            (product, a.exponent + b.exponent - 126, a.negative ^ b.negative)
        }
    };
    if magnitude == 0 {
        return exact(result(pack(negative, 0, 0), raised, false));
    }
    let Some(precision) = precision else {
        return ArithmeticResult::ReservedPrecision { negative, raised };
    };
    exact(round_finite(magnitude, scale, fcw, precision, negative, raised))
}

/// Absolute significand of the sum, its power-of-two scale, and its sign.
fn sum(a: Operand, b: Operand, fcw: u16) -> (u128, i32, bool) {
    // Zero has no exponent to align against (in particular for a binary80 subnormal).
    let exponent = if a.zero() {
        b.exponent
    } else if b.zero() {
        a.exponent
    } else {
        a.exponent.max(b.exponent)
    };
    let align = |operand: Operand| {
        if operand.zero() {
            return 0;
        }
        // Align normalized significands to bit 126, leaving one bit for a carry. Every close
        // cancellation is exact: bits are lost only for a gap above 63. At that gap the
        // result still leads at bit 125 or above, and an odd low bit distinguishes
        // a tail from a rounding boundary for either addition or subtraction.
        let shift = (exponent - operand.exponent) as u32;
        let wide = u128::from(operand.significand) << 63;
        let aligned = wide.checked_shr(shift).unwrap_or(0);
        aligned | u128::from(aligned.checked_shl(shift).unwrap_or(0) != wide)
    };
    let lhs = align(a);
    let rhs = align(b);
    let (magnitude, negative) = if a.negative == b.negative {
        (lhs + rhs, a.negative)
    } else if lhs == rhs {
        // An exact cancellation (including mixed-sign zeros) is negative only under RC=down.
        (0, (fcw >> 10) & 3 == 1)
    } else {
        (lhs.abs_diff(rhs), if lhs > rhs { a.negative } else { b.negative })
    };
    (magnitude, exponent - 126, negative)
}

fn round_finite(
    magnitude: u128,
    scale: i32,
    fcw: u16,
    precision: u32,
    negative: bool,
    mut raised: u16,
) -> X87ArithmeticM32 {
    let rounding = match (fcw >> 10) & 3 {
        0 => MagnitudeRounding::NearestEven,
        1 if negative => MagnitudeRounding::Up,
        2 if !negative => MagnitudeRounding::Up,
        _ => MagnitudeRounding::Down,
    };
    // Cancellation can leave fewer than PC bits in the integer; normalize before cutting.
    let leading_zeros = magnitude.leading_zeros();
    let unrounded_exponent = scale + (127 - leading_zeros) as i32;
    let magnitude = magnitude << leading_zeros;
    let shift = 128 - precision;
    let normal = round(magnitude, shift, rounding);
    let carry = normal.value == 1 << precision;
    let mut exponent = unrounded_exponent + i32::from(carry);
    let significand = ((normal.value >> u32::from(carry)) << (64 - precision)) as u64;
    // Check range after rounding with an unbounded exponent. Unmasked range exceptions
    // write the rounded significand with a biased exponent; they do not suppress the write.
    if exponent > MAX_EXPONENT {
        raised |= OVERFLOW;
        if fcw & OVERFLOW != 0 {
            let infinity = rounding != MagnitudeRounding::Down;
            let payload = if infinity {
                pack(negative, 0x7fff, INTEGER_BIT)
            } else {
                pack(negative, 0x7ffe, u64::MAX << (64 - precision))
            };
            return result(payload, raised | PRECISION, infinity);
        }
        exponent -= EXPONENT_WRAP;
    } else if exponent < MIN_EXPONENT {
        if fcw & UNDERFLOW == 0 {
            exponent += EXPONENT_WRAP;
            raised |= UNDERFLOW;
        } else {
            // Round directly on the subnormal grid to avoid double rounding.
            let tiny = round(magnitude, shift + (MIN_EXPONENT - unrounded_exponent) as u32, rounding);
            let significand = (tiny.value << (64 - precision)) as u64;
            if tiny.inexact {
                raised |= UNDERFLOW | PRECISION;
            }
            let payload = pack(negative, u16::from(significand == INTEGER_BIT), significand);
            return result(payload, raised, tiny.incremented);
        }
    }
    if normal.inexact {
        raised |= PRECISION;
    }
    result(pack(negative, (exponent + EXPONENT_BIAS) as u16, significand), raised, normal.incremented)
}

#[derive(Clone, Copy)]
struct Operand {
    negative: bool,
    exponent: i32,
    significand: u64,
    denormal: bool,
}

impl Operand {
    fn binary80(raw: [u8; 10]) -> Option<Self> {
        let sign_exponent = u16::from_le_bytes([raw[8], raw[9]]);
        let exponent = sign_exponent & 0x7fff;
        let significand = u64::from_le_bytes(raw[..8].try_into().unwrap());
        if exponent != 0 && significand & INTEGER_BIT == 0 {
            return None; // Unnormal, pseudo-infinity or pseudo-NaN.
        }
        let denormal = exponent == 0 && significand != 0;
        Some(Self::new(
            sign_exponent >> 15 != 0,
            i32::from(exponent.max(1)) - EXPONENT_BIAS,
            significand,
            denormal,
        ))
    }

    fn binary32(raw: u32) -> Self {
        let exponent = (raw >> 23) & 0xff;
        let fraction = u64::from(raw & 0x7f_ffff);
        let significand = (fraction << 40) | if exponent == 0 { 0 } else { INTEGER_BIT };
        let denormal = exponent == 0 && fraction != 0;
        let exponent = if exponent == 0xff { MAX_EXPONENT + 1 } else { exponent.max(1) as i32 - 127 };
        Self::new(raw >> 31 != 0, exponent, significand, denormal)
    }

    fn new(negative: bool, mut exponent: i32, mut significand: u64, denormal: bool) -> Self {
        if denormal {
            let shift = significand.leading_zeros();
            significand <<= shift;
            exponent -= shift as i32;
        }
        Self { negative, exponent, significand, denormal }
    }

    fn zero(self) -> bool {
        self.significand == 0
    }

    fn infinity(self) -> bool {
        self.exponent > MAX_EXPONENT && self.significand == INTEGER_BIT
    }

    fn nan(self) -> bool {
        self.exponent > MAX_EXPONENT && self.significand > INTEGER_BIT
    }

    fn signaling(self) -> bool {
        self.nan() && self.significand & QUIET_BIT == 0
    }
}

fn indefinite() -> [u8; 10] {
    pack(true, 0x7fff, INTEGER_BIT | QUIET_BIT)
}

fn pack(negative: bool, exponent: u16, significand: u64) -> [u8; 10] {
    let mut raw = [0; 10];
    raw[..8].copy_from_slice(&significand.to_le_bytes());
    raw[8..].copy_from_slice(&(exponent | (u16::from(negative) << 15)).to_le_bytes());
    raw
}

fn result(payload: [u8; 10], raised: u16, rounded_up: bool) -> X87ArithmeticM32 {
    X87ArithmeticM32 { payload: Some(payload), raised, rounded_up }
}

fn invalid(fcw: u16, stack_fault: u16, payload: [u8; 10]) -> X87ArithmeticM32 {
    X87ArithmeticM32 {
        payload: (fcw & INVALID != 0).then_some(payload),
        raised: INVALID | stack_fault,
        rounded_up: false,
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum MagnitudeRounding {
    NearestEven,
    Up,
    Down,
}

struct Rounded {
    value: u128,
    inexact: bool,
    incremented: bool,
}

fn round(magnitude: u128, shift: u32, rounding: MagnitudeRounding) -> Rounded {
    let truncated = magnitude.checked_shr(shift).unwrap_or(0);
    let remainder = magnitude - truncated.checked_shl(shift).unwrap_or(0);
    let incremented = match rounding {
        MagnitudeRounding::NearestEven => 1u128
            .checked_shl(shift - 1)
            .is_some_and(|half| remainder > half || (remainder == half && truncated & 1 != 0)),
        MagnitudeRounding::Up => remainder != 0,
        MagnitudeRounding::Down => false,
    };
    Rounded { value: truncated + u128::from(incremented), inexact: remainder != 0, incremented }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn x87addm32_distinguishes_cancellation_and_the_sign_of_zero() {
        let minus_one = Some(pack(true, 0x3fff, INTEGER_BIT));
        let add_one = |fcw| eval_x87_add_m32(minus_one, 0x3f80_0000, fcw);
        assert_eq!(add_one(0x037f), Some(result(pack(false, 0, 0), 0, false)));
        assert_eq!(add_one(0x077f), Some(result(pack(true, 0, 0), 0, false)));
        assert_eq!(add_one(0x017f), None);
        let almost_minus_one = Some(pack(true, 0x3fff, INTEGER_BIT + 1));
        assert_eq!(
            eval_x87_add_m32(almost_minus_one, 0x3f80_0000, 0x007f),
            Some(result(pack(true, 0x3fc0, INTEGER_BIT), 0, false))
        );
    }

    #[test]
    fn x87addm32_retains_the_direction_of_an_addend_below_the_alignment_window() {
        let one = pack(false, 0x3fff, INTEGER_BIT);
        let tiny = 0x0d80_0000; // 2^-100
        assert_eq!(eval_x87_add_m32(Some(one), tiny, 0x037f), Some(result(one, PRECISION, false)));
        assert_eq!(
            eval_x87_add_m32(Some(one), tiny, 0x0b7f),
            Some(result(pack(false, 0x3fff, INTEGER_BIT + 1), PRECISION, true))
        );
        assert_eq!(
            eval_x87_add_m32(Some(one), tiny | 0x8000_0000, 0x037f),
            Some(result(one, PRECISION, true))
        );
        assert_eq!(
            eval_x87_add_m32(Some(one), tiny | 0x8000_0000, 0x077f),
            Some(result(pack(false, 0x3ffe, u64::MAX), PRECISION, false))
        );
    }

    #[test]
    fn rounds_the_product_at_each_precision_without_a_binary64_intermediate() {
        let st0 = pack(false, 0x3fff, INTEGER_BIT + (1 << 39) + 1);
        let mul = |control| eval_x87_mul_m32(Some(st0), 0x3f80_0000, control);
        assert_eq!(mul(0x007f), Some(result(pack(false, 0x3fff, INTEGER_BIT + (1 << 40)), PRECISION, true)));
        assert_eq!(mul(0x027f), Some(result(pack(false, 0x3fff, INTEGER_BIT + (1 << 39)), PRECISION, false)));
        assert_eq!(mul(0x037f), Some(result(st0, 0, false)));
        assert_eq!(mul(0x017f), None);

        // The exact product (1 + 2^-63) * 1.5 lies halfway between two binary80 values.
        let st0 = Some(pack(false, 0x3fff, INTEGER_BIT + 1));
        let rounded = pack(false, 0x3fff, INTEGER_BIT + (1 << 62) + 2);
        assert_eq!(eval_x87_mul_m32(st0, 0x3fc0_0000, 0x037f), Some(result(rounded, PRECISION, true)));
    }

    #[test]
    fn wraps_unmasked_range_results_but_suppresses_unmasked_invalid_and_denormal() {
        let overflow = eval_x87_mul_m32(Some(pack(false, 0x7ffe, INTEGER_BIT)), 0x4000_0000, 0x0377);
        assert_eq!(overflow, Some(result(pack(false, 0x1fff, INTEGER_BIT), OVERFLOW, false)));
        let underflow = eval_x87_mul_m32(Some(pack(false, 1, INTEGER_BIT)), 0x3f00_0000, 0x036f);
        assert_eq!(underflow, Some(result(pack(false, 0x6000, INTEGER_BIT), UNDERFLOW, false)));
        let invalid = eval_x87_mul_m32(None, 1, 0x037c);
        assert_eq!(
            invalid,
            Some(X87ArithmeticM32 { payload: None, raised: INVALID | STACK_FAULT, rounded_up: false })
        );
        let denormal = eval_x87_mul_m32(Some(pack(false, 0, INTEGER_BIT)), 1, 0x037d);
        assert_eq!(denormal, Some(X87ArithmeticM32 { payload: None, raised: DENORMAL, rounded_up: false }));
    }
}
