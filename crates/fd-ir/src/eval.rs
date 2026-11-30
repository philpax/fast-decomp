//! The evaluation function: the one definition of what every pure operation computes.
//!
//! The interpreter and constant folding both call [`eval`] (or [`eval_small`], its fast path for
//! values of at most 64 bits). `docs/internals/IR.md` states the semantics in prose; where the two disagree,
//! that is a bug in one of them.

use core::cmp::Ordering;

use crate::ops::{FToIMode, FloatCC, IntCC, MinMaxKind, Op, RoundMode, TrapKind};
use crate::{Lane, Sub, Ty, Value};

#[inline]
const fn mask(bits: u32) -> u64 {
    if bits >= 64 { u64::MAX } else { (1u64 << bits) - 1 }
}

/// Sign-extends the low `bits` bits of `value`.
#[inline]
const fn sx(value: u64, bits: u32) -> i64 {
    let unused = 64 - bits;
    ((value << unused) as i64) >> unused
}

/// Evaluates a scalar pure op whose result and operands are all at most 64 bits wide.
///
/// `a`, `b`, `c` are the operand values (zero-extended, unused ones ignored), `ta` and `tb` the
/// types of the first two operands, `ty` the result type, `sub` and `aux` the instruction's
/// sub-kind and aux word. The result is zero-extended. Lane-wise instructions and `Shuffle` go
/// through [`eval`]. An op that is not pure evaluates to 0. The instruction must be well typed
/// (`docs/internals/IR.md`): this function is the interpreter's inner loop and does not re-check.
#[inline]
#[allow(clippy::too_many_arguments)]
pub fn eval_small(
    op: Op,
    sub: Sub,
    ty: Ty,
    aux: u32,
    a: u64,
    b: u64,
    c: u64,
    ta: Ty,
    tb: Ty,
) -> Result<u64, TrapKind> {
    let w = ty.bits();
    let m = mask(w);
    let wa = ta.bits();
    Ok(match op {
        Op::Add => a.wrapping_add(b) & m,
        Op::Sub => a.wrapping_sub(b) & m,
        Op::Mul => a.wrapping_mul(b) & m,
        Op::MulHiU => ((u128::from(a) * u128::from(b)) >> w) as u64 & m,
        Op::MulHiS => ((i128::from(sx(a, w)) * i128::from(sx(b, w))) >> w) as u64 & m,
        Op::UDiv | Op::URem => {
            if b == 0 {
                return Err(TrapKind::DivideError);
            }
            if op == Op::UDiv { a / b } else { a % b }
        }
        Op::SDiv | Op::SRem => {
            let (x, y) = (sx(a, w), sx(b, w));
            // The quotient MIN / -1 does not fit; like x86, the remainder traps too.
            if y == 0 || (y == -1 && x == sx(1 << (w - 1), w)) {
                return Err(TrapKind::DivideError);
            }
            (if op == Op::SDiv { x.wrapping_div(y) } else { x.wrapping_rem(y) }) as u64 & m
        }
        Op::And => a & b,
        Op::Or => a | b,
        Op::Xor => a ^ b,
        Op::Shl => {
            if b >= u64::from(w) {
                0
            } else {
                (a << b) & m
            }
        }
        Op::LShr => {
            if b >= u64::from(w) {
                0
            } else {
                a >> b
            }
        }
        Op::AShr => (sx(a, w) >> b.min(u64::from(w) - 1)) as u64 & m,
        Op::Rol | Op::Ror => {
            let n = (b % u64::from(w)) as u32;
            if n == 0 {
                a
            } else {
                let left = if op == Op::Rol { n } else { w - n };
                ((a << left) | (a >> (w - left))) & m
            }
        }
        Op::UMin => a.min(b),
        Op::UMax => a.max(b),
        Op::SMin => sx(a, w).min(sx(b, w)) as u64 & m,
        Op::SMax => sx(a, w).max(sx(b, w)) as u64 & m,
        Op::AddSatU => (u128::from(a) + u128::from(b)).min(u128::from(m)) as u64,
        Op::SubSatU => a.saturating_sub(b),
        Op::AddSatS | Op::SubSatS => {
            let (x, y) = (i128::from(sx(a, w)), i128::from(sx(b, w)));
            let exact = if op == Op::AddSatS { x + y } else { x - y };
            let min = i128::from(sx(1 << (w - 1), w));
            exact.clamp(min, -(min + 1)) as u64 & m
        }
        Op::Not => !a & m,
        Op::Neg => a.wrapping_neg() & m,
        Op::Clz => u64::from(a.leading_zeros() - (64 - w)),
        Op::Ctz => u64::from(a.trailing_zeros().min(w)),
        Op::Popcnt => u64::from(a.count_ones()),
        Op::Bswap => a.swap_bytes() >> (64 - w),
        Op::Parity => u64::from((a as u8).count_ones().is_multiple_of(2)),
        Op::AddCarry => ((u128::from(a) + u128::from(b) + u128::from(c & 1)) >> wa) as u64 & 1,
        Op::SubBorrow => u64::from(u128::from(a) < u128::from(b) + u128::from(c & 1)),
        Op::AddOverflow => {
            let r = a.wrapping_add(b).wrapping_add(c & 1);
            (!(a ^ b) & (a ^ r)) >> (wa - 1) & 1
        }
        Op::SubOverflow => {
            let r = a.wrapping_sub(b).wrapping_sub(c & 1);
            ((a ^ b) & (a ^ r)) >> (wa - 1) & 1
        }
        Op::ICmp => u64::from(icmp(IntCC::from_raw(sub.kind()).unwrap_or(IntCC::Eq), a, b, wa)),
        Op::ZExt => a,
        Op::SExt => sx(a, wa) as u64 & m,
        Op::Trunc => a & m,
        Op::TruncSatU => a.min(m),
        Op::TruncSatS => {
            let min = sx(1 << (w - 1), w);
            sx(a, wa).clamp(min, -(min + 1)) as u64 & m
        }
        Op::TruncSatSU => sx(a, wa).clamp(0, m as i64) as u64,
        Op::Extract => a.checked_shr(aux).unwrap_or(0) & m,
        Op::Insert => {
            let field = mask(tb.bits()).checked_shl(aux).unwrap_or(0);
            (a & !field) | (b.checked_shl(aux).unwrap_or(0) & field)
        }
        Op::Concat => a.checked_shl(tb.bits()).unwrap_or(0) | b,
        Op::Select => {
            if a & 1 != 0 {
                b
            } else {
                c
            }
        }
        Op::FAdd | Op::FSub | Op::FMul | Op::FDiv => {
            if w == 32 {
                u64::from(f32_arith(op, a as u32, b as u32))
            } else {
                f64_arith(op, a, b)
            }
        }
        Op::FMin | Op::FMax => {
            let kind = MinMaxKind::from_raw(sub.kind()).unwrap_or(MinMaxKind::X86);
            float_min_max(op == Op::FMin, kind, w, a, b)
        }
        Op::FSqrt => float_sqrt(w, a),
        Op::FNeg => a ^ (1 << (w - 1)),
        Op::FAbs => a & !(1 << (w - 1)),
        Op::FRound => float_round(RoundMode::from_raw(sub.kind()).unwrap_or(RoundMode::NearestEven), w, a),
        Op::FMulAdd => float_mul_add(w, a, b, c),
        Op::FCmp => u64::from(fcmp(FloatCC::from_raw(sub.kind()).unwrap_or(FloatCC::Oeq), wa, a, b)),
        Op::FConvert => float_convert(wa, a),
        Op::SIToF => int_to_float(w, sx(a, wa) as i128),
        Op::UIToF => int_to_float(w, i128::from(a)),
        Op::FToSI | Op::FToUI => {
            let mode = FToIMode::from_raw(sub.kind()).unwrap_or(FToIMode::new(RoundMode::NearestEven, false));
            float_to_int(op == Op::FToSI, mode, w, wa, a)
        }
        _ => 0,
    })
}

#[inline]
fn icmp(cc: IntCC, a: u64, b: u64, bits: u32) -> bool {
    match cc {
        IntCC::Eq => a == b,
        IntCC::Ne => a != b,
        IntCC::Ult => a < b,
        IntCC::Ule => a <= b,
        IntCC::Ugt => a > b,
        IntCC::Uge => a >= b,
        IntCC::Slt => sx(a, bits) < sx(b, bits),
        IntCC::Sle => sx(a, bits) <= sx(b, bits),
        IntCC::Sgt => sx(a, bits) > sx(b, bits),
        IntCC::Sge => sx(a, bits) >= sx(b, bits),
    }
}

fn icmp_ordering(cc: IntCC, unsigned: Ordering, signed: Ordering) -> bool {
    match cc {
        IntCC::Eq => unsigned == Ordering::Equal,
        IntCC::Ne => unsigned != Ordering::Equal,
        IntCC::Ult => unsigned == Ordering::Less,
        IntCC::Ule => unsigned != Ordering::Greater,
        IntCC::Ugt => unsigned == Ordering::Greater,
        IntCC::Uge => unsigned != Ordering::Less,
        IntCC::Slt => signed == Ordering::Less,
        IntCC::Sle => signed != Ordering::Greater,
        IntCC::Sgt => signed == Ordering::Greater,
        IntCC::Sge => signed != Ordering::Less,
    }
}

// ---- floating point (IEEE-754 binary32/binary64, round to nearest even, default NaN rules) ----
//
// NaN results follow x86 SSE: a NaN operand is returned quieted (the first operand's when both
// are NaNs); an invalid operation without a NaN operand gives the "real indefinite" NaN, which is
// negative with a zero payload. Everything is done on bit patterns so the result does not depend
// on the host's NaN propagation.

const F32_QUIET: u32 = 0x0040_0000;
const F32_DEFAULT_NAN: u32 = 0xffc0_0000;
const F64_QUIET: u64 = 0x0008_0000_0000_0000;
const F64_DEFAULT_NAN: u64 = 0xfff8_0000_0000_0000;

#[inline]
fn f32_arith(op: Op, a: u32, b: u32) -> u32 {
    let (x, y) = (f32::from_bits(a), f32::from_bits(b));
    if x.is_nan() {
        return a | F32_QUIET;
    }
    if y.is_nan() {
        return b | F32_QUIET;
    }
    let r = match op {
        Op::FAdd => x + y,
        Op::FSub => x - y,
        Op::FMul => x * y,
        _ => x / y,
    };
    if r.is_nan() { F32_DEFAULT_NAN } else { r.to_bits() }
}

#[inline]
fn f64_arith(op: Op, a: u64, b: u64) -> u64 {
    let (x, y) = (f64::from_bits(a), f64::from_bits(b));
    if x.is_nan() {
        return a | F64_QUIET;
    }
    if y.is_nan() {
        return b | F64_QUIET;
    }
    let r = match op {
        Op::FAdd => x + y,
        Op::FSub => x - y,
        Op::FMul => x * y,
        _ => x / y,
    };
    if r.is_nan() { F64_DEFAULT_NAN } else { r.to_bits() }
}

/// The value of a float bit pattern as an `f64` (exact for binary32).
#[inline]
fn to_f64(bits: u32, value: u64) -> f64 {
    if bits == 32 { f64::from(f32::from_bits(value as u32)) } else { f64::from_bits(value) }
}

#[inline]
fn is_nan(bits: u32, value: u64) -> bool {
    to_f64(bits, value).is_nan()
}

#[inline]
fn quiet(bits: u32, value: u64) -> u64 {
    value | if bits == 32 { u64::from(F32_QUIET) } else { F64_QUIET }
}

#[inline]
fn is_signaling(bits: u32, value: u64) -> bool {
    is_nan(bits, value) && quiet(bits, value) != value
}

#[inline]
fn default_nan(bits: u32) -> u64 {
    if bits == 32 { u64::from(F32_DEFAULT_NAN) } else { F64_DEFAULT_NAN }
}

fn float_min_max(is_min: bool, kind: MinMaxKind, bits: u32, a: u64, b: u64) -> u64 {
    let (x, y) = (to_f64(bits, a), to_f64(bits, b));
    if kind == MinMaxKind::X86 {
        let first = if is_min { x < y } else { x > y };
        return if first { a } else { b };
    }
    let (nan_a, nan_b) = (x.is_nan(), y.is_nan());
    if nan_a || nan_b {
        let (sig_a, sig_b) = (is_signaling(bits, a), is_signaling(bits, b));
        if kind == MinMaxKind::Num && !sig_a && !sig_b && nan_a != nan_b {
            return if nan_a { b } else { a };
        }
        // AArch64 FPProcessNaNs: a signalling NaN wins over a quiet one, the first over the second.
        let chosen = if sig_a || (nan_a && !sig_b) { a } else { b };
        return quiet(bits, chosen);
    }
    if x == y {
        // Equal values differ at most in the sign of zero: -0 is the smaller.
        let sign = 1 << (bits - 1);
        return if is_min { a | (b & sign) } else { a & (b | !sign) };
    }
    if (x < y) == is_min { a } else { b }
}

fn float_sqrt(bits: u32, a: u64) -> u64 {
    let x = to_f64(bits, a);
    if x.is_nan() {
        return quiet(bits, a);
    }
    if x < 0.0 {
        return default_nan(bits);
    }
    if bits == 32 { u64::from(f32::from_bits(a as u32).sqrt().to_bits()) } else { x.sqrt().to_bits() }
}

fn round_f64(mode: RoundMode, x: f64) -> f64 {
    match mode {
        RoundMode::NearestEven => x.round_ties_even(),
        RoundMode::TowardZero => x.trunc(),
        RoundMode::Down => x.floor(),
        RoundMode::Up => x.ceil(),
        RoundMode::NearestAway => x.round(),
    }
}

fn float_round(mode: RoundMode, bits: u32, a: u64) -> u64 {
    if is_nan(bits, a) {
        return quiet(bits, a);
    }
    if bits == 32 {
        let x = f32::from_bits(a as u32);
        let r = match mode {
            RoundMode::NearestEven => x.round_ties_even(),
            RoundMode::TowardZero => x.trunc(),
            RoundMode::Down => x.floor(),
            RoundMode::Up => x.ceil(),
            RoundMode::NearestAway => x.round(),
        };
        u64::from(r.to_bits())
    } else {
        round_f64(mode, f64::from_bits(a)).to_bits()
    }
}

fn float_mul_add(bits: u32, a: u64, b: u64, c: u64) -> u64 {
    for operand in [a, b, c] {
        if is_nan(bits, operand) {
            return quiet(bits, operand);
        }
    }
    if bits == 32 {
        let r = f32::from_bits(a as u32).mul_add(f32::from_bits(b as u32), f32::from_bits(c as u32));
        if r.is_nan() { default_nan(32) } else { u64::from(r.to_bits()) }
    } else {
        let r = f64::from_bits(a).mul_add(f64::from_bits(b), f64::from_bits(c));
        if r.is_nan() { default_nan(64) } else { r.to_bits() }
    }
}

fn fcmp(cc: FloatCC, bits: u32, a: u64, b: u64) -> bool {
    let (x, y) = (to_f64(bits, a), to_f64(bits, b));
    let unordered = x.is_nan() || y.is_nan();
    match cc {
        FloatCC::Oeq => x == y,
        FloatCC::Ogt => x > y,
        FloatCC::Oge => x >= y,
        FloatCC::Olt => x < y,
        FloatCC::Ole => x <= y,
        FloatCC::One => !unordered && x != y,
        FloatCC::Ord => !unordered,
        FloatCC::Uno => unordered,
        FloatCC::Ueq => unordered || x == y,
        FloatCC::Ugt => unordered || x > y,
        FloatCC::Uge => unordered || x >= y,
        FloatCC::Ult => unordered || x < y,
        FloatCC::Ule => unordered || x <= y,
        FloatCC::Une => unordered || x != y,
    }
}

/// binary32 <-> binary64. A NaN keeps its sign and the top of its payload and becomes quiet.
fn float_convert(from_bits: u32, a: u64) -> u64 {
    if from_bits == 32 {
        let x = a as u32;
        if f32::from_bits(x).is_nan() {
            let payload = u64::from(x & 0x007f_ffff) << 29;
            return u64::from(x >> 31) << 63 | 0x7ff0_0000_0000_0000 | F64_QUIET | payload;
        }
        f64::from(f32::from_bits(x)).to_bits()
    } else {
        let x = f64::from_bits(a);
        if x.is_nan() {
            let payload = (a >> 29) as u32 & 0x007f_ffff;
            return u64::from((a >> 63) as u32) << 31 | 0x7f80_0000 | u64::from(F32_QUIET | payload);
        }
        u64::from((x as f32).to_bits())
    }
}

/// Integer to float, rounded to nearest even in one step.
fn int_to_float(bits: u32, value: i128) -> u64 {
    if bits == 32 { u64::from((value as f32).to_bits()) } else { (value as f64).to_bits() }
}

fn float_to_int(signed: bool, mode: FToIMode, bits: u32, from_bits: u32, a: u64) -> u64 {
    let m = mask(bits);
    let min_signed = 1u64 << (bits - 1);
    let indefinite = if signed { min_signed } else { m };
    let x = to_f64(from_bits, a);
    if x.is_nan() {
        return if mode.saturate { 0 } else { indefinite };
    }
    let rounded = round_f64(mode.round, x);
    // Bounds as exact powers of two: 2^(bits-1) and 2^bits are representable for bits <= 64.
    let two_pow = |n: u32| f64::from_bits(u64::from(1023 + n) << 52);
    let (low, high) = if signed { (-two_pow(bits - 1), two_pow(bits - 1)) } else { (0.0, two_pow(bits)) };
    if rounded >= low && rounded < high {
        return if signed { rounded as i64 as u64 & m } else { rounded as u64 };
    }
    if !mode.saturate {
        return indefinite;
    }
    match (signed, rounded < low) {
        (true, true) => min_signed,
        (true, false) => min_signed - 1,
        (false, true) => 0,
        (false, false) => m,
    }
}

// ---- the general entry point ----

/// Evaluates a pure op on concrete operands.
///
/// `args` are the operand values in operand order, each carrying its type; `ty` is the result
/// type, `sub` the sub-kind and lane, `aux` the aux word (bit offset of `Extract`/`Insert`).
/// `shuffle` is the lane table of a `Shuffle` and ignored otherwise. The operands must satisfy the
/// op's typing rules (`docs/internals/IR.md`). The only possible trap is `DivideError` from the division ops.
pub fn eval(op: Op, sub: Sub, ty: Ty, aux: u32, args: &[Value], shuffle: &[u8]) -> Result<Value, TrapKind> {
    let zero = Value::zero(Ty::I1);
    let a = args.first().unwrap_or(&zero);
    let b = args.get(1).unwrap_or(&zero);
    let c = args.get(2).unwrap_or(&zero);
    if ty.is_void() {
        return Ok(Value::zero(Ty::I1));
    }
    let lane = sub.lane();
    if op == Op::Shuffle {
        return Ok(eval_shuffle(ty, lane, a, b, shuffle));
    }
    if !lane.is_scalar() {
        return eval_lanes(op, sub, ty, aux, lane, a, b, c);
    }
    eval_scalar(op, sub, ty, aux, a, b, c)
}

fn eval_scalar(
    op: Op,
    sub: Sub,
    ty: Ty,
    aux: u32,
    a: &Value,
    b: &Value,
    c: &Value,
) -> Result<Value, TrapKind> {
    if ty.bits() <= 64 && a.bits() <= 64 && b.bits() <= 64 && c.bits() <= 64 {
        let small = eval_small(op, sub, ty, aux, a.low_u64(), b.low_u64(), c.low_u64(), a.ty(), b.ty())?;
        return Ok(Value::new(ty, small));
    }
    Ok(eval_wide(op, sub, ty, aux, a, b, c)?.zext(ty))
}

/// Scalar evaluation when the result or an operand is wider than 64 bits. Float ops never get
/// here (their operands and results are at most 64 bits).
fn eval_wide(op: Op, sub: Sub, ty: Ty, aux: u32, a: &Value, b: &Value, c: &Value) -> Result<Value, TrapKind> {
    let bit = Value::from_bool;
    Ok(match op {
        Op::Add => a.add(b),
        Op::Sub => a.sub(b),
        Op::Mul => a.mul(b),
        Op::MulHiU | Op::MulHiS => {
            // Widen to twice the width; the typing rules cap the width at 256 bits.
            let double = Ty::new(a.bits() * 2).unwrap_or(Ty::I512);
            let (x, y) = if op == Op::MulHiU {
                (a.zext(double), b.zext(double))
            } else {
                (a.sext(double), b.sext(double))
            };
            x.mul(&y).extract(a.bits(), a.ty())
        }
        Op::UDiv => a.udiv_rem(b).ok_or(TrapKind::DivideError)?.0,
        Op::URem => a.udiv_rem(b).ok_or(TrapKind::DivideError)?.1,
        Op::SDiv => a.sdiv_rem(b).ok_or(TrapKind::DivideError)?.0,
        Op::SRem => a.sdiv_rem(b).ok_or(TrapKind::DivideError)?.1,
        Op::And => a.and(b),
        Op::Or => a.or(b),
        Op::Xor => a.xor(b),
        Op::Shl => a.shl(b.shift_count()),
        Op::LShr => a.lshr(b.shift_count()),
        Op::AShr => a.ashr(b.shift_count()),
        Op::Rol | Op::Ror => {
            // The count is taken modulo the width; a count that does not fit 64 bits has a type
            // wide enough to hold the width.
            let count = match b.to_u64() {
                Some(count) => (count % u64::from(a.bits())) as u32,
                None => rem_small(b, &Value::new(b.ty(), u64::from(a.bits()))),
            };
            if op == Op::Rol { a.rol(count) } else { a.ror(count) }
        }
        Op::UMin => *if a.ucmp(b) == Ordering::Greater { b } else { a },
        Op::UMax => *if a.ucmp(b) == Ordering::Less { b } else { a },
        Op::SMin => *if a.scmp(b) == Ordering::Greater { b } else { a },
        Op::SMax => *if a.scmp(b) == Ordering::Less { b } else { a },
        Op::AddSatU => {
            let sum = a.add(b);
            if sum.ucmp(a) == Ordering::Less { Value::ones(ty) } else { sum }
        }
        Op::SubSatU => {
            if a.ucmp(b) == Ordering::Less {
                Value::zero(ty)
            } else {
                a.sub(b)
            }
        }
        Op::AddSatS | Op::SubSatS => {
            let result = if op == Op::AddSatS { a.add(b) } else { a.sub(b) };
            // Signed overflow: for add, operands agree in sign and the result differs; for sub,
            // operands differ in sign and the result differs from the minuend.
            let operands_differ = a.sign_bit() != b.sign_bit();
            let overflow = (operands_differ == (op == Op::SubSatS)) && result.sign_bit() != a.sign_bit();
            if !overflow {
                result
            } else if a.sign_bit() {
                Value::new(ty, 1).shl(ty.bits() - 1)
            } else {
                Value::ones(ty).lshr(1)
            }
        }
        Op::Not => a.not(),
        Op::Neg => a.neg(),
        Op::Clz => Value::new(ty, u64::from(a.leading_zeros())),
        Op::Ctz => Value::new(ty, u64::from(a.trailing_zeros())),
        Op::Popcnt => Value::new(ty, u64::from(a.count_ones())),
        Op::Bswap => a.bswap(),
        Op::Parity => bit((a.low_u64() as u8).count_ones().is_multiple_of(2)),
        Op::AddCarry => {
            let partial = a.add(b);
            let total = partial.add(&c.zext(a.ty()));
            bit(partial.ucmp(a) == Ordering::Less || total.ucmp(&partial) == Ordering::Less)
        }
        Op::SubBorrow => {
            let partial = a.sub(b);
            bit(a.ucmp(b) == Ordering::Less || partial.ucmp(&c.zext(a.ty())) == Ordering::Less)
        }
        Op::AddOverflow => {
            let total = a.add(b).add(&c.zext(a.ty()));
            bit(a.sign_bit() == b.sign_bit() && total.sign_bit() != a.sign_bit())
        }
        Op::SubOverflow => {
            let total = a.sub(b).sub(&c.zext(a.ty()));
            bit(a.sign_bit() != b.sign_bit() && total.sign_bit() != a.sign_bit())
        }
        Op::ICmp => {
            bit(icmp_ordering(IntCC::from_raw(sub.kind()).unwrap_or(IntCC::Eq), a.ucmp(b), a.scmp(b)))
        }
        Op::ZExt => a.zext(ty),
        Op::SExt => a.sext(ty),
        Op::Trunc => a.trunc(ty),
        Op::TruncSatU => {
            let max = Value::ones(ty).zext(a.ty());
            (if a.ucmp(&max) == Ordering::Greater { max } else { *a }).trunc(ty)
        }
        Op::TruncSatS => {
            let max = Value::ones(ty).lshr(1).zext(a.ty());
            let min = max.not();
            let clamped = if a.scmp(&max) == Ordering::Greater {
                max
            } else if a.scmp(&min) == Ordering::Less {
                min
            } else {
                *a
            };
            clamped.trunc(ty)
        }
        Op::TruncSatSU => {
            let max = Value::ones(ty).zext(a.ty());
            let clamped = if a.sign_bit() {
                Value::zero(a.ty())
            } else if a.ucmp(&max) == Ordering::Greater {
                max
            } else {
                *a
            };
            clamped.trunc(ty)
        }
        Op::X87MulM32 | Op::X87AddM32 => {
            use crate::x87_arith::{Arithmetic, pack_x87_arithmetic_m32};
            let mut raw = [0; 10];
            a.write_le_bytes(&mut raw);
            let st0 = (!c.bit(16)).then_some(raw);
            let arithmetic = if op == Op::X87AddM32 { Arithmetic::Add } else { Arithmetic::Mul };
            let result = pack_x87_arithmetic_m32(arithmetic, st0, b.low_u64() as u32, c.low_u64() as u16);
            Value::from_u128(ty, result)
        }
        Op::X87StoreM32 => {
            let mut raw = [0; 10];
            a.write_le_bytes(&mut raw);
            let control = b.low_u64() as u16;
            let result = crate::eval_x87_store_m32((!c.bit(0)).then_some(raw), control);
            let mut status = result.raised | (u16::from(result.rounded_up) << 9);
            if result.raised & !control & 0x3f != 0 {
                status |= 0x8080; // ES and B
            }
            Value::new(
                ty,
                u64::from(result.bits.unwrap_or(0))
                    | (u64::from(status) << 32)
                    | (u64::from(result.bits.is_some()) << 48),
            )
        }
        Op::Extract => a.extract(aux, ty),
        Op::Insert => a.insert(aux, b),
        Op::Concat => Value::concat(a, b),
        Op::Select => *if a.bit(0) { b } else { c },
        Op::SIToF | Op::UIToF | Op::FToSI | Op::FToUI => {
            // Ill-typed (the integer side is at most 64 bits); stay total.
            Value::zero(ty)
        }
        _ => Value::zero(ty),
    })
}

/// `value mod modulus` as a `u32`, for a modulus that fits one.
fn rem_small(value: &Value, modulus: &Value) -> u32 {
    value.udiv_rem(modulus).map_or(0, |(_, rem)| rem.low_u64() as u32)
}

/// Source lane width of a lane-wise conversion: the operand is split into as many lanes as the
/// result has.
fn source_lane(op: Op, ty: Ty, lane: u32, a: &Value) -> u32 {
    match op {
        Op::ZExt
        | Op::SExt
        | Op::Trunc
        | Op::TruncSatU
        | Op::TruncSatS
        | Op::TruncSatSU
        | Op::FConvert
        | Op::SIToF
        | Op::UIToF
        | Op::FToSI
        | Op::FToUI => a.bits() / (ty.bits() / lane).max(1),
        _ => lane,
    }
}

#[allow(clippy::too_many_arguments)]
fn eval_lanes(
    op: Op,
    sub: Sub,
    ty: Ty,
    aux: u32,
    lane: Lane,
    a: &Value,
    b: &Value,
    c: &Value,
) -> Result<Value, TrapKind> {
    let width = lane.bits();
    let count = ty.bits() / width;
    let scalar = Sub::kind_only(sub.kind());
    let src = source_lane(op, ty, width, a);
    let is_shift = matches!(op, Op::Shl | Op::LShr | Op::AShr | Op::Rol | Op::Ror);
    // A shift count narrower or wider than the vector is one count for every lane.
    let shared_count = is_shift && b.ty() != ty;
    let is_compare = matches!(op, Op::ICmp | Op::FCmp);
    let lane_ty = Ty::new(width).unwrap_or(Ty::I8);
    let src_ty = Ty::new(src).unwrap_or(Ty::I8);
    let result_ty = if is_compare { Ty::I1 } else { lane_ty };
    let mut out = Value::zero(ty);
    for i in 0..count {
        let lane_value = if width <= 64 && src <= 64 && (!shared_count || b.bits() <= 64) {
            let x = a.get_bits(i * src, src);
            let (y, y_ty) =
                if shared_count { (b.low_u64(), b.ty()) } else { (b.get_bits(i * width, width), lane_ty) };
            let z = c.get_bits(i * width, width);
            // Lane-wise select picks on the most significant bit of the condition lane.
            let (x, x_ty) = if op == Op::Select { (x >> (width - 1), Ty::I1) } else { (x, src_ty) };
            let r = eval_small(op, scalar, result_ty, aux, x, y, z, x_ty, y_ty)?;
            Value::new(lane_ty, if is_compare { (r & 1).wrapping_neg() } else { r })
        } else {
            let x = a.extract(i * src, src_ty);
            let y = if shared_count { *b } else { b.extract(i * width, lane_ty) };
            let z = c.extract(i * width, lane_ty);
            let x = if op == Op::Select { Value::from_bool(x.sign_bit()) } else { x };
            let r = eval_scalar(op, scalar, result_ty, aux, &x, &y, &z)?;
            if is_compare { if r.bit(0) { Value::ones(lane_ty) } else { Value::zero(lane_ty) } } else { r }
        };
        out = out.insert(i * width, &lane_value);
    }
    Ok(out)
}

/// `Shuffle`: result lane `i` is lane `table[i]` of the lanes of `a` followed by the lanes of `b`,
/// or zero when `table[i]` is `0xff` (or out of range).
fn eval_shuffle(ty: Ty, lane: Lane, a: &Value, b: &Value, table: &[u8]) -> Value {
    let width = lane.bits().max(8);
    let count = ty.bits() / width;
    let lane_ty = Ty::new(width).unwrap_or(Ty::I8);
    let mut out = Value::zero(ty);
    for i in 0..count {
        let index = u32::from(table.get(i as usize).copied().unwrap_or(0xff));
        let source = if index < count {
            a.extract(index * width, lane_ty)
        } else if index < 2 * count {
            b.extract((index - count) * width, lane_ty)
        } else {
            Value::zero(lane_ty)
        };
        out = out.insert(i * width, &source);
    }
    out
}
