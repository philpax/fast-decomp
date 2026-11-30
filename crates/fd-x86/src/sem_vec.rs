//! Semantics of the SSE and AVX (VEX-encoded) instructions.
//!
//! One function serves the legacy and the VEX form of an instruction: the two differ in where the
//! first source is (`op xmm1, xmm2/m` computes on its destination, `vop xmm1, xmm2, xmm3/m` does
//! not) and in what a write does to the rest of the register (a legacy write leaves bits 128 and
//! up alone, a VEX write of an XMM register clears them).

use fd_core::{DiagCode, Diagnostic, Va};
use fd_ir::{FToIMode, FloatCC, Inst, IntCC, Lane, MinMaxKind, Op, RoundMode, Ty, UndefReason, Value};
use iced_x86::{EncodingKind, Mnemonic as M, OpKind};

use crate::cx::{Bail, FlagSrc, Lifter, R};
use crate::flags::{AF, CF, OF, PF, SF, ZF};
use crate::intrinsics;
use crate::regs;

/// A lane of a shuffle: lane `k` of the first or second source, or zero.
#[derive(Clone, Copy)]
enum Sel {
    A(u32),
    B(u32),
    Zero,
}

/// What a float comparison predicate (the immediate of `cmpps` and friends) computes.
enum Predicate {
    Compare(FloatCC),
    False,
    True,
}

fn predicate(imm: u8, vex: bool) -> Predicate {
    use FloatCC as F;
    // The legacy encodings use three bits; VEX adds eight more predicates and a signalling bit
    // that is irrelevant with exceptions masked.
    let code = if vex { imm & 15 } else { imm & 7 };
    Predicate::Compare(match code {
        0 => F::Oeq,
        1 => F::Olt,
        2 => F::Ole,
        3 => F::Uno,
        4 => F::Une,
        5 => F::Uge,
        6 => F::Ugt,
        7 => F::Ord,
        8 => F::Ueq,
        9 => F::Ult,
        10 => F::Ule,
        11 => return Predicate::False,
        12 => F::One,
        13 => F::Oge,
        14 => F::Ogt,
        _ => return Predicate::True,
    })
}

/// The rounding mode of `roundps` and friends. Bit 2 selects MXCSR's mode, which premise P2
/// fixes to nearest-even.
fn round_mode(imm: u8) -> RoundMode {
    match imm & 7 {
        1 => RoundMode::Down,
        2 => RoundMode::Up,
        3 => RoundMode::TowardZero,
        _ => RoundMode::NearestEven,
    }
}

const RTZ: FToIMode = FToIMode::new(RoundMode::TowardZero, false);
const RNE: FToIMode = FToIMode::new(RoundMode::NearestEven, false);

#[derive(Clone, Copy, PartialEq, Eq)]
enum FmaKind {
    Add,
    Sub,
    NegAdd,
    NegSub,
    AddSub,
    SubAdd,
}

/// Kind, operand order, scalar or packed, and element width of an FMA mnemonic.
fn fma_form(mnemonic: M) -> Option<(FmaKind, u32, bool, u32)> {
    Some(match mnemonic {
        M::Vfmadd132ps => (FmaKind::Add, 132, false, 32),
        M::Vfmadd132pd => (FmaKind::Add, 132, false, 64),
        M::Vfmadd132ss => (FmaKind::Add, 132, true, 32),
        M::Vfmadd132sd => (FmaKind::Add, 132, true, 64),
        M::Vfmadd213ps => (FmaKind::Add, 213, false, 32),
        M::Vfmadd213pd => (FmaKind::Add, 213, false, 64),
        M::Vfmadd213ss => (FmaKind::Add, 213, true, 32),
        M::Vfmadd213sd => (FmaKind::Add, 213, true, 64),
        M::Vfmadd231ps => (FmaKind::Add, 231, false, 32),
        M::Vfmadd231pd => (FmaKind::Add, 231, false, 64),
        M::Vfmadd231ss => (FmaKind::Add, 231, true, 32),
        M::Vfmadd231sd => (FmaKind::Add, 231, true, 64),
        M::Vfmsub132ps => (FmaKind::Sub, 132, false, 32),
        M::Vfmsub132pd => (FmaKind::Sub, 132, false, 64),
        M::Vfmsub132ss => (FmaKind::Sub, 132, true, 32),
        M::Vfmsub132sd => (FmaKind::Sub, 132, true, 64),
        M::Vfmsub213ps => (FmaKind::Sub, 213, false, 32),
        M::Vfmsub213pd => (FmaKind::Sub, 213, false, 64),
        M::Vfmsub213ss => (FmaKind::Sub, 213, true, 32),
        M::Vfmsub213sd => (FmaKind::Sub, 213, true, 64),
        M::Vfmsub231ps => (FmaKind::Sub, 231, false, 32),
        M::Vfmsub231pd => (FmaKind::Sub, 231, false, 64),
        M::Vfmsub231ss => (FmaKind::Sub, 231, true, 32),
        M::Vfmsub231sd => (FmaKind::Sub, 231, true, 64),
        M::Vfnmadd132ps => (FmaKind::NegAdd, 132, false, 32),
        M::Vfnmadd132pd => (FmaKind::NegAdd, 132, false, 64),
        M::Vfnmadd132ss => (FmaKind::NegAdd, 132, true, 32),
        M::Vfnmadd132sd => (FmaKind::NegAdd, 132, true, 64),
        M::Vfnmadd213ps => (FmaKind::NegAdd, 213, false, 32),
        M::Vfnmadd213pd => (FmaKind::NegAdd, 213, false, 64),
        M::Vfnmadd213ss => (FmaKind::NegAdd, 213, true, 32),
        M::Vfnmadd213sd => (FmaKind::NegAdd, 213, true, 64),
        M::Vfnmadd231ps => (FmaKind::NegAdd, 231, false, 32),
        M::Vfnmadd231pd => (FmaKind::NegAdd, 231, false, 64),
        M::Vfnmadd231ss => (FmaKind::NegAdd, 231, true, 32),
        M::Vfnmadd231sd => (FmaKind::NegAdd, 231, true, 64),
        M::Vfnmsub132ps => (FmaKind::NegSub, 132, false, 32),
        M::Vfnmsub132pd => (FmaKind::NegSub, 132, false, 64),
        M::Vfnmsub132ss => (FmaKind::NegSub, 132, true, 32),
        M::Vfnmsub132sd => (FmaKind::NegSub, 132, true, 64),
        M::Vfnmsub213ps => (FmaKind::NegSub, 213, false, 32),
        M::Vfnmsub213pd => (FmaKind::NegSub, 213, false, 64),
        M::Vfnmsub213ss => (FmaKind::NegSub, 213, true, 32),
        M::Vfnmsub213sd => (FmaKind::NegSub, 213, true, 64),
        M::Vfnmsub231ps => (FmaKind::NegSub, 231, false, 32),
        M::Vfnmsub231pd => (FmaKind::NegSub, 231, false, 64),
        M::Vfnmsub231ss => (FmaKind::NegSub, 231, true, 32),
        M::Vfnmsub231sd => (FmaKind::NegSub, 231, true, 64),
        M::Vfmaddsub132ps => (FmaKind::AddSub, 132, false, 32),
        M::Vfmaddsub132pd => (FmaKind::AddSub, 132, false, 64),
        M::Vfmaddsub213ps => (FmaKind::AddSub, 213, false, 32),
        M::Vfmaddsub213pd => (FmaKind::AddSub, 213, false, 64),
        M::Vfmaddsub231ps => (FmaKind::AddSub, 231, false, 32),
        M::Vfmaddsub231pd => (FmaKind::AddSub, 231, false, 64),
        M::Vfmsubadd132ps => (FmaKind::SubAdd, 132, false, 32),
        M::Vfmsubadd132pd => (FmaKind::SubAdd, 132, false, 64),
        M::Vfmsubadd213ps => (FmaKind::SubAdd, 213, false, 32),
        M::Vfmsubadd213pd => (FmaKind::SubAdd, 213, false, 64),
        M::Vfmsubadd231ps => (FmaKind::SubAdd, 231, false, 32),
        M::Vfmsubadd231pd => (FmaKind::SubAdd, 231, false, 64),
        _ => return None,
    })
}

fn lane(bits: u32) -> Lane {
    Lane::from_bits(bits).unwrap_or(Lane::SCALAR)
}

impl Lifter<'_, '_> {
    fn vex(&self) -> bool {
        self.ins.encoding() == EncodingKind::VEX
    }

    /// Number and width of the vector register that is operand `operand`.
    fn vreg(&self, operand: u32) -> R<(u32, u32)> {
        if self.ins.op_kind(operand) != OpKind::Register {
            return Err(Bail);
        }
        regs::vec_loc(self.ins.op_register(operand)).ok_or(Bail)
    }

    fn get_vec(&mut self, n: u32, bits: u32) -> Inst {
        let low = self.get(regs::xmm(n));
        if bits == 128 {
            low
        } else {
            let high = self.get(regs::ymm_hi(n));
            self.b.concat(high, low)
        }
    }

    /// Writes vector register `n` with a 128- or 256-bit value. A VEX-encoded 128-bit write
    /// clears the upper half; a legacy one leaves it alone.
    fn set_vec(&mut self, n: u32, value: Inst) {
        if self.b.ty(value) == Ty::I256 {
            let low = self.b.trunc(Ty::I128, value);
            let high = self.b.extract(Ty::I128, value, 128);
            self.set(regs::xmm(n), low);
            self.set(regs::ymm_hi(n), high);
        } else {
            self.set(regs::xmm(n), value);
            if self.vex() {
                let zero = self.c(Ty::I128, 0);
                self.set(regs::ymm_hi(n), zero);
            }
        }
    }

    /// A whole vector operand: the register at its width, or the memory operand.
    fn vfull(&mut self, operand: u32) -> R<Inst> {
        if self.is_mem(operand) {
            let ty = self.mem_ty()?;
            return self.load_mem(ty);
        }
        let (n, bits) = self.vreg(operand)?;
        Ok(self.get_vec(n, bits))
    }

    /// The low `ty` bits of a vector register operand, or the memory operand, which must be
    /// exactly that wide.
    fn vlow(&mut self, operand: u32, ty: Ty) -> R<Inst> {
        if self.is_mem(operand) {
            if self.mem_ty()? != ty {
                return Err(Bail);
            }
            return self.load_mem(ty);
        }
        let (n, _) = self.vreg(operand)?;
        let low = self.get(regs::xmm(n));
        Ok(if ty == Ty::I128 { low } else { self.b.trunc(ty, low) })
    }

    /// Writes a vector operand: a register of the value's width, or the memory operand.
    fn vwrite(&mut self, operand: u32, value: Inst) -> R {
        if self.is_mem(operand) {
            if self.mem_ty()? != self.b.ty(value) {
                return Err(Bail);
            }
            return self.store_mem(value);
        }
        let (n, bits) = self.vreg(operand)?;
        if bits != self.b.ty(value).bits() {
            return Err(Bail);
        }
        self.set_vec(n, value);
        Ok(())
    }

    /// The two sources of a two-source instruction: operands 0 and 1 in the legacy form,
    /// 1 and 2 in the VEX form.
    fn vsrc2(&mut self) -> R<(Inst, Inst)> {
        let first = u32::from(self.vex());
        let (a, b) = (self.vfull(first)?, self.vfull(first + 1)?);
        if self.b.ty(a) == self.b.ty(b) { Ok((a, b)) } else { Err(Bail) }
    }

    /// The sources of a scalar instruction: the whole first source (whose upper bits pass
    /// through to the destination) and the low `ty` bits of the second.
    fn ssrc2(&mut self, ty: Ty) -> R<(Inst, Inst)> {
        let first = u32::from(self.vex());
        let a = self.vlow(first, Ty::I128)?;
        let b = self.vlow(first + 1, ty)?;
        Ok((a, b))
    }

    /// The trailing immediate byte.
    fn imm8(&self) -> R<u8> {
        let last = self.ins.op_count().checked_sub(1).ok_or(Bail)?;
        if self.ins.op_kind(last) == OpKind::Immediate8 { Ok(self.ins.immediate8()) } else { Err(Bail) }
    }

    /// A vector constant with every lane of `lane_bits` bits equal to `value`.
    fn splat(&mut self, ty: Ty, lane_bits: u32, value: u64) -> Inst {
        let mut limb = 0u64;
        for k in 0..64 / lane_bits {
            limb |= value << (k * lane_bits);
        }
        let limbs = [limb; 4];
        self.b.const_value(&Value::from_limbs(ty, &limbs[..(ty.bits() / 64) as usize]))
    }

    /// A shuffle described lane by lane. `select(i, base)` gives the source of result lane `i`;
    /// `base` is the index of the first lane of `i`'s 128-bit chunk, since most x86 shuffles
    /// work inside each chunk.
    fn shuffle(&mut self, lane_bits: u32, a: Inst, b: Inst, select: impl Fn(u32, u32) -> Sel) -> Inst {
        let total = self.b.ty(a).bits() / lane_bits;
        let per_chunk = 128 / lane_bits;
        let mut table = [0u8; 32];
        for i in 0..total {
            let base = i / per_chunk * per_chunk;
            table[i as usize] = match select(i, base) {
                Sel::A(k) => k as u8,
                Sel::B(k) => (total + k) as u8,
                Sel::Zero => 0xff,
            };
        }
        self.b.shuffle(lane(lane_bits), a, b, &table[..total as usize])
    }

    /// The sign bits of the lanes of `v`, lane 0 in bit 0.
    fn sign_mask(&mut self, v: Inst, lane_bits: u32) -> Inst {
        let lanes = self.b.ty(v).bits() / lane_bits;
        let mut mask = self.bit(v, lane_bits - 1);
        for i in 1..lanes {
            let bit = self.bit(v, lane_bits * (i + 1) - 1);
            mask = self.b.concat(bit, mask);
        }
        mask
    }

    /// Applies a 128-bit operation to each 128-bit half of `v`.
    fn per_half(&mut self, v: Inst, mut f: impl FnMut(&mut Self, Inst) -> Inst) -> Inst {
        if self.b.ty(v) == Ty::I128 {
            return f(self, v);
        }
        let low = self.b.trunc(Ty::I128, v);
        let high = self.b.extract(Ty::I128, v, 128);
        let (low, high) = (f(self, low), f(self, high));
        self.b.concat(high, low)
    }

    pub(crate) fn exec_vector(&mut self) -> R {
        let ins = self.ins;
        if !matches!(ins.encoding(), EncodingKind::Legacy | EncodingKind::VEX) {
            return Err(Bail);
        }
        use Op::*;
        match ins.mnemonic() {
            // ---- moves ----
            M::Movaps
            | M::Movups
            | M::Movapd
            | M::Movupd
            | M::Movdqa
            | M::Movdqu
            | M::Lddqu
            | M::Movntps
            | M::Movntpd
            | M::Movntdq
            | M::Movntdqa
            | M::Vmovaps
            | M::Vmovups
            | M::Vmovapd
            | M::Vmovupd
            | M::Vmovdqa
            | M::Vmovdqu
            | M::Vlddqu
            | M::Vmovntps
            | M::Vmovntpd
            | M::Vmovntdq
            | M::Vmovntdqa => {
                let v = self.vfull(1)?;
                self.vwrite(0, v)
            }
            M::Movnti => {
                let v = self.read(1)?;
                self.write(0, v)
            }
            M::Movss | M::Vmovss => self.mov_scalar(Ty::I32),
            M::Movsd | M::Vmovsd => self.mov_scalar(Ty::I64),
            M::Movd | M::Vmovd => self.mov_gpr(Ty::I32),
            M::Movq | M::Vmovq => self.mov_gpr(Ty::I64),
            M::Movlps | M::Movlpd | M::Vmovlps | M::Vmovlpd => self.mov_half(0),
            M::Movhps | M::Movhpd | M::Vmovhps | M::Vmovhpd => self.mov_half(64),
            M::Movlhps | M::Vmovlhps => {
                let (a, b) = self.vsrc2()?;
                let low = self.b.trunc(Ty::I64, b);
                let r = self.b.insert(a, low, 64);
                self.vwrite(0, r)
            }
            M::Movhlps | M::Vmovhlps => {
                let (a, b) = self.vsrc2()?;
                let high = self.b.extract(Ty::I64, b, 64);
                let r = self.b.insert(a, high, 0);
                self.vwrite(0, r)
            }
            M::Movmskps | M::Vmovmskps => self.move_mask(32),
            M::Movmskpd | M::Vmovmskpd => self.move_mask(64),
            M::Pmovmskb | M::Vpmovmskb => self.move_mask(8),
            M::Movddup | M::Vmovddup => {
                let (_, bits) = self.vreg(0)?;
                let v = if bits == 128 {
                    let low = self.vlow(1, Ty::I64)?;
                    self.b.zext(Ty::I128, low)
                } else {
                    self.vfull(1)?
                };
                let r = self.shuffle(64, v, v, |_, base| Sel::A(base));
                self.vwrite(0, r)
            }
            M::Movsldup | M::Vmovsldup => self.shuffle1(32, |i, _| Sel::A(i & !1)),
            M::Movshdup | M::Vmovshdup => self.shuffle1(32, |i, _| Sel::A(i | 1)),

            // ---- float arithmetic ----
            M::Addps | M::Vaddps => self.packed(FAdd, 0, 32),
            M::Addpd | M::Vaddpd => self.packed(FAdd, 0, 64),
            M::Subps | M::Vsubps => self.packed(FSub, 0, 32),
            M::Subpd | M::Vsubpd => self.packed(FSub, 0, 64),
            M::Mulps | M::Vmulps => self.packed(FMul, 0, 32),
            M::Mulpd | M::Vmulpd => self.packed(FMul, 0, 64),
            M::Divps | M::Vdivps => self.packed(FDiv, 0, 32),
            M::Divpd | M::Vdivpd => self.packed(FDiv, 0, 64),
            M::Minps | M::Vminps => self.packed(FMin, MinMaxKind::X86 as u8, 32),
            M::Minpd | M::Vminpd => self.packed(FMin, MinMaxKind::X86 as u8, 64),
            M::Maxps | M::Vmaxps => self.packed(FMax, MinMaxKind::X86 as u8, 32),
            M::Maxpd | M::Vmaxpd => self.packed(FMax, MinMaxKind::X86 as u8, 64),
            M::Addss | M::Vaddss => self.scalar(FAdd, 0, Ty::I32),
            M::Addsd | M::Vaddsd => self.scalar(FAdd, 0, Ty::I64),
            M::Subss | M::Vsubss => self.scalar(FSub, 0, Ty::I32),
            M::Subsd | M::Vsubsd => self.scalar(FSub, 0, Ty::I64),
            M::Mulss | M::Vmulss => self.scalar(FMul, 0, Ty::I32),
            M::Mulsd | M::Vmulsd => self.scalar(FMul, 0, Ty::I64),
            M::Divss | M::Vdivss => self.scalar(FDiv, 0, Ty::I32),
            M::Divsd | M::Vdivsd => self.scalar(FDiv, 0, Ty::I64),
            M::Minss | M::Vminss => self.scalar(FMin, MinMaxKind::X86 as u8, Ty::I32),
            M::Minsd | M::Vminsd => self.scalar(FMin, MinMaxKind::X86 as u8, Ty::I64),
            M::Maxss | M::Vmaxss => self.scalar(FMax, MinMaxKind::X86 as u8, Ty::I32),
            M::Maxsd | M::Vmaxsd => self.scalar(FMax, MinMaxKind::X86 as u8, Ty::I64),
            M::Sqrtps | M::Vsqrtps => self.packed1(|l, v| l.b.vunary(FSqrt, Lane::X32, v)),
            M::Sqrtpd | M::Vsqrtpd => self.packed1(|l, v| l.b.vunary(FSqrt, Lane::X64, v)),
            M::Sqrtss | M::Vsqrtss => self.scalar1(Ty::I32, Ty::I32, |l, v| l.b.fsqrt(v)),
            M::Sqrtsd | M::Vsqrtsd => self.scalar1(Ty::I64, Ty::I64, |l, v| l.b.fsqrt(v)),
            M::Rcpps | M::Vrcpps => {
                self.packed1(|l, v| l.per_half(v, |l, h| l.intrinsic1(intrinsics::RCPPS, h)))
            }
            M::Rsqrtps | M::Vrsqrtps => {
                self.packed1(|l, v| l.per_half(v, |l, h| l.intrinsic1(intrinsics::RSQRTPS, h)))
            }
            M::Rcpss | M::Vrcpss => self.scalar1(Ty::I32, Ty::I32, |l, v| l.intrinsic1(intrinsics::RCPSS, v)),
            M::Rsqrtss | M::Vrsqrtss => {
                self.scalar1(Ty::I32, Ty::I32, |l, v| l.intrinsic1(intrinsics::RSQRTSS, v))
            }
            M::Haddps | M::Vhaddps => self.horizontal(FAdd, 32),
            M::Haddpd | M::Vhaddpd => self.horizontal(FAdd, 64),
            M::Hsubps | M::Vhsubps => self.horizontal(FSub, 32),
            M::Hsubpd | M::Vhsubpd => self.horizontal(FSub, 64),
            M::Addsubps | M::Vaddsubps => self.add_sub(32),
            M::Addsubpd | M::Vaddsubpd => self.add_sub(64),
            M::Roundps | M::Vroundps => self.round_packed(32),
            M::Roundpd | M::Vroundpd => self.round_packed(64),
            M::Roundss | M::Vroundss => self.round_scalar(Ty::I32),
            M::Roundsd | M::Vroundsd => self.round_scalar(Ty::I64),

            // ---- bitwise ----
            M::Andps | M::Andpd | M::Pand | M::Vandps | M::Vandpd | M::Vpand => self.bitwise(And, false),
            M::Orps | M::Orpd | M::Por | M::Vorps | M::Vorpd | M::Vpor => self.bitwise(Or, false),
            M::Xorps | M::Xorpd | M::Pxor | M::Vxorps | M::Vxorpd | M::Vpxor => self.bitwise(Xor, false),
            M::Andnps | M::Andnpd | M::Pandn | M::Vandnps | M::Vandnpd | M::Vpandn => self.bitwise(And, true),

            // ---- float comparisons ----
            M::Cmpps | M::Vcmpps => self.compare_packed(32),
            M::Cmppd | M::Vcmppd => self.compare_packed(64),
            M::Cmpss | M::Vcmpss => self.compare_scalar(Ty::I32),
            M::Cmpsd | M::Vcmpsd => self.compare_scalar(Ty::I64),
            M::Comiss | M::Ucomiss | M::Vcomiss | M::Vucomiss => self.compare_flags_float(Ty::I32),
            M::Comisd | M::Ucomisd | M::Vcomisd | M::Vucomisd => self.compare_flags_float(Ty::I64),

            // ---- conversions ----
            M::Cvtsi2ss | M::Vcvtsi2ss => self.int_to_scalar(Ty::I32),
            M::Cvtsi2sd | M::Vcvtsi2sd => self.int_to_scalar(Ty::I64),
            M::Cvtss2sd | M::Vcvtss2sd => self.scalar1(Ty::I32, Ty::I64, |l, v| l.b.fconvert(Ty::I64, v)),
            M::Cvtsd2ss | M::Vcvtsd2ss => self.scalar1(Ty::I64, Ty::I32, |l, v| l.b.fconvert(Ty::I32, v)),
            M::Cvttss2si | M::Vcvttss2si => self.scalar_to_int(Ty::I32, RTZ),
            M::Cvttsd2si | M::Vcvttsd2si => self.scalar_to_int(Ty::I64, RTZ),
            M::Cvtss2si | M::Vcvtss2si => self.scalar_to_int(Ty::I32, RNE),
            M::Cvtsd2si | M::Vcvtsd2si => self.scalar_to_int(Ty::I64, RNE),
            M::Cvtdq2ps | M::Vcvtdq2ps => self.packed1(|l, v| {
                let ty = l.b.ty(v);
                l.b.vcast(SIToF, 0, Lane::X32, ty, v)
            }),
            M::Cvtps2dq | M::Vcvtps2dq => self.packed1(|l, v| {
                let ty = l.b.ty(v);
                l.b.vcast(FToSI, RNE.raw(), Lane::X32, ty, v)
            }),
            M::Cvttps2dq | M::Vcvttps2dq => self.packed1(|l, v| {
                let ty = l.b.ty(v);
                l.b.vcast(FToSI, RTZ.raw(), Lane::X32, ty, v)
            }),
            M::Cvtdq2pd | M::Vcvtdq2pd => self.widen(SIToF),
            M::Cvtps2pd | M::Vcvtps2pd => self.widen(FConvert),
            M::Cvtpd2ps | M::Vcvtpd2ps => self.narrow(FConvert, 0),
            M::Cvtpd2dq | M::Vcvtpd2dq => self.narrow(FToSI, RNE.raw()),
            M::Cvttpd2dq | M::Vcvttpd2dq => self.narrow(FToSI, RTZ.raw()),

            // ---- shuffles ----
            M::Pshufd | M::Vpshufd => {
                let imm = u32::from(self.imm8()?);
                self.shuffle1(32, |i, base| Sel::A(base + (imm >> (2 * (i - base)) & 3)))
            }
            M::Pshuflw | M::Vpshuflw => {
                let imm = u32::from(self.imm8()?);
                self.shuffle1(16, |i, base| {
                    let k = i - base;
                    Sel::A(if k < 4 { base + (imm >> (2 * k) & 3) } else { i })
                })
            }
            M::Pshufhw | M::Vpshufhw => {
                let imm = u32::from(self.imm8()?);
                self.shuffle1(16, |i, base| {
                    let k = i - base;
                    Sel::A(if k >= 4 { base + 4 + (imm >> (2 * (k - 4)) & 3) } else { i })
                })
            }
            M::Vpermilps => {
                let imm = u32::from(self.imm8()?);
                self.shuffle1(32, |i, base| Sel::A(base + (imm >> (2 * (i - base)) & 3)))
            }
            M::Vpermilpd => {
                let imm = u32::from(self.imm8()?);
                self.shuffle1(64, |i, base| Sel::A(base + (imm >> i & 1)))
            }
            M::Vpermq | M::Vpermpd => {
                let imm = u32::from(self.imm8()?);
                self.shuffle1(64, |i, _| Sel::A(imm >> (2 * i) & 3))
            }
            M::Shufps | M::Vshufps => {
                let imm = u32::from(self.imm8()?);
                self.shuffle2(32, |i, base| {
                    let k = i - base;
                    let pick = base + (imm >> (2 * k) & 3);
                    if k < 2 { Sel::A(pick) } else { Sel::B(pick) }
                })
            }
            M::Shufpd | M::Vshufpd => {
                let imm = u32::from(self.imm8()?);
                self.shuffle2(64, |i, base| {
                    let pick = base + (imm >> i & 1);
                    if i == base { Sel::A(pick) } else { Sel::B(pick) }
                })
            }
            M::Unpcklps | M::Vunpcklps | M::Punpckldq | M::Vpunpckldq => self.unpack(32, false),
            M::Unpckhps | M::Vunpckhps | M::Punpckhdq | M::Vpunpckhdq => self.unpack(32, true),
            M::Unpcklpd | M::Vunpcklpd | M::Punpcklqdq | M::Vpunpcklqdq => self.unpack(64, false),
            M::Unpckhpd | M::Vunpckhpd | M::Punpckhqdq | M::Vpunpckhqdq => self.unpack(64, true),
            M::Punpcklbw | M::Vpunpcklbw => self.unpack(8, false),
            M::Punpckhbw | M::Vpunpckhbw => self.unpack(8, true),
            M::Punpcklwd | M::Vpunpcklwd => self.unpack(16, false),
            M::Punpckhwd | M::Vpunpckhwd => self.unpack(16, true),
            M::Palignr | M::Vpalignr => {
                let imm = u32::from(self.imm8()?);
                // The bytes of the first source above those of the second, shifted right.
                self.shuffle2(8, |i, base| match i - base + imm {
                    k if k < 16 => Sel::B(base + k),
                    k if k < 32 => Sel::A(base + k - 16),
                    _ => Sel::Zero,
                })
            }
            M::Pslldq | M::Vpslldq | M::Psrldq | M::Vpsrldq => {
                let imm = u32::from(self.imm8()?);
                let left = matches!(ins.mnemonic(), M::Pslldq | M::Vpslldq);
                let v = self.vfull(u32::from(self.vex()))?;
                let r = self.shuffle(8, v, v, |i, base| {
                    let k = i - base;
                    if left {
                        if k >= imm { Sel::A(i - imm) } else { Sel::Zero }
                    } else if k + imm < 16 {
                        Sel::A(i + imm)
                    } else {
                        Sel::Zero
                    }
                });
                self.vwrite(0, r)
            }
            M::Insertps | M::Vinsertps => {
                let imm = u32::from(self.imm8()?);
                let first = u32::from(self.vex());
                let a = self.vfull(first)?;
                let (b, from) = if self.is_mem(first + 1) {
                    let low = self.vlow(first + 1, Ty::I32)?;
                    (self.b.zext(Ty::I128, low), 0)
                } else {
                    (self.vfull(first + 1)?, imm >> 6)
                };
                let to = imm >> 4 & 3;
                let r = self.shuffle(32, a, b, |i, _| {
                    if imm >> i & 1 != 0 {
                        Sel::Zero
                    } else if i == to {
                        Sel::B(from)
                    } else {
                        Sel::A(i)
                    }
                });
                self.vwrite(0, r)
            }
            M::Blendps | M::Vblendps | M::Vpblendd => {
                let imm = u32::from(self.imm8()?);
                self.shuffle2(32, |i, _| if imm >> i & 1 != 0 { Sel::B(i) } else { Sel::A(i) })
            }
            M::Blendpd | M::Vblendpd => {
                let imm = u32::from(self.imm8()?);
                self.shuffle2(64, |i, _| if imm >> i & 1 != 0 { Sel::B(i) } else { Sel::A(i) })
            }
            M::Pblendw | M::Vpblendw => {
                let imm = u32::from(self.imm8()?);
                self.shuffle2(16, |i, base| if imm >> (i - base) & 1 != 0 { Sel::B(i) } else { Sel::A(i) })
            }
            M::Blendvps | M::Vblendvps => self.blend_variable(32),
            M::Blendvpd | M::Vblendvpd => self.blend_variable(64),
            M::Pblendvb | M::Vpblendvb => self.blend_variable(8),
            M::Pshufb | M::Vpshufb => {
                let (a, b) = self.vsrc2()?;
                let r = if self.b.ty(a) == Ty::I128 {
                    self.intrinsic2(intrinsics::PSHUFB, a, b)
                } else {
                    let halves = [0, 128].map(|at| {
                        let (x, y) = (self.b.extract(Ty::I128, a, at), self.b.extract(Ty::I128, b, at));
                        (x, y)
                    });
                    let low = self.intrinsic2(intrinsics::PSHUFB, halves[0].0, halves[0].1);
                    let high = self.intrinsic2(intrinsics::PSHUFB, halves[1].0, halves[1].1);
                    self.b.concat(high, low)
                };
                self.vwrite(0, r)
            }

            // ---- packed integers ----
            M::Paddb | M::Vpaddb => self.packed(Add, 0, 8),
            M::Paddw | M::Vpaddw => self.packed(Add, 0, 16),
            M::Paddd | M::Vpaddd => self.packed(Add, 0, 32),
            M::Paddq | M::Vpaddq => self.packed(Add, 0, 64),
            M::Psubb | M::Vpsubb => self.packed(Sub, 0, 8),
            M::Psubw | M::Vpsubw => self.packed(Sub, 0, 16),
            M::Psubd | M::Vpsubd => self.packed(Sub, 0, 32),
            M::Psubq | M::Vpsubq => self.packed(Sub, 0, 64),
            M::Paddsb | M::Vpaddsb => self.packed(AddSatS, 0, 8),
            M::Paddsw | M::Vpaddsw => self.packed(AddSatS, 0, 16),
            M::Paddusb | M::Vpaddusb => self.packed(AddSatU, 0, 8),
            M::Paddusw | M::Vpaddusw => self.packed(AddSatU, 0, 16),
            M::Psubsb | M::Vpsubsb => self.packed(SubSatS, 0, 8),
            M::Psubsw | M::Vpsubsw => self.packed(SubSatS, 0, 16),
            M::Psubusb | M::Vpsubusb => self.packed(SubSatU, 0, 8),
            M::Psubusw | M::Vpsubusw => self.packed(SubSatU, 0, 16),
            M::Pmullw | M::Vpmullw => self.packed(Mul, 0, 16),
            M::Pmulld | M::Vpmulld => self.packed(Mul, 0, 32),
            M::Pmulhw | M::Vpmulhw => self.packed(MulHiS, 0, 16),
            M::Pmulhuw | M::Vpmulhuw => self.packed(MulHiU, 0, 16),
            M::Pminub | M::Vpminub => self.packed(UMin, 0, 8),
            M::Pminuw | M::Vpminuw => self.packed(UMin, 0, 16),
            M::Pminud | M::Vpminud => self.packed(UMin, 0, 32),
            M::Pminsb | M::Vpminsb => self.packed(SMin, 0, 8),
            M::Pminsw | M::Vpminsw => self.packed(SMin, 0, 16),
            M::Pminsd | M::Vpminsd => self.packed(SMin, 0, 32),
            M::Pmaxub | M::Vpmaxub => self.packed(UMax, 0, 8),
            M::Pmaxuw | M::Vpmaxuw => self.packed(UMax, 0, 16),
            M::Pmaxud | M::Vpmaxud => self.packed(UMax, 0, 32),
            M::Pmaxsb | M::Vpmaxsb => self.packed(SMax, 0, 8),
            M::Pmaxsw | M::Vpmaxsw => self.packed(SMax, 0, 16),
            M::Pmaxsd | M::Vpmaxsd => self.packed(SMax, 0, 32),
            M::Pcmpeqb | M::Vpcmpeqb => self.packed(ICmp, IntCC::Eq as u8, 8),
            M::Pcmpeqw | M::Vpcmpeqw => self.packed(ICmp, IntCC::Eq as u8, 16),
            M::Pcmpeqd | M::Vpcmpeqd => self.packed(ICmp, IntCC::Eq as u8, 32),
            M::Pcmpeqq | M::Vpcmpeqq => self.packed(ICmp, IntCC::Eq as u8, 64),
            M::Pcmpgtb | M::Vpcmpgtb => self.packed(ICmp, IntCC::Sgt as u8, 8),
            M::Pcmpgtw | M::Vpcmpgtw => self.packed(ICmp, IntCC::Sgt as u8, 16),
            M::Pcmpgtd | M::Vpcmpgtd => self.packed(ICmp, IntCC::Sgt as u8, 32),
            M::Pcmpgtq | M::Vpcmpgtq => self.packed(ICmp, IntCC::Sgt as u8, 64),
            M::Vpsllvd => self.packed(Shl, 0, 32),
            M::Vpsllvq => self.packed(Shl, 0, 64),
            M::Vpsrlvd => self.packed(LShr, 0, 32),
            M::Vpsrlvq => self.packed(LShr, 0, 64),
            M::Vpsravd => self.packed(AShr, 0, 32),
            M::Pavgb | M::Vpavgb => self.average(8),
            M::Pavgw | M::Vpavgw => self.average(16),
            M::Pabsb | M::Vpabsb => self.absolute(8),
            M::Pabsw | M::Vpabsw => self.absolute(16),
            M::Pabsd | M::Vpabsd => self.absolute(32),
            M::Psignb | M::Vpsignb => self.sign(8),
            M::Psignw | M::Vpsignw => self.sign(16),
            M::Psignd | M::Vpsignd => self.sign(32),
            M::Pmuludq | M::Vpmuludq => self.multiply_even(false),
            M::Pmuldq | M::Vpmuldq => self.multiply_even(true),
            M::Pmaddwd | M::Vpmaddwd => self.multiply_add(),
            M::Pmaddubsw | M::Vpmaddubsw => self.multiply_add_bytes(),
            M::Pmulhrsw | M::Vpmulhrsw => self.multiply_round(),
            M::Psadbw | M::Vpsadbw => self.sum_abs_diff(),
            M::Phaddw | M::Vphaddw => self.horizontal(Add, 16),
            M::Phaddd | M::Vphaddd => self.horizontal(Add, 32),
            M::Phaddsw | M::Vphaddsw => self.horizontal(AddSatS, 16),
            M::Phsubw | M::Vphsubw => self.horizontal(Sub, 16),
            M::Phsubd | M::Vphsubd => self.horizontal(Sub, 32),
            M::Phsubsw | M::Vphsubsw => self.horizontal(SubSatS, 16),
            M::Psllw | M::Vpsllw => self.shift_packed(Shl, 16),
            M::Pslld | M::Vpslld => self.shift_packed(Shl, 32),
            M::Psllq | M::Vpsllq => self.shift_packed(Shl, 64),
            M::Psrlw | M::Vpsrlw => self.shift_packed(LShr, 16),
            M::Psrld | M::Vpsrld => self.shift_packed(LShr, 32),
            M::Psrlq | M::Vpsrlq => self.shift_packed(LShr, 64),
            M::Psraw | M::Vpsraw => self.shift_packed(AShr, 16),
            M::Psrad | M::Vpsrad => self.shift_packed(AShr, 32),
            M::Packsswb | M::Vpacksswb => self.pack(TruncSatS, 8),
            M::Packssdw | M::Vpackssdw => self.pack(TruncSatS, 16),
            M::Packuswb | M::Vpackuswb => self.pack(TruncSatSU, 8),
            M::Packusdw | M::Vpackusdw => self.pack(TruncSatSU, 16),
            M::Pmovsxbw | M::Vpmovsxbw => self.extend_packed(SExt, 8, 16),
            M::Pmovsxbd | M::Vpmovsxbd => self.extend_packed(SExt, 8, 32),
            M::Pmovsxbq | M::Vpmovsxbq => self.extend_packed(SExt, 8, 64),
            M::Pmovsxwd | M::Vpmovsxwd => self.extend_packed(SExt, 16, 32),
            M::Pmovsxwq | M::Vpmovsxwq => self.extend_packed(SExt, 16, 64),
            M::Pmovsxdq | M::Vpmovsxdq => self.extend_packed(SExt, 32, 64),
            M::Pmovzxbw | M::Vpmovzxbw => self.extend_packed(ZExt, 8, 16),
            M::Pmovzxbd | M::Vpmovzxbd => self.extend_packed(ZExt, 8, 32),
            M::Pmovzxbq | M::Vpmovzxbq => self.extend_packed(ZExt, 8, 64),
            M::Pmovzxwd | M::Vpmovzxwd => self.extend_packed(ZExt, 16, 32),
            M::Pmovzxwq | M::Vpmovzxwq => self.extend_packed(ZExt, 16, 64),
            M::Pmovzxdq | M::Vpmovzxdq => self.extend_packed(ZExt, 32, 64),
            M::Pextrb | M::Vpextrb => self.extract_lane(8),
            M::Pextrw | M::Vpextrw => self.extract_lane(16),
            M::Pextrd | M::Vpextrd | M::Extractps | M::Vextractps => self.extract_lane(32),
            M::Pextrq | M::Vpextrq => self.extract_lane(64),
            M::Pinsrb | M::Vpinsrb => self.insert_lane(8),
            M::Pinsrw | M::Vpinsrw => self.insert_lane(16),
            M::Pinsrd | M::Vpinsrd => self.insert_lane(32),
            M::Pinsrq | M::Vpinsrq => self.insert_lane(64),
            M::Ptest | M::Vptest => self.test_vector(None),
            M::Vtestps => self.test_vector(Some(32)),
            M::Vtestpd => self.test_vector(Some(64)),

            // ---- AVX only ----
            M::Vzeroupper | M::Vzeroall => {
                let zero = self.c(Ty::I128, 0);
                for n in 0..if self.ptr_ty() == Ty::I32 { 8 } else { 16 } {
                    if ins.mnemonic() == M::Vzeroall {
                        self.set(regs::xmm(n), zero);
                    }
                    self.set(regs::ymm_hi(n), zero);
                }
                Ok(())
            }
            M::Vbroadcastss | M::Vpbroadcastd => self.broadcast(32),
            M::Vbroadcastsd | M::Vpbroadcastq => self.broadcast(64),
            M::Vpbroadcastb => self.broadcast(8),
            M::Vpbroadcastw => self.broadcast(16),
            M::Vbroadcastf128 | M::Vbroadcasti128 => {
                let v = self.vlow(1, Ty::I128)?;
                let r = self.b.concat(v, v);
                self.vwrite(0, r)
            }
            M::Vinsertf128 | M::Vinserti128 => {
                let imm = u32::from(self.imm8()?);
                let (a, b) = (self.vfull(1)?, self.vlow(2, Ty::I128)?);
                if self.b.ty(a) != Ty::I256 {
                    return Err(Bail);
                }
                let r = self.b.insert(a, b, 128 * (imm & 1));
                self.vwrite(0, r)
            }
            M::Vextractf128 | M::Vextracti128 => {
                let imm = u32::from(self.imm8()?);
                let v = self.vfull(1)?;
                if self.b.ty(v) != Ty::I256 {
                    return Err(Bail);
                }
                let r = self.b.extract(Ty::I128, v, 128 * (imm & 1));
                self.vwrite(0, r)
            }
            M::Vperm2f128 | M::Vperm2i128 => {
                let imm = u32::from(self.imm8()?);
                let (a, b) = self.vsrc2()?;
                if self.b.ty(a) != Ty::I256 {
                    return Err(Bail);
                }
                let table = [0, 4].map(|shift| {
                    let control = imm >> shift;
                    if control & 8 != 0 { 0xff } else { (control & 3) as u8 }
                });
                let r = self.b.shuffle(Lane::X128, a, b, &table);
                self.vwrite(0, r)
            }

            // ---- opaque ----
            M::Aesenc | M::Vaesenc => self.aes(intrinsics::AESENC),
            M::Aesenclast | M::Vaesenclast => self.aes(intrinsics::AESENCLAST),
            M::Aesdec | M::Vaesdec => self.aes(intrinsics::AESDEC),
            M::Aesdeclast | M::Vaesdeclast => self.aes(intrinsics::AESDECLAST),
            M::Aesimc | M::Vaesimc => {
                let v = self.vlow(1, Ty::I128)?;
                let r = self.intrinsic1(intrinsics::AESIMC, v);
                self.vwrite(0, r)
            }
            M::Aeskeygenassist | M::Vaeskeygenassist => {
                let imm = self.imm8()?;
                let v = self.vlow(1, Ty::I128)?;
                let imm = self.c(Ty::I8, u64::from(imm));
                let r = self.intrinsic2(intrinsics::AESKEYGENASSIST, v, imm);
                self.vwrite(0, r)
            }
            M::Pclmulqdq | M::Vpclmulqdq => {
                let imm = self.imm8()?;
                let (a, b) = self.vsrc2()?;
                if self.b.ty(a) != Ty::I128 {
                    return Err(Bail);
                }
                let imm = self.c(Ty::I8, u64::from(imm));
                let call = self.intrinsic(intrinsics::PCLMULQDQ, &[a, b, imm]);
                let r = self.b.result(call, 0);
                self.vwrite(0, r)
            }

            // ---- MXCSR ----
            M::Stmxcsr | M::Vstmxcsr => {
                // The status flags (bits 0..6) are not tracked: lifted SSE instructions do not
                // set them.
                let control = self.get(regs::MXCSR);
                let mask = self.c(Ty::I32, !0x3f);
                let control = self.b.and(control, mask);
                let status = self.b.undef(Ty::I32, UndefReason::Other);
                let low = self.c(Ty::I32, 0x3f);
                let status = self.b.and(status, low);
                let v = self.b.or(control, status);
                self.write(0, v)
            }
            M::Ldmxcsr | M::Vldmxcsr => {
                let v = self.read(0)?;
                self.set(regs::MXCSR, v);
                // Float semantics assume the default environment (premise P2).
                self.diag(Diagnostic::warning(DiagCode::PremiseViolated, Some(Va(ins.ip()))).with_message(
                    "MXCSR is written: floating-point results assume the default rounding mode",
                ));
                Ok(())
            }
            M::Rdfsbase | M::Rdgsbase => {
                let base = if ins.mnemonic() == M::Rdfsbase { regs::FS_BASE } else { regs::GS_BASE };
                let v = self.get(base);
                let v = self.zx(Ty::bits_of(self.op_bits(0)?), v);
                self.write(0, v)
            }
            M::Wrfsbase | M::Wrgsbase => {
                let base = if ins.mnemonic() == M::Wrfsbase { regs::FS_BASE } else { regs::GS_BASE };
                let v = self.read(0)?;
                let v = self.zx(Ty::I64, v);
                self.set(base, v);
                Ok(())
            }
            mnemonic => match fma_form(mnemonic) {
                Some((kind, order, scalar, bits)) => self.fma(kind, order, scalar, bits),
                None => Err(Bail),
            },
        }
    }

    // ---- helpers of the instruction families ----

    fn intrinsic1(&mut self, id: u32, v: Inst) -> Inst {
        let call = self.intrinsic(id, &[v]);
        self.b.result(call, 0)
    }

    fn intrinsic2(&mut self, id: u32, a: Inst, b: Inst) -> Inst {
        let call = self.intrinsic(id, &[a, b]);
        self.b.result(call, 0)
    }

    /// A lane-wise two-source operation; `kind` is the op's sub-kind (0 when it has none).
    fn packed(&mut self, op: Op, kind: u8, lane_bits: u32) -> R {
        let (a, b) = self.vsrc2()?;
        let r = self.b.vbinary_kind(op, kind, lane(lane_bits), a, b);
        self.vwrite(0, r)
    }

    /// A one-source operation on the whole vector: `op dst, src`.
    fn packed1(&mut self, f: impl FnOnce(&mut Self, Inst) -> Inst) -> R {
        let v = self.vfull(1)?;
        let r = f(self, v);
        self.vwrite(0, r)
    }

    /// A scalar two-source operation on the low element; the rest of the first source passes
    /// through.
    fn scalar(&mut self, op: Op, kind: u8, ty: Ty) -> R {
        let (a, b) = self.ssrc2(ty)?;
        let x = self.b.trunc(ty, a);
        let r = self.b.emit(fd_ir::InstData::binary(op, fd_ir::Sub::kind_only(kind), ty, x, b, 0));
        let r = self.b.insert(a, r, 0);
        self.vwrite(0, r)
    }

    /// A scalar operation of the second source alone (`sqrtss`, `cvtss2sd`, ...): its result
    /// replaces the low element of the first source.
    fn scalar1(&mut self, from: Ty, to: Ty, f: impl FnOnce(&mut Self, Inst) -> Inst) -> R {
        let (a, b) = self.ssrc2(from)?;
        let r = f(self, b);
        debug_assert_eq!(self.b.ty(r), to);
        let r = self.b.insert(a, r, 0);
        self.vwrite(0, r)
    }

    fn shuffle1(&mut self, lane_bits: u32, select: impl Fn(u32, u32) -> Sel) -> R {
        let v = self.vfull(1)?;
        let r = self.shuffle(lane_bits, v, v, select);
        self.vwrite(0, r)
    }

    fn shuffle2(&mut self, lane_bits: u32, select: impl Fn(u32, u32) -> Sel) -> R {
        let (a, b) = self.vsrc2()?;
        let r = self.shuffle(lane_bits, a, b, select);
        self.vwrite(0, r)
    }

    fn unpack(&mut self, lane_bits: u32, high: bool) -> R {
        let offset = if high { 64 / lane_bits } else { 0 };
        self.shuffle2(lane_bits, |i, base| {
            let k = i - base;
            let from = base + offset + k / 2;
            if k % 2 == 0 { Sel::A(from) } else { Sel::B(from) }
        })
    }

    fn mov_scalar(&mut self, ty: Ty) -> R {
        let last = self.ins.op_count().checked_sub(1).ok_or(Bail)?;
        if self.is_mem(0) {
            let v = self.vlow(1, ty)?;
            return self.vwrite(0, v);
        }
        if self.is_mem(last) {
            // A load clears the rest of the register.
            let v = self.vlow(last, ty)?;
            let v = self.b.zext(Ty::I128, v);
            return self.vwrite(0, v);
        }
        // Register to register: only the low element moves.
        let a = self.vlow(last - 1, Ty::I128)?;
        let b = self.vlow(last, ty)?;
        let r = self.b.insert(a, b, 0);
        self.vwrite(0, r)
    }

    /// `movd` / `movq` between a vector register and a general-purpose register, memory, or
    /// (for `movq`) another vector register.
    fn mov_gpr(&mut self, ty: Ty) -> R {
        if self.vreg(0).is_ok() {
            let v = if self.vreg(1).is_ok() { self.vlow(1, ty)? } else { self.read(1)? };
            if self.b.ty(v) != ty {
                return Err(Bail);
            }
            let v = self.b.zext(Ty::I128, v);
            self.vwrite(0, v)
        } else {
            self.vreg(1)?;
            let v = self.vlow(1, ty)?;
            self.write(0, v)
        }
    }

    /// `movlps` / `movhps` and their `pd` twins: 64 bits between memory and one half.
    fn mov_half(&mut self, at: u32) -> R {
        if self.is_mem(0) {
            let v = self.vlow(1, Ty::I128)?;
            let half = self.b.extract(Ty::I64, v, at);
            return self.vwrite(0, half);
        }
        let first = u32::from(self.vex());
        if !self.is_mem(first + 1) {
            return Err(Bail);
        }
        let a = self.vlow(first, Ty::I128)?;
        let half = self.vlow(first + 1, Ty::I64)?;
        let r = self.b.insert(a, half, at);
        self.vwrite(0, r)
    }

    fn move_mask(&mut self, lane_bits: u32) -> R {
        let v = self.vfull(1)?;
        self.vreg(1)?;
        let mask = self.sign_mask(v, lane_bits);
        let ty = Ty::bits_of(self.op_bits(0)?);
        let mask = self.zx(ty, mask);
        self.write(0, mask)
    }

    /// `haddps`, `phaddw`, ...: the operation applied to adjacent pairs, the pairs of the first
    /// source in the low half of each 128-bit chunk.
    fn horizontal(&mut self, op: Op, lane_bits: u32) -> R {
        let (a, b) = self.vsrc2()?;
        let half = 64 / lane_bits;
        let pick = |odd: u32| {
            move |i: u32, base: u32| {
                let k = i - base;
                if k < half { Sel::A(base + 2 * k + odd) } else { Sel::B(base + 2 * (k - half) + odd) }
            }
        };
        let even = self.shuffle(lane_bits, a, b, pick(0));
        let odd = self.shuffle(lane_bits, a, b, pick(1));
        let r = self.b.vbinary(op, lane(lane_bits), even, odd);
        self.vwrite(0, r)
    }

    fn add_sub(&mut self, lane_bits: u32) -> R {
        let (a, b) = self.vsrc2()?;
        let difference = self.b.vbinary(Op::FSub, lane(lane_bits), a, b);
        let sum = self.b.vbinary(Op::FAdd, lane(lane_bits), a, b);
        let r =
            self.shuffle(lane_bits, difference, sum, |i, _| if i % 2 == 0 { Sel::A(i) } else { Sel::B(i) });
        self.vwrite(0, r)
    }

    fn round_packed(&mut self, lane_bits: u32) -> R {
        let mode = round_mode(self.imm8()?);
        self.packed1(|l, v| {
            let ty = l.b.ty(v);
            let sub = fd_ir::Sub::new(mode as u8, lane(lane_bits));
            l.b.emit(fd_ir::InstData::unary(Op::FRound, sub, ty, v, 0))
        })
    }

    fn round_scalar(&mut self, ty: Ty) -> R {
        let mode = round_mode(self.imm8()?);
        self.scalar1(ty, ty, |l, v| l.b.fround(mode, v))
    }

    fn bitwise(&mut self, op: Op, complement_first: bool) -> R {
        let (mut a, b) = self.vsrc2()?;
        if complement_first {
            a = self.b.not(a);
        }
        let r = self.b.binary(op, a, b);
        self.vwrite(0, r)
    }

    fn compare_packed(&mut self, lane_bits: u32) -> R {
        let imm = self.imm8()?;
        let (a, b) = self.vsrc2()?;
        let ty = self.b.ty(a);
        let r = match predicate(imm, self.vex()) {
            Predicate::Compare(cc) => self.b.vbinary_kind(Op::FCmp, cc as u8, lane(lane_bits), a, b),
            Predicate::False => self.splat(ty, 64, 0),
            Predicate::True => self.splat(ty, 64, u64::MAX),
        };
        self.vwrite(0, r)
    }

    fn compare_scalar(&mut self, ty: Ty) -> R {
        let imm = self.imm8()?;
        let (a, b) = self.ssrc2(ty)?;
        let x = self.b.trunc(ty, a);
        let r = match predicate(imm, self.vex()) {
            Predicate::Compare(cc) => {
                let holds = self.b.fcmp(cc, x, b);
                self.b.sext(ty, holds)
            }
            Predicate::False => self.c(ty, 0),
            Predicate::True => self.c(ty, u64::MAX),
        };
        let r = self.b.insert(a, r, 0);
        self.vwrite(0, r)
    }

    /// `comiss`, `ucomisd`, ...: ZF, PF and CF describe the comparison (all three set when
    /// unordered); OF, SF and AF are cleared.
    fn compare_flags_float(&mut self, ty: Ty) -> R {
        let a = self.vlow(0, ty)?;
        let b = self.vlow(1, ty)?;
        for (flag, cc) in [(ZF, FloatCC::Ueq), (PF, FloatCC::Uno), (CF, FloatCC::Ult)] {
            if self.want(flag) {
                let v = self.b.fcmp(cc, a, b);
                self.set_flag(flag, v);
            }
        }
        for flag in [OF, SF, AF] {
            self.set_flag_const(flag, false);
        }
        self.flag_src = FlagSrc::FCmp { a, b };
        Ok(())
    }

    fn int_to_scalar(&mut self, ty: Ty) -> R {
        let first = u32::from(self.vex());
        let a = self.vlow(first, Ty::I128)?;
        let v = self.read(first + 1)?;
        let r = self.b.sitof(ty, v);
        let r = self.b.insert(a, r, 0);
        self.vwrite(0, r)
    }

    fn scalar_to_int(&mut self, from: Ty, mode: FToIMode) -> R {
        let v = self.vlow(1, from)?;
        let ty = Ty::bits_of(self.op_bits(0)?);
        let r = self.b.ftosi(mode, ty, v);
        self.write(0, r)
    }

    /// A conversion that doubles the element width: the low half of the source fills the
    /// destination (`cvtps2pd`, `cvtdq2pd`).
    fn widen(&mut self, op: Op) -> R {
        let (_, bits) = self.vreg(0)?;
        let v = self.vlow(1, Ty::bits_of(bits / 2))?;
        let r = self.b.vcast(op, 0, Lane::X64, Ty::bits_of(bits), v);
        self.vwrite(0, r)
    }

    /// A conversion that halves the element width: the result fills the low half of an XMM
    /// destination, the rest is cleared (`cvtpd2ps`, `cvtpd2dq`, `cvttpd2dq`).
    fn narrow(&mut self, op: Op, kind: u8) -> R {
        let v = self.vfull(1)?;
        let half = Ty::bits_of(self.b.ty(v).bits() / 2);
        let r = self.b.vcast(op, kind, Lane::X32, half, v);
        let r = self.zx(Ty::I128, r);
        self.vwrite(0, r)
    }

    fn blend_variable(&mut self, lane_bits: u32) -> R {
        let (a, b) = self.vsrc2()?;
        // The mask is the fourth operand of the VEX form and XMM0 in the legacy form.
        let mask = if self.vex() { self.vfull(3)? } else { self.get(regs::XMM0) };
        if self.b.ty(mask) != self.b.ty(a) {
            return Err(Bail);
        }
        let r = self.b.vselect(lane(lane_bits), mask, b, a);
        self.vwrite(0, r)
    }

    /// `pavgb` / `pavgw`: the rounded-up unsigned average, `(a | b) - ((a ^ b) >> 1)`.
    fn average(&mut self, lane_bits: u32) -> R {
        let (a, b) = self.vsrc2()?;
        let any = self.b.or(a, b);
        let differ = self.b.xor(a, b);
        let one = self.c(Ty::I8, 1);
        let half = self.b.vbinary(Op::LShr, lane(lane_bits), differ, one);
        let r = self.b.vbinary(Op::Sub, lane(lane_bits), any, half);
        self.vwrite(0, r)
    }

    fn absolute(&mut self, lane_bits: u32) -> R {
        self.packed1(|l, v| {
            let negated = l.b.vunary(Op::Neg, lane(lane_bits), v);
            l.b.vbinary(Op::SMax, lane(lane_bits), v, negated)
        })
    }

    /// `psignb` and friends: each lane of the first source negated, kept or cleared according to
    /// the sign of the same lane of the second.
    fn sign(&mut self, lane_bits: u32) -> R {
        let (a, b) = self.vsrc2()?;
        let negated = self.b.vunary(Op::Neg, lane(lane_bits), a);
        let picked = self.b.vselect(lane(lane_bits), b, negated, a);
        let zero = self.zero_like(b);
        let nonzero = self.b.vbinary_kind(Op::ICmp, IntCC::Ne as u8, lane(lane_bits), b, zero);
        let r = self.b.and(picked, nonzero);
        self.vwrite(0, r)
    }

    /// `pmuludq` / `pmuldq`: the 64-bit products of the even 32-bit lanes.
    fn multiply_even(&mut self, signed: bool) -> R {
        let (a, b) = self.vsrc2()?;
        let low = |l: &mut Self, v: Inst| {
            if signed {
                let count = l.c(Ty::I8, 32);
                let up = l.b.vbinary(Op::Shl, Lane::X64, v, count);
                l.b.vbinary(Op::AShr, Lane::X64, up, count)
            } else {
                let mask = l.splat(l.b.ty(v), 64, 0xffff_ffff);
                l.b.and(v, mask)
            }
        };
        let (a, b) = (low(self, a), low(self, b));
        let r = self.b.vbinary(Op::Mul, Lane::X64, a, b);
        self.vwrite(0, r)
    }

    /// `pmaddwd`: each 32-bit lane is the sum of the two signed 16-bit products inside it.
    fn multiply_add(&mut self) -> R {
        let (a, b) = self.vsrc2()?;
        let count = self.c(Ty::I8, 16);
        let even = |l: &mut Self, v: Inst| {
            let up = l.b.vbinary(Op::Shl, Lane::X32, v, count);
            l.b.vbinary(Op::AShr, Lane::X32, up, count)
        };
        let (a_even, b_even) = (even(self, a), even(self, b));
        let a_odd = self.b.vbinary(Op::AShr, Lane::X32, a, count);
        let b_odd = self.b.vbinary(Op::AShr, Lane::X32, b, count);
        let low = self.b.vbinary(Op::Mul, Lane::X32, a_even, b_even);
        let high = self.b.vbinary(Op::Mul, Lane::X32, a_odd, b_odd);
        let r = self.b.vbinary(Op::Add, Lane::X32, low, high);
        self.vwrite(0, r)
    }

    /// `pmaddubsw`: each 16-bit lane is the saturated sum of two products of an unsigned byte of
    /// the first source and the signed byte of the second at the same position.
    fn multiply_add_bytes(&mut self) -> R {
        let (a, b) = self.vsrc2()?;
        let eight = self.c(Ty::I8, 8);
        let low_bytes = self.splat(self.b.ty(a), 16, 0xff);
        let a_even = self.b.and(a, low_bytes);
        let a_odd = self.b.vbinary(Op::LShr, Lane::X16, a, eight);
        let b_up = self.b.vbinary(Op::Shl, Lane::X16, b, eight);
        let b_even = self.b.vbinary(Op::AShr, Lane::X16, b_up, eight);
        let b_odd = self.b.vbinary(Op::AShr, Lane::X16, b, eight);
        // Each product fits 16 bits (at most 255 * 128 in magnitude).
        let even = self.b.vbinary(Op::Mul, Lane::X16, a_even, b_even);
        let odd = self.b.vbinary(Op::Mul, Lane::X16, a_odd, b_odd);
        let r = self.b.vbinary(Op::AddSatS, Lane::X16, even, odd);
        self.vwrite(0, r)
    }

    /// `pmulhrsw`: the signed 32-bit product of each pair of 16-bit lanes, rounded and scaled:
    /// bits 15..31 of `product + 0x4000`.
    fn multiply_round(&mut self) -> R {
        let (a, b) = self.vsrc2()?;
        let ty = self.b.ty(a);
        let low = self.b.vbinary(Op::Mul, Lane::X16, a, b);
        let high = self.b.vbinary(Op::MulHiS, Lane::X16, a, b);
        let rounding = self.splat(ty, 16, 0x4000);
        let low = self.b.vbinary(Op::Add, Lane::X16, low, rounding);
        // The addition carried into the high half exactly when the sum wrapped below 0x4000;
        // a true lane is all ones, so subtracting it adds the carry.
        let carried = self.b.vbinary_kind(Op::ICmp, IntCC::Ult as u8, Lane::X16, low, rounding);
        let high = self.b.vbinary(Op::Sub, Lane::X16, high, carried);
        let (one, fifteen) = (self.c(Ty::I8, 1), self.c(Ty::I8, 15));
        let upper = self.b.vbinary(Op::Shl, Lane::X16, high, one);
        let lower = self.b.vbinary(Op::LShr, Lane::X16, low, fifteen);
        let r = self.b.or(upper, lower);
        self.vwrite(0, r)
    }

    /// `psadbw`: per 64-bit lane, the sum of the absolute differences of its eight bytes.
    fn sum_abs_diff(&mut self) -> R {
        let (a, b) = self.vsrc2()?;
        let ty = self.b.ty(a);
        let above = self.b.vbinary(Op::SubSatU, Lane::X8, a, b);
        let below = self.b.vbinary(Op::SubSatU, Lane::X8, b, a);
        let mut sum = self.b.or(above, below);
        // Add neighbours pairwise: bytes to words, words to doublewords, those to quadwords.
        for width in [16, 32, 64] {
            let half = width / 2;
            let mask = self.splat(ty, width, (1u64 << half) - 1);
            let count = self.c(Ty::I8, u64::from(half));
            let low = self.b.and(sum, mask);
            let high = self.b.vbinary(Op::LShr, lane(width), sum, count);
            sum = self.b.vbinary(Op::Add, lane(width), low, high);
        }
        self.vwrite(0, sum)
    }

    /// `psllw`, `psrad`, ...: every lane shifted by one count, an immediate or the low quadword
    /// of an XMM register or 128-bit memory operand. A count of the lane width or more clears
    /// the lane (or fills it with its sign), which is what the IR shifts do too.
    fn shift_packed(&mut self, op: Op, lane_bits: u32) -> R {
        let first = u32::from(self.vex());
        let last = self.ins.op_count().checked_sub(1).ok_or(Bail)?;
        let a = self.vfull(first)?;
        let count = if self.ins.op_kind(last) == OpKind::Immediate8 {
            self.c(Ty::I8, u64::from(self.ins.immediate8()))
        } else {
            let count = self.vlow(last, Ty::I128)?;
            self.b.trunc(Ty::I64, count)
        };
        let r = self.b.vbinary(op, lane(lane_bits), a, count);
        self.vwrite(0, r)
    }

    /// `packsswb` and friends: both sources narrowed with saturation, the first source's lanes
    /// in the low half of each 128-bit chunk.
    fn pack(&mut self, op: Op, lane_bits: u32) -> R {
        let (a, b) = self.vsrc2()?;
        let bits = self.b.ty(a).bits();
        let half = Ty::bits_of(bits / 2);
        let a = self.b.vcast(op, 0, lane(lane_bits), half, a);
        let b = self.b.vcast(op, 0, lane(lane_bits), half, b);
        let mut r = self.b.concat(b, a);
        if bits == 256 {
            r = self.b.shuffle(Lane::X64, r, r, &[0, 2, 1, 3]);
        }
        self.vwrite(0, r)
    }

    /// `pmovsx*` / `pmovzx*`: the low lanes of the source extended to fill the destination.
    fn extend_packed(&mut self, op: Op, from: u32, to: u32) -> R {
        let (_, bits) = self.vreg(0)?;
        let v = self.vlow(1, Ty::bits_of(bits / to * from))?;
        let r = self.b.vcast(op, 0, lane(to), Ty::bits_of(bits), v);
        self.vwrite(0, r)
    }

    /// `pextr*` / `extractps`: one lane to a general-purpose register (zero-extended) or memory.
    fn extract_lane(&mut self, bits: u32) -> R {
        let index = u32::from(self.imm8()?) & (128 / bits - 1);
        let v = self.vlow(1, Ty::I128)?;
        self.vreg(1)?;
        let lane = self.b.extract(Ty::bits_of(bits), v, bits * index);
        if self.is_reg(0) {
            let ty = Ty::bits_of(self.op_bits(0)?);
            let lane = self.zx(ty, lane);
            self.write(0, lane)
        } else {
            self.write(0, lane)
        }
    }

    /// `pinsr*`: one lane from the low bits of a general-purpose register, or from memory.
    fn insert_lane(&mut self, bits: u32) -> R {
        let index = u32::from(self.imm8()?) & (128 / bits - 1);
        let first = u32::from(self.vex());
        let a = self.vlow(first, Ty::I128)?;
        let ty = Ty::bits_of(bits);
        let lane = if self.is_reg(first + 1) {
            let v = self.read(first + 1)?;
            if self.b.ty(v).bits() < bits {
                return Err(Bail);
            }
            self.zx(ty, v)
        } else {
            if self.mem_ty()? != ty {
                return Err(Bail);
            }
            self.load_mem(ty)?
        };
        let r = self.b.insert(a, lane, bits * index);
        self.vwrite(0, r)
    }

    /// `ptest` (all bits) and `vtestps` / `vtestpd` (the sign bits of each lane).
    fn test_vector(&mut self, sign_lane: Option<u32>) -> R {
        let (a, b) = (self.vfull(0)?, self.vfull(1)?);
        if self.b.ty(a) != self.b.ty(b) {
            return Err(Bail);
        }
        let mut both = self.b.and(a, b);
        let not_a = self.b.not(a);
        let mut only_b = self.b.and(not_a, b);
        if let Some(bits) = sign_lane {
            let signs = self.splat(self.b.ty(a), bits, 1 << (bits - 1));
            both = self.b.and(both, signs);
            only_b = self.b.and(only_b, signs);
        }
        if self.want(ZF) {
            let v = self.is_zero(both);
            self.set_flag(ZF, v);
        }
        if self.want(CF) {
            let v = self.is_zero(only_b);
            self.set_flag(CF, v);
        }
        for flag in [OF, SF, AF, PF] {
            self.set_flag_const(flag, false);
        }
        Ok(())
    }

    fn broadcast(&mut self, lane_bits: u32) -> R {
        let (_, bits) = self.vreg(0)?;
        let v = self.vlow(1, Ty::bits_of(lane_bits))?;
        let v = self.b.zext(Ty::bits_of(bits), v);
        let r = self.shuffle(lane_bits, v, v, |_, _| Sel::A(0));
        self.vwrite(0, r)
    }

    fn aes(&mut self, id: u32) -> R {
        let (a, b) = self.vsrc2()?;
        if self.b.ty(a) != Ty::I128 {
            return Err(Bail);
        }
        let r = self.intrinsic2(id, a, b);
        self.vwrite(0, r)
    }

    /// The FMA family. `order` names which operands are multiplied: 132 is `x1 * x3 + x2`, 213
    /// is `x2 * x1 + x3`, 231 is `x2 * x3 + x1`.
    fn fma(&mut self, kind: FmaKind, order: u32, scalar: bool, bits: u32) -> R {
        let ty = Ty::bits_of(bits);
        let (whole, x1, x2, x3) = if scalar {
            let whole = self.vlow(0, Ty::I128)?;
            (Some(whole), self.b.trunc(ty, whole), self.vlow(1, ty)?, self.vlow(2, ty)?)
        } else {
            let (x1, x2, x3) = (self.vfull(0)?, self.vfull(1)?, self.vfull(2)?);
            if self.b.ty(x1) != self.b.ty(x2) || self.b.ty(x1) != self.b.ty(x3) {
                return Err(Bail);
            }
            (None, x1, x2, x3)
        };
        let (m1, m2, addend) = match order {
            132 => (x1, x3, x2),
            213 => (x2, x1, x3),
            _ => (x2, x3, x1),
        };
        let lanes = if scalar { Lane::SCALAR } else { lane(bits) };
        let sub = fd_ir::Sub::lane_only(lanes);
        let negate = |l: &mut Self, v: Inst| {
            let ty = l.b.ty(v);
            l.b.emit(fd_ir::InstData::unary(Op::FNeg, sub, ty, v, 0))
        };
        let compute = |l: &mut Self, negate_product: bool, negate_addend: bool| {
            let m1 = if negate_product { negate(l, m1) } else { m1 };
            let addend = if negate_addend { negate(l, addend) } else { addend };
            let ty = l.b.ty(m1);
            l.b.emit(fd_ir::InstData::ternary(Op::FMulAdd, sub, ty, m1, m2, addend))
        };
        let r = match kind {
            FmaKind::Add => compute(self, false, false),
            FmaKind::Sub => compute(self, false, true),
            FmaKind::NegAdd => compute(self, true, false),
            FmaKind::NegSub => compute(self, true, true),
            FmaKind::AddSub | FmaKind::SubAdd => {
                // `fmaddsub` subtracts in the even lanes and adds in the odd ones.
                let (sum, difference) = (compute(self, false, false), compute(self, false, true));
                let (even, odd) = if kind == FmaKind::AddSub { (difference, sum) } else { (sum, difference) };
                self.shuffle(bits, even, odd, |i, _| if i % 2 == 0 { Sel::A(i) } else { Sel::B(i) })
            }
        };
        let r = match whole {
            Some(whole) => self.b.insert(whole, r, 0),
            None => r,
        };
        self.vwrite(0, r)
    }
}
