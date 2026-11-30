//! IA-32 x87 semantics over the physical data registers and the control, status and tag words.

use fd_ir::{Inst, IntCC, Op, TrapKind, Ty, UndefReason};

use crate::cx::{Lifter, R};
use crate::flags::{AF, CF, OF, PF, SF, ZF};
use crate::regs::{self, FPCW, FPSW, FPTW};

const TOP_BIT: u32 = 11;
const TOP_TY: Ty = Ty::bits_of(3);
const TAG_TY: Ty = Ty::bits_of(2);
const TAG_VALID: u64 = 0;
const TAG_ZERO: u64 = 1;
const TAG_SPECIAL: u64 = 2;
const TAG_EMPTY: u64 = 3;

struct X87WidenedFloat {
    payload: Inst,
    zero: Inst,
    special: Inst,
    denormal: Inst,
    signaling_nan: Inst,
}

struct X87CompareOperand {
    sign: Inst,
    magnitude: Inst,
    zero: Inst,
    denormal: Inst,
    nan: Inst,
    invalid: Inst,
}

struct X87Comparison {
    less_or_unordered: Inst,
    unordered: Inst,
    equal_or_unordered: Inst,
    invalid: Inst,
    denormal: Inst,
    underflow: Inst,
    deferred: Inst,
}

impl Lifter<'_, '_> {
    fn x87_check_pending(&mut self, status: Inst) {
        // In native exception mode waiting instructions check ES before executing.
        let pending = self.bit(status, 7);
        self.b.trap_if(pending, TrapKind::X87FloatingPoint);
    }

    pub(crate) fn x87_wait(&mut self) -> R {
        let status = self.get(FPSW);
        self.x87_check_pending(status);
        // Only C0..C3 are undefined on completion; on #MF the status word is unchanged.
        let c0_c2 = self.b.undef(Ty::bits_of(3), UndefReason::Flag);
        let c3 = self.b.undef(Ty::I1, UndefReason::Flag);
        let status = self.b.insert(status, c0_c2, 8);
        let status = self.b.insert(status, c3, 14);
        self.set(FPSW, status);
        Ok(())
    }

    pub(crate) fn x87_fld_mem(&mut self, raw_ty: Ty) -> R {
        let status = self.get(FPSW);
        self.x87_check_pending(status);
        // The memory access precedes any new x87 exception or state change.
        let raw = self.load_mem(raw_ty)?;
        let value = self.x87_widen_float(raw, raw_ty, true);

        let valid_tag = self.c(TAG_TY, TAG_VALID);
        let special_tag = self.c(TAG_TY, TAG_SPECIAL);
        let zero_tag = self.c(TAG_TY, TAG_ZERO);
        let tag = self.b.select(value.special, special_tag, valid_tag);
        let tag = self.b.select(value.zero, zero_tag, tag);
        self.x87_push(status, value.payload, tag, value.signaling_nan, value.denormal);
        Ok(())
    }

    fn x87_widen_float(&mut self, raw: Inst, raw_ty: Ty, quiet_nan: bool) -> X87WidenedFloat {
        let (exp_ty, source_bias) = match raw_ty {
            Ty::I32 => (Ty::I8, 127),
            Ty::I64 => (Ty::bits_of(11), 1023),
            _ => unreachable!("x87 memory source must be binary32 or binary64"),
        };
        let fraction_bits = raw_ty.bits() - exp_ty.bits() - 1;
        let sign = self.bit(raw, raw_ty.bits() - 1);
        let exponent = self.b.extract(exp_ty, raw, fraction_bits);
        let fraction = self.b.extract(Ty::bits_of(fraction_bits), raw, 0);
        let exponent_zero = self.is_zero(exponent);
        let fraction_nonzero = self.is_nonzero(fraction);
        let denormal = self.b.and(exponent_zero, fraction_nonzero);
        let fraction_zero = self.b.not(fraction_nonzero);
        let zero = self.b.and(exponent_zero, fraction_zero);
        let max_exponent = self.c(exp_ty, (1 << exp_ty.bits()) - 1);
        let special = self.b.icmp(IntCC::Eq, exponent, max_exponent);
        let nan = self.b.and(special, fraction_nonzero);
        let quiet_bit = self.bit(raw, fraction_bits - 1);
        let signaling = self.b.not(quiet_bit);
        let signaling_nan = self.b.and(nan, signaling);

        // Widen the encoding exactly: make the integer bit explicit, rebias the exponent and
        // left-align the fraction. FLD also quiets signaling NaNs without changing their other bits.
        let bias_delta = self.c(Ty::I16, 16383 - source_bias);
        let exponent = self.b.zext(Ty::I16, exponent);
        let exponent = self.b.add(exponent, bias_delta);
        let special_exponent = self.c(Ty::I16, 0x7fff);
        let exponent = self.b.select(special, special_exponent, exponent);
        let wide_fraction = self.b.zext(Ty::I64, fraction);
        let align_fraction = self.c(Ty::I8, u64::from(63 - fraction_bits));
        let wide_fraction = self.b.shl(wide_fraction, align_fraction);
        let integer_bit = self.c(Ty::I64, 1 << 63);
        let significand = self.b.or(wide_fraction, integer_bit);
        let significand = if quiet_nan {
            let quieted = self.b.or(quiet_bit, nan);
            self.b.insert(significand, quieted, 62)
        } else {
            significand
        };

        // A source subnormal uses the minimum normal exponent (1 - source_bias) without an
        // implicit integer bit. Normalize it by shifting its highest 1 to bit 63, then subtract
        // that shift from the rebased exponent. IR shifts by the width yield zero for a zero input.
        let leading_zeros = self.b.clz(wide_fraction);
        let subnormal_significand = self.b.shl(wide_fraction, leading_zeros);
        let min_normal_exponent = self.c(Ty::I16, 16383 + 1 - source_bias);
        let adjustment = self.b.trunc(Ty::I16, leading_zeros);
        let subnormal_exponent = self.b.sub(min_normal_exponent, adjustment);
        let exponent = self.b.select(denormal, subnormal_exponent, exponent);
        let zero_exponent = self.c(Ty::I16, 0);
        let exponent = self.b.select(zero, zero_exponent, exponent);
        let significand = self.b.select(exponent_zero, subnormal_significand, significand);
        let sign_exponent = self.b.insert(exponent, sign, 15);
        let payload = self.b.concat(sign_exponent, significand);
        X87WidenedFloat { payload, zero, special, denormal, signaling_nan }
    }

    pub(crate) fn x87_fst_m32(&mut self, pop: bool) -> R {
        let status = self.get(FPSW);
        self.x87_check_pending(status);
        let addr = self.ea()?;

        let top_ty = Ty::bits_of(3);
        let top = self.b.extract(top_ty, status, TOP_BIT);
        let zero = self.c(Ty::I1, 0);
        let tag_shift = self.b.concat(top, zero);
        let tags = self.get(FPTW);
        let slot_tag = self.b.lshr(tags, tag_shift);
        let slot_tag = self.b.trunc(TAG_TY, slot_tag);
        let empty_tag = self.c(TAG_TY, TAG_EMPTY);
        let empty = self.b.icmp(IntCC::Eq, slot_tag, empty_tag);
        let mut payload = self.get(regs::fpr(0));
        for i in 1..8 {
            let index = self.c(top_ty, u64::from(i));
            let selected = self.b.icmp(IntCC::Eq, top, index);
            let reg = self.get(regs::fpr(i));
            payload = self.b.select(selected, reg, payload);
        }
        let control = self.get(FPCW);
        let conversion = self.b.x87_store_m32(payload, control, empty);
        let bits = self.b.trunc(Ty::I32, conversion);
        let commit = self.bit(conversion, 48);
        // Destination permissions take precedence over new x87 exceptions, even without a write.
        self.b.store_checked_if(addr, bits, commit);

        let keep = self.c(Ty::I16, 0xffff ^ (1 << 9)); // Replace C1, but keep old stickies.
        let status = self.b.and(status, keep);
        let raised = self.b.extract(Ty::I16, conversion, 32);
        let mut status = self.b.or(status, raised);
        if pop {
            let empty_slot = self.b.zext(Ty::I16, empty_tag);
            let empty_slot = self.b.shl(empty_slot, tag_shift);
            let next_tags = self.b.or(tags, empty_slot);
            let next_tags = self.b.select(commit, next_tags, tags);
            self.set(FPTW, next_tags);

            let one = self.c(top_ty, 1);
            let next_top = self.b.add(top, one);
            let next_top = self.b.select(commit, next_top, top);
            status = self.b.insert(status, next_top, TOP_BIT);
        }
        let status = self.x87_undef_c0_c2_c3(status);
        self.set(FPSW, status);
        Ok(())
    }

    pub(crate) fn x87_arithmetic_m32(&mut self, op: Op) -> R {
        let status = self.get(FPSW);
        self.x87_check_pending(status);
        let source = self.load_mem(Ty::I32)?;

        let top = self.b.extract(TOP_TY, status, TOP_BIT);
        let tags = self.get(FPTW);
        let slot_tag = self.x87_tag_at(tags, top);
        let empty_tag = self.c(TAG_TY, TAG_EMPTY);
        let empty = self.b.icmp(IntCC::Eq, slot_tag, empty_tag);
        let st0 = self.x87_read_payload(top);
        let control = self.get(FPCW);
        let arithmetic = match op {
            Op::X87AddM32 => self.b.x87_add_m32(st0, source, control, empty),
            Op::X87MulM32 => self.b.x87_mul_m32(st0, source, control, empty),
            _ => unreachable!("not x87 m32 arithmetic"),
        };
        let commit = self.bit(arithmetic, 96);
        let reserved = self.bit(arithmetic, 97);
        let nan_tie = self.bit(arithmetic, 98);

        let payload = self.b.trunc(Ty::bits_of(80), arithmetic);
        // Truncate the full-width oracle value explicitly; the C helper returns 128 bits.
        let unknown = self.b.undef(Ty::I128, UndefReason::Value);
        let unknown = self.b.trunc(Ty::bits_of(80), unknown);
        // A NaN tie still writes a quiet NaN. Reserved precision leaves the rounded
        // magnitude opaque, but not the sign or the register write decision.
        let quiet_nan_class = self.c(Ty::bits_of(17), 0x1ffff);
        let nan_payload = self.b.insert(unknown, quiet_nan_class, 62);
        let sign = self.bit(payload, 79);
        let reserved_payload = self.b.insert(unknown, sign, 79);
        let payload = self.b.select(nan_tie, nan_payload, payload);
        let payload = self.b.select(reserved, reserved_payload, payload);
        self.x87_write_payload(top, commit, payload);

        let tag = self.x87_classify_payload(payload);
        let replaced = self.x87_replace_tag(tags, top, tag);
        let tags = self.b.select(commit, replaced, tags);
        self.set(FPTW, tags);

        let raised = self.b.extract(Ty::I16, arithmetic, 80);
        let unknown_rounding = self.b.undef(Ty::I8, UndefReason::Flag);
        let range_precision = self.b.trunc(Ty::bits_of(3), unknown_rounding);
        let c1 = self.bit(unknown_rounding, 3);
        let reserved_raised = self.b.insert(raised, range_precision, 3); // OE, UE, PE
        let reserved_raised = self.b.insert(reserved_raised, c1, 9);
        let raised = self.b.select(reserved, reserved_raised, raised);

        // A new unmasked exception is delivered by the next waiting instruction.
        let exceptions = self.c(Ty::I16, 0x3f);
        let unmasked = self.b.not(control);
        let unmasked = self.b.and(unmasked, exceptions);
        let deferred = self.b.and(raised, unmasked);
        let deferred = self.is_nonzero(deferred);
        let es_b = self.c(Ty::I16, 0x8080);
        let zero = self.c(Ty::I16, 0);
        let es_b = self.b.select(deferred, es_b, zero);
        let keep = self.c(Ty::I16, 0xffff ^ (1 << 9));
        let status = self.b.and(status, keep);
        let status = self.b.or(status, raised);
        let status = self.b.or(status, es_b);
        let status = self.x87_undef_c0_c2_c3(status);
        self.set(FPSW, status);
        Ok(())
    }

    pub(crate) fn x87_fild_m32(&mut self) -> R {
        let status = self.get(FPSW);
        self.x87_check_pending(status);
        let raw = self.load_mem(Ty::I32)?;

        // The magnitude of INT_MIN also fits: it is 0x80000000 as an unsigned word.
        let sign = self.bit(raw, 31);
        let zero_word = self.c(Ty::I32, 0);
        let negated = self.b.sub(zero_word, raw);
        let magnitude = self.b.select(sign, negated, raw);
        let leading_zeros = self.b.clz(magnitude);
        let upper = self.b.concat(magnitude, zero_word);
        let significand = self.b.shl(upper, leading_zeros);
        let adjustment = self.b.trunc(Ty::I16, leading_zeros);
        let bias = self.c(Ty::I16, 16383 + 31);
        let exponent = self.b.sub(bias, adjustment);
        let zero = self.is_zero(raw);
        let zero_exponent = self.c(Ty::I16, 0);
        let exponent = self.b.select(zero, zero_exponent, exponent);
        let sign_exponent = self.b.insert(exponent, sign, 15);
        let payload = self.b.concat(sign_exponent, significand);

        let zero_tag = self.c(TAG_TY, TAG_ZERO);
        let valid_tag = self.c(TAG_TY, TAG_VALID);
        let tag = self.b.select(zero, zero_tag, valid_tag);
        let no_exception = self.c(Ty::I1, 0);
        self.x87_push(status, payload, tag, no_exception, no_exception);
        Ok(())
    }

    pub(crate) fn x87_fld_zero_or_one(&mut self, one: bool) -> R {
        let status = self.get(FPSW);
        self.x87_check_pending(status);
        let exponent = self.c(Ty::I16, if one { 0x3fff } else { 0 });
        let significand = self.c(Ty::I64, if one { 1 << 63 } else { 0 });
        let payload = self.b.concat(exponent, significand);
        let tag = self.c(TAG_TY, if one { TAG_VALID } else { TAG_ZERO });
        let no_exception = self.c(Ty::I1, 0);
        self.x87_push(status, payload, tag, no_exception, no_exception);
        Ok(())
    }

    pub(crate) fn x87_change_sign(&mut self, negate: bool) -> R {
        let status = self.get(FPSW);
        self.x87_check_pending(status);
        let top = self.b.extract(TOP_TY, status, TOP_BIT);
        let zero = self.c(Ty::I1, 0);
        let tag_shift = self.b.concat(top, zero);
        let tags = self.get(FPTW);
        let slot_tag = self.b.lshr(tags, tag_shift);
        let slot_tag = self.b.trunc(TAG_TY, slot_tag);
        let empty = self.c(TAG_TY, TAG_EMPTY);
        let underflow = self.b.icmp(IntCC::Eq, slot_tag, empty);
        let control = self.get(FPCW);
        let invalid_mask = self.bit(control, 0);
        let invalid_unmasked = self.b.not(invalid_mask);
        let deferred = self.b.and(invalid_unmasked, underflow);
        let write = self.b.not(deferred);

        // For every occupied encoding only the sign changes; no floating-point conversion
        // or tag classification takes place. Masked underflow instead writes the indefinite.
        let payload = self.x87_read_payload(top);
        let sign = if negate {
            let old_sign = self.bit(payload, 79);
            self.b.not(old_sign)
        } else {
            zero
        };
        let payload = self.b.insert(payload, sign, 79);
        let indefinite = self.x87_indefinite();
        let payload = self.b.select(underflow, indefinite, payload);
        self.x87_write_payload(top, write, payload);

        // An empty slot has tag 11; clearing its low tag bit marks the indefinite special (10).
        let masked_underflow = self.b.and(invalid_mask, underflow);
        let clear = self.b.zext(Ty::I16, masked_underflow);
        let clear = self.b.shl(clear, tag_shift);
        let keep = self.b.not(clear);
        let tags = self.b.and(tags, keep);
        self.set(FPTW, tags);
        self.x87_finish_stack_op(status, zero, underflow, zero, underflow, deferred);
        Ok(())
    }

    pub(crate) fn x87_fld_sti(&mut self, i: usize) -> R {
        let status = self.get(FPSW);
        self.x87_check_pending(status);
        let top = self.b.extract(TOP_TY, status, TOP_BIT);
        let i = self.c(TOP_TY, i as u64);
        let source = self.b.add(top, i);
        // Both the tag and all 80 bits come from the pre-push physical slot. In particular
        // ST(7) aliases the push destination. Register copies have no numeric exceptions.
        let payload = self.x87_read_payload(source);
        let tags = self.get(FPTW);
        let tag = self.x87_tag_at(tags, source);
        let empty = self.c(TAG_TY, TAG_EMPTY);
        let underflow = self.b.icmp(IntCC::Eq, tag, empty);
        let no_exception = self.c(Ty::I1, 0);
        self.x87_push_checked(status, payload, tag, no_exception, no_exception, Some(underflow));
        Ok(())
    }

    pub(crate) fn x87_fxch_sti(&mut self, i: usize) -> R {
        let status = self.get(FPSW);
        self.x87_check_pending(status);
        let top = self.b.extract(TOP_TY, status, TOP_BIT);
        let i = self.c(TOP_TY, i as u64);
        let source = self.b.add(top, i);
        let tags = self.get(FPTW);
        let top_tag = self.x87_tag_at(tags, top);
        let source_tag = self.x87_tag_at(tags, source);
        let empty = self.c(TAG_TY, TAG_EMPTY);
        let top_empty = self.b.icmp(IntCC::Eq, top_tag, empty);
        let source_empty = self.b.icmp(IntCC::Eq, source_tag, empty);
        let underflow = self.b.or(top_empty, source_empty);
        let control = self.get(FPCW);
        let invalid_mask = self.bit(control, 0);
        let invalid_unmasked = self.b.not(invalid_mask);
        let deferred = self.b.and(invalid_unmasked, underflow);
        let exchange = self.b.not(deferred);

        // Masked underflow substitutes indefinite for each empty operand before swapping.
        // Read both operands before either write, including the aliased FXCH ST(0) case.
        let indefinite = self.x87_indefinite();
        let top_payload = self.x87_read_payload(top);
        let source_payload = self.x87_read_payload(source);
        let top_payload = self.b.select(top_empty, indefinite, top_payload);
        let source_payload = self.b.select(source_empty, indefinite, source_payload);
        for i in 0..8 {
            let index = self.c(TOP_TY, u64::from(i));
            let at_top = self.b.icmp(IntCC::Eq, top, index);
            let at_source = self.b.icmp(IntCC::Eq, source, index);
            let at_top = self.b.and(exchange, at_top);
            let at_source = self.b.and(exchange, at_source);
            let reg = regs::fpr(i);
            let old = self.get(reg);
            let result = self.b.select(at_source, top_payload, old);
            let result = self.b.select(at_top, source_payload, result);
            self.set(reg, result);
        }
        let special = self.c(TAG_TY, TAG_SPECIAL);
        let top_tag = self.b.select(top_empty, special, top_tag);
        let source_tag = self.b.select(source_empty, special, source_tag);
        let exchanged_tags = self.x87_replace_tag(tags, top, source_tag);
        let exchanged_tags = self.x87_replace_tag(exchanged_tags, source, top_tag);
        let tags = self.b.select(exchange, exchanged_tags, tags);
        self.set(FPTW, tags);
        let zero = self.c(Ty::I1, 0);
        self.x87_finish_stack_op(status, zero, underflow, zero, underflow, deferred);
        Ok(())
    }

    pub(crate) fn x87_compare_eflags(&mut self, i: usize, quiet: bool, pop: bool) -> R {
        let status = self.get(FPSW);
        self.x87_check_pending(status);
        let top = self.b.extract(TOP_TY, status, TOP_BIT);
        let tags = self.get(FPTW);
        let cmp = self.x87_compare_registers(top, tags, i, quiet);
        for (flag, result) in [(CF, cmp.less_or_unordered), (ZF, cmp.equal_or_unordered), (PF, cmp.unordered)]
        {
            if self.want(flag) {
                let result = self.x87_compare_result_bit(cmp.deferred, result);
                self.set_flag(flag, result);
            }
        }
        for flag in [OF, SF, AF] {
            self.set_flag_const(flag, false);
        }

        let status = if pop { self.x87_compare_pop(status, top, tags, cmp.deferred, 1) } else { status };
        // Intel specifies clearing C1; the AMD CPU clears it only on underflow. The
        // only disagreement is a previously set C1 with no stack fault.
        let old_c1 = self.bit(status, 9);
        let no_underflow = self.b.not(cmp.underflow);
        let c1 = self.b.and(old_c1, no_underflow);
        let uncertain = self.b.undef(Ty::I1, UndefReason::Flag);
        let c1 = self.b.and(c1, uncertain);
        let status = self.b.insert(status, c1, 9); // C0/C2/C3 are unchanged.
        self.x87_set_status_exceptions(status, cmp.invalid, cmp.denormal, cmp.underflow, cmp.deferred);
        Ok(())
    }

    pub(crate) fn x87_compare_status_sti(&mut self, i: usize, pops: u64) -> R {
        let status = self.get(FPSW);
        self.x87_check_pending(status);
        let top = self.b.extract(TOP_TY, status, TOP_BIT);
        let tags = self.get(FPTW);
        let cmp = self.x87_compare_registers(top, tags, i, false);
        let status =
            if pops != 0 { self.x87_compare_pop(status, top, tags, cmp.deferred, pops) } else { status };
        self.x87_finish_compare_status(status, cmp);
        Ok(())
    }

    pub(crate) fn x87_fcom_m32(&mut self) -> R {
        let status = self.get(FPSW);
        self.x87_check_pending(status);
        // Operand access must happen before any newly raised x87 exception, including underflow.
        let raw = self.load_mem(Ty::I32)?;
        let top = self.b.extract(TOP_TY, status, TOP_BIT);
        let tags = self.get(FPTW);
        let top_tag = self.x87_tag_at(tags, top);
        let empty = self.c(TAG_TY, TAG_EMPTY);
        let underflow = self.b.icmp(IntCC::Eq, top_tag, empty);
        let a = self.x87_read_payload(top);
        let a = self.x87_compare_operand(a, false);
        let source = self.x87_widen_float(raw, Ty::I32, false);
        let mut b = self.x87_compare_operand(source.payload, false);
        // A binary32 subnormal widens to a normal binary80 number but still raises #D.
        b.denormal = source.denormal;
        let cmp = self.x87_compare(a, b, underflow);
        self.x87_finish_compare_status(status, cmp);
        Ok(())
    }

    fn x87_finish_compare_status(&mut self, mut status: Inst, cmp: X87Comparison) {
        // Status-word compares clear C1 on execution and do not write EFLAGS.
        let zero = self.c(Ty::I1, 0);
        status = self.b.insert(status, zero, 9);
        for (bit, result) in [(8, cmp.less_or_unordered), (10, cmp.unordered), (14, cmp.equal_or_unordered)] {
            let result = self.x87_compare_result_bit(cmp.deferred, result);
            status = self.b.insert(status, result, bit);
        }
        self.x87_set_status_exceptions(status, cmp.invalid, cmp.denormal, cmp.underflow, cmp.deferred);
    }

    fn x87_compare_registers(&mut self, top: Inst, tags: Inst, i: usize, quiet: bool) -> X87Comparison {
        let offset = self.c(TOP_TY, i as u64);
        let source = self.b.add(top, offset);
        let top_tag = self.x87_tag_at(tags, top);
        let source_tag = self.x87_tag_at(tags, source);
        let empty = self.c(TAG_TY, TAG_EMPTY);
        let top_empty = self.b.icmp(IntCC::Eq, top_tag, empty);
        let source_empty = self.b.icmp(IntCC::Eq, source_tag, empty);
        let underflow = self.b.or(top_empty, source_empty);
        let a = self.x87_read_payload(top);
        let a = self.x87_compare_operand(a, quiet);
        let b = self.x87_read_payload(source);
        let b = self.x87_compare_operand(b, quiet);
        self.x87_compare(a, b, underflow)
    }

    fn x87_compare(&mut self, a: X87CompareOperand, b: X87CompareOperand, underflow: Inst) -> X87Comparison {
        let invalid = self.b.or(a.invalid, b.invalid);
        let invalid = self.b.or(underflow, invalid);
        let nan = self.b.or(a.nan, b.nan);
        let unordered = self.b.or(invalid, nan);
        // An empty stack slot, unsupported value, or NaN determines the result before #D.
        let ordered = self.b.not(unordered);
        let denormal = self.b.or(a.denormal, b.denormal);
        let denormal = self.b.and(ordered, denormal);
        let control = self.get(FPCW);
        let invalid_mask = self.bit(control, 0);
        let denormal_mask = self.bit(control, 1);
        let invalid_unmasked = self.b.not(invalid_mask);
        let denormal_unmasked = self.b.not(denormal_mask);
        let defer_invalid = self.b.and(invalid_unmasked, invalid);
        let defer_denormal = self.b.and(denormal_unmasked, denormal);
        let deferred = self.b.or(defer_invalid, defer_denormal);

        let signs_differ = self.b.xor(a.sign, b.sign);
        let both_zero = self.b.and(a.zero, b.zero);
        let less = self.b.icmp(IntCC::Ult, a.magnitude, b.magnitude);
        let greater = self.b.icmp(IntCC::Ugt, a.magnitude, b.magnitude);
        let less = self.b.select(a.sign, greater, less);
        let less = self.b.select(signs_differ, a.sign, less);
        let not_both_zero = self.b.not(both_zero);
        let less = self.b.and(less, not_both_zero);
        let less_or_unordered = self.b.or(unordered, less);
        let equal = self.b.icmp(IntCC::Eq, a.magnitude, b.magnitude);
        let same_sign = self.b.not(signs_differ);
        let equal = self.b.and(same_sign, equal);
        let equal = self.b.or(both_zero, equal);
        let equal_or_unordered = self.b.or(unordered, equal);
        X87Comparison {
            less_or_unordered,
            unordered,
            equal_or_unordered,
            invalid,
            denormal,
            underflow,
            deferred,
        }
    }

    fn x87_compare_result_bit(&mut self, deferred: Inst, result: Inst) -> Inst {
        // The tested AMD CPU writes the relation even when an exception is deferred; Intel
        // specifies no update for unmasked invalid and does not specify the relation for #D.
        let uncertain = self.b.undef(Ty::I1, UndefReason::Flag);
        self.b.select(deferred, uncertain, result)
    }

    fn x87_compare_pop(&mut self, status: Inst, top: Inst, tags: Inst, deferred: Inst, count: u64) -> Inst {
        // Compare the pre-pop operands. An unmasked exception suppresses all pops; a
        // masked stack underflow still pops, without writing any replacement payload.
        let empty = self.c(TAG_TY, TAG_EMPTY);
        let mut popped_tags = self.x87_replace_tag(tags, top, empty);
        if count == 2 {
            let one = self.c(TOP_TY, 1);
            let st1 = self.b.add(top, one);
            popped_tags = self.x87_replace_tag(popped_tags, st1, empty);
        }
        let next_tags = self.b.select(deferred, tags, popped_tags);
        self.set(FPTW, next_tags);
        let count = self.c(TOP_TY, count);
        let next_top = self.b.add(top, count);
        let next_top = self.b.select(deferred, top, next_top);
        self.b.insert(status, next_top, TOP_BIT)
    }

    fn x87_compare_operand(&mut self, raw: Inst, quiet: bool) -> X87CompareOperand {
        let sign = self.bit(raw, 79);
        let exp_ty = Ty::bits_of(15);
        let exponent = self.b.extract(exp_ty, raw, 64);
        let significand = self.b.extract(Ty::I64, raw, 0);
        let integer_bit = self.bit(significand, 63);
        let fraction = self.b.extract(Ty::bits_of(63), significand, 0);
        let exponent_zero = self.is_zero(exponent);
        let significand_zero = self.is_zero(significand);
        let significand_nonzero = self.b.not(significand_zero);
        let zero = self.b.and(exponent_zero, significand_zero);
        let denormal = self.b.and(exponent_zero, significand_nonzero);
        let exponent_nonzero = self.b.not(exponent_zero);
        let no_integer_bit = self.b.not(integer_bit);
        let unsupported = self.b.and(exponent_nonzero, no_integer_bit);
        let max_exponent = self.c(exp_ty, 0x7fff);
        let special = self.b.icmp(IntCC::Eq, exponent, max_exponent);
        let fraction_nonzero = self.is_nonzero(fraction);
        let nan = self.b.and(special, integer_bit);
        let nan = self.b.and(nan, fraction_nonzero);
        let invalid_nan = if quiet {
            let quiet_bit = self.bit(significand, 62);
            let signaling = self.b.not(quiet_bit);
            self.b.and(nan, signaling)
        } else {
            nan
        };
        let invalid = self.b.or(unsupported, invalid_nan);
        // Exponent-zero magnitudes use the same scale as exponent one. This includes
        // pseudo-denormals (J=1), which compare equal to their exponent-one aliases.
        let one = self.c(exp_ty, 1);
        let exponent = self.b.select(exponent_zero, one, exponent);
        let magnitude = self.b.concat(exponent, significand);
        X87CompareOperand { sign, magnitude, zero, denormal, nan, invalid }
    }

    pub(crate) fn x87_fstp_st0(&mut self) -> R {
        let status = self.get(FPSW);
        self.x87_check_pending(status);
        let top = self.b.extract(TOP_TY, status, TOP_BIT);
        let zero = self.c(Ty::I1, 0);
        let tag_shift = self.b.concat(top, zero);
        let tags = self.get(FPTW);
        let slot_tag = self.b.lshr(tags, tag_shift);
        let slot_tag = self.b.trunc(TAG_TY, slot_tag);
        let empty = self.c(TAG_TY, TAG_EMPTY);
        let underflow = self.b.icmp(IntCC::Eq, slot_tag, empty);
        let control = self.get(FPCW);
        let invalid_mask = self.bit(control, 0);
        let invalid_unmasked = self.b.not(invalid_mask);
        let deferred = self.b.and(invalid_unmasked, underflow);
        let pop = self.b.not(deferred);

        // The source and destination alias. An occupied ST(0) keeps its bits, but masked
        // underflow writes the indefinite even though the same physical slot is then emptied.
        let write_indefinite = self.b.and(invalid_mask, underflow);
        let indefinite = self.x87_indefinite();
        self.x87_write_payload(top, write_indefinite, indefinite);
        let mask = self.b.zext(Ty::I16, empty);
        let mask = self.b.shl(mask, tag_shift);
        let popped_tags = self.b.or(tags, mask);
        let tags = self.b.select(pop, popped_tags, tags);
        self.set(FPTW, tags);

        let one = self.c(TOP_TY, 1);
        let next_top = self.b.add(top, one);
        let top = self.b.select(pop, next_top, top);
        let status = self.b.insert(status, top, TOP_BIT);
        self.x87_finish_stack_op(status, zero, underflow, zero, underflow, deferred);
        Ok(())
    }

    fn x87_push(&mut self, status: Inst, payload: Inst, tag: Inst, invalid: Inst, denormal: Inst) {
        self.x87_push_checked(status, payload, tag, invalid, denormal, None);
    }

    fn x87_push_checked(
        &mut self,
        status: Inst,
        payload: Inst,
        tag: Inst,
        invalid: Inst,
        denormal: Inst,
        register_underflow: Option<Inst>,
    ) {
        let top = self.b.extract(TOP_TY, status, TOP_BIT);
        let one = self.c(TOP_TY, 1);
        let next_top = self.b.sub(top, one);
        let tags = self.get(FPTW);
        let slot_tag = self.x87_tag_at(tags, next_top);
        let empty = self.c(TAG_TY, TAG_EMPTY);
        let overflow = self.b.icmp(IntCC::Ne, slot_tag, empty);
        let (stack_fault, c1) = if let Some(underflow) = register_underflow {
            // An empty register source takes precedence over an occupied push destination for C1.
            let occupied_source = self.b.not(underflow);
            (self.b.or(overflow, underflow), self.b.and(overflow, occupied_source))
        } else {
            (overflow, overflow)
        };
        // Stack overflow takes precedence over exceptions from converting a memory operand.
        let invalid = self.b.or(stack_fault, invalid);
        let no_stack_fault = self.b.not(stack_fault);
        let denormal = self.b.and(no_stack_fault, denormal);
        let control = self.get(FPCW);
        let invalid_mask = self.bit(control, 0);
        let denormal_mask = self.bit(control, 1);
        let invalid_unmasked = self.b.not(invalid_mask);
        let denormal_unmasked = self.b.not(denormal_mask);
        let block_push = self.b.and(invalid_unmasked, invalid);
        let push = self.b.not(block_push);
        let defer_denormal = self.b.and(denormal_unmasked, denormal);
        let deferred = self.b.or(block_push, defer_denormal);

        let indefinite = self.x87_indefinite();
        let payload = self.b.select(stack_fault, indefinite, payload);
        let special_tag = self.c(TAG_TY, TAG_SPECIAL);
        let tag = self.b.select(stack_fault, special_tag, tag);
        let next_tags = self.x87_replace_tag(tags, next_top, tag);
        let next_tags = self.b.select(push, next_tags, tags);
        self.set(FPTW, next_tags);

        self.x87_write_payload(next_top, push, payload);

        let top = self.b.select(push, next_top, top);
        let status = self.b.insert(status, top, TOP_BIT);
        self.x87_finish_stack_op(status, c1, invalid, denormal, stack_fault, deferred);
    }

    fn x87_tag_at(&mut self, tags: Inst, slot: Inst) -> Inst {
        let zero = self.c(Ty::I1, 0);
        let shift = self.b.concat(slot, zero);
        let tag = self.b.lshr(tags, shift);
        self.b.trunc(TAG_TY, tag)
    }

    fn x87_replace_tag(&mut self, tags: Inst, slot: Inst, tag: Inst) -> Inst {
        let zero = self.c(Ty::I1, 0);
        let shift = self.b.concat(slot, zero);
        let tag = self.b.zext(Ty::I16, tag);
        let tag = self.b.shl(tag, shift);
        let mask = self.c(Ty::I16, TAG_EMPTY);
        let mask = self.b.shl(mask, shift);
        let keep = self.b.not(mask);
        let rest = self.b.and(tags, keep);
        self.b.or(rest, tag)
    }

    fn x87_classify_payload(&mut self, payload: Inst) -> Inst {
        let exponent_ty = Ty::bits_of(15);
        let exponent = self.b.extract(exponent_ty, payload, 64);
        let significand = self.b.trunc(Ty::I64, payload);
        let max_exp = self.c(exponent_ty, 0x7fff);
        let max_exp = self.b.icmp(IntCC::Eq, exponent, max_exp);
        let exp_zero = self.is_zero(exponent);
        let sig_zero = self.is_zero(significand);
        let zero = self.b.and(exp_zero, sig_zero);
        let integer_bit = self.bit(significand, 63);
        let missing_integer_bit = self.b.not(integer_bit);
        let special = self.b.or(max_exp, exp_zero);
        let special = self.b.or(special, missing_integer_bit);
        let valid_tag = self.c(TAG_TY, TAG_VALID);
        let special_tag = self.c(TAG_TY, TAG_SPECIAL);
        let zero_tag = self.c(TAG_TY, TAG_ZERO);
        let tag = self.b.select(special, special_tag, valid_tag);
        self.b.select(zero, zero_tag, tag)
    }

    fn x87_indefinite(&mut self) -> Inst {
        let sign_exponent = self.c(Ty::I16, 0xffff);
        let significand = self.c(Ty::I64, 0xc000_0000_0000_0000);
        self.b.concat(sign_exponent, significand)
    }

    fn x87_read_payload(&mut self, slot: Inst) -> Inst {
        let mut payload = self.get(regs::FPR0);
        for i in 1..8 {
            let index = self.c(TOP_TY, u64::from(i));
            let selected = self.b.icmp(IntCC::Eq, slot, index);
            let value = self.get(regs::fpr(i));
            payload = self.b.select(selected, value, payload);
        }
        payload
    }

    fn x87_write_payload(&mut self, slot: Inst, write: Inst, payload: Inst) {
        for i in 0..8 {
            let index = self.c(TOP_TY, u64::from(i));
            let selected = self.b.icmp(IntCC::Eq, slot, index);
            let write = self.b.and(write, selected);
            let reg = regs::fpr(i);
            let old = self.get(reg);
            let result = self.b.select(write, payload, old);
            self.set(reg, result);
        }
    }

    fn x87_finish_stack_op(
        &mut self,
        status: Inst,
        c1: Inst,
        invalid: Inst,
        denormal: Inst,
        stack_fault: Inst,
        deferred: Inst,
    ) {
        let status = self.b.insert(status, c1, 9);
        let status = self.x87_undef_c0_c2_c3(status);
        self.x87_set_status_exceptions(status, invalid, denormal, stack_fault, deferred);
    }

    fn x87_undef_c0_c2_c3(&mut self, status: Inst) -> Inst {
        // The extracted bits cannot spill into adjacent defined FSW fields in emitted C.
        let undefined = self.b.undef(Ty::I8, UndefReason::Flag);
        let c0 = self.bit(undefined, 0);
        let c2 = self.bit(undefined, 1);
        let c3 = self.bit(undefined, 2);
        let status = self.b.insert(status, c0, 8);
        let status = self.b.insert(status, c2, 10);
        self.b.insert(status, c3, 14)
    }

    fn x87_set_status_exceptions(
        &mut self,
        status: Inst,
        invalid: Inst,
        denormal: Inst,
        stack_fault: Inst,
        deferred: Inst,
    ) {
        let exceptions = self.b.concat(denormal, invalid); // DE, IE
        let exceptions = self.b.zext(Ty::I16, exceptions);
        let status = self.b.or(status, exceptions);
        let zero_word = self.c(Ty::I16, 0);
        let sf = self.c(Ty::I16, 1 << 6);
        let stack_fault = self.b.select(stack_fault, sf, zero_word);
        let status = self.b.or(status, stack_fault);
        // ES and B describe the new pending exception. Delivery is at the next waiting op.
        let es_b = self.c(Ty::I16, (1 << 7) | (1 << 15));
        let pending = self.b.select(deferred, es_b, zero_word);
        let status = self.b.or(status, pending);
        self.set(FPSW, status);
    }
}
