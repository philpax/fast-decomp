//! The deliberately bounded IA-32 scalar generator subset and its scenario biases.

use iced_x86::{Code, Mnemonic, OpKind, Register};

use super::{Instance, write_le};
use crate::mem::Memory;
use crate::state::CpuState;

/// The host-independent IA-32 baseline supported by [`super::Generator::new_ia32`]. This is
/// not an exhaustive V1 list or a test of whether the host can execute compatibility mode.
/// It covers ordinary legacy scalar operations without optional CPU features, using registers
/// and flat 32-bit memory operands; no stack/frame, system, control-flow or vector forms.
pub fn host_codes_ia32() -> &'static [Code] {
    use Code::*;
    &[
        Nopd,
        // Data movement, extension and effective addresses.
        Mov_rm8_r8,
        Mov_rm16_r16,
        Mov_rm32_r32,
        Mov_r8_rm8,
        Mov_r16_rm16,
        Mov_r32_rm32,
        Mov_r8_imm8,
        Mov_r16_imm16,
        Mov_r32_imm32,
        Mov_rm8_imm8,
        Mov_rm16_imm16,
        Mov_rm32_imm32,
        Mov_AL_moffs8,
        Mov_AX_moffs16,
        Mov_EAX_moffs32,
        Mov_moffs8_AL,
        Mov_moffs16_AX,
        Mov_moffs32_EAX,
        Movzx_r16_rm8,
        Movzx_r32_rm8,
        Movzx_r32_rm16,
        Movsx_r16_rm8,
        Movsx_r32_rm8,
        Movsx_r32_rm16,
        Lea_r16_m,
        Lea_r32_m,
        Xchg_rm8_r8,
        Xchg_rm16_r16,
        Xchg_rm32_r32,
        Cbw,
        Cwde,
        Cwd,
        Cdq,
        // ALU, including the short INC/DEC opcodes used as REX in long mode.
        Add_rm8_r8,
        Add_rm16_r16,
        Add_rm32_r32,
        Add_r32_rm32,
        Add_rm32_imm8,
        Add_rm32_imm32,
        Adc_rm32_r32,
        Sub_rm8_r8,
        Sub_rm16_r16,
        Sub_rm32_r32,
        Sub_rm32_imm8,
        Sbb_rm32_r32,
        Cmp_rm32_r32,
        Cmp_rm32_imm8,
        And_rm32_r32,
        Or_rm32_r32,
        Xor_rm8_r8,
        Xor_rm32_r32,
        Test_rm32_r32,
        Inc_r16,
        Inc_r32,
        Dec_r16,
        Dec_r32,
        Neg_rm32,
        Not_rm32,
        // Scalar counts, products, and precise divide boundaries.
        Shl_rm8_imm8,
        Shl_rm16_imm8,
        Shl_rm32_imm8,
        Shl_rm32_CL,
        Shr_rm32_imm8,
        Sar_rm32_CL,
        Mul_rm8,
        Mul_rm16,
        Mul_rm32,
        Imul_rm8,
        Imul_rm16,
        Imul_rm32,
        Imul_r32_rm32,
        Imul_r32_rm32_imm8,
        Div_rm8,
        Div_rm16,
        Div_rm32,
        Idiv_rm8,
        Idiv_rm16,
        Idiv_rm32,
    ]
}

fn set_gpr(state: &mut CpuState, reg: Register, mask: u64, value: u64) {
    let high_byte = matches!(reg, Register::AH | Register::CH | Register::DH | Register::BH);
    let shift = if high_byte { 8 } else { 0 };
    let full = &mut state.gpr[reg.full_register().number()];
    *full = (*full & !(mask << shift)) | (value << shift);
}

pub(super) fn bias_division(instance: &Instance, variant: u32, state: &mut CpuState, mem: &mut Memory) {
    let ins = &instance.instruction;
    let signed = match ins.mnemonic() {
        Mnemonic::Div => false,
        Mnemonic::Idiv => true,
        _ => return,
    };
    let divisor_reg = ins.op0_register(); // None for the memory form.
    let size = if ins.op0_kind() == OpKind::Register { divisor_reg.size() } else { ins.memory_size().size() };
    let (lo, hi) = match size {
        1 => (Register::AL, Register::AH),
        2 => (Register::AX, Register::DX),
        _ => (Register::EAX, Register::EDX),
    };
    let sign = 1 << (size * 8 - 1);
    let mask = (sign << 1) - 1;
    let (dividend, divisor) = match variant % 4 {
        // An unsigned high-half divisor can never give a representable quotient.
        0 if divisor_reg == hi && !signed => (Some((0, 1)), 1),
        0 if divisor_reg == hi => (Some((mask, mask)), mask), // -1 / -1
        0 => (Some((1, 0)), 1),
        1 => (None, 0),
        2 if !signed => (Some((1, 1)), 1),
        2 if divisor_reg == hi => (Some((0, mask)), mask),
        2 if divisor_reg == lo => (Some((mask, 1)), mask),
        2 => (Some((sign, mask)), mask), // MIN / -1
        _ => return,
    };
    let mut candidate = state.clone();
    if let Some((low, high)) = dividend {
        set_gpr(&mut candidate, lo, mask, low);
        set_gpr(&mut candidate, hi, mask, high);
    }
    if divisor_reg != Register::None {
        set_gpr(&mut candidate, divisor_reg, mask, divisor);
    }
    // A memory operand can use an implicit dividend register as its address. Do not install
    // a partial edge case: either the whole pattern fits, or the original scenario stays intact.
    if instance.constraints.iter().all(|c| c.holds(&candidate)) {
        *state = candidate;
        if let Some(&target) = instance.mem_targets.first() {
            write_le(mem, target, u128::from(divisor), size);
        }
    }
}
