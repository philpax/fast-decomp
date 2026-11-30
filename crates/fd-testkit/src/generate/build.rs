//! Builds one random `Instruction` of a given `Code`: registers, immediates, branch targets and
//! the memory operand's addressing form. Values of address registers are decided later, by the
//! solver, from the bytes that were actually encoded.

use iced_x86::{Code, Instruction, Mnemonic, OpCodeOperandKind, OpKind, Register};

use super::values::{imm8_value, int_value};
use crate::layout::Layout;
use crate::rng::Rng;

/// The addressing form of an explicit memory operand.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum MemShape {
    Base,
    BaseDisp8,
    BaseDisp32,
    BaseIndex,
    BaseIndexDisp8,
    BaseIndexDisp32,
    /// `[index*scale + disp32]`, no base.
    IndexDisp32,
    RipRelative,
    /// `[disp32]`: an absolute address.
    Absolute,
}

const MEM_SHAPES: [MemShape; 9] = [
    MemShape::Base,
    MemShape::BaseDisp8,
    MemShape::BaseDisp32,
    MemShape::BaseIndex,
    MemShape::BaseIndexDisp8,
    MemShape::BaseIndexDisp32,
    MemShape::IndexDisp32,
    MemShape::RipRelative,
    MemShape::Absolute,
];

const IA32_MEM_SHAPES: [MemShape; 8] = [
    MemShape::Base,
    MemShape::BaseDisp8,
    MemShape::BaseDisp32,
    MemShape::BaseIndex,
    MemShape::BaseIndexDisp8,
    MemShape::BaseIndexDisp32,
    MemShape::IndexDisp32,
    MemShape::Absolute,
];

/// The forms a vector-indexed (gather) operand can take.
const VSIB_SHAPES: [MemShape; 4] =
    [MemShape::BaseIndex, MemShape::BaseIndexDisp8, MemShape::BaseIndexDisp32, MemShape::IndexDisp32];

fn memory_shapes(ia32: bool) -> &'static [MemShape] {
    if ia32 { &IA32_MEM_SHAPES } else { &MEM_SHAPES }
}

/// How many structurally different forms `code` has: asking for instance indices
/// `0..form_count` visits each once.
pub(super) fn form_count(code: Code, ia32: bool) -> u32 {
    use OpCodeOperandKind as K;
    let mem_shapes = memory_shapes(ia32).len();
    let mut count = 1;
    for &kind in code.op_code().op_kinds() {
        count = count.max(match kind {
            K::r8_or_mem | K::r16_or_mem | K::r32_or_mem | K::r64_or_mem => 2 * mem_shapes,
            K::r32_or_mem_mpx | K::r64_or_mem_mpx | K::mm_or_mem | K::xmm_or_mem | K::ymm_or_mem => {
                2 * mem_shapes
            }
            K::mem => mem_shapes,
            K::mem_vsib32x | K::mem_vsib64x | K::mem_vsib32y | K::mem_vsib64y => VSIB_SHAPES.len(),
            K::seg_rSI | K::es_rDI => 3,
            _ => 1,
        } as u32);
    }
    count
}

/// Shifted register of a class: `first + n`.
fn reg(first: Register, n: u64) -> Register {
    first + n as u32
}

fn gpr8(rng: &mut Rng, ia32: bool) -> Register {
    // AL..BL, AH..BH, and (in long mode) SPL..DIL, R8L..R15L. The high-byte ones cannot
    // be combined with a REX prefix; the encoder rejects such instructions and we draw again.
    reg(Register::AL, rng.below(if ia32 { 8 } else { 20 }))
}

/// Bias toward registers with special encoding requirements: (E/R)SP and R12 need a SIB byte,
/// (E/R)BP and R13 need a displacement.
fn base_register(rng: &mut Rng, plan: &Plan) -> Register {
    let n = if rng.bool() {
        if plan.ia32 { rng.pick(&[4, 5]) } else { rng.pick(&[4, 5, 12, 13]) }
    } else {
        rng.below(plan.gpr_count())
    };
    // EBP requires an encoded displacement. Preserve the planned displacement-free forms.
    let n =
        if plan.ia32 && n == 5 && matches!(plan.shape, MemShape::Base | MemShape::BaseIndex) { 4 } else { n };
    reg(if plan.addr32 { Register::EAX } else { Register::RAX }, n)
}

/// An index register: anything but the stack pointer.
fn index_register(rng: &mut Rng, plan: &Plan) -> Register {
    let indices = [0, 1, 2, 3, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15];
    let n = rng.pick(&indices[..plan.gpr_count() as usize - 1]);
    reg(if plan.addr32 { Register::EAX } else { Register::RAX }, n)
}

fn disp8(rng: &mut Rng) -> i64 {
    match rng.below(4) {
        0 => rng.pick(&[-128, -1, 1, 8, 127]),
        _ => rng.range_i64(-128, 127),
    }
}

fn disp32(rng: &mut Rng) -> i64 {
    match rng.below(4) {
        0 => rng.pick(&[i64::from(i32::MIN), -129, 128, 0x1000, i64::from(i32::MAX)]),
        1 => rng.range_i64(-0x1_0000, 0x1_0000),
        _ => rng.range_i64(i64::from(i32::MIN), i64::from(i32::MAX)),
    }
}

/// An address inside the middle half of the data region for an operand of `size` bytes: seven
/// times in eight aligned to the operand size (at most 64), otherwise anywhere.
pub(super) fn pick_target(rng: &mut Rng, layout: &Layout, size: usize) -> u64 {
    let lo = layout.data + layout.data_len / 4;
    let hi = layout.data + 3 * (layout.data_len / 4) - 1;
    let addr = rng.range(lo, hi);
    let align = (size.max(1).next_power_of_two() as u64).min(64);
    if rng.chance(7, 8) { addr & !(align - 1) } else { addr }
}

/// What the instance index and the dice decide for one instruction.
pub(super) struct Plan {
    ia32: bool,
    /// For a register-or-memory operand: use the memory form.
    pub rm_is_memory: bool,
    pub shape: MemShape,
    pub addr32: bool,
    pub segment: Register,
    pub lock: bool,
    /// 0 = none, 1 = `rep`/`repe`, 2 = `repne`.
    pub rep: u32,
}

impl Plan {
    fn gpr_count(&self) -> u64 {
        if self.ia32 { 8 } else { 16 }
    }

    pub(super) fn new(code: Code, index: u32, ia32: bool, rng: &mut Rng) -> Self {
        use OpCodeOperandKind as K;
        let op_code = code.op_code();
        let kinds = op_code.op_kinds();
        let mem_only = kinds.contains(&K::mem) || kinds.contains(&K::mem_offs);
        let vsib = kinds
            .iter()
            .any(|k| matches!(k, K::mem_vsib32x | K::mem_vsib64x | K::mem_vsib32y | K::mem_vsib64y));
        let rm_is_memory = index % 2 == 1;
        let shapes = memory_shapes(ia32);
        let shape = if vsib {
            VSIB_SHAPES[index as usize % VSIB_SHAPES.len()]
        } else if mem_only {
            shapes[index as usize % shapes.len()]
        } else {
            shapes[(index / 2) as usize % shapes.len()]
        };
        let has_memory = vsib || mem_only || rm_is_memory;
        let rep = match index % 3 {
            1 if op_code.can_use_rep_prefix() => 1,
            2 if op_code.can_use_repne_prefix() => 2,
            _ => 0,
        };
        Self {
            ia32,
            rm_is_memory,
            shape,
            // 32-bit addressing truncates the effective address; a vector index does not combine
            // with it in any compiler's output, so gathers stay 64-bit.
            addr32: ia32 || (!vsib && rng.chance(1, 8)),
            segment: if !ia32 && rng.chance(1, 8) {
                rng.pick(&[Register::FS, Register::GS])
            } else {
                Register::None
            },
            lock: !ia32 && has_memory && op_code.can_use_lock_prefix() && rng.chance(1, 3),
            rep: if code.is_string_instruction() { rep } else { 0 },
        }
    }
}

/// A permanent reason an operand kind cannot be built (the code is then excluded).
pub(super) struct Unsupported(pub &'static str);

struct Builder<'a> {
    ins: Instruction,
    plan: &'a Plan,
    layout: &'a Layout,
    rng: &'a mut Rng,
    immediates: u32,
}

impl Builder<'_> {
    fn register(&mut self, op: u32, register: Register) {
        self.ins.set_op_kind(op, OpKind::Register);
        self.ins.set_op_register(op, register);
    }

    /// The explicit memory operand in the planned addressing form. `vector_index` is the first
    /// register of the index class for gathers.
    fn memory(&mut self, op: u32, vector_index: Option<Register>) {
        let Plan { shape, addr32, segment, .. } = *self.plan;
        let rng = &mut *self.rng;
        let ins = &mut self.ins;
        ins.set_op_kind(op, OpKind::Memory);
        ins.set_segment_prefix(segment);
        let wide = if addr32 { 4 } else { 8 };
        let index = match vector_index {
            Some(first) => reg(first, rng.below(16)),
            None => index_register(rng, self.plan),
        };
        let base = base_register(rng, self.plan);
        // One time in eight the index is the base register itself: [rax+rax*2].
        let index =
            if vector_index.is_none() && rng.chance(1, 8) && base.number() != 4 { base } else { index };
        let scale = rng.pick(&[1, 2, 4, 8]);
        let (base, index, displ_size, displ) = match shape {
            MemShape::Base => (base, Register::None, 0, 0),
            MemShape::BaseDisp8 => (base, Register::None, 1, disp8(rng)),
            MemShape::BaseDisp32 => (base, Register::None, wide, disp32(rng)),
            MemShape::BaseIndex => (base, index, 0, 0),
            MemShape::BaseIndexDisp8 => (base, index, 1, disp8(rng)),
            MemShape::BaseIndexDisp32 => (base, index, wide, disp32(rng)),
            MemShape::IndexDisp32 => (Register::None, index, wide, disp32(rng)),
            MemShape::RipRelative | MemShape::Absolute => {
                let rip = if addr32 { Register::EIP } else { Register::RIP };
                let base = if shape == MemShape::RipRelative { rip } else { Register::None };
                (base, Register::None, wide, self.fixed_address() as i64)
            }
        };
        let ins = &mut self.ins;
        ins.set_memory_base(base);
        ins.set_memory_index(index);
        if index != Register::None {
            ins.set_memory_index_scale(scale);
        }
        ins.set_memory_displ_size(displ_size);
        ins.set_memory_displacement64(displ as u64);
    }

    /// The address encoded in the instruction for the forms that have no address register. With
    /// a segment override it lies at or below the start of the data region, so that the solver
    /// can reach any target with a non-negative segment base; without one it is the target.
    fn fixed_address(&mut self) -> u64 {
        if self.plan.segment == Register::None {
            pick_target(self.rng, self.layout, self.ins.code().op_code().memory_size().size())
        } else {
            let zone = self.layout.data + self.layout.data_len / 4;
            zone - self.rng.below(zone.min(0x1000_0000))
        }
    }

    fn immediate(&mut self, op: u32, kind: OpCodeOperandKind) {
        use OpCodeOperandKind as K;
        let rng = &mut *self.rng;
        let ins = &mut self.ins;
        let second = self.immediates > 0;
        self.immediates += 1;
        match kind {
            K::imm8 if second => {
                ins.set_op_kind(op, OpKind::Immediate8_2nd);
                ins.set_immediate8_2nd(imm8_value(rng));
            }
            K::imm8 => {
                ins.set_op_kind(op, OpKind::Immediate8);
                ins.set_immediate8(imm8_value(rng));
            }
            K::imm8_const_1 => {
                ins.set_op_kind(op, OpKind::Immediate8);
                ins.set_immediate8(1);
            }
            K::imm8sex16 => {
                ins.set_op_kind(op, OpKind::Immediate8to16);
                ins.set_immediate8to16(i16::from(int_value(rng, 8) as i8));
            }
            K::imm8sex32 => {
                ins.set_op_kind(op, OpKind::Immediate8to32);
                ins.set_immediate8to32(i32::from(int_value(rng, 8) as i8));
            }
            K::imm8sex64 => {
                ins.set_op_kind(op, OpKind::Immediate8to64);
                ins.set_immediate8to64(i64::from(int_value(rng, 8) as i8));
            }
            K::imm16 => {
                // enter probes the new stack pointer: keep most frames inside the stack region.
                let small_frame = ins.mnemonic() == Mnemonic::Enter && rng.chance(7, 8);
                let value = if small_frame { rng.below(0x400) } else { int_value(rng, 16) };
                ins.set_op_kind(op, OpKind::Immediate16);
                ins.set_immediate16(value as u16);
            }
            K::imm32 => {
                ins.set_op_kind(op, OpKind::Immediate32);
                ins.set_immediate32(int_value(rng, 32) as u32);
            }
            K::imm32sex64 => {
                ins.set_op_kind(op, OpKind::Immediate32to64);
                ins.set_immediate32to64(i64::from(int_value(rng, 32) as i32));
            }
            _ => {
                ins.set_op_kind(op, OpKind::Immediate64);
                ins.set_immediate64(int_value(rng, 64));
            }
        }
    }

    /// A near branch target: for `rel8` within reach of the instruction, for `rel32` half the
    /// time nearby and half the time anywhere a 32-bit displacement reaches.
    fn branch(&mut self, op: u32, short: bool) {
        let rip = self.layout.rip();
        let rel = if short || self.rng.bool() {
            self.rng.range_i64(-100, 100)
        } else {
            // Stay clear of the ends: the displacement is relative to the next instruction.
            self.rng.range_i64(i64::from(i32::MIN) + 64, i64::from(i32::MAX) - 64)
        };
        self.ins.set_op_kind(op, OpKind::NearBranch64);
        self.ins.set_near_branch64(rip.wrapping_add(rel as u64));
    }

    fn operand(&mut self, op: u32, kind: OpCodeOperandKind) -> Result<(), Unsupported> {
        use OpCodeOperandKind as K;
        let memory = self.plan.rm_is_memory;
        let n = self.rng.below(self.plan.gpr_count());
        match kind {
            K::r8_or_mem if memory => self.memory(op, None),
            K::r16_or_mem | K::r32_or_mem | K::r64_or_mem if memory => self.memory(op, None),
            K::r32_or_mem_mpx | K::r64_or_mem_mpx | K::mm_or_mem | K::xmm_or_mem | K::ymm_or_mem
                if memory =>
            {
                self.memory(op, None);
            }
            K::mem => self.memory(op, None),
            K::mem_vsib32x | K::mem_vsib64x => self.memory(op, Some(Register::XMM0)),
            K::mem_vsib32y | K::mem_vsib64y => self.memory(op, Some(Register::YMM0)),
            K::mem_offs => {
                // moffs: a full 64-bit (or, with 32-bit addressing, 32-bit) absolute address.
                let address = self.fixed_address();
                self.ins.set_op_kind(op, OpKind::Memory);
                self.ins.set_segment_prefix(self.plan.segment);
                self.ins.set_memory_base(Register::None);
                self.ins.set_memory_index(Register::None);
                self.ins.set_memory_displ_size(if self.plan.addr32 { 4 } else { 8 });
                self.ins.set_memory_displacement64(address);
            }
            K::r8_or_mem | K::r8_reg | K::r8_opcode => {
                let r = gpr8(self.rng, self.plan.ia32);
                self.register(op, r);
            }
            K::r16_or_mem | K::r16_reg | K::r16_reg_mem | K::r16_rm | K::r16_opcode => {
                self.register(op, reg(Register::AX, n));
            }
            K::r32_or_mem
            | K::r32_or_mem_mpx
            | K::r32_reg
            | K::r32_reg_mem
            | K::r32_rm
            | K::r32_opcode
            | K::r32_vvvv => {
                self.register(op, reg(Register::EAX, n));
            }
            K::r64_or_mem
            | K::r64_or_mem_mpx
            | K::r64_reg
            | K::r64_reg_mem
            | K::r64_rm
            | K::r64_opcode
            | K::r64_vvvv => {
                self.register(op, reg(Register::RAX, n));
            }
            K::mm_or_mem | K::mm_reg | K::mm_rm => self.register(op, reg(Register::MM0, n & 7)),
            K::xmm_or_mem | K::xmm_reg | K::xmm_rm | K::xmm_vvvv | K::xmm_is4 => {
                self.register(op, reg(Register::XMM0, n));
            }
            K::ymm_or_mem | K::ymm_reg | K::ymm_rm | K::ymm_vvvv | K::ymm_is4 => {
                self.register(op, reg(Register::YMM0, n));
            }
            K::al => self.register(op, Register::AL),
            K::cl => self.register(op, Register::CL),
            K::ax => self.register(op, Register::AX),
            K::dx => self.register(op, Register::DX),
            K::eax => self.register(op, Register::EAX),
            K::rax => self.register(op, Register::RAX),
            K::st0 => self.register(op, Register::ST0),
            K::sti_opcode => self.register(op, reg(Register::ST0, n & 7)),
            K::imm8 | K::imm8_const_1 | K::imm8sex16 | K::imm8sex32 | K::imm8sex64 => {
                self.immediate(op, kind)
            }
            K::imm16 | K::imm32 | K::imm32sex64 | K::imm64 => self.immediate(op, kind),
            K::br64_1 => self.branch(op, true),
            K::br64_4 => self.branch(op, false),
            K::seg_rSI => {
                self.ins.set_op_kind(
                    op,
                    if self.plan.addr32 { OpKind::MemorySegESI } else { OpKind::MemorySegRSI },
                );
            }
            K::es_rDI => {
                self.ins.set_op_kind(
                    op,
                    if self.plan.addr32 { OpKind::MemoryESEDI } else { OpKind::MemoryESRDI },
                );
            }
            K::seg_rDI => {
                self.ins.set_op_kind(
                    op,
                    if self.plan.addr32 { OpKind::MemorySegEDI } else { OpKind::MemorySegRDI },
                );
            }
            K::seg_rBX_al => {
                // xlat: [rbx + al].
                self.ins.set_op_kind(op, OpKind::Memory);
                self.ins.set_memory_base(if self.plan.addr32 { Register::EBX } else { Register::RBX });
                self.ins.set_memory_index(Register::AL);
            }
            _ => return Err(Unsupported("operand kind without a builder")),
        }
        Ok(())
    }
}

/// One random instruction of `code` following `plan`. The result still has to pass the encoder,
/// which rejects some register combinations (a high-byte register next to a REX prefix, a gather
/// with repeated registers): the caller draws again.
pub(super) fn build(
    code: Code,
    plan: &Plan,
    layout: &Layout,
    rng: &mut Rng,
) -> Result<Instruction, Unsupported> {
    let mut ins = Instruction::default();
    ins.set_code(code);
    let mut builder = Builder { ins, plan, layout, rng, immediates: 0 };
    for (op, &kind) in code.op_code().op_kinds().iter().enumerate() {
        builder.operand(op as u32, kind)?;
    }
    let mut ins = builder.ins;
    ins.set_has_lock_prefix(plan.lock);
    ins.set_has_rep_prefix(plan.rep == 1);
    ins.set_has_repne_prefix(plan.rep == 2);
    Ok(ins)
}
