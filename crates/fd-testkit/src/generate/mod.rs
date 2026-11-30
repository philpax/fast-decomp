//! Instruction instance generator: valid encodings of a given `iced_x86::Code` with randomised
//! operands, the constraints their memory operands put on the initial state, and matching random
//! initial states and memory images. Everything is a pure function of a seed.
//!
//! ```
//! use fd_testkit::generate::Generator;
//! use fd_testkit::iced_x86::Code;
//! use fd_testkit::Layout;
//!
//! let generator = Generator::new(Layout::default(), 1);
//! for index in 0..generator.form_count(Code::Add_rm64_r64) {
//!     let instance = generator.instance(Code::Add_rm64_r64, index).unwrap();
//!     let scenario = generator.scenario(&instance, 0);
//!     assert!(instance.constraints.iter().all(|c| c.holds(&scenario.state)));
//! }
//! ```

use std::fmt;

use iced_x86::{
    Code, Decoder, DecoderOptions, Encoder, FlowControl, Instruction, Mnemonic, OpKind, Register,
};

use crate::layout::Layout;
use crate::mem::Memory;
use crate::rng::Rng;
use crate::state::{CpuState, gpr};
use crate::x86;

mod build;
mod codes;
mod ia32;
mod solve;
pub mod values;

pub use codes::{
    Exclusion, Refusal, classify, codes_of, excluded_codes, host_codes, host_codes_by_mnemonic, refusal,
};
pub use ia32::host_codes_ia32;
pub use solve::Constraint;

/// How many random instructions are drawn before a code is declared ungeneratable. Draws fail
/// for benign reasons (a high-byte register next to a REX prefix, conflicting constraints), each
/// with a probability well below one half.
const MAX_DRAWS: u32 = 64;

/// One concrete instruction: its bytes and what the initial state must satisfy.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Instance {
    pub code: Code,
    /// The index this instance was generated for.
    pub index: u32,
    /// The encoding, to be placed at [`Layout::rip`].
    pub bytes: Vec<u8>,
    /// `bytes` decoded at [`Layout::rip`] (branch targets and RIP-relative addresses are
    /// absolute).
    pub instruction: Instruction,
    /// Conditions on the initial state: with them, the instruction's memory operands lie inside
    /// the data region. [`Generator::scenario`] applies them.
    pub constraints: Vec<Constraint>,
    /// Addresses of the memory operands under those constraints (two for `movs` and `cmps`).
    pub mem_targets: Vec<u64>,
}

impl fmt::Display for Instance {
    /// `48 01 03  add [rbx], rax  {rbx = 0x20001040}`
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}  {}", x86::hex(&self.bytes), x86::format(&self.instruction))?;
        if !self.constraints.is_empty() {
            f.write_str("  {")?;
            for (i, c) in self.constraints.iter().enumerate() {
                write!(f, "{}{c}", if i == 0 { "" } else { ", " })?;
            }
            f.write_str("}")?;
        }
        Ok(())
    }
}

/// Why no instance was produced.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum GenError {
    /// The code is outside what the generator handles; see [`classify`] or [`host_codes_ia32`].
    Excluded(Exclusion),
    /// Every draw was rejected; `reason` is the last rejection.
    NoEncoding { code: Code, reason: String },
}

impl fmt::Display for GenError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            GenError::Excluded(why) => write!(f, "{why}"),
            GenError::NoEncoding { code, reason } => write!(f, "no instance of {code:?}: {reason}"),
        }
    }
}

impl std::error::Error for GenError {}

/// The initial state and memory of one run.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Scenario {
    pub state: CpuState,
    pub mem: Memory,
}

/// Generates instruction instances and their scenarios. Cheap to create and to copy.
#[derive(Clone, Copy, Debug)]
pub struct Generator {
    layout: Layout,
    seed: u64,
    ia32: bool,
    vary_mxcsr: bool,
}

impl Generator {
    /// # Panics
    /// If the layout's regions are not all below 2 GiB (see [`Layout`]).
    pub fn new(layout: Layout, seed: u64) -> Self {
        const LIMIT: u64 = 0x7FFF_0000;
        let ends = [
            layout.code.saturating_add(layout.code_len),
            layout.data.saturating_add(layout.data_len),
            layout.stack.saturating_add(layout.stack_len),
        ];
        assert!(ends.iter().all(|&end| end <= LIMIT), "the generator needs every region below {LIMIT:#x}");
        assert!(layout.data_len >= 0x4000, "the generator needs a data region of at least 16 KiB");
        Self { layout, seed, ia32: false, vary_mxcsr: false }
    }

    /// Generates the bounded IA-32 scalar subset listed in [`host_codes_ia32`]. Encodes and
    /// decodes in 32-bit mode; scenarios use flat segments, eight zero-extended 32-bit GPRs,
    /// and default floating-point and vector state.
    ///
    /// # Panics
    /// On the same layout restrictions as [`Self::new`].
    pub fn new_ia32(layout: Layout, seed: u64) -> Self {
        Self { ia32: true, ..Self::new(layout, seed) }
    }

    /// Also randomise MXCSR's rounding mode, DAZ, FTZ and sticky flags in 64-bit scenarios
    /// (exceptions stay masked). Off by default: the decompiler assumes the default
    /// floating-point environment (premise P2).
    #[must_use]
    pub fn vary_mxcsr(mut self, vary: bool) -> Self {
        self.vary_mxcsr = vary;
        self
    }

    pub fn layout(&self) -> &Layout {
        &self.layout
    }

    /// The number of structurally different forms of `code` (register or memory operand, each
    /// addressing form, each `rep` prefix): instance indices `0..form_count` visit them all, and
    /// larger indices cycle through them with new random operands. Returns zero for a code
    /// outside the IA-32 subset when using [`Self::new_ia32`].
    pub fn form_count(&self, code: Code) -> u32 {
        if self.ia32 && !host_codes_ia32().contains(&code) {
            return 0;
        }
        build::form_count(code, self.ia32)
    }

    fn rng(&self, code: Code, index: u32, variant: u64) -> Rng {
        Rng::stream(
            self.seed ^ (code as u64).wrapping_mul(0x9E37_79B9_7F4A_7C15),
            (u64::from(index) << 32) | variant,
        )
    }

    /// The `index`-th instance of `code`: a pure function of the seed, the layout, `code` and
    /// `index`.
    pub fn instance(&self, code: Code, index: u32) -> Result<Instance, GenError> {
        if self.ia32 {
            if !host_codes_ia32().contains(&code) {
                return Err(GenError::Excluded(Exclusion::Unsupported("outside the IA-32 scalar subset")));
            }
        } else {
            classify(code).map_err(GenError::Excluded)?;
        }
        let bitness = if self.ia32 { 32 } else { 64 };
        let mut rng = self.rng(code, index, u64::from(u32::MAX));
        let rip = self.layout.rip();
        let mut reason = String::new();
        for _ in 0..MAX_DRAWS {
            let plan = build::Plan::new(code, index, self.ia32, &mut rng);
            let built = match build::build(code, &plan, &self.layout, &mut rng) {
                Ok(ins) => ins,
                Err(build::Unsupported(what)) => {
                    return Err(GenError::Excluded(Exclusion::Unsupported(what)));
                }
            };
            let mut encoder = Encoder::new(bitness);
            if let Err(e) = encoder.encode(&built, rip) {
                reason = e.to_string();
                continue;
            }
            let bytes = encoder.take_buffer();
            let instruction = Decoder::with_ip(bitness, &bytes, rip, DecoderOptions::NONE).decode();
            if instruction.code() != code || instruction.len() != bytes.len() {
                reason = format!("{} decodes as {:?}", x86::hex(&bytes), instruction.code());
                continue;
            }
            if code.op_code().requires_unique_reg_nums() && !unique_vector_registers(&instruction) {
                reason = "repeated vector register".into();
                continue;
            }
            match solve::solve(&instruction, &self.layout, &mut rng) {
                Ok(solution) => {
                    return Ok(Instance {
                        code,
                        index,
                        bytes,
                        instruction,
                        constraints: solution.constraints,
                        mem_targets: solution.targets,
                    });
                }
                Err(solve::Conflict) => reason = "conflicting constraints".into(),
            }
        }
        Err(GenError::NoEncoding { code, reason })
    }

    /// Instances `0..count` of `code`.
    pub fn instances(&self, code: Code, count: u32) -> Result<Vec<Instance>, GenError> {
        (0..count).map(|index| self.instance(code, index)).collect()
    }

    /// The `variant`-th random initial state and memory for `instance`: a pure function of the
    /// seed, the instance's code and index, and `variant`.
    ///
    /// The state has RIP at the instruction, RSP in the stack region (unless constrained) and
    /// the instance's constraints applied. The data and stack regions hold random bytes; half
    /// the time the memory operand holds values chosen for its type. IA-32 division scenarios
    /// include zero divisors and attempt successful quotients and overflow without breaking
    /// address-register constraints. For 64-bit scenario biases see `docs/internals/TESTKIT.md`.
    pub fn scenario(&self, instance: &Instance, variant: u32) -> Scenario {
        let layout = &self.layout;
        let ins = &instance.instruction;
        let mut rng = self.rng(instance.code, instance.index, u64::from(variant));
        let mut state = if self.ia32 {
            values::random_state_ia32(&mut rng)
        } else {
            values::random_state(&mut rng, self.vary_mxcsr)
        };
        state.rip = layout.rip();
        // Mostly 16-byte aligned or 8 off (as after a call); sometimes arbitrary.
        state.gpr[gpr::RSP] = match rng.below(8) {
            0 => layout.rsp() + rng.below(16),
            n => layout.rsp() - 8 * (n & 1),
        };
        if !self.ia32 && rng.bool() {
            state.fs_base = rng.below(1 << 46);
            state.gs_base = rng.below(1 << 46);
        }
        for c in &instance.constraints {
            c.apply(&mut state);
        }

        let mut mem = layout.memory(&instance.bytes);
        for (addr, len) in [(layout.data, layout.data_len), (layout.stack, layout.stack_len)] {
            if let Some(bytes) = mem.slice_mut(addr, len as usize) {
                rng.fill(bytes);
            }
        }
        let size = ins.memory_size();
        if rng.bool() {
            for &target in &instance.mem_targets {
                if let Some(bytes) = mem.slice_mut(target, size.size()) {
                    values::fill_operand(&mut rng, size, bytes);
                }
            }
        }
        if self.ia32 {
            ia32::bias_division(instance, variant, &mut state, &mut mem);
        } else {
            bias(ins, instance, &mut state, &mut mem, &mut rng);
            // The bias may have touched a constrained register (the dividend of `div [rax]`):
            // constraints win.
            for c in &instance.constraints {
                c.apply(&mut state);
            }
        }
        Scenario { state, mem }
    }
}

fn unique_vector_registers(ins: &Instruction) -> bool {
    let mut seen = 0u32;
    let mut registers: Vec<Register> = (0..ins.op_count())
        .filter(|&op| ins.op_kind(op) == OpKind::Register)
        .map(|op| ins.op_register(op))
        .collect();
    registers.push(ins.memory_index());
    for r in registers.into_iter().filter(|r| r.is_vector_register()) {
        let bit = 1 << r.number();
        if seen & bit != 0 {
            return false;
        }
        seen |= bit;
    }
    true
}

/// A canonical user-space address, almost always: the destination of an indirect branch.
fn branch_target(rng: &mut Rng) -> u64 {
    match rng.below(16) {
        0 => rng.next_u64(),
        1 => rng.next_u64() | 0xFFFF_8000_0000_0000,
        _ => rng.next_u64() & 0x7FFF_FFFF_FFFF,
    }
}

fn write_le(mem: &mut Memory, addr: u64, value: u128, len: usize) {
    if let Some(bytes) = mem.slice_mut(addr, len) {
        bytes.copy_from_slice(&value.to_le_bytes()[..len]);
    }
}

/// Nudges a random scenario toward the paths that uniform randomness almost never reaches.
fn bias(ins: &Instruction, instance: &Instance, state: &mut CpuState, mem: &mut Memory, rng: &mut Rng) {
    let target = instance.mem_targets.first().copied();
    let op_size = match ins.op0_kind() {
        OpKind::Register => ins.op0_register().size(),
        _ => ins.memory_size().size(),
    };
    match ins.mnemonic() {
        // A random 128-bit dividend overflows the quotient about half the time. Three times in
        // four, make the high half the zero or sign extension of the low half.
        Mnemonic::Div | Mnemonic::Idiv if rng.chance(3, 4) => {
            let signed = ins.mnemonic() == Mnemonic::Idiv;
            let rax = state.gpr[gpr::RAX];
            let bits = op_size as u32 * 8;
            let negative = signed && bits != 0 && (rax >> (bits.min(64) - 1)) & 1 != 0;
            let fill = if negative { u64::MAX } else { 0 };
            match op_size {
                1 => state.gpr[gpr::RAX] = (rax & !0xFF00) | (fill & 0xFF00),
                2 => state.gpr[gpr::RDX] = (state.gpr[gpr::RDX] & !0xFFFF) | (fill & 0xFFFF),
                4 => state.gpr[gpr::RDX] = (state.gpr[gpr::RDX] & !0xFFFF_FFFF) | (fill & 0xFFFF_FFFF),
                _ => state.gpr[gpr::RDX] = fill,
            }
        }
        // Make the comparison succeed half the time: destination = accumulator.
        Mnemonic::Cmpxchg if rng.bool() => match (ins.op0_kind(), target) {
            (OpKind::Register, _) => {
                let dest = ins.op0_register();
                let full = dest.full_register().number();
                // Not for AH..BH (their value is not the low bits of the full register).
                if !matches!(dest, Register::AH | Register::CH | Register::DH | Register::BH) {
                    state.gpr[gpr::RAX] = state.gpr[full];
                }
            }
            (_, Some(addr)) => write_le(mem, addr, u128::from(state.gpr[gpr::RAX]), op_size.min(8)),
            _ => {}
        },
        Mnemonic::Cmpxchg8b | Mnemonic::Cmpxchg16b if rng.bool() => {
            if let Some(addr) = target {
                let half = ins.memory_size().size() / 2;
                let mask = if half == 4 { u128::from(u32::MAX) } else { u128::from(u64::MAX) };
                let value = (u128::from(state.gpr[gpr::RAX]) & mask)
                    | (u128::from(state.gpr[gpr::RDX]) & mask) << (half * 8);
                write_le(mem, addr, value, half * 2);
            }
        }
        // Equal runs, so that repe continues: copy the source bytes over the destination.
        Mnemonic::Cmpsb | Mnemonic::Cmpsw | Mnemonic::Cmpsd | Mnemonic::Cmpsq if rng.bool() => {
            if let [a, b] = instance.mem_targets[..] {
                copy_around(mem, a, b);
            }
        }
        // Random memory almost always has reserved MXCSR bits set (#GP): three times in four
        // load a valid value.
        Mnemonic::Ldmxcsr | Mnemonic::Vldmxcsr if rng.chance(3, 4) => {
            if let Some(addr) = target {
                write_le(mem, addr, u128::from(rng.next_u32() & 0xFFFF), 4);
            }
        }
        // A random 64-bit base is rarely canonical (#GP).
        Mnemonic::Wrfsbase | Mnemonic::Wrgsbase if rng.chance(3, 4) => {
            if ins.op0_register().size() == 8 {
                let reg = ins.op0_register().number();
                state.gpr[reg] = branch_target(rng);
            }
        }
        // A run of the accumulator's value at RDI.
        Mnemonic::Scasb | Mnemonic::Scasw | Mnemonic::Scasd | Mnemonic::Scasq if rng.bool() => {
            if let Some(addr) = target {
                let element = ins.memory_size().size().clamp(1, 8);
                let pattern = state.gpr[gpr::RAX].to_le_bytes();
                if let Some(bytes) = mem.slice_mut(addr - 128, 256) {
                    for chunk in bytes.chunks_mut(element) {
                        chunk.copy_from_slice(&pattern[..chunk.len()]);
                    }
                }
            }
        }
        _ => {}
    }
    // Indirect branches and returns: a non-canonical destination is a fault on Intel processors
    // and a completed branch on AMD ones. Make the destination canonical (15 times in 16).
    match ins.flow_control() {
        FlowControl::Return => {
            let rsp = state.gpr[gpr::RSP];
            write_le(mem, rsp, u128::from(branch_target(rng)), 8);
        }
        FlowControl::IndirectBranch | FlowControl::IndirectCall => match (ins.op0_kind(), target) {
            (OpKind::Register, _) => {
                let reg = ins.op0_register().full_register().number();
                // The stack pointer of a call must stay usable.
                if reg != gpr::RSP || ins.flow_control() == FlowControl::IndirectBranch {
                    state.gpr[reg] = branch_target(rng);
                }
            }
            (_, Some(addr)) => write_le(mem, addr, u128::from(branch_target(rng)), 8),
            _ => {}
        },
        _ => {}
    }
}

/// Copies the 256 bytes around `from` over the 256 bytes around `to` (both inside the data
/// region's padded middle).
fn copy_around(mem: &mut Memory, from: u64, to: u64) {
    let source = mem.read(from - 128, 256).map(<[u8]>::to_vec);
    if let (Some(source), Some(dest)) = (source, mem.slice_mut(to - 128, 256)) {
        dest.copy_from_slice(&source);
    }
}
