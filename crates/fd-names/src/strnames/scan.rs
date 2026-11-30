//! The call sites that pass a source path, and the constant arguments of each, read from the
//! machine code before the function phase (no lifting).
//!
//! 1. [`prescan`]: every function's bytes are searched for a reference into a string that
//!    looks like a source path: `lea r64, [rip + d]` (REX.W `8D`, ModRM `00 r 101`) and, in an
//!    image whose absolute addresses are not relocated, any 32-bit immediate. A match only
//!    makes the function a candidate.
//! 2. [`walk`]: the candidates' blocks that reference a path are decoded with one abstract
//!    value per general register and per stack argument slot (`[rsp + 8k]`): unknown, an
//!    integer constant, or an address (`lea r, [rip + d]`, an immediate with address evidence,
//!    a load of a relocated pointer slot), from nothing known; then each of their successors
//!    from their end state (compilers set the arguments in the blocks that jump to a shared
//!    call). Every call and tail call to a
//!    function or an import records its target and the values of its first [`MAX_ARGS`]
//!    argument positions, when one of them addresses a source path. Calls (the ABI's volatile
//!    registers) and anything not modelled make values unknown: an argument can be missed,
//!    never invented.

use fd_core::Va;
use fd_data::{Run, View, Word};
use fd_discover::{FuncId, Program};
use iced_x86::{
    Decoder, DecoderOptions, FlowControl, Instruction, InstructionInfoFactory, Mnemonic, OpAccess, OpKind,
    Register,
};
use rayon::prelude::*;

use super::text::{MAX_TEXT, source_path};

/// Argument positions recorded per call site (Godot's `_err_print_index_error` has ten).
pub const MAX_ARGS: usize = 10;
/// Stack slots tracked, of 8 bytes from `rsp` up.
const STACK_SLOTS: usize = 12;
/// Functions over this many machine instructions are not walked (no reporter call sits in
/// such a function alone; they are generated tables of code).
pub const MAX_INSTRUCTIONS: u32 = 200_000;

/// Where the arguments of a call are, by position: registers (by number: rax 0, rcx 1, rdx 2,
/// rbx 3, rsp 4, rbp 5, rsi 6, rdi 7, r8..r15), then stack slots from `first_stack` (in slots of
/// 8 bytes above `rsp` at the call).
#[derive(Clone, Copy, Debug)]
pub struct Convention {
    pub registers: &'static [usize],
    pub first_stack: usize,
    /// General registers a call may change.
    pub volatile: u16,
}

/// System V: `rdi rsi rdx rcx r8 r9`, then the stack from `rsp`.
pub const SYSV: Convention =
    Convention { registers: &[7, 6, 2, 1, 8, 9], first_stack: 0, volatile: 0b0000_1111_1100_0111 };
/// Win64: `rcx rdx r8 r9`, then the stack after the 32-byte shadow space.
pub const WIN64: Convention =
    Convention { registers: &[1, 2, 8, 9], first_stack: 4, volatile: 0b0000_1111_0000_0111 };

/// The value of an argument at a call.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum Arg {
    #[default]
    Unknown,
    Int(i64),
    /// An address the code computes as one (a string, a structure).
    Addr(u64),
}

/// What a call goes to.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Callee {
    /// A function of the program.
    Function(FuncId),
    /// An import (index into `Image::imports`), through its slot or a thunk.
    Import(u32),
}

/// One call that passes a source path.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Site {
    /// The function whose blocks hold the call.
    pub function: FuncId,
    pub va: u64,
    pub callee: Callee,
    pub tail: bool,
    pub args: [Arg; MAX_ARGS],
}

/// The address ranges of the string runs that read as source paths, sorted.
#[derive(Clone, Debug, Default)]
pub struct PathRuns {
    ranges: Vec<(u64, u64)>,
    /// The lowest start and the highest end.
    bounds: Option<(u64, u64)>,
}

impl PathRuns {
    /// The runs of `runs` (fd-data's, sorted) whose text is a source path.
    pub fn find(view: &View<'_>, runs: &[Run]) -> PathRuns {
        let mut text = String::new();
        let mut ranges: Vec<(u64, u64)> = runs
            .iter()
            .filter(|r| r.len as usize <= 2 * MAX_TEXT)
            .filter(|r| {
                read_text(view, r.va, r.encoding == fd_data::Encoding::Utf16, &mut text)
                    && source_path(&text).is_some()
            })
            .map(|r| (r.va, r.end()))
            .collect();
        ranges.sort_unstable();
        let bounds = ranges.first().map(|f| (f.0, ranges.iter().map(|r| r.1).max().unwrap_or(f.1)));
        PathRuns { ranges, bounds }
    }

    pub fn len(&self) -> usize {
        self.ranges.len()
    }

    pub fn is_empty(&self) -> bool {
        self.ranges.is_empty()
    }

    /// Whether `va` lies in a path run.
    pub fn contains(&self, va: u64) -> bool {
        let i = self.ranges.partition_point(|r| r.0 <= va);
        // Runs of the two encodings may overlap: a few steps back.
        self.ranges[..i].iter().rev().take(4).any(|r| va < r.1)
    }
}

/// Reads the NUL-terminated text at `va` (UTF-8, or UTF-16LE with `wide`) into `out`, at most
/// [`MAX_TEXT`] bytes of it, from a mapping that is not writable; `false` when there is none.
pub fn read_text(view: &View<'_>, va: u64, wide: bool, out: &mut String) -> bool {
    out.clear();
    let Some(region) = view.region_at(va) else { return false };
    if region.perm.writable() {
        return false;
    }
    let bytes = view.bytes_from(va);
    if wide {
        if !va.is_multiple_of(2) {
            return false;
        }
        for unit in bytes.as_chunks::<2>().0.iter().take(MAX_TEXT + 1) {
            let u = u16::from_le_bytes(*unit);
            if u == 0 {
                return !out.is_empty();
            }
            match char::from_u32(u32::from(u)) {
                Some(c) if !c.is_control() || matches!(c, '\t' | '\n') => out.push(c),
                _ => return false,
            }
        }
        return false;
    }
    let window = &bytes[..bytes.len().min(MAX_TEXT + 1)];
    let Some(len) = window.iter().position(|&b| b == 0) else { return false };
    match std::str::from_utf8(&window[..len]) {
        Ok(text) if len > 0 => {
            out.push_str(text);
            true
        }
        _ => false,
    }
}

/// Whether the absolute 32-bit immediates of `view`'s code can be addresses (no relocations to
/// apply, addresses below 4 GiB).
pub fn absolute_addresses(view: &View<'_>) -> bool {
    !view.relocatable() && view.span().1 <= u64::from(u32::MAX)
}

/// Whether `bytes` (code at `va`) reference a path run: a `lea r64, [rip + d]` to one, or,
/// with `absolute`, a 32-bit immediate equal to an address in one.
fn references_path(bytes: &[u8], va: u64, paths: &PathRuns, absolute: bool) -> bool {
    let Some((lo, hi)) = paths.bounds else { return false };
    let hit = |target: u64| target >= lo && target < hi && paths.contains(target);
    (0..bytes.len()).any(|at| {
        let rest = &bytes[at..];
        if rest.len() >= 7 && rest[0] & 0xfb == 0x48 && rest[1] == 0x8d && rest[2] & 0xc7 == 0x05 {
            let disp = i32::from_le_bytes([rest[3], rest[4], rest[5], rest[6]]);
            let next = va.wrapping_add(at as u64 + 7);
            if hit(next.wrapping_add_signed(i64::from(disp))) {
                return true;
            }
        }
        absolute
            && rest.len() >= 4
            && hit(u64::from(u32::from_le_bytes([rest[0], rest[1], rest[2], rest[3]])))
    })
}

/// The functions whose bytes reference a path run, by id.
pub fn prescan(view: &View<'_>, program: &Program, paths: &PathRuns) -> Vec<FuncId> {
    if view.arch() != fd_image::Arch::X86_64 {
        return Vec::new();
    }
    if paths.bounds.is_none() {
        return Vec::new();
    }
    let absolute = absolute_addresses(view);
    (0..program.num_functions() as u32)
        .into_par_iter()
        .map(FuncId::from_u32)
        .filter(|&id| {
            let f = program.function(id);
            f.thunk_import().is_none()
                && f.block_ranges().any(|(start, end)| {
                    let bytes = view.bytes_from(start.0);
                    let bytes = &bytes[..bytes.len().min(end.0.saturating_sub(start.0) as usize)];
                    references_path(bytes, start.0, paths, absolute)
                })
        })
        .collect()
}

/// Registers and stack argument slots.
#[derive(Clone, Copy, PartialEq, Eq)]
struct State {
    regs: [Arg; 16],
    stack: [Arg; STACK_SLOTS],
}

impl State {
    const UNKNOWN: State = State { regs: [Arg::Unknown; 16], stack: [Arg::Unknown; STACK_SLOTS] };
}

fn reg_index(reg: Register) -> Option<usize> {
    let full = reg.full_register();
    let n = full.number();
    (full.is_gpr64() && n < 16).then_some(n)
}

/// Per-thread buffers of the walk.
struct Walker<'a> {
    view: &'a View<'a>,
    program: &'a Program,
    paths: &'a PathRuns,
    conv: Convention,
    absolute: bool,
    info: InstructionInfoFactory,
    /// The function's blocks, by address.
    ranges: Vec<(u64, u64)>,
    /// (block, entry state) of the successors of the blocks that reference a path.
    pending: Vec<(usize, State)>,
    sites: Vec<Site>,
}

impl<'a> Walker<'a> {
    /// Walks function `id`: each block that references a path from nothing known, then each
    /// successor of such a block from that block's end state (compilers set a call's
    /// arguments in the blocks that jump to a shared call). Every recorded value holds on a
    /// real path: the block's own, or the predecessor's into it.
    fn walk(&mut self, id: FuncId) {
        let f = self.program.function(id);
        if f.num_instructions() > MAX_INSTRUCTIONS {
            return;
        }
        let entry = f.entry();
        self.ranges.clear();
        self.ranges.extend(f.block_ranges().map(|(s, e)| (s.0, e.0)));
        self.pending.clear();
        let first = self.sites.len();
        for b in 0..self.ranges.len() {
            let (start, end) = self.ranges[b];
            if !self.references_path(start, end) {
                continue;
            }
            let mut state = State::UNKNOWN;
            if let Some(last) = self.run_block(id, entry, start, end, &mut state) {
                self.successors(b, &last, state);
            }
        }
        let mut pending = std::mem::take(&mut self.pending);
        pending.sort_unstable_by_key(|p| p.0);
        for k in 0..pending.len() {
            let (b, mut state) = pending[k];
            if pending[..k].iter().rev().take_while(|p| p.0 == b).any(|p| p.1 == state) {
                continue;
            }
            let (start, end) = self.ranges[b];
            self.run_block(id, entry, start, end, &mut state);
        }
        self.pending = pending;
        // A call reached with the same values on several paths is one site.
        let mine = &mut self.sites[first..];
        mine.sort_unstable_by_key(|s| s.va);
        let mut unique: Vec<Site> = Vec::with_capacity(mine.len());
        for site in mine.iter() {
            if !unique.iter().rev().take_while(|u| u.va == site.va).any(|u| u == site) {
                unique.push(*site);
            }
        }
        self.sites.truncate(first);
        self.sites.extend(unique);
    }

    /// Whether the bytes of a block reference a path run (the prescan's test).
    fn references_path(&self, start: u64, end: u64) -> bool {
        let bytes = self.view.bytes_from(start);
        let bytes = &bytes[..bytes.len().min(end.saturating_sub(start) as usize)];
        references_path(bytes, start, self.paths, self.absolute)
    }

    /// Queues the successors of block `b`, whose last instruction is `last`, with `state`.
    fn successors(&mut self, b: usize, last: &Instruction, state: State) {
        let block_at = |ranges: &[(u64, u64)], va: u64| ranges.binary_search_by_key(&va, |r| r.0).ok();
        let fallthrough = self.ranges.get(b + 1).filter(|r| r.0 == self.ranges[b].1).map(|_| b + 1);
        let target = match last.op0_kind() {
            OpKind::NearBranch64 => block_at(&self.ranges, last.near_branch_target()),
            _ => None,
        };
        let (a, c) = match last.flow_control() {
            // A call ends a block only when it does not return.
            FlowControl::Return
            | FlowControl::Call
            | FlowControl::IndirectCall
            | FlowControl::Interrupt
            | FlowControl::Exception
            | FlowControl::IndirectBranch => (None, None),
            FlowControl::UnconditionalBranch => (target, None),
            FlowControl::ConditionalBranch => (target, fallthrough),
            _ => (fallthrough, None),
        };
        for s in [a, c].into_iter().flatten() {
            self.pending.push((s, state));
        }
    }

    /// Runs the block `start..end` from `state`, recording its calls; its last instruction.
    fn run_block(
        &mut self,
        function: FuncId,
        entry: Va,
        start: u64,
        end: u64,
        state: &mut State,
    ) -> Option<Instruction> {
        let bytes = self.view.bytes_from(start);
        let len = bytes.len().min(end.saturating_sub(start) as usize);
        let mut decoder = Decoder::with_ip(64, &bytes[..len], start, DecoderOptions::NONE);
        let mut ins = Instruction::default();
        let mut last = None;
        while decoder.can_decode() {
            decoder.decode_out(&mut ins);
            if ins.is_invalid() {
                return None;
            }
            self.step(function, entry, &ins, ins.next_ip() >= end, state);
            last = Some(ins);
        }
        last
    }

    /// The value an immediate stands for: an address when the image's absolute values are
    /// addresses (or a relocation covers the instruction) and it points into the image.
    fn immediate(&self, ins: &Instruction, value: u64) -> Arg {
        if (self.absolute || !self.view.slots_in(ins.ip(), ins.next_ip()).is_empty())
            && self.view.region_at(value).is_some()
        {
            return Arg::Addr(value);
        }
        Arg::Int(value as i64)
    }

    fn operand(&self, state: &State, ins: &Instruction, op: u32) -> Arg {
        match ins.op_kind(op) {
            OpKind::Register => {
                let reg = ins.op_register(op);
                match reg_index(reg) {
                    Some(r) if reg.is_gpr64() => state.regs[r],
                    Some(r) if reg.is_gpr32() => match state.regs[r] {
                        Arg::Int(c) => Arg::Int(c & 0xffff_ffff),
                        Arg::Addr(a) if a <= u64::from(u32::MAX) => Arg::Addr(a),
                        _ => Arg::Unknown,
                    },
                    _ => Arg::Unknown,
                }
            }
            OpKind::Immediate8
            | OpKind::Immediate16
            | OpKind::Immediate32
            | OpKind::Immediate64
            | OpKind::Immediate8to16
            | OpKind::Immediate8to32
            | OpKind::Immediate8to64
            | OpKind::Immediate32to64 => self.immediate(ins, ins.immediate(op)),
            _ => Arg::Unknown,
        }
    }

    /// The stack slot `[rsp + 8k]` an operand addresses, for `k` below [`STACK_SLOTS`].
    fn stack_slot(ins: &Instruction) -> Option<usize> {
        if ins.memory_base() != Register::RSP || ins.memory_index() != Register::None {
            return None;
        }
        let disp = ins.memory_displacement64();
        (disp.is_multiple_of(8) && disp < 8 * STACK_SLOTS as u64).then_some(disp as usize / 8)
    }

    fn callee(&self, ins: &Instruction, own_entry: Va) -> Option<Callee> {
        if let Some(import) = self.program.import_at(Va(ins.ip())) {
            return Some(Callee::Import(import));
        }
        if ins.op0_kind() != OpKind::NearBranch64 {
            return None;
        }
        let target = Va(ins.near_branch_target());
        if target == own_entry {
            return None;
        }
        let id = self.program.function_at(target)?;
        Some(match self.program.function(id).thunk_import() {
            Some(import) => Callee::Import(import),
            None => Callee::Function(id),
        })
    }

    fn record(&mut self, function: FuncId, ins: &Instruction, callee: Callee, tail: bool, state: &State) {
        let mut args = [Arg::Unknown; MAX_ARGS];
        for (k, arg) in args.iter_mut().enumerate() {
            *arg = match self.conv.registers.get(k) {
                Some(&r) => state.regs[r],
                // A tail call's stack arguments are its caller's: not followed.
                None if tail => Arg::Unknown,
                None => {
                    let slot = self.conv.first_stack + k - self.conv.registers.len();
                    state.stack.get(slot).copied().unwrap_or_default()
                }
            };
        }
        let passes_path = args.iter().any(|a| matches!(*a, Arg::Addr(va) if self.paths.contains(va)));
        if passes_path {
            self.sites.push(Site { function, va: ins.ip(), callee, tail, args });
        }
    }

    fn step(&mut self, function: FuncId, entry: Va, ins: &Instruction, last: bool, state: &mut State) {
        match ins.mnemonic() {
            Mnemonic::Call => {
                if let Some(callee) = self.callee(ins, entry) {
                    self.record(function, ins, callee, false, state);
                }
                for (r, v) in state.regs.iter_mut().enumerate() {
                    if self.conv.volatile & (1 << r) != 0 {
                        *v = Arg::Unknown;
                    }
                }
                state.stack = [Arg::Unknown; STACK_SLOTS];
                return;
            }
            Mnemonic::Jmp => {
                if last && let Some(callee) = self.callee(ins, entry) {
                    self.record(function, ins, callee, true, state);
                }
                return;
            }
            _ => {}
        }
        if ins.mnemonic() == Mnemonic::Mov
            && ins.op0_kind() == OpKind::Memory
            && let Some(slot) = Self::stack_slot(ins)
        {
            let size = ins.memory_size().size();
            state.stack[slot] = match self.operand(state, ins, 1) {
                Arg::Int(c) if ins.op1_kind() != OpKind::Register => Arg::Int(c),
                v if size >= 4 => v,
                _ => Arg::Unknown,
            };
            return;
        }
        let new = if ins.op_count() == 2 && ins.op0_kind() == OpKind::Register {
            let dst = ins.op0_register();
            match (ins.mnemonic(), reg_index(dst)) {
                (Mnemonic::Mov, Some(d)) if ins.op1_kind() == OpKind::Memory => {
                    let v = if dst.is_gpr64() && ins.is_ip_rel_memory_operand() {
                        match self.view.word(ins.ip_rel_memory_address()) {
                            Some(Word::Slot(target)) => Arg::Addr(target),
                            _ => Arg::Unknown,
                        }
                    } else if dst.is_gpr64() {
                        Self::stack_slot(ins).map_or(Arg::Unknown, |s| state.stack[s])
                    } else {
                        Arg::Unknown
                    };
                    Some((d, v))
                }
                (Mnemonic::Mov, Some(d)) if dst.is_gpr64() => Some((d, self.operand(state, ins, 1))),
                (Mnemonic::Mov, Some(d)) if dst.is_gpr32() => Some((
                    d,
                    match self.operand(state, ins, 1) {
                        Arg::Int(c) => Arg::Int(c & 0xffff_ffff),
                        v @ Arg::Addr(_) => v,
                        Arg::Unknown => Arg::Unknown,
                    },
                )),
                (Mnemonic::Lea, Some(d)) if dst.is_gpr64() || dst.is_gpr32() => {
                    let v = if ins.is_ip_rel_memory_operand() {
                        Arg::Addr(ins.ip_rel_memory_address())
                    } else if ins.memory_base() == Register::None && ins.memory_index() == Register::None {
                        self.immediate(ins, ins.memory_displacement64())
                    } else {
                        Arg::Unknown
                    };
                    Some((d, v))
                }
                (Mnemonic::Xor | Mnemonic::Sub, Some(d))
                    if ins.op1_kind() == OpKind::Register
                        && reg_index(ins.op1_register()) == Some(d)
                        && (dst.is_gpr64() || dst.is_gpr32()) =>
                {
                    Some((d, Arg::Int(0)))
                }
                _ => None,
            }
        } else {
            None
        };
        if let Some((d, v)) = new {
            state.regs[d] = v;
            return;
        }
        self.clobber(ins, state);
    }

    /// Whatever `ins` writes becomes unknown: registers (iced's instruction information), and
    /// the stack slots when it writes `rsp` or memory through it.
    fn clobber(&mut self, ins: &Instruction, state: &mut State) {
        let info = self.info.info(ins);
        for used in info.used_registers() {
            if matches!(
                used.access(),
                OpAccess::Write | OpAccess::CondWrite | OpAccess::ReadWrite | OpAccess::ReadCondWrite
            ) && let Some(r) = reg_index(used.register())
            {
                state.regs[r] = Arg::Unknown;
                if r == 4 {
                    state.stack = [Arg::Unknown; STACK_SLOTS];
                }
            }
        }
        for mem in info.used_memory() {
            if matches!(mem.access(), OpAccess::Read | OpAccess::NoMemAccess | OpAccess::CondRead) {
                continue;
            }
            if mem.base() == Register::RSP && mem.index() == Register::None {
                let disp = mem.displacement();
                let first = (disp / 8) as usize;
                let last =
                    (disp.saturating_add(mem.memory_size().size() as u64).saturating_sub(1) / 8) as usize;
                for slot in first..=last.min(STACK_SLOTS - 1) {
                    if let Some(s) = state.stack.get_mut(slot) {
                        *s = Arg::Unknown;
                    }
                }
            } else if mem.base() != Register::RIP {
                // A store through another pointer may alias the stack (an escaped frame).
                state.stack = [Arg::Unknown; STACK_SLOTS];
            }
        }
    }
}

/// The call sites of `functions` (sorted ids) that pass a source path, ordered by function then
/// address; on the current rayon pool.
pub fn walk(
    view: &View<'_>,
    program: &Program,
    paths: &PathRuns,
    conv: Convention,
    functions: &[FuncId],
) -> Vec<Site> {
    if view.arch() != fd_image::Arch::X86_64 {
        return Vec::new();
    }
    let absolute = absolute_addresses(view);
    let per_function: Vec<Vec<Site>> = functions
        .par_iter()
        .map_init(
            || Walker {
                view,
                program,
                paths,
                conv,
                absolute,
                info: InstructionInfoFactory::new(),
                ranges: Vec::new(),
                pending: Vec::new(),
                sites: Vec::new(),
            },
            |w, &id| {
                w.sites.clear();
                w.walk(id);
                w.sites.clone()
            },
        )
        .collect();
    per_function.into_iter().flatten().collect()
}
