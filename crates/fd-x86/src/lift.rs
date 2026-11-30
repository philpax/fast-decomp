//! The lifter driver: decodes the blocks of a `FuncGraph`, computes flag liveness, lifts every
//! instruction through the semantics modules and turns each block end into an IR terminator.

use core::fmt;

use fd_core::{BlockEnd, CallSite, DiagCode, Diagnostic, FgBlock, FuncGraph, Va};
use fd_ir::{
    AbiDesc, Block, Builder, Function, Inst, IsaDesc, RegId, RegSet, SiteData, TrapKind, Ty, UndefReason,
};
use iced_x86::{
    Code, Decoder, DecoderOptions, FlowControl, Instruction, InstructionInfoFactory, Mnemonic, OpKind,
    Register,
};

use crate::cx::{Bail, FlagSrc, Lifter};
use crate::flags::{self, BlockFlags};
use crate::regs::{self, ALL_GPRS, ISA, ISA32, RAX, RSP, STATUS_FLAG_SET};
use crate::split_frame::{FrameCall, SplitFrame};

/// The execution mode selected by the image.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Mode {
    Ia32,
    Long,
}

impl Mode {
    pub const fn isa(self) -> &'static IsaDesc {
        match self {
            Self::Ia32 => &ISA32,
            Self::Long => &ISA,
        }
    }
}

/// Where the lifter reads code bytes from.
pub trait CodeSource<'c> {
    /// The `len` bytes at `va`, or `None` when they are not all available.
    fn code(&self, va: Va, len: usize) -> Option<&'c [u8]>;
}

impl<'c, F: Fn(Va, usize) -> Option<&'c [u8]>> CodeSource<'c> for F {
    fn code(&self, va: Va, len: usize) -> Option<&'c [u8]> {
        self(va, len)
    }
}

/// A contiguous piece of code at a known address.
#[derive(Clone, Copy, Debug)]
pub struct CodeSlice<'a> {
    pub base: Va,
    pub bytes: &'a [u8],
}

impl<'c> CodeSource<'c> for CodeSlice<'c> {
    fn code(&self, va: Va, len: usize) -> Option<&'c [u8]> {
        let start = usize::try_from(va.checked_offset_from(self.base)?).ok()?;
        self.bytes.get(start..start.checked_add(len)?)
    }
}

/// What is known about one call or tail call, replacing the ABI's defaults (see
/// [`CallResolver`]).
#[derive(Clone, Copy, Debug)]
pub struct CallSpec<'a> {
    /// The registers the callee may read, in snapshot order. The stack pointer is added at the
    /// end when it is missing; a tail call also lists the callee-saved registers.
    pub reads: &'a [RegId],
    /// Registers the callee gives a meaningful value (its results).
    pub writes: RegSet,
    /// Registers the callee may change without leaving anything meaningful in them. A register
    /// in neither set is preserved across the call. The status flags are always clobbered (no
    /// convention preserves them, and flag liveness assumes it).
    pub clobbers: RegSet,
    /// The callee does not return.
    pub noreturn: bool,
    /// Proven register values on normal return, without replacing the call's effects.
    pub normal_return: Option<CallNormalReturn>,
}

/// A proven normal-return relation for a retained call.
#[derive(Clone, Copy, Debug)]
pub enum CallNormalReturn {
    /// The byte-proven PE32 VC8 allocating probe, with pre-call EAX and ESP in the snapshot.
    Pe32Vc8StackProbe,
}

/// Supplies better facts than the ABI for the calls of a function, for instance from the
/// summaries of callees processed earlier (ARCHITECTURE.md lesson 5: compilers keep values in
/// caller-saved registers across calls to local functions that do not touch them).
pub trait CallResolver {
    /// Asked once per `call` and per tail call: `site` is the address of the instruction that
    /// calls or leaves the function (for a fall-through into the next function, the block's
    /// last instruction), `target` the static callee when known, `tail` whether it is a tail
    /// call. `None` keeps the ABI's defaults.
    fn resolve(&self, site: Va, target: Option<Va>, tail: bool) -> Option<CallSpec<'_>>;

    /// Net caller stack adjustment beyond popping the return address, if established for this call.
    fn stack_cleanup(&self, _site: Va, _target: Option<Va>) -> Option<u16> {
        None
    }
}

/// Lifting options.
#[derive(Clone, Copy, Default)]
pub struct LiftOptions<'r> {
    /// Compute every flag every instruction defines, whether or not it is read later, and never
    /// fuse a condition with the instruction that set its flags. Used by the tests that compare
    /// each flag formula with the CPU, and to measure what flag liveness saves.
    pub all_flags: bool,
    /// Facts about call sites; without one, every call gets the ABI's defaults.
    pub resolver: Option<&'r dyn CallResolver>,
    /// Sorted entries of functions whose whole code is `jmp rax`. A call (or tail call) of one
    /// is a call through `rax`: the stub pushes nothing and jumps there with the return
    /// address in place, so the two are the same transfer.
    pub through_rax: &'r [Va],
    /// Enable split SEH frame recovery for PE32 by supplying an executable-range check.
    pub pe32_split_frames: Option<&'r dyn Fn(Va, usize) -> bool>,
}

impl fmt::Debug for LiftOptions<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("LiftOptions")
            .field("all_flags", &self.all_flags)
            .field("resolver", &self.resolver.is_some())
            .field("through_rax", &self.through_rax.len())
            .field("pe32_split_frames", &self.pe32_split_frames.is_some())
            .finish()
    }
}

/// What one call of [`lift`] did.
#[derive(Clone, Copy, PartialEq, Eq, Debug, Default)]
pub struct LiftStats {
    /// Machine instructions decoded and lifted.
    pub machine_insts: u32,
    /// Of those: lifted to exact IR.
    pub exact: u32,
    /// Lifted with a named intrinsic.
    pub intrinsic: u32,
    /// Became an `Unknown` effect.
    pub unknown: u32,
    /// IR instructions emitted.
    pub ir_insts: u32,
    /// IR blocks (graph blocks plus synthetic ones).
    pub ir_blocks: u32,
}

impl LiftStats {
    pub fn add(&mut self, other: &LiftStats) {
        self.machine_insts += other.machine_insts;
        self.exact += other.exact;
        self.intrinsic += other.intrinsic;
        self.unknown += other.unknown;
        self.ir_insts += other.ir_insts;
        self.ir_blocks += other.ir_blocks;
    }
}

/// Reusable buffers of the lifter, and what it reports besides the IR.
pub struct LiftScratch {
    /// Diagnostics of the last [`lift`] call.
    pub diagnostics: Vec<Diagnostic>,
    /// Instructions that became `Unknown`, counted per mnemonic over every call since the last
    /// [`clear_unlifted`](Self::clear_unlifted); sorted by mnemonic.
    unlifted: Vec<(Mnemonic, u32)>,
    insts: Vec<Instruction>,
    infos: Vec<flags::FlagInfo>,
    pc_thunks: Vec<Option<RegId>>,
    live: Vec<u8>,
    blocks: Vec<BlockFlags>,
    /// Per graph block: the address where decoding stopped early, if it did.
    stops: Vec<Option<(Va, DiagCode)>>,
    pub(crate) info: InstructionInfoFactory,
    pub(crate) call_reads: Vec<RegId>,
    pub(crate) return_reads: Vec<RegId>,
    pub(crate) tail_reads: Vec<RegId>,
    /// The ABI's write and clobber sets of a call to an unknown callee.
    call_writes: RegSet,
    call_clobbers: RegSet,
    /// The read list of a call site the resolver described.
    site_reads: Vec<RegId>,
    pub(crate) regs: Vec<RegId>,
    cases: Vec<(u64, Block)>,
}

impl Default for LiftScratch {
    fn default() -> Self {
        Self::new()
    }
}

impl LiftScratch {
    pub fn new() -> Self {
        LiftScratch {
            diagnostics: Vec::new(),
            unlifted: Vec::new(),
            insts: Vec::new(),
            infos: Vec::new(),
            pc_thunks: Vec::new(),
            live: Vec::new(),
            blocks: Vec::new(),
            stops: Vec::new(),
            info: InstructionInfoFactory::new(),
            call_reads: Vec::new(),
            return_reads: Vec::new(),
            tail_reads: Vec::new(),
            call_writes: RegSet::EMPTY,
            call_clobbers: RegSet::EMPTY,
            site_reads: Vec::new(),
            regs: Vec::new(),
            cases: Vec::new(),
        }
    }

    /// Instructions that became `Unknown` since the last `clear_unlifted`, by mnemonic.
    pub fn unlifted(&self) -> &[(Mnemonic, u32)] {
        &self.unlifted
    }

    pub fn clear_unlifted(&mut self) {
        self.unlifted.clear();
    }

    pub(crate) fn count_unlifted(&mut self, mnemonic: Mnemonic) {
        match self.unlifted.binary_search_by_key(&(mnemonic as u32), |&(m, _)| m as u32) {
            Ok(at) => self.unlifted[at].1 += 1,
            Err(at) => self.unlifted.insert(at, (mnemonic, 1)),
        }
    }
}

/// The registers an unresolved indirect jump's continuation may read: every general-purpose
/// register, the stack pointer last.
const INDIRECT_JUMP_READS: [RegId; 16] = {
    let mut regs = [RSP; 16];
    let (mut i, mut n) = (0, 0);
    while i < 16 {
        if ALL_GPRS[i].0 != RSP.0 {
            regs[n] = ALL_GPRS[i];
            n += 1;
        }
        i += 1;
    }
    regs
};

/// Lifts `graph` to register-form IR in `out` (which is reset first).
///
/// `code` supplies the bytes of the graph's blocks; `abi` gives the snapshot lists and clobbers of
/// calls and exits. The graph is trusted for control flow. Where the bytes disagree with it, or
/// are missing, the block ends in an explicit unresolved jump and a diagnostic is recorded in
/// `scratch.diagnostics`; nothing panics.
pub fn lift<'c>(
    graph: &FuncGraph,
    code: &impl CodeSource<'c>,
    abi: &AbiDesc,
    out: &mut Function,
    scratch: &mut LiftScratch,
) -> LiftStats {
    lift_with(graph, code, abi, &LiftOptions::default(), out, scratch)
}

/// [`lift`] with explicit options.
pub fn lift_with<'c>(
    graph: &FuncGraph,
    code: &impl CodeSource<'c>,
    abi: &AbiDesc,
    options: &LiftOptions,
    out: &mut Function,
    scratch: &mut LiftScratch,
) -> LiftStats {
    lift_mode(Mode::Long, graph, code, abi, options, out, scratch)
}

/// Lifts a function in the execution mode of its image.
pub fn lift_mode<'c>(
    mode: Mode,
    graph: &FuncGraph,
    code: &impl CodeSource<'c>,
    abi: &AbiDesc,
    options: &LiftOptions,
    out: &mut Function,
    scratch: &mut LiftScratch,
) -> LiftStats {
    out.reset(mode.isa());
    out.va = graph.entry();
    scratch.diagnostics.clear();
    let t = fd_core::phase!("lift.decode");
    decode(graph, code, u32::from(mode.isa().ptr_bits), scratch);
    let split_frame = if mode == Mode::Ia32 && scratch.stops.iter().all(Option::is_none) {
        options.pe32_split_frames.and_then(|is_executable| {
            SplitFrame::recognize(graph, code, &scratch.insts, &scratch.blocks, is_executable)
        })
    } else {
        None
    };
    scratch.pc_thunks.clear();
    if mode == Mode::Ia32 {
        for (block, info) in graph.blocks().iter().zip(&scratch.blocks) {
            for offset in 0..info.count {
                let i = (info.first + offset) as usize;
                let noreturn = offset + 1 == info.count && block.end_kind == BlockEnd::NoReturnCall;
                let reg = if noreturn { None } else { pc_thunk(code, &scratch.insts[i]) };
                if reg.is_some() || split_frame.is_some_and(|frame| frame.is_leave(scratch.insts[i].ip())) {
                    scratch.infos[i] = flags::FlagInfo::default();
                }
                scratch.pc_thunks.push(reg);
            }
        }
    }
    drop(t);
    let t = fd_core::phase!("lift.flags");
    if options.all_flags {
        scratch.live.clear();
        scratch.live.resize(scratch.insts.len(), flags::ALL);
    } else {
        flags::liveness(graph, &scratch.infos, &mut scratch.blocks, &mut scratch.live);
    }
    abi.call_reads(&mut scratch.call_reads);
    abi.return_reads(&mut scratch.return_reads);
    if mode == Mode::Ia32 {
        // ST(0) is selected by the *exit* TOP and tags. Capture the physical roots without
        // claiming a logical result: RET also completes when FLD leaves a deferred exception.
        scratch.return_reads.extend(regs::X87_STACK.iter());
    }
    abi.tail_call_reads(&mut scratch.tail_reads);
    (scratch.call_writes, scratch.call_clobbers) = crate::abi::call_sets(abi);
    drop(t);
    let _t = fd_core::phase!("lift.blocks");

    let mut stats = LiftStats::default();
    {
        let mut lifter = Lifter::new(Builder::new(out), abi, scratch);
        lifter.resolver = options.resolver;
        lifter.through_rax = options.through_rax;
        for _ in graph.blocks().ids() {
            lifter.b.new_block();
        }
        for id in graph.blocks().ids() {
            lift_block(&mut lifter, graph, id, split_frame, &mut stats);
        }
    }
    if let Some(entry) = graph.entry_block() {
        out.set_entry(ir_block(entry));
    }
    stats.ir_insts = out.num_live_insts() as u32;
    stats.ir_blocks = out.num_live_blocks() as u32;
    stats
}

/// The IR block of a graph block: they share their index.
#[inline]
fn ir_block(block: FgBlock) -> Block {
    Block::from_u32(block.as_u32())
}

/// Decodes every block into `scratch.insts`, recording where a block's bytes are missing, do not
/// decode, or decode past the block's end. A run of adjacent blocks shares one decoder.
fn decode<'c>(graph: &FuncGraph, code: &impl CodeSource<'c>, bitness: u32, scratch: &mut LiftScratch) {
    scratch.insts.clear();
    scratch.infos.clear();
    scratch.blocks.clear();
    scratch.stops.clear();
    let blocks = graph.blocks().as_slice();
    let mut first = 0;
    while first < blocks.len() {
        let mut end = first + 1;
        while end < blocks.len() && blocks[end].start == blocks[end - 1].end {
            end += 1;
        }
        let run = &blocks[first..end];
        let base = run[0].start;
        let length = |from: Va, to: Va| usize::try_from(to.0.saturating_sub(from.0)).unwrap_or(usize::MAX);
        match code.code(base, length(base, run[run.len() - 1].end)) {
            Some(bytes) => {
                let mut decoder = Decoder::with_ip(bitness, bytes, base.0, DecoderOptions::NONE);
                for block in run {
                    decode_block(Some((&mut decoder, base)), block.start, block.end, scratch);
                }
            }
            // The run is not available in one piece: block by block.
            None => {
                for block in run {
                    match code.code(block.start, length(block.start, block.end)) {
                        Some(bytes) => {
                            let mut decoder =
                                Decoder::with_ip(bitness, bytes, block.start.0, DecoderOptions::NONE);
                            decode_block(Some((&mut decoder, block.start)), block.start, block.end, scratch);
                        }
                        None => decode_block(None, block.start, block.end, scratch),
                    }
                }
            }
        }
        first = end;
    }
}

/// Decodes the block `[start, end)` with a decoder whose first byte is at the given address.
fn decode_block(decoder: Option<(&mut Decoder<'_>, Va)>, start: Va, end: Va, scratch: &mut LiftScratch) {
    let first = scratch.insts.len() as u32;
    let mut stop = None;
    match decoder {
        None => stop = Some((start, DiagCode::Truncated)),
        Some((decoder, base)) => {
            let offset = |va: Va| usize::try_from(va.0.wrapping_sub(base.0)).unwrap_or(usize::MAX);
            let limit = offset(end);
            if decoder.try_set_position(offset(start)).is_err() {
                stop = Some((start, DiagCode::Truncated));
            } else {
                decoder.set_ip(start.0);
                let mut ins = Instruction::default();
                while decoder.position() < limit {
                    let at = Va(decoder.ip());
                    decoder.decode_out(&mut ins);
                    // An instruction that runs past the end of its block is not one the graph
                    // knows.
                    if ins.is_invalid() || decoder.position() > limit {
                        stop = Some((at, DiagCode::InvalidInstruction));
                        break;
                    }
                    scratch.insts.push(ins);
                    scratch.infos.push(flags::FlagInfo::of(&ins));
                }
            }
        }
    }
    scratch.stops.push(stop);
    let count = scratch.insts.len() as u32 - first;
    scratch.blocks.push(BlockFlags { first, count, ..BlockFlags::default() });
}

fn lift_block(
    lifter: &mut Lifter<'_, '_>,
    graph: &FuncGraph,
    id: FgBlock,
    split_frame: Option<SplitFrame<'_>>,
    stats: &mut LiftStats,
) {
    let data = *graph.block(id);
    let info = lifter.scratch.blocks[id.index()];
    let stop = lifter.scratch.stops[id.index()];
    lifter.start_block(ir_block(id));
    lifter.flag_src = FlagSrc::None;
    lifter.selector = None;
    let load_va = match data.end_kind {
        BlockEnd::Switch { table } => Some(graph.table(table).load_va),
        _ => None,
    };
    let mut calls = graph.calls(id).iter().peekable();
    let mut terminated = false;
    for offset in 0..info.count {
        let index = (info.first + offset) as usize;
        let ins = lifter.scratch.insts[index];
        let live = lifter.scratch.live[index];
        lifter.begin(ins, live);
        stats.machine_insts += 1;
        if load_va == Some(Va(ins.ip())) {
            // Captured outside what a rollback of this instruction would remove.
            lifter.capture_selector();
            lifter.inst_mark = lifter.mark();
        }
        // The graph's call sites are sorted by address, like the instructions.
        while calls.next_if(|site| site.va.0 < ins.ip()).is_some() {}
        let call = if flags::is_real_call(&ins) { calls.next_if(|site| site.va.0 == ins.ip()) } else { None };
        let last = offset + 1 == info.count && stop.is_none();
        let outcome = if let Some(frame_call) = split_frame.and_then(|frame| frame.call_at(ins.ip())) {
            match frame_call {
                FrameCall::Replay(helper) => lift_split_frame_call(lifter, ins, live, helper),
                FrameCall::OpaqueLeave => lift_opaque_split_leave(lifter, ins),
            }
            Outcome::Continues
        } else if let Some(&Some(reg)) = lifter.scratch.pc_thunks.get(index) {
            let pc = lifter.c(Ty::I32, ins.next_ip());
            lifter.set(reg, pc);
            Outcome::Continues
        } else if last {
            lift_last(lifter, graph, id, data.end_kind, call)
        } else {
            lift_inner(lifter, call)
        };
        match lifter.class_of_last {
            Class::Exact => stats.exact += 1,
            Class::Intrinsic => stats.intrinsic += 1,
            Class::Unknown => stats.unknown += 1,
        }
        if outcome == Outcome::Terminated {
            terminated = true;
            if !last {
                lifter.diag(Diagnostic::error(DiagCode::GraphMismatch, Some(Va(ins.ip()))).with_message(
                    "the block continues after an instruction that leaves it; the rest is not lifted",
                ));
            }
            break;
        }
    }
    if terminated {
        return;
    }
    // The block's instructions fall off its end.
    if let Some((at, code)) = stop {
        if data.end_kind != BlockEnd::Invalid || code != DiagCode::InvalidInstruction {
            lifter.diag(Diagnostic::error(code, Some(at)));
        }
        lifter.b.set_va(at);
        lifter.unresolved_jump_to(at.0);
        return;
    }
    lifter.b.set_va(Va(data.end.0.wrapping_sub(1)));
    match (data.end_kind, graph.succs(id).first()) {
        (BlockEnd::Fallthrough, Some(edge)) => {
            lifter.b.jump(ir_block(edge.target));
        }
        (BlockEnd::CondJump | BlockEnd::CondTailCall { .. }, Some(_)) => {
            // Reached only when the last instruction was not a conditional jump: continue at the
            // next address, which is the not-taken edge.
            let next = graph.succs(id).iter().find(|e| e.kind == fd_core::EdgeKind::CondNotTaken);
            match next {
                Some(edge) => {
                    lifter.b.jump(ir_block(edge.target));
                }
                None => lifter.unresolved_jump_to(data.end.0),
            }
        }
        (BlockEnd::Invalid, _) => {
            lifter.diag(Diagnostic::warning(DiagCode::InvalidInstruction, Some(data.end)));
            lifter.unresolved_jump_to(data.end.0);
        }
        (BlockEnd::Trap, _) => {
            lifter.b.trap(TrapKind::Other);
        }
        (BlockEnd::FallOut { target }, _) => {
            // Control runs on into the function that starts at the next address.
            let callee = lifter.c(lifter.ptr_ty(), target.0);
            lifter.tail_call(callee, Some(target));
        }
        _ => lifter.unresolved_jump_to(data.end.0),
    }
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
enum Outcome {
    /// The instruction was lifted and control continues after it.
    Continues,
    /// The instruction ended the IR block with a terminator.
    Terminated,
}

/// How the last lifted instruction counts in the statistics.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub(crate) enum Class {
    Exact,
    Intrinsic,
    Unknown,
}

// GCC's get-PC thunk: mov r32, [esp]; ret. A call enters with its own next IP
// at [esp], and the thunk restores the caller's ESP and leaves flags intact.
fn pc_thunk<'c>(code: &impl CodeSource<'c>, ins: &Instruction) -> Option<RegId> {
    if ins.mnemonic() != Mnemonic::Call || ins.op0_kind() != OpKind::NearBranch32 || flags::is_call_next(ins)
    {
        return None;
    }
    let mut target = Va(ins.near_branch_target());
    let mut bytes = code.code(target, 4)?;
    if bytes == [0xf3, 0x0f, 0x1e, 0xfb] {
        target = Va(u64::from((target.0 as u32).wrapping_add(4)));
        bytes = code.code(target, 4)?;
    }
    let [0x8b, modrm, 0x24, 0xc3] = bytes else { return None };
    let reg = (modrm >> 3) & 7;
    (*modrm & 0xc7 == 4 && reg != 4).then(|| regs::gpr(u32::from(reg)))
}

/// A near `jmp` in any form.
fn is_near_jmp(ins: &Instruction) -> bool {
    ins.is_jmp_short_or_near() || ins.is_jmp_near_indirect()
}

fn is_near_ret(ins: &Instruction) -> bool {
    matches!(ins.code(), Code::Retnd | Code::Retnd_imm16 | Code::Retnq | Code::Retnq_imm16)
}

/// An instruction that jumps when a condition holds: `jcc`, `jrcxz`, `jecxz`, `loop*`.
fn is_cond_jump(ins: &Instruction) -> bool {
    ins.flow_control() == FlowControl::ConditionalBranch
        && matches!(ins.op0_kind(), OpKind::NearBranch16 | OpKind::NearBranch32 | OpKind::NearBranch64)
}

/// Lifts an instruction that is not the last of its block.
fn lift_inner(lifter: &mut Lifter<'_, '_>, call: Option<&CallSite>) -> Outcome {
    let ins = lifter.ins;
    match ins.flow_control() {
        FlowControl::Next => {
            lifter.lift_plain();
            Outcome::Continues
        }
        // `call $+5` reads RIP: it pushes the address of the next instruction and goes there.
        _ if flags::is_call_next(&ins) => {
            let next = lifter.c(lifter.ptr_ty(), ins.next_ip());
            lifter.push_value(next);
            Outcome::Continues
        }
        FlowControl::Call | FlowControl::IndirectCall if ins.mnemonic() == Mnemonic::Call => {
            if matches!(ins.code(), Code::Call_rel16 | Code::Call_rm16) {
                lifter.rollback_to_unknown();
                lifter.unresolved_jump_undef();
                Outcome::Terminated
            } else {
                lift_call(lifter, call, false)
            }
        }
        _ if is_cond_jump(&ins) => {
            // A conditional jump the graph does not end the block with: its target is outside
            // what the graph describes, so the taken side is an explicit unresolved jump.
            lifter.diag(
                Diagnostic::error(DiagCode::GraphMismatch, Some(Va(ins.ip())))
                    .with_message("conditional jump inside a block"),
            );
            match lifter.jump_condition() {
                Ok(cond) => {
                    let taken = lifter.b.new_block();
                    let next = lifter.b.new_block();
                    lifter.b.branch(cond, taken, next);
                    lifter.start_block(taken);
                    lifter.unresolved_jump_to(ins.near_branch_target());
                    lifter.start_block(next);
                    Outcome::Continues
                }
                Err(Bail) => {
                    lifter.rollback_to_unknown();
                    Outcome::Continues
                }
            }
        }
        _ if is_near_jmp(&ins) => {
            lifter.diag(Diagnostic::warning(DiagCode::UnresolvedIndirectJump, Some(Va(ins.ip()))));
            lift_jump_out(lifter)
        }
        _ if is_near_ret(&ins) => lift_ret(lifter),
        // Interrupts, far transfers, `syscall`, `ud2` and the like inside a block: the graph says
        // control continues, so they are effects.
        _ => {
            lifter.lift_plain();
            Outcome::Continues
        }
    }
}

/// Lifts the last instruction of a block according to how the graph says the block ends.
fn lift_last(
    lifter: &mut Lifter<'_, '_>,
    graph: &FuncGraph,
    id: FgBlock,
    end: BlockEnd,
    call: Option<&CallSite>,
) -> Outcome {
    let ins = lifter.ins;
    let succs = graph.succs(id);
    let mismatch = |lifter: &mut Lifter<'_, '_>, what: &'static str| {
        lifter.diag(Diagnostic::error(DiagCode::GraphMismatch, Some(Va(ins.ip()))).with_message(what));
    };
    match end {
        BlockEnd::Jump if is_near_jmp(&ins) && succs.len() == 1 => {
            lifter.b.jump(ir_block(succs[0].target));
            Outcome::Terminated
        }
        BlockEnd::CondJump if is_cond_jump(&ins) && succs.len() == 2 => match lifter.jump_condition() {
            Ok(cond) => {
                lifter.b.branch(cond, ir_block(succs[0].target), ir_block(succs[1].target));
                Outcome::Terminated
            }
            Err(Bail) => {
                lifter.rollback_to_unknown();
                lifter.unresolved_jump_undef();
                Outcome::Terminated
            }
        },
        BlockEnd::CondTailCall { target } if is_cond_jump(&ins) && succs.len() == 1 => {
            match lifter.jump_condition() {
                Ok(cond) => {
                    let taken = lifter.b.new_block();
                    lifter.b.branch(cond, taken, ir_block(succs[0].target));
                    lifter.start_block(taken);
                    let callee = lifter.c(lifter.ptr_ty(), target.0);
                    lifter.tail_call(callee, Some(target));
                    Outcome::Terminated
                }
                Err(Bail) => {
                    lifter.rollback_to_unknown();
                    lifter.unresolved_jump_undef();
                    Outcome::Terminated
                }
            }
        }
        BlockEnd::CondFallOut { target } if is_cond_jump(&ins) && succs.len() == 1 => {
            match lifter.jump_condition() {
                Ok(cond) => {
                    // Taken: inside the function. Not taken: on into the next function.
                    let not_taken = lifter.b.new_block();
                    lifter.b.branch(cond, ir_block(succs[0].target), not_taken);
                    lifter.start_block(not_taken);
                    let callee = lifter.c(lifter.ptr_ty(), target.0);
                    lifter.tail_call(callee, Some(target));
                    Outcome::Terminated
                }
                Err(Bail) => {
                    lifter.rollback_to_unknown();
                    lifter.unresolved_jump_undef();
                    Outcome::Terminated
                }
            }
        }
        BlockEnd::Switch { .. } if is_near_jmp(&ins) => lift_switch(lifter, graph, id),
        BlockEnd::Return if is_near_ret(&ins) => lift_ret(lifter),
        BlockEnd::Return if ins.mnemonic() == Mnemonic::Ret => {
            lifter.rollback_to_unknown();
            lifter.unresolved_jump_undef();
            Outcome::Terminated
        }
        BlockEnd::TailCall { target } if is_near_jmp(&ins) => match lifter.branch_target() {
            Ok(value) => {
                let direct =
                    target.or_else(|| ins.is_jmp_short_or_near().then(|| Va(ins.near_branch_target())));
                lifter.tail_call(value, direct);
                Outcome::Terminated
            }
            Err(Bail) => {
                lifter.rollback_to_unknown();
                lifter.unresolved_jump_undef();
                Outcome::Terminated
            }
        },
        BlockEnd::IndirectJump if is_near_jmp(&ins) => {
            lifter.diag(Diagnostic::warning(DiagCode::UnresolvedIndirectJump, Some(Va(ins.ip()))));
            lift_jump_out(lifter)
        }
        BlockEnd::Trap => {
            let kind = match ins.mnemonic() {
                Mnemonic::Ud0 | Mnemonic::Ud1 | Mnemonic::Ud2 => Some(TrapKind::InvalidOpcode),
                Mnemonic::Int3 => Some(TrapKind::Breakpoint),
                Mnemonic::Hlt => Some(TrapKind::Halt),
                Mnemonic::Int1 => Some(TrapKind::Other),
                Mnemonic::Into => Some(TrapKind::Overflow),
                Mnemonic::Int => Some(match ins.immediate8() {
                    3 => TrapKind::Breakpoint,
                    // Windows fast-fail.
                    0x29 => TrapKind::Abort,
                    _ => TrapKind::Other,
                }),
                _ => None,
            };
            match kind {
                Some(kind) => {
                    lifter.b.trap(kind);
                    Outcome::Terminated
                }
                // Something else the graph knows to trap: its effect, then the trap.
                None => lift_inner(lifter, call),
            }
        }
        BlockEnd::NoReturnCall if flags::is_real_call(&ins) => lift_call(lifter, call, true),
        BlockEnd::Fallthrough | BlockEnd::FallOut { .. } | BlockEnd::Invalid | BlockEnd::Unknown => {
            let outcome = lift_inner(lifter, call);
            if outcome == Outcome::Continues && ends_flow(&ins) {
                // A far transfer or the like: nothing is known about where control goes.
                lifter.unresolved_jump_undef();
                return Outcome::Terminated;
            }
            outcome
        }
        _ => {
            mismatch(lifter, "the block's last instruction does not match how the graph says it ends");
            let outcome = lift_inner(lifter, call);
            if outcome == Outcome::Continues && matches!(end, BlockEnd::Jump) && succs.len() == 1 {
                lifter.b.jump(ir_block(succs[0].target));
                return Outcome::Terminated;
            }
            outcome
        }
    }
}

/// Instructions after which control does not continue at the next address, although they are
/// lifted as effects (far jumps and returns, `iret`, `sysret`, ...).
fn ends_flow(ins: &Instruction) -> bool {
    matches!(
        ins.flow_control(),
        FlowControl::UnconditionalBranch | FlowControl::IndirectBranch | FlowControl::Return
    )
}

fn lift_call(lifter: &mut Lifter<'_, '_>, site: Option<&CallSite>, last_noreturn: bool) -> Outcome {
    let ins = lifter.ins;
    let target = match lifter.branch_target() {
        Ok(target) => target,
        Err(Bail) => {
            lifter.rollback_to_unknown();
            return Outcome::Continues;
        }
    };
    let mut direct = site
        .and_then(|site| site.target)
        .or_else(|| ins.is_call_near().then(|| Va(ins.near_branch_target())));
    let (target, direct) = match direct {
        Some(stub) if lifter.through_rax.binary_search(&stub).is_ok() => {
            direct = None;
            (lifter.get(crate::regs::RAX), direct)
        }
        _ => (target, direct),
    };
    let mut noreturn = site.is_some_and(|site| site.noreturn) || last_noreturn;
    let spec = lifter.resolver.and_then(|resolver| resolver.resolve(Va(ins.ip()), direct, false));
    let returns = !noreturn && !spec.is_some_and(|s| s.noreturn);
    let probe_inputs = match spec.and_then(|s| s.normal_return) {
        Some(CallNormalReturn::Pe32Vc8StackProbe) if returns && ins.code() == Code::Call_rel32_32 => {
            Some((lifter.get(RSP), lifter.get(RAX)))
        }
        _ => None,
    };
    let cleanup = if probe_inputs.is_some() {
        None
    } else if lifter.ptr_ty() == Ty::I32 {
        lifter.resolver.and_then(|resolver| resolver.stack_cleanup(Va(ins.ip()), direct))
    } else {
        Some(0)
    };
    let sp_write = if probe_inputs.is_none() && cleanup.is_none() && returns {
        lifter.diag(
            Diagnostic::warning(DiagCode::UnprovenStack, Some(Va(ins.ip())))
                .with_message("callee stack cleanup is unknown"),
        );
        RegSet::from_regs(&[RSP])
    } else {
        RegSet::EMPTY
    };
    match spec {
        None => {
            let (writes, clobbers) =
                (lifter.scratch.call_writes.union(sp_write), lifter.scratch.call_clobbers);
            let site = SiteData::call(direct, noreturn, writes).with_clobbers(clobbers);
            let reads = core::mem::take(&mut lifter.scratch.call_reads);
            lifter.b.call(target, site, &reads, &[]);
            lifter.scratch.call_reads = reads;
        }
        Some(spec) => {
            noreturn |= spec.noreturn;
            let flags = STATUS_FLAG_SET.difference(spec.writes);
            let site = SiteData::call(direct, noreturn, spec.writes.union(sp_write))
                .with_clobbers(spec.clobbers.difference(spec.writes).union(flags));
            let reads = lifter.spec_reads(spec.reads, false);
            lifter.b.call(target, site, &reads, &[]);
            lifter.scratch.site_reads = reads;
        }
    }
    lifter.forget_registers();
    if noreturn {
        lifter.b.unreachable();
        Outcome::Terminated
    } else {
        if let Some((sp, size)) = probe_inputs {
            // Refine only the normal continuation; the call retains all memory effects and faults.
            let word = lifter.c(Ty::I32, 4);
            let call_slot = lifter.b.sub(sp, word);
            let relocated_slot = lifter.b.sub_sat_u(call_slot, size);
            let sp = lifter.b.add(relocated_slot, word);
            lifter.set(RSP, sp);
            let continuation = lifter.c(Ty::I32, ins.next_ip());
            lifter.set(RAX, continuation);
        } else if let Some(pop) = cleanup.filter(|&n| n != 0) {
            let sp = lifter.get(RSP);
            let n = lifter.c(lifter.ptr_ty(), u64::from(pop));
            let sp = lifter.b.add(sp, n);
            lifter.set(RSP, sp);
        }
        Outcome::Continues
    }
}

/// Replay the certified helper on the caller's normal path, including its real call push and
/// `ret` pop. The split-frame proof guarantees that the popped PC is this site's continuation.
fn lift_split_frame_call(lifter: &mut Lifter<'_, '_>, call: Instruction, live: u8, helper: &[u8]) {
    let continuation = lifter.c(Ty::I32, call.next_ip());
    lifter.push_value(continuation);
    let mut decoder = Decoder::with_ip(32, helper, call.near_branch_target(), DecoderOptions::NONE);
    while decoder.can_decode() {
        let ins = decoder.decode();
        if ins.code() == Code::Retnd {
            lifter.advance_stack(Ty::I32);
        } else {
            lifter.begin(ins, live & flags::ALL);
            lifter.b.set_va(Va(call.ip()));
            lifter.lift_plain();
        }
        debug_assert_eq!(lifter.class_of_last, Class::Exact);
    }
}

/// The helper rejoins at its call continuation, but this path has no enclosing anchor proof.
/// Do not apply a calling-convention default or publish an ESP reset or restored registers.
fn lift_opaque_split_leave(lifter: &mut Lifter<'_, '_>, call: Instruction) {
    use regs::{FS_BASE, RBP, RBX, RCX, RDI, RSI};

    let target = Va(call.near_branch_target());
    let callee = lifter.c(Ty::I32, target.0);
    let writes = RegSet::from_regs(&[RCX, RDI, RSI, RBX, RBP, RSP]);
    lifter.diag(
        Diagnostic::warning(DiagCode::UnprovenStack, Some(Va(call.ip())))
            .with_message("callee stack cleanup is unknown"),
    );
    lifter.b.call(callee, SiteData::call(Some(target), false, writes), &[RBP, FS_BASE, RSP], &[]);
    lifter.forget_registers();
}

/// `ret` / `ret n`: the instruction's own stack adjustment, then `Return`.
fn lift_ret(lifter: &mut Lifter<'_, '_>) -> Outcome {
    let extra = if matches!(lifter.ins.code(), Code::Retnq_imm16 | Code::Retnd_imm16) {
        lifter.ins.immediate16()
    } else {
        0
    };
    let ty = lifter.ptr_ty();
    let sp = lifter.get(RSP);
    let amount = lifter.c(ty, u64::from(ty.bits() / 8) + u64::from(extra));
    let sp = lifter.b.add(sp, amount);
    lifter.set(RSP, sp);
    let reads = core::mem::take(&mut lifter.scratch.return_reads);
    lifter.b.ret_with_pop(&reads, &[], if ty == Ty::I32 { extra } else { 0 });
    lifter.scratch.return_reads = reads;
    Outcome::Terminated
}

/// A `jmp` whose destination the graph does not describe: an unresolved indirect jump.
fn lift_jump_out(lifter: &mut Lifter<'_, '_>) -> Outcome {
    match lifter.branch_target() {
        Ok(target) => {
            let reads = lifter.indirect_reads();
            lifter.b.indirect_jump(target, reads, &[]);
        }
        Err(Bail) => {
            lifter.rollback_to_unknown();
            lifter.unresolved_jump_undef();
        }
    }
    Outcome::Terminated
}

fn lift_switch(lifter: &mut Lifter<'_, '_>, graph: &FuncGraph, id: FgBlock) -> Outcome {
    let ins = lifter.ins;
    let succs = graph.succs(id);
    let Some(selector) = lifter.selector.filter(|_| !succs.is_empty()) else {
        // The load the table was recovered from is not in this block (or has no index register):
        // the selector cannot be named, so the jump stays unresolved.
        lifter.diag(
            Diagnostic::warning(DiagCode::UnresolvedIndirectJump, Some(Va(ins.ip())))
                .with_message("jump table without a selector in the block"),
        );
        return lift_jump_out(lifter);
    };
    let mut cases = core::mem::take(&mut lifter.scratch.cases);
    cases.clear();
    cases.extend(succs.iter().enumerate().map(|(i, edge)| (i as u64, ir_block(edge.target))));
    let bound_proven = match graph.block(id).end_kind {
        BlockEnd::Switch { table } => graph.table(table).bound_proven,
        _ => false,
    };
    let default = lifter.b.new_block();
    lifter.b.switch(selector, &cases, default);
    lifter.scratch.cases = cases;
    lifter.start_block(default);
    if bound_proven {
        // Discovery proved the selector below the number of entries.
        lifter.b.unreachable();
    } else {
        // The table's extent is a heuristic: a selector beyond it leads somewhere unknown.
        lifter.unresolved_jump_undef();
    }
    Outcome::Terminated
}

impl Lifter<'_, '_> {
    /// Lifts the current instruction as an ordinary effect: exact semantics, or a bounded
    /// `Unknown` when it has none.
    fn lift_plain(&mut self) {
        if self.exec().is_err() {
            self.rollback(self.inst_mark);
            self.unknown_effect();
        } else {
            debug_assert!(
                flags::flag_class(self.ins.mnemonic()).is_none() || self.flag_src.class().is_some(),
                "{:?} lifted without recording its flag source",
                self.ins.code()
            );
        }
    }

    /// Replaces whatever the current instruction emitted so far by its bounded `Unknown`.
    fn rollback_to_unknown(&mut self) {
        let mark = self.inst_mark;
        self.rollback(mark);
        self.unknown_effect();
    }

    pub(crate) fn diag(&mut self, diagnostic: Diagnostic) {
        self.scratch.diagnostics.push(diagnostic);
    }

    /// An unresolved jump to a known address: control continues there, outside what the graph
    /// describes.
    fn unresolved_jump_to(&mut self, target: u64) {
        let target = self.c(self.ptr_ty(), target);
        let reads = self.indirect_reads();
        self.b.indirect_jump(target, reads, &[]);
    }

    /// An unresolved jump to an address nothing is known about.
    fn unresolved_jump_undef(&mut self) {
        let target = self.b.undef(self.ptr_ty(), UndefReason::Other);
        let reads = self.indirect_reads();
        self.b.indirect_jump(target, reads, &[]);
    }

    fn indirect_reads(&self) -> &'static [RegId] {
        if self.ptr_ty() == Ty::I32 {
            &[regs::RAX, regs::RCX, regs::RDX, regs::RBX, regs::RBP, regs::RSI, regs::RDI, RSP]
        } else {
            &INDIRECT_JUMP_READS
        }
    }

    fn tail_call(&mut self, target: Inst, direct: Option<Va>) {
        let (target, direct) = match direct {
            Some(stub) if self.through_rax.binary_search(&stub).is_ok() => (self.get(crate::regs::RAX), None),
            _ => (target, direct),
        };
        let spec = self.resolver.and_then(|resolver| resolver.resolve(Va(self.ins.ip()), direct, true));
        match spec {
            None => {
                let reads = core::mem::take(&mut self.scratch.tail_reads);
                self.b.tail_call(target, direct, &reads, &[]);
                self.scratch.tail_reads = reads;
            }
            Some(spec) => {
                let reads = self.spec_reads(spec.reads, true);
                self.b.tail_call(target, direct, &reads, &[]);
                self.scratch.site_reads = reads;
            }
        }
    }

    /// The read list of a call site the resolver described: its reads without repetitions, the
    /// callee-saved registers for a tail call (the caller's caller sees them), the stack pointer.
    fn spec_reads(&mut self, reads: &[RegId], tail: bool) -> Vec<RegId> {
        let mut list = core::mem::take(&mut self.scratch.site_reads);
        list.clear();
        let mut seen = RegSet::EMPTY;
        let callee_saved = if tail { self.abi.callee_saved } else { RegSet::EMPTY };
        let sp = self.abi.sp;
        for reg in reads.iter().copied().chain(callee_saved.iter()).chain([sp]) {
            if self.b.func().isa().reg(reg).is_some() && reg != sp && seen.insert(reg) {
                list.push(reg);
            }
        }
        list.push(sp);
        list
    }

    /// The destination of the current `jmp` or `call`: a constant, or the value of its operand.
    fn branch_target(&mut self) -> Result<Inst, Bail> {
        match self.ins.op0_kind() {
            OpKind::NearBranch16 | OpKind::NearBranch32 | OpKind::NearBranch64 => {
                Ok(self.c(self.ptr_ty(), self.ins.near_branch_target()))
            }
            OpKind::Register | OpKind::Memory if self.ins.code() != Code::INVALID => {
                let value = self.read(0)?;
                if self.b.ty(value) == self.ptr_ty() {
                    Ok(value)
                } else if self.b.ty(value) == Ty::I16 && self.ptr_ty() == Ty::I32 && is_near_jmp(&self.ins) {
                    Ok(self.zx(Ty::I32, value))
                } else {
                    Err(Bail)
                }
            }
            _ => Err(Bail),
        }
    }

    /// Remembers the selector at the instruction identified by the jump-table proof.
    fn capture_selector(&mut self) {
        let mut index = self.ins.memory_index();
        if self.ptr_ty() == Ty::I32
            && index == Register::None
            && self.ins.code() == Code::Movzx_r32_rm8
            && self.ins.op1_kind() == OpKind::Memory
            && self.ins.segment_prefix() == Register::None
            && self.ins.memory_displ_size() == 4
            && self.ins.memory_base().is_gpr32()
        {
            // In the PE32 two-level proof, `[selector + disp32]` uses the ModRM base.
            index = self.ins.memory_base();
        }
        let has_memory = (0..self.ins.op_count()).any(|i| self.ins.op_kind(i) == OpKind::Memory);
        self.selector = match regs::gpr_loc(index) {
            Some(loc) if has_memory && loc.bits >= 32 => Some(self.read_loc(loc)),
            _ => None,
        };
    }
}
