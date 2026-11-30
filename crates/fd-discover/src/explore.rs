//! Recursive-descent exploration of one function.
//!
//! [`Explorer::explore`] is a pure function of the entry address and the read-only [`Ctx`]: it
//! shares nothing with other explorations, which is what makes whole-image discovery parallel
//! and deterministic. The explorer itself is per-thread scratch state, reused across functions.

use std::collections::HashMap;
use std::marker::PhantomData;

use fd_core::DiagCode;

use crate::code::{NONE, PagedBits};
use crate::ctx::{ByArgument, Ctx};
use crate::data::{Block, Call, Diag, FuncData, IMPORT_TAG, Kind, MAX_BLOCK_LEN, TableRec, flag, unresolved};
use crate::depth::Depths;
use crate::isa::{
    ChainBlock, ChainExit, Cursor, FUNCTION_ALIGN, Flow, Isa, JumpProof, RegEffect, RegFact, StackOp,
    TableProof, TargetCheck, Trap,
};

/// Bytes scanned ahead for the next boundary (function entry, already decoded code, data).
const WINDOW: u32 = 192;
/// Longest chain handed to the jump-table prover.
const MAX_CHAIN_BLOCKS: usize = 16;
const MAX_CHAIN_BYTES: u32 = 2048;
/// Most predecessors of a dispatch block whose ways in are proven one by one.
const MAX_SPLIT_PREDECESSORS: usize = 4;
/// A function with more blocks gets no whole-function register facts (cut-off).
const MAX_FACT_BLOCKS: usize = 200_000;
/// The same for a jump the heuristic for tables without a proven bound already resolved.
const MAX_TRUNCATED_FACT_BLOCKS: usize = 4_000;
/// Times a function is explored again after a jump-table proof failed on the final graph;
/// after that it is explored once more without tables.
const MAX_RESTARTS: usize = 4;
/// How far from the function entry a target of a table without a proven bound may lie.
const STRICT_REACH: u32 = 1 << 22;
/// Instructions decoded for one function before exploration stops (cut-off).
const MAX_FUNC_INSNS: u32 = 16 << 20;

/// A maximal straight-line decode: the unit blocks are cut from.
#[derive(Clone, Copy)]
struct Run {
    start: u32,
    end: u32,
    kind: Kind,
    payload: u32,
    /// Range in `Explorer::calls`.
    calls: (u32, u32),
    /// Address of the last instruction.
    last: u32,
}

/// What ends a straight-line decode at an address.
enum Stop {
    /// An instruction of this function already starts here.
    Existing,
    /// Another function starts here.
    Entry,
    /// A part merged into another function starts here.
    Part,
    /// A part merged into this function starts here.
    OwnPart,
    /// An earlier-stage function owns the bytes (candidates only).
    Frozen,
    Data,
    /// The executable range ends.
    End,
}

pub(crate) struct Explorer<'c, 'a, I: Isa> {
    ctx: &'c Ctx<'a>,
    cursors: Vec<I::Cursor<'a>>,
    /// Instruction starts of the current function.
    starts: PagedBits,
    /// Bytes of its finished runs.
    covered: PagedBits,
    /// Bytes of functions the caller accepted since the context was frozen (gap scanning);
    /// they bound candidates like `ctx.frozen`.
    overlay: PagedBits,
    entry: u32,
    candidate: bool,
    /// The candidate starts where a linker places functions (`Ctx::follows_function_fill`).
    candidate_behind_fill: bool,
    /// Stop at the first sign that the candidate is not code (see [`Explorer::probe`]).
    probing: bool,
    failed: bool,
    /// Instructions after which a probe stops.
    budget: u32,
    tables_off: bool,
    stack: Vec<u32>,
    runs: Vec<Run>,
    calls: Vec<Call>,
    /// Jump targets that fell inside an existing run: block starts to cut at.
    splits: Vec<u32>,
    /// Runs ending in an indirect jump that is not resolved (yet).
    pending: Vec<usize>,
    /// Indirect jumps whose proof on the final blocks of an earlier attempt differed from the
    /// one that attempt had used: `(jump, proof on those final blocks)`. The next attempt uses
    /// it from the start. `Unresolved` leaves the jump alone.
    forced: Vec<(u32, JumpProof)>,
    /// Indirect jumps this attempt resolved to one constant target: `(jump, target)`.
    constants: Vec<(u32, u64)>,
    tables: Vec<TableRec>,
    table_targets: Vec<u32>,
    refs: Vec<u32>,
    blocked: Vec<u32>,
    import_jumps: Vec<(u32, u32)>,
    /// Calls and jumps through an import slot that do not return because of an argument
    /// (`ByArgument`): `(the instruction the argument's constant comes from, the call or jump,
    /// whether it is a jump)`.
    argument_cuts: Vec<(u32, u32, bool)>,
    /// `(instruction, effect)` for the instructions that move the stack pointer or set the
    /// frame register, in decoding order.
    stack_ops: Vec<(u32, StackOp)>,
    depths: Depths,
    diags: Vec<Diag>,
    insns: u32,
    flags: u16,
    // Scratch for the block-level view of the runs.
    order: Vec<u32>,
    blocks: Vec<Block>,
    block_calls: Vec<Call>,
    preds: Vec<(u32, u32)>,
    /// Every predecessor of every block, grouped by block: those of block `b` are
    /// `pred_list[pred_start[b]..pred_start[b + 1]]`.
    pred_start: Vec<u32>,
    pred_list: Vec<u32>,
    fact_cache: Vec<(u8, Vec<Option<RegFact>>)>,
    effect_cache: HashMap<(u32, u32, u8), RegEffect>,
    weak_hits: Vec<u32>,
    reach: Option<u32>,
    sweep: Sweep,
    _isa: PhantomData<I>,
}

impl<'c, 'a, I: Isa> Explorer<'c, 'a, I> {
    pub fn new(ctx: &'c Ctx<'a>) -> Self {
        let cursors =
            ctx.space.ranges.iter().map(|range| I::cursor(range.bytes, ctx.space.va(range.rva))).collect();
        Explorer {
            ctx,
            cursors,
            starts: PagedBits::new(&ctx.space),
            covered: PagedBits::new(&ctx.space),
            overlay: PagedBits::new(&ctx.space),
            entry: 0,
            candidate: false,
            candidate_behind_fill: false,
            probing: false,
            failed: false,
            budget: u32::MAX,
            tables_off: false,
            stack: Vec::new(),
            runs: Vec::new(),
            calls: Vec::new(),
            splits: Vec::new(),
            pending: Vec::new(),
            forced: Vec::new(),
            constants: Vec::new(),
            tables: Vec::new(),
            table_targets: Vec::new(),
            refs: Vec::new(),
            blocked: Vec::new(),
            import_jumps: Vec::new(),
            argument_cuts: Vec::new(),
            stack_ops: Vec::new(),
            depths: Depths::default(),
            diags: Vec::new(),
            insns: 0,
            flags: 0,
            order: Vec::new(),
            blocks: Vec::new(),
            block_calls: Vec::new(),
            preds: Vec::new(),
            pred_start: Vec::new(),
            pred_list: Vec::new(),
            fact_cache: Vec::new(),
            effect_cache: HashMap::new(),
            weak_hits: Vec::new(),
            reach: None,
            sweep: Sweep { starts: PagedBits::new(&ctx.space), from: NONE, to: NONE, stuck: false },
            _isa: PhantomData,
        }
    }

    /// Explores the function at `entry`. With `candidate`, bytes owned by earlier-stage
    /// functions (`ctx.frozen`) are boundaries too.
    pub fn explore(&mut self, entry: u32, candidate: bool) -> FuncData {
        self.probing = false;
        self.walk(entry, candidate);
        self.finish()
    }

    /// Explores a low-confidence candidate, giving up at the first sign that it is not code.
    /// Returns the function when it decodes cleanly. Otherwise returns the end of its first
    /// straight-line run: a candidate starting at any instruction of that run would reach the
    /// same code and fail the same way.
    pub fn probe(&mut self, entry: u32) -> Result<FuncData, u32> {
        self.probing = true;
        self.walk(entry, true);
        self.probing = false;
        let first_run = self.runs.iter().find(|r| r.start == entry).map_or(entry + 1, |r| r.end);
        if self.failed {
            return Err(first_run);
        }
        let data = self.finish();
        if data.is_clean() { Ok(data) } else { Err(first_run) }
    }

    /// Whether the code at `entry` decodes cleanly along its paths, as far as `budget`
    /// instructions reach.
    pub fn looks_like_code(&mut self, entry: u32, budget: u32) -> bool {
        self.probing = true;
        self.budget = budget;
        self.walk(entry, true);
        self.probing = false;
        self.budget = u32::MAX;
        if self.failed {
            return false;
        }
        // Stopped by the budget: clean so far. Otherwise the finished function decides.
        self.insns >= budget || self.finish().is_clean()
    }

    /// Instructions decoded by the last `explore` or `probe`.
    pub fn decoded(&self) -> u32 {
        self.insns
    }

    fn walk(&mut self, entry: u32, candidate: bool) {
        self.entry = entry;
        self.candidate = candidate;
        self.candidate_behind_fill = candidate && self.ctx.follows_function_fill::<I>(entry);
        self.reach = None;
        self.sweep.reset();
        self.effect_cache.clear();
        self.forced.clear();
        for attempt in 0..=MAX_RESTARTS {
            self.reset();
            self.tables_off = attempt == MAX_RESTARTS;
            self.stack.push(entry);
            self.drain();
            let stopped = |e: &Self| e.failed || e.insns >= e.budget;
            while !stopped(self) && !self.tables_off && !self.pending.is_empty() && self.resolve_pending() {
                self.drain();
            }
            if stopped(self) || self.tables_hold() {
                break;
            }
        }
    }

    /// Forgets the functions added with [`Explorer::overlay_claim`].
    pub fn overlay_reset(&mut self) {
        self.overlay.reset();
    }

    /// Makes the blocks of `data` boundaries for the candidates explored next.
    pub fn overlay_claim(&mut self, data: &FuncData) {
        for block in &data.blocks {
            self.overlay.set_range(block.start, block.end());
        }
    }

    /// Whether `rva` belongs to a function that a candidate may not share code with.
    fn owned(&self, rva: u32) -> bool {
        self.candidate && (self.ctx.frozen.get(rva) || self.overlay.get(rva))
    }

    fn reset(&mut self) {
        self.starts.reset();
        self.covered.reset();
        self.stack.clear();
        self.runs.clear();
        self.calls.clear();
        self.splits.clear();
        self.pending.clear();
        self.constants.clear();
        self.tables.clear();
        self.table_targets.clear();
        self.refs.clear();
        self.blocked.clear();
        self.import_jumps.clear();
        self.argument_cuts.clear();
        self.stack_ops.clear();
        self.diags.clear();
        self.insns = 0;
        self.flags = 0;
        self.failed = false;
    }

    fn diag(&mut self, code: DiagCode, at: u32, what: &'static str) {
        self.diags.push(Diag { code, at, what });
    }

    fn drain(&mut self) {
        while let Some(target) = self.stack.pop() {
            if self.starts.get(target) {
                self.splits.push(target);
            } else if !self.covered.get(target) {
                // A target inside an instruction of this function gets no block; the edge to
                // it is turned into an exit when the blocks are built.
                self.run(target);
            }
        }
    }

    fn stop_at(&self, ip: u32, range_end: u32) -> Option<Stop> {
        if self.starts.get(ip) {
            Some(Stop::Existing)
        } else if ip >= range_end {
            Some(Stop::End)
        } else if self.ctx.entries.get(ip) {
            Some(Stop::Entry)
        } else if self.ctx.parts.get(ip) {
            Some(if self.ctx.foreign_part(ip, self.entry) { Stop::Part } else { Stop::OwnPart })
        } else if self.owned(ip) {
            Some(Stop::Frozen)
        } else if self.ctx.data_boundary(ip, ip + 1).is_some() {
            Some(Stop::Data)
        } else {
            None
        }
    }

    /// The first boundary at or after `from`, as `(address, true)`; or `(from + WINDOW, false)`
    /// when there is none within the window plus the longest instruction.
    fn next_boundary(&self, from: u32, range_end: u32) -> (u32, bool) {
        let to = from.saturating_add(WINDOW + 16).min(range_end);
        let mut best = (range_end == to).then_some(range_end);
        let mut consider = |found: Option<u32>| {
            if let Some(at) = found {
                best = Some(best.map_or(at, |b: u32| b.min(at)));
            }
        };
        consider(self.starts.next_set(from, to));
        consider(self.ctx.entries.next_set(from, to));
        consider(self.ctx.parts.next_set(from, to));
        if self.candidate {
            consider(self.ctx.frozen.next_set(from, to));
            consider(self.overlay.next_set(from, to));
        }
        if !self.ctx.data.is_empty() {
            consider(self.ctx.data_boundary(from, to));
        }
        match best {
            Some(at) => (at, true),
            None => (from + WINDOW, false),
        }
    }

    /// Where a direct jump to `target` leads: `(kind for an unconditional jump, payload)`.
    /// A target inside the function is queued.
    fn direct_jump(&mut self, at: u32, target: u64) -> (Kind, u32) {
        let Some(rva) = self.ctx.space.code_rva(target) else {
            self.diag(DiagCode::FunctionBoundary, at, "jump to an address outside executable memory");
            return (Kind::Unknown, NONE);
        };
        if rva != self.entry && self.ctx.entries.get(rva) {
            return (Kind::TailCall, rva);
        }
        if self.owned(rva) || self.ctx.foreign_part(rva, self.entry) {
            self.flags |= flag::DANGLING;
            return (Kind::TailCall, rva);
        }
        self.stack.push(rva);
        (Kind::Jump, rva)
    }

    /// Decodes straight ahead from `start`, which is not decoded yet.
    fn run(&mut self, start: u32) {
        let ctx = self.ctx;
        let Some(range_index) = ctx.space.range_index(start) else { return };
        let range = &ctx.space.ranges[range_index];
        let range_end = range.end();
        let foreign = (start != self.entry && ctx.entries.get(start)) || ctx.foreign_part(start, self.entry);
        if foreign || self.owned(start) || ctx.data_boundary(start, start + 1).is_some() {
            return;
        }
        self.cursors[range_index].seek((start - range.rva) as usize);
        let calls_start = self.calls.len() as u32;
        let mut ip = start;
        let mut last = start;
        let mut limit = self.next_boundary(start + 1, range_end);
        let (kind, payload) = loop {
            if ip >= limit.0 {
                if !limit.1 {
                    limit = self.next_boundary(ip + 1, range_end);
                    continue;
                }
                break match self.stop_at(ip, range_end) {
                    Some(Stop::Existing) => {
                        self.splits.push(ip);
                        (Kind::Fallthrough, NONE)
                    }
                    Some(Stop::Entry) => (Kind::FallInto, ip),
                    Some(Stop::OwnPart) => {
                        // Its own code: the part is decoded as a run of its own.
                        self.stack.push(ip);
                        (Kind::Fallthrough, NONE)
                    }
                    Some(Stop::Part) | Some(Stop::Frozen) => {
                        self.flags |= flag::DANGLING;
                        (Kind::FallInto, ip)
                    }
                    Some(Stop::Data) => {
                        self.diag(DiagCode::FunctionBoundary, ip, "code runs into data");
                        (Kind::Unknown, NONE)
                    }
                    Some(Stop::End) | None => {
                        self.diag(DiagCode::Truncated, ip, "code runs off the end of executable memory");
                        (Kind::Unknown, NONE)
                    }
                };
            }
            if self.insns >= self.budget {
                // A bounded probe has seen enough.
                self.stack.clear();
                break (Kind::Fallthrough, NONE);
            }
            if ip - start >= MAX_BLOCK_LEN / 2 || self.insns >= MAX_FUNC_INSNS {
                if self.insns >= MAX_FUNC_INSNS {
                    self.diag(DiagCode::SizeCutoff, ip, "function too large: exploration stopped");
                    self.stack.clear();
                    break (Kind::Unknown, NONE);
                }
                self.stack.push(ip);
                break (Kind::Fallthrough, NONE);
            }
            let step = self.cursors[range_index].step();
            if step.flow == Flow::Invalid {
                self.diag(DiagCode::InvalidInstruction, ip, "");
                break (Kind::Invalid, NONE);
            }
            let next = ip + step.len;
            if next > limit.0 && limit.1 {
                // The instruction would overlap a boundary: it is not part of this function.
                self.diag(DiagCode::FunctionBoundary, ip, "instruction overlaps other code or data");
                break (Kind::Unknown, NONE);
            }
            self.starts.set(ip);
            self.insns += 1;
            last = ip;
            let cursor = &mut self.cursors[range_index];
            if let Some(rva) = cursor.address_operand(ctx.absolute).and_then(|va| ctx.space.code_rva(va)) {
                self.refs.push(rva);
            }
            if self.candidate && cursor.suspicious(self.candidate_behind_fill) {
                self.flags |= flag::SUSPICIOUS;
            }
            if let Some(op) = cursor.stack_op() {
                self.stack_ops.push((ip, op));
            }
            match step.flow {
                Flow::Next => {}
                Flow::Call(target) => {
                    // `call next` only pushes the address: it is not a call of a function.
                    let callee = ctx.space.rva(target).filter(|&rva| rva != next).unwrap_or(NONE);
                    self.calls.push(Call { va: ip, target: callee });
                    if callee != NONE && ctx.noreturn.contains(&callee) {
                        ip = next;
                        break (Kind::NoReturnCall, NONE);
                    }
                }
                Flow::CallIndirect => {
                    // `mov rdx, [__guard_dispatch_icall_fptr]; call rdx`: the register form only
                    // for Control Flow Guard's slots.
                    let slot = cursor
                        .constant_slot()
                        .or_else(|| cursor.register_slot().filter(|&s| ctx.is_guard_slot(s)));
                    let import = slot.and_then(|slot| ctx.imports.by_slot(slot));
                    let pointer =
                        || slot.and_then(|s| ctx.slot_target(s)).and_then(|p| ctx.space.code_rva(p));
                    let callee = match import {
                        Some(import) => IMPORT_TAG | import,
                        None => pointer().unwrap_or(NONE),
                    };
                    self.calls.push(Call { va: ip, target: callee });
                    let by_argument = import.and_then(|import| ends_by_argument(cursor, ctx, import));
                    if let Some(set) = by_argument {
                        self.argument_cuts.push((set, ip, false));
                    }
                    let noreturn = match import {
                        Some(import) => by_argument.is_some() || ctx.imports.is_noreturn(import),
                        None => callee != NONE && ctx.noreturn.contains(&callee),
                    };
                    if noreturn {
                        ip = next;
                        break (Kind::NoReturnCall, NONE);
                    }
                }
                Flow::Jump(target) => {
                    ip = next;
                    break self.direct_jump(last, target);
                }
                Flow::JumpIndirect => {
                    let slot = cursor
                        .constant_slot()
                        .or_else(|| cursor.register_slot().filter(|&s| ctx.is_guard_slot(s)));
                    ip = next;
                    let import = slot.and_then(|slot| ctx.imports.by_slot(slot)).or_else(|| {
                        // The ELF loader proves the slot of a PIC PLT stub from DT_PLTGOT.
                        // Only trust it for the stub's entry transfer (possibly after ENDBR32),
                        // not for arbitrary code that jumps through an EBX-relative address.
                        (ctx.image.arch() == fd_image::Arch::X86 && start == self.entry && last - start <= 4)
                            .then(|| ctx.imports.by_stub(start))
                            .flatten()
                    });
                    if let Some(import) = import {
                        if let Some(set) = ends_by_argument(cursor, ctx, import) {
                            self.argument_cuts.push((set, last, true));
                        }
                        self.import_jumps.push((last, import));
                        break (Kind::TailCall, IMPORT_TAG | import);
                    }
                    if let Some(pointer) = slot.and_then(|slot| ctx.slot_target(slot)) {
                        break self.direct_jump(last, pointer);
                    }
                    break (Kind::IndirectJump, 0);
                }
                Flow::CondJump(target) => {
                    ip = next;
                    let taken = match self.direct_jump(last, target) {
                        (Kind::Jump, rva) => (Kind::CondJump, rva),
                        (Kind::TailCall, rva) => (Kind::CondTail, rva),
                        other => other,
                    };
                    if taken.0 != Kind::Unknown {
                        // Popped first, so decoding continues straight ahead.
                        self.stack.push(next);
                    }
                    break taken;
                }
                Flow::Return => {
                    ip = next;
                    break (Kind::Return, NONE);
                }
                Flow::Trap(trap) => {
                    ip = next;
                    let kind = if trap == Trap::Undefined { Kind::TrapUndefined } else { Kind::TrapBreak };
                    break (kind, NONE);
                }
                Flow::Stop => {
                    ip = next;
                    self.diag(DiagCode::FunctionBoundary, last, "control transfer that is not followed");
                    break (Kind::Unknown, NONE);
                }
                Flow::Invalid => unreachable!("handled above"),
            }
            ip = next;
        };
        if self.probing
            && (matches!(kind, Kind::Invalid | Kind::Unknown) || self.flags & flag::SUSPICIOUS != 0)
        {
            self.failed = true;
            self.stack.clear();
        }
        if ip == start {
            // Nothing decoded: no block. Call sites cannot have been added.
            return;
        }
        self.covered.set_range(start, ip);
        if kind == Kind::IndirectJump {
            self.pending.push(self.runs.len());
        }
        self.runs.push(Run {
            start,
            end: ip,
            kind,
            payload,
            calls: (calls_start, self.calls.len() as u32),
            last,
        });
    }

    /// Cuts the runs into blocks at the recorded split points: `self.blocks`, sorted, with their
    /// calls in `self.block_calls`.
    fn build_blocks(&mut self) {
        self.order.clear();
        self.order.extend(0..self.runs.len() as u32);
        let runs = &self.runs;
        self.order.sort_unstable_by_key(|&i| runs[i as usize].start);
        self.splits.sort_unstable();
        self.splits.dedup();
        self.blocks.clear();
        self.block_calls.clear();
        let mut split = 0;
        for &index in &self.order {
            let run = runs[index as usize];
            while self.splits.get(split).is_some_and(|&s| s <= run.start) {
                split += 1;
            }
            let (mut start, mut call) = (run.start, run.calls.0 as usize);
            let mut emit = |start: u32, end: u32, kind: Kind, payload: u32, call: &mut usize| {
                while *call < run.calls.1 as usize && self.calls[*call].va < end {
                    self.block_calls.push(self.calls[*call]);
                    *call += 1;
                }
                self.blocks.push(Block::new(start, end, kind, payload, self.block_calls.len() as u32));
            };
            while let Some(&cut) = self.splits.get(split).filter(|&&s| s < run.end) {
                emit(start, cut, Kind::Fallthrough, NONE, &mut call);
                start = cut;
                split += 1;
            }
            emit(start, run.end, run.kind, run.payload, &mut call);
        }
    }

    fn block_at(&self, start: u32) -> Option<usize> {
        self.blocks.binary_search_by_key(&start, |b| b.start).ok()
    }

    /// Rewrites block ends whose successor has no block: a jump to such an address becomes an
    /// exit to it; a conditional jump whose next address starts another function runs on into
    /// that function; any other missing fallthrough makes the end `Unknown`. With `report`,
    /// diagnostics are recorded.
    fn fix_edges(&mut self, report: bool) {
        const NO_BLOCK: &str = "jump into the middle of an instruction or to undecodable bytes";
        for i in 0..self.blocks.len() {
            let block = self.blocks[i];
            let has = |start: u32| self.block_at(start).is_some();
            let end = block.end();
            let other_function = (end != self.entry && self.ctx.entries.get(end))
                || self.owned(end)
                || self.ctx.foreign_part(end, self.entry);
            let (kind, what) = match block.kind() {
                Kind::Jump if !has(block.payload) => (Kind::TailCall, NO_BLOCK),
                Kind::CondJump if !has(end) && other_function && has(block.payload) => {
                    (Kind::CondFallOut, "")
                }
                Kind::CondTail if !has(end) && other_function => {
                    (Kind::CondOut, "both ways of a conditional jump leave the function")
                }
                Kind::CondJump | Kind::CondTail | Kind::Fallthrough if !has(end) => (
                    Kind::Unknown,
                    "the next instruction does not decode, or both ways of a conditional jump leave the function",
                ),
                Kind::CondJump if !has(block.payload) => (Kind::CondTail, NO_BLOCK),
                _ => continue,
            };
            self.blocks[i].set_kind(kind);
            if matches!(kind, Kind::TailCall | Kind::CondTail)
                || (kind == Kind::CondFallOut && !self.ctx.entries.get(end))
            {
                self.flags |= flag::DANGLING;
            }
            if report && !what.is_empty() {
                self.diag(DiagCode::FunctionBoundary, end, what);
            }
        }
    }

    /// Calls `f` with the index of every successor of block `index` inside the function.
    fn for_successors(&self, index: usize, mut f: impl FnMut(usize)) {
        let block = &self.blocks[index];
        let mut edge = |target: u32| {
            if let Some(index) = self.block_at(target) {
                f(index);
            }
        };
        // The block at the end, if any, is the next one.
        let next =
            || (self.blocks.get(index + 1).is_some_and(|b| b.start == block.end())).then_some(index + 1);
        match block.kind() {
            Kind::Fallthrough | Kind::CondTail => next().into_iter().for_each(&mut f),
            Kind::Jump | Kind::CondFallOut => edge(block.payload),
            Kind::CondJump => {
                edge(block.payload);
                next().into_iter().for_each(&mut f);
            }
            Kind::Switch => {
                if let Some(table) = self.tables.get(block.payload as usize) {
                    let (start, len) = (table.targets_start as usize, table.targets_len as usize);
                    self.table_targets[start..start + len].iter().for_each(|&t| edge(t));
                }
            }
            _ => {}
        }
    }

    /// `self.preds[b] = (number of edges into b, one predecessor)`.
    fn compute_preds(&mut self) {
        let mut preds = std::mem::take(&mut self.preds);
        preds.clear();
        preds.resize(self.blocks.len(), (0, 0));
        for index in 0..self.blocks.len() {
            self.for_successors(index, |succ| {
                preds[succ].0 += 1;
                preds[succ].1 = index as u32;
            });
        }
        let (mut start, mut list) =
            (std::mem::take(&mut self.pred_start), std::mem::take(&mut self.pred_list));
        start.clear();
        let mut total = 0;
        for &(count, _) in &preds {
            start.push(total);
            total += count;
        }
        start.push(total);
        list.clear();
        list.resize(total as usize, 0);
        let mut fill = start.clone();
        for index in 0..self.blocks.len() {
            self.for_successors(index, |succ| {
                list[fill[succ] as usize] = index as u32;
                fill[succ] += 1;
            });
        }
        self.preds = preds;
        self.pred_start = start;
        self.pred_list = list;
    }

    /// The block holding the instruction at `va` and the straight-line chain of sole
    /// predecessors that leads to it.
    fn chain(&self, va: u32) -> Vec<ChainBlock> {
        let Some(mut current) = self.blocks.partition_point(|b| b.start <= va).checked_sub(1) else {
            return Vec::new();
        };
        let block = self.blocks[current];
        let mut chain = vec![ChainBlock { start: block.start, end: block.end(), exit: ChainExit::Plain }];
        let mut bytes = block.end() - block.start;
        while chain.len() < MAX_CHAIN_BLOCKS {
            let to = self.blocks[current].start;
            let (count, pred) = self.preds[current];
            // The entry has a predecessor that is not in the graph: the caller.
            if to == self.entry || count != 1 {
                break;
            }
            let block = self.blocks[pred as usize];
            bytes += block.end() - block.start;
            if bytes > MAX_CHAIN_BYTES || chain.iter().any(|c| c.start == block.start) {
                break;
            }
            chain.insert(0, ChainBlock { start: block.start, end: block.end(), exit: exit_into(&block, to) });
            current = pred as usize;
        }
        chain
    }

    /// A jump whose chain of sole predecessors starts at a block with several predecessors (a
    /// dispatch block that each way into it guards on its own: MSVC's `if (c == '\n') ...;
    /// switch (c + 1)`) is proven once per predecessor, each time on that predecessor's chain
    /// followed by `chain`. Every execution that reaches the jump enters the chain's first block
    /// from one of them, so when each proof is a table with a proven bound, and all are the same
    /// table read by the same instruction (each list of targets a prefix of the longest), the
    /// longest is the table. Anything else proves nothing.
    fn prove_by_predecessors(&mut self, chain: &[ChainBlock]) -> Option<JumpProof> {
        let top_start = chain.first()?.start;
        let top = self.block_at(top_start)?;
        let count = self.preds[top].0 as usize;
        if top_start == self.entry || !(2..=MAX_SPLIT_PREDECESSORS).contains(&count) {
            return None;
        }
        let mut preds: Vec<usize> = self
            .pred_list
            .get(self.pred_start[top] as usize..self.pred_start[top + 1] as usize)?
            .iter()
            .map(|&p| p as usize)
            .collect();
        preds.dedup();
        let mut best: Option<TableProof> = None;
        let mut hits = Vec::new();
        for pred in preds {
            let block = self.blocks[pred];
            let mut path = self.chain(block.start);
            if path.iter().any(|p| chain.iter().any(|c| c.start == p.start)) {
                return None;
            }
            if let Some(last) = path.last_mut() {
                last.exit = exit_into(&block, top_start);
            }
            path.extend_from_slice(chain);
            let JumpProof::Table(table) = self.prove_chain(&path, None) else { return None };
            hits.extend_from_slice(&self.weak_hits);
            if table.truncated {
                return None;
            }
            best = match best {
                None => Some(table),
                Some(other) => {
                    let (short, long) = if table.targets.len() <= other.targets.len() {
                        (&table, &other)
                    } else {
                        (&other, &table)
                    };
                    let same = short.table_va == long.table_va
                        && short.entry == long.entry
                        && short.load_va == long.load_va
                        && long.targets.starts_with(&short.targets);
                    if !same {
                        return None;
                    }
                    Some(if table.targets.len() > other.targets.len() { table } else { other })
                }
            };
        }
        self.weak_hits = hits;
        best.map(JumpProof::Table)
    }

    /// For register `reg`: the fact that holds at the start of every block, by a forward
    /// must-analysis over the current blocks. Nothing is known at the function entry.
    fn reg_states(&mut self, reg: u8) -> usize {
        if let Some(at) = self.fact_cache.iter().position(|(r, _)| *r == reg) {
            return at;
        }
        let ctx = self.ctx;
        // A block's effect depends on its bytes only: it is computed once per exploration, even
        // though the facts are recomputed every time the function has grown.
        let effect_cache = &mut self.effect_cache;
        let effects: Vec<RegEffect> = self
            .blocks
            .iter()
            .map(|b| {
                *effect_cache.entry((b.start, b.end(), reg)).or_insert_with(|| {
                    let len = (b.end() - b.start) as usize;
                    match ctx.space.bytes_from(b.start).and_then(|bytes| bytes.get(..len)) {
                        Some(bytes) => I::block_effect(bytes, ctx.space.va(b.start), reg, ctx.win64),
                        None => RegEffect::Set(RegFact::Unknown),
                    }
                })
            })
            .collect();
        let mut states: Vec<Option<RegFact>> = vec![None; self.blocks.len()];
        let mut work = Vec::new();
        if let Some(entry) = self.block_at(self.entry) {
            states[entry] = Some(RegFact::Unknown);
            work.push(entry);
        }
        while let Some(index) = work.pop() {
            let out = match effects[index] {
                RegEffect::Keep => states[index],
                RegEffect::Set(fact) => Some(fact),
            };
            let Some(out) = out else { continue };
            self.for_successors(index, |succ| {
                let merged = match states[succ] {
                    None => out,
                    Some(old) => meet(old, out),
                };
                if states[succ] != Some(merged) {
                    states[succ] = Some(merged);
                    work.push(succ);
                }
            });
        }
        self.fact_cache.push((reg, states));
        self.fact_cache.len() - 1
    }

    /// Proves what the indirect jump at `va` does on the current blocks.
    fn prove(&mut self, va: u32) -> JumpProof {
        let chain = self.chain(va);
        if chain.is_empty() {
            return JumpProof::Unresolved { table_like: false, needs: 0, settled: false, pointer: false };
        }
        // The jump's own block first: most indirect jumps are tail calls through a pointer, which
        // it shows without replaying the whole chain. (A table is always proven on the whole
        // chain: a guard further up gives the exact bound.)
        let own = &chain[chain.len() - 1..];
        let quick = self.prove_with(own, &[RegFact::Unknown; 16]);
        if matches!(quick, JumpProof::Constant(_) | JumpProof::Unresolved { settled: true, .. }) {
            return quick;
        }
        let proof = self.prove_chain(&chain, (chain.len() == 1).then_some(quick));
        if matches!(&proof, JumpProof::Table(table) if !table.truncated) {
            return proof;
        }
        let hits = self.weak_hits.clone();
        match self.prove_by_predecessors(&chain) {
            Some(split) => split,
            None => {
                self.weak_hits = hits;
                proof
            }
        }
    }

    /// The proof over the whole chain; when it needs registers the chain does not set, again
    /// with what the forward analysis knows about them at the chain's start.
    /// `known` is that proof without facts when the caller has it already.
    fn prove_chain(&mut self, chain: &[ChainBlock], known: Option<JumpProof>) -> JumpProof {
        let Some(first) = chain.first().and_then(|c| self.block_at(c.start)) else {
            return JumpProof::Unresolved { table_like: false, needs: 0, settled: false, pointer: false };
        };
        let mut proof = match known {
            Some(proof) => proof,
            None => self.prove_with(chain, &[RegFact::Unknown; 16]),
        };
        // (A heuristic table already explains the jump: facts are asked for it only in
        // functions small enough that the forward analysis is cheap.)
        let needs = match &proof {
            JumpProof::Unresolved { needs, .. } => *needs,
            JumpProof::Table(table) if table.truncated && self.blocks.len() <= MAX_TRUNCATED_FACT_BLOCKS => {
                table.needs
            }
            _ => 0,
        };
        if needs != 0 && self.blocks.len() <= MAX_FACT_BLOCKS {
            let mut facts = [RegFact::Unknown; 16];
            for reg in (0..16u8).filter(|r| needs >> r & 1 != 0) {
                let cache = self.reg_states(reg);
                facts[usize::from(reg)] = self.fact_cache[cache].1[first].unwrap_or(RegFact::Unknown);
            }
            if facts.iter().any(|f| *f != RegFact::Unknown) {
                let hits = std::mem::take(&mut self.weak_hits);
                let with_facts = self.prove_with(chain, &facts);
                // A table without a proven bound stays unless the facts prove one.
                if matches!(proof, JumpProof::Unresolved { .. })
                    || matches!(&with_facts, JumpProof::Table(table) if !table.truncated)
                {
                    proof = with_facts;
                } else {
                    self.weak_hits = hits;
                }
            }
            if let JumpProof::Unresolved { needs, .. } = proof
                && let Some(table) = self.prove_with_image_base(chain, &facts, needs)
            {
                proof = table;
            }
        }
        proof
    }

    /// MSVC's switch whose image base register was set where the forward analysis loses it (a
    /// loop whose cases spill and reload it): `mov ecx, [r9+rax*4+rva]; add rcx, r9; jmp rcx`
    /// with `r9` unknown at the chain start. Proven again with each needed unknown register
    /// taken to hold the image base, a table of image-relative entries every one of which is a
    /// plausible target is accepted, marked as a heuristic (`truncated`: what the register holds
    /// is assumed, and the lifter gives the selector no proven bound).
    fn prove_with_image_base(
        &mut self,
        chain: &[ChainBlock],
        facts: &[RegFact; 16],
        needs: u32,
    ) -> Option<JumpProof> {
        let image = self.ctx.image;
        if image.format() != fd_image::Format::Pe || image.arch() == fd_image::Arch::X86 {
            return None;
        }
        let base = image.image_base();
        for reg in
            (0..16u8).filter(|&r| needs >> r & 1 != 0 && r != 4 && facts[usize::from(r)] == RegFact::Unknown)
        {
            let mut assumed = *facts;
            assumed[usize::from(reg)] = RegFact::Const(base);
            let hits = std::mem::take(&mut self.weak_hits);
            match self.prove_with(chain, &assumed) {
                JumpProof::Table(mut table)
                    if !table.truncated && table.entry.size == 4 && table.entry.base == fd_core::Va(base) =>
                {
                    table.truncated = true;
                    return Some(JumpProof::Table(table));
                }
                _ => self.weak_hits = hits,
            }
        }
        None
    }

    fn prove_with(&mut self, chain: &[ChainBlock], facts: &[RegFact; 16]) -> JumpProof {
        let ctx = self.ctx;
        let code = |start: u32, end: u32| {
            let bytes = ctx.space.bytes_from(start)?.get(..(end.checked_sub(start)?) as usize)?;
            Some((bytes, ctx.space.va(start)))
        };
        self.weak_hits.clear();
        let mut check = Checker::<I> {
            ctx,
            starts: &self.starts,
            covered: &self.covered,
            overlay: &self.overlay,
            tables: &self.tables,
            entry: self.entry,
            candidate: self.candidate,
            reach: &mut self.reach,
            sweep: &mut self.sweep,
            weak_hits: &mut self.weak_hits,
            _isa: PhantomData,
        };
        I::resolve_jump(ctx.image, &code, chain, &|reg| facts[usize::from(reg & 15)], &mut check)
    }

    /// Proves the jump at `va` and turns a table whose targets include starts of weakly
    /// evidenced fragments into "unresolved", remembering the fragments: the driver decides
    /// whether they belong to this function, and the table resolves when they do.
    fn settled_proof(&mut self, va: u32) -> JumpProof {
        match self.prove(va) {
            JumpProof::Table(_) if !self.weak_hits.is_empty() => {
                self.blocked.extend_from_slice(&self.weak_hits);
                JumpProof::Unresolved { table_like: true, needs: 0, settled: false, pointer: false }
            }
            proof => proof,
        }
    }

    /// Tries to resolve the pending indirect jumps. Returns whether new code was queued.
    fn resolve_pending(&mut self) -> bool {
        self.build_blocks();
        self.fix_edges(false);
        self.compute_preds();
        self.fact_cache.clear();
        let pending = std::mem::take(&mut self.pending);
        let mut progress = false;
        for &index in &pending {
            let run = self.runs[index];
            let forced = self.forced.iter().find(|(va, _)| *va == run.last).map(|(_, proof)| proof.clone());
            match forced.unwrap_or_else(|| self.settled_proof(run.last)) {
                JumpProof::Table(table) => {
                    let targets_start = self.table_targets.len() as u32;
                    for &va in &table.targets {
                        // Targets passed `plausible_target`, so they are executable RVAs.
                        let rva = self.ctx.space.code_rva(va).unwrap_or(NONE);
                        self.table_targets.push(rva);
                        self.stack.push(rva);
                    }
                    self.runs[index].kind = Kind::Switch;
                    self.runs[index].payload = self.tables.len() as u32;
                    if table.truncated {
                        self.flags |= flag::TRUNCATED_TABLE;
                    }
                    self.tables.push(TableRec {
                        table_va: table.table_va,
                        entry: table.entry,
                        load_va: self.ctx.space.rva(table.load_va).unwrap_or(run.last),
                        targets_start,
                        targets_len: table.targets.len() as u32,
                        jump: run.last,
                        truncated: table.truncated,
                        extent: table.extent,
                    });
                    progress = true;
                }
                JumpProof::Constant(target) => {
                    let (kind, payload) = self.direct_jump(run.last, target);
                    self.runs[index].kind = kind;
                    self.runs[index].payload = payload;
                    self.constants.push((run.last, target));
                    progress = true;
                }
                JumpProof::Unresolved { table_like, pointer, .. } => {
                    self.runs[index].payload = unresolved::encode(table_like, pointer);
                    self.pending.push(index);
                }
            }
        }
        progress
    }

    /// Checks every resolved indirect jump against the final blocks: a proof made while the
    /// function was still being explored may rest on a chain of blocks that later got another
    /// predecessor. Returns `false` when some proof differs; it is then recorded in `forced`
    /// and the function must be explored again.
    fn tables_hold(&mut self) -> bool {
        if self.tables.is_empty() && self.constants.is_empty() {
            return true;
        }
        self.build_blocks();
        self.fix_edges(false);
        self.compute_preds();
        self.fact_cache.clear();
        let mut changed = Vec::new();
        for index in 0..self.tables.len() {
            let table = self.tables[index];
            let (start, len) = (table.targets_start as usize, table.targets_len as usize);
            let all_blocks =
                self.table_targets[start..start + len].iter().all(|&t| self.block_at(t).is_some());
            let proof = self.settled_proof(table.jump);
            let same = all_blocks
                && matches!(&proof, JumpProof::Table(now) if now.table_va == table.table_va
                    && now.truncated == table.truncated
                    && (self.ctx.image.arch() != fd_image::Arch::X86 || (now.entry == table.entry
                        && self.ctx.space.rva(now.load_va) == Some(table.load_va)))
                    && now.targets.len() == len
                    && now.targets.iter().zip(&self.table_targets[start..start + len])
                        .all(|(&va, &rva)| self.ctx.space.code_rva(va) == Some(rva)));
            if !same {
                // Targets that turned out not to be blocks refute the table itself.
                let proof = if all_blocks {
                    proof
                } else {
                    JumpProof::Unresolved { table_like: true, needs: 0, settled: false, pointer: false }
                };
                changed.push((table.jump, proof));
            }
        }
        for index in 0..self.constants.len() {
            let (jump, target) = self.constants[index];
            let proof = self.settled_proof(jump);
            if proof != JumpProof::Constant(target) {
                changed.push((jump, proof));
            }
        }
        let hold = changed.is_empty();
        for (jump, proof) in changed {
            self.forced.retain(|(va, _)| *va != jump);
            self.forced.push((jump, proof));
        }
        hold
    }

    /// The stack depth at the end of every block (see `crate::depth`). Computed only where a
    /// rule can use it: an unresolved indirect jump, a fall-in into another function, an exit
    /// to an entry that is not `Strong`, or an entry that is not `Strong` itself. Elsewhere every
    /// depth is unknown.
    fn compute_depths(&mut self) {
        let mut depths = std::mem::take(&mut self.depths);
        let ctx = self.ctx;
        let uses = |b: &Block| match b.kind() {
            Kind::IndirectJump | Kind::FallInto => true,
            Kind::Jump | Kind::CondJump => self.tail_candidate(b).is_some(),
            _ => b.exit_targets().into_iter().flatten().any(|target| !ctx.strong.get(target)),
        };
        let entry = if ctx.strong.get(self.entry) && !self.blocks.iter().any(uses) {
            None
        } else {
            self.block_at(self.entry)
        };
        if entry.is_some() {
            self.add_anchors();
            // An anchor comes before the effect of the instruction at its address.
            self.stack_ops.sort_unstable_by_key(|op| (op.0, !matches!(op.1, StackOp::Anchor(_))));
        }
        let succs = |index: usize, f: &mut dyn FnMut(usize)| self.for_successors(index, f);
        let entry_depth = self.ctx.entry_depth.get(&self.entry).copied().unwrap_or(0);
        depths.analyze(&self.blocks, entry, entry_depth, &self.stack_ops, succs);
        self.depths = depths;
    }

    /// Adds what the unwind tables say about the depth inside this function: at the end of its
    /// own prologue, and at the start of every part merged into it (its record's frame).
    fn add_anchors(&mut self) {
        let ctx = self.ctx;
        if let Some(&(offset, at)) = ctx.prologue_depth.get(&self.entry)
            && let Some(va) = self.entry.checked_add(offset).filter(|&va| self.starts.get(va))
        {
            self.stack_ops.push((va, StackOp::Anchor(at)));
        }
        if ctx.part_owner.is_empty() {
            return;
        }
        for block in &self.blocks {
            if ctx.parts.get(block.start)
                && !ctx.foreign_part(block.start, self.entry)
                && let Some(&at) =
                    ctx.entry_depth.get(&block.start).filter(|&&at| at != crate::depth::UNKNOWN)
            {
                self.stack_ops.push((block.start, StackOp::Anchor(at)));
            }
        }
    }

    /// Where `block` jumps to an address a linker places functions at (aligned, behind
    /// function fill that is not code of the function), inside the function or into an entry
    /// that is not `Strong`: code a
    /// compiler does not jump to as part of a function, unless it is a case of a table of
    /// the function.
    fn tail_candidate(&self, block: &Block) -> Option<u32> {
        let target = match block.kind() {
            Kind::Jump | Kind::CondJump => block.payload,
            Kind::TailCall | Kind::CondTail => {
                block.exit_targets()[0].filter(|&t| !self.ctx.strong.get(t))?
            }
            _ => return None,
        };
        (target != self.entry
            && self.ctx.follows_function_fill::<I>(target)
            && !self.fill_is_code(target)
            && !self.table_targets.contains(&target))
        .then_some(target)
    }

    /// Whether a byte of the fill in front of `target` (the run of fill bytes, at most one
    /// alignment's worth) is a byte of an instruction of the function: gcc's `jne` with the
    /// displacement 0xcc right before an aligned block (godot), V8's `jb ok; int3; int3; ok:`
    /// (node).
    fn fill_is_code(&self, target: u32) -> bool {
        let Some(bytes) =
            target.checked_sub(FUNCTION_ALIGN as u32).and_then(|from| self.ctx.space.bytes_from(from))
        else {
            return true;
        };
        let fill = bytes.get(..FUNCTION_ALIGN as usize).unwrap_or(&[]);
        let run = fill.iter().rev().take_while(|&&b| I::is_function_fill(b)).count() as u32;
        (target - run..target).any(|rva| self.covered.get(rva))
    }

    /// The targets of [`Explorer::tail_candidate`] jumps taken with the stack at the entry depth:
    /// they enter code as a call or tail call does (`FuncData::tail_targets`).
    fn tail_targets(&self) -> Vec<u32> {
        let mut targets: Vec<u32> = self
            .blocks
            .iter()
            .zip(&self.depths.at_end)
            .filter(|&(_, &depth)| depth == 0)
            .filter_map(|(block, _)| self.tail_candidate(block))
            .collect();
        targets.sort_unstable();
        targets.dedup();
        targets
    }

    /// Classifies the unresolved indirect jumps whose target has the shape of a code pointer
    /// and that leave with the stack at its entry depth as tail calls through that pointer: a
    /// jump at any other or an unknown depth stays `IndirectJump`. Returns how many.
    fn classify_indirect_tail_calls(&mut self) -> u32 {
        let mut count = 0;
        for (index, block) in self.blocks.iter_mut().enumerate() {
            if block.kind() == Kind::IndirectJump
                && block.payload & unresolved::POINTER != 0
                && self.depths.at_end[index] == 0
            {
                block.set_kind(Kind::TailCall);
                block.payload = NONE;
                count += 1;
            }
        }
        count
    }

    /// A block that runs into the entry of another function at a depth other than the one that
    /// entry is entered with (0 for a function entry, what the unwind record of a fragment
    /// says) cannot be a path: when nothing but padding follows the block's last call, that
    /// call does not return, and the block ends with it. A fall-in into a fragment at the depth
    /// it expects, with a frame on the stack, is cut only when at least one padding
    /// instruction follows the call: gcc's SEH code ends a function or section part that ends
    /// in a call with a `nop`, and a fragment of a function is never entered by running on from
    /// a call. Where either depth is unknown nothing is concluded.
    fn cut_impossible_fall_ins(&mut self) {
        let ctx = self.ctx;
        for index in 0..self.blocks.len() {
            let block = self.blocks[index];
            let depth = self.depths.at_end[index];
            if block.kind() != Kind::FallInto || depth == crate::depth::UNKNOWN || depth == 0 {
                continue;
            }
            let expected = ctx.entry_depth.get(&block.payload).copied().unwrap_or(0);
            if expected == crate::depth::UNKNOWN {
                continue;
            }
            let first_call = index.checked_sub(1).map_or(0, |prev| self.blocks[prev].calls_end) as usize;
            let Some(call) =
                self.block_calls.get(first_call..block.calls_end as usize).and_then(|c| c.last())
            else {
                continue;
            };
            let Some(bytes) = ctx.space.bytes_from(call.va) else { continue };
            let step = I::cursor(bytes, ctx.space.va(call.va)).step();
            let call_end = call.va + step.len;
            if ctx.image.arch() == fd_image::Arch::X86 && step.flow == Flow::Call(ctx.space.va(call_end)) {
                // `call next` materializes an address, not a callee that might not return.
                continue;
            }
            let after = bytes.get((call_end - call.va) as usize..(block.end() - call.va) as usize);
            if !only_padding::<I>(after) || (expected == depth && after.is_none_or(<[u8]>::is_empty)) {
                continue;
            }
            self.blocks[index] = Block::new(block.start, call_end, Kind::NoReturnCall, NONE, block.calls_end);
            self.diag(DiagCode::Heuristic, call.va, CALL_CUT);
        }
    }

    fn finish(&mut self) -> FuncData {
        self.build_blocks();
        self.fix_edges(true);
        self.compute_depths();
        let indirect_tail_calls = self.classify_indirect_tail_calls();
        self.cut_impossible_fall_ins();
        let tail_targets = self.tail_targets();
        if self.depths.underflow {
            self.flags |= flag::UNDERFLOW;
        }
        let (mut exits, mut unknown, mut on_frame) = (Vec::new(), 0, 0);
        for (block, &depth) in self.blocks.iter().zip(&self.depths.at_end) {
            let targets = block.exit_targets();
            exits.extend(targets.into_iter().flatten().map(|target| (target, depth)));
            let leaves = targets[0].is_some()
                || (matches!(block.kind(), Kind::IndirectJump | Kind::TailCall) && !block.is_import_jump());
            if self.depths.computed && leaves {
                unknown += u32::from(depth == crate::depth::UNKNOWN);
                on_frame += u32::from(depth != crate::depth::UNKNOWN && depth != 0);
            }
        }
        let mut data = FuncData {
            blocks: self.blocks.clone(),
            calls: self.block_calls.clone(),
            tables: self.tables.clone(),
            table_targets: self.table_targets.clone(),
            refs: std::mem::take(&mut self.refs),
            blocked: std::mem::take(&mut self.blocked),
            import_jumps: std::mem::take(&mut self.import_jumps),
            noreturn_tails: Vec::new(),
            diags: Vec::new(),
            insns: self.insns,
            unresolved_table_like: 0,
            unresolved_other: 0,
            indirect_tail_calls,
            exits,
            tail_targets,
            exits_depth_unknown: unknown,
            exits_on_frame: on_frame,
            flags: self.flags,
        };
        data.refs.sort_unstable();
        data.refs.dedup();
        data.blocked.sort_unstable();
        data.blocked.dedup();
        data.import_jumps.sort_unstable();
        // An argument's constant holds at its call only while nothing joins the code between
        // the two: both lie in one block. Otherwise the cut stands as a heuristic one (a call
        // taken not to return), never as a proof.
        for (set, site, jump) in std::mem::take(&mut self.argument_cuts) {
            let block = self.blocks.iter().find(|b| b.start <= site && site < b.end());
            if block.is_some_and(|b| b.start <= set) {
                if jump {
                    data.noreturn_tails.push(site);
                }
            } else if !jump {
                self.diag(DiagCode::Heuristic, site, CALL_CUT);
            }
        }
        data.noreturn_tails.sort_unstable();
        if self.tables_off {
            data.flags |= flag::TABLES_OFF;
            self.diag(
                DiagCode::SizeCutoff,
                self.entry,
                "jump tables abandoned: proofs kept failing revalidation",
            );
        }
        for table in &self.tables {
            if table.truncated {
                self.diags.push(Diag {
                    code: DiagCode::Heuristic,
                    at: table.jump,
                    what: "jump table without a proven selector bound: taken to end where plausible entries end",
                });
            }
        }
        for run in self.runs.iter().filter(|r| r.kind == Kind::IndirectJump) {
            // Blocks are disjoint and sorted: by their ends too.
            let block = data.blocks.binary_search_by_key(&run.end, |b| b.end()).ok().map(|i| data.blocks[i]);
            if block.is_none_or(|b| b.kind() != Kind::IndirectJump) {
                continue;
            }
            data.flags |= flag::UNRESOLVED;
            if run.payload & unresolved::TABLE_LIKE != 0 {
                data.unresolved_table_like += 1;
                self.diags.push(Diag {
                    code: DiagCode::UnresolvedIndirectJump,
                    at: run.last,
                    what: "an indexed load feeds the jump but no table was proven",
                });
            } else {
                data.unresolved_other += 1;
            }
        }
        for block in &data.blocks {
            match block.kind() {
                Kind::Invalid => data.flags |= flag::INVALID,
                Kind::Unknown | Kind::CondOut => data.flags |= flag::UNKNOWN,
                _ => {}
            }
        }
        data.flags |= self.flags;
        data.diags = std::mem::take(&mut self.diags);
        data.diags.sort_unstable_by_key(|d| (d.at, d.code, d.what));
        data
    }
}

/// The diagnostic of a call that [`Explorer::cut_impossible_fall_ins`] took not to return.
/// For the call or jump through an import slot just decoded: when an argument makes it one
/// that does not return (`ByArgument`), the address of the instruction that argument's
/// constant comes from. Also tells the cursor what `GetCurrentProcess` returns.
fn ends_by_argument<C: Cursor>(cursor: &mut C, ctx: &Ctx<'_>, import: u32) -> Option<u32> {
    let (_, set) = match ctx.imports.by_argument(import) {
        ByArgument::None => return None,
        ByArgument::GetCurrentProcess => {
            cursor.set_result(u64::MAX);
            return None;
        }
        ByArgument::RaiseException => cursor.argument_constant(1).filter(|&(flags, _)| flags & 1 != 0)?,
        ByArgument::TerminateProcess => {
            cursor.argument_constant(0).filter(|&(handle, _)| handle == u64::MAX)?
        }
    };
    ctx.space.rva(set)
}

pub(crate) const CALL_CUT: &str =
    "call taken not to return: after it the code runs into another function with a frame on the stack";

/// How the chain leaves `block` for the block that starts at `to`.
fn exit_into(block: &Block, to: u32) -> ChainExit {
    match block.kind() {
        Kind::CondJump if block.payload == to && block.end() == to => ChainExit::Plain,
        Kind::CondJump | Kind::CondFallOut if block.payload == to => ChainExit::Taken,
        Kind::CondJump | Kind::CondTail => ChainExit::NotTaken,
        _ => ChainExit::Plain,
    }
}

/// Whether `bytes` are padding from start to end (an empty range is).
fn only_padding<I: Isa>(bytes: Option<&[u8]>) -> bool {
    let Some(mut bytes) = bytes else { return false };
    while !bytes.is_empty() {
        match I::padding_len(bytes) {
            0 => return false,
            n => bytes = bytes.get(n..).unwrap_or(&[]),
        }
    }
    true
}

/// The strongest fact implied by both.
fn meet(a: RegFact, b: RegFact) -> RegFact {
    // The number of low bits a fact confines the value to.
    let bits = |f: RegFact| match f {
        RegFact::Const(c) => 64 - c.leading_zeros() as u8,
        RegFact::Zext(n) => n,
        RegFact::Unknown => 64,
    };
    match bits(a).max(bits(b)) {
        _ if a == b => a,
        n if n < 64 => RegFact::Zext(n),
        _ => RegFact::Unknown,
    }
}

struct Checker<'s, 'c, 'a, I: Isa> {
    ctx: &'c Ctx<'a>,
    starts: &'s PagedBits,
    covered: &'s PagedBits,
    overlay: &'s PagedBits,
    tables: &'s [TableRec],
    entry: u32,
    candidate: bool,
    /// Where the function's own stretch of code ends, once it was looked up.
    reach: &'s mut Option<u32>,
    sweep: &'s mut Sweep,
    weak_hits: &'s mut Vec<u32>,
    _isa: PhantomData<I>,
}

impl<I: Isa> TargetCheck for Checker<'_, '_, '_, I> {
    fn plausible_target(&mut self, va: u64, strict: bool) -> bool {
        let ctx = self.ctx;
        let Some(rva) = ctx.space.code_rva(va) else { return false };
        let owned = self.candidate && (ctx.frozen.get(rva) || self.overlay.get(rva));
        if owned || ctx.foreign_part(rva, self.entry) || ctx.data_boundary(rva, rva + 1).is_some() {
            return false;
        }
        if strict {
            // A table without a proven bound may only lead into the function's own stretch of
            // code: from its entry to the next function. What lies beyond an array of code
            // pointers is often the next array, of another function.
            let reach = *self.reach.get_or_insert_with(|| {
                let limit = self.entry.saturating_add(STRICT_REACH);
                ctx.entries.next_set(self.entry + 1, limit).unwrap_or(limit)
            });
            if rva < self.entry || rva >= reach || !self.sweep.is_boundary::<I>(ctx, self.entry, rva) {
                return false;
            }
        }
        if rva != self.entry && ctx.entries.get(rva) {
            if strict || ctx.strong.get(rva) {
                return false;
            }
            self.weak_hits.push(rva);
            return true;
        }
        if self.starts.get(rva) {
            return true;
        }
        if self.covered.get(rva) {
            return false;
        }
        let Some(bytes) = ctx.space.bytes_from(rva) else { return false };
        I::cursor(bytes, va).step().flow != Flow::Invalid
    }

    fn next_table(&self, table_va: u64) -> Option<u64> {
        self.tables.iter().map(|t| t.table_va).filter(|&va| va > table_va).min()
    }

    fn unproven_tables(&self) -> bool {
        self.ctx.unproven_tables
    }

    fn function_entry(&self, va: u64) -> bool {
        // Named, called, or an entry that is entered with an empty frame (not a fragment).
        let ctx = self.ctx;
        ctx.space.code_rva(va).is_some_and(|rva| {
            ctx.strong.get(rva) || (ctx.entries.get(rva) && !ctx.entry_depth.contains_key(&rva))
        })
    }
}

/// The instruction boundaries of the straight decode from a function's entry, computed as far
/// as they are asked for. Entries of a table without a proven bound must be among them: an
/// entry read past the real end of such a table (from the next table, with the wrong base) is
/// an arbitrary address near the function's code and rarely one of its boundaries.
struct Sweep {
    starts: PagedBits,
    /// The sweep covers `[from, to)`; `NONE` before it began.
    from: u32,
    to: u32,
    /// The sweep met bytes that do not decode and cannot go further.
    stuck: bool,
}

/// How far past its current end one query may extend the sweep.
const SWEEP_STEP: u32 = 1 << 20;

impl Sweep {
    fn reset(&mut self) {
        self.starts.reset();
        (self.from, self.to, self.stuck) = (NONE, NONE, false);
    }

    fn is_boundary<I: Isa>(&mut self, ctx: &Ctx<'_>, entry: u32, rva: u32) -> bool {
        if self.from == NONE {
            (self.from, self.to) = (entry, entry);
        }
        if rva >= self.to && !self.stuck && rva - self.to < SWEEP_STEP {
            let Some(bytes) = ctx.space.bytes_from(self.to) else { return false };
            let mut cursor = I::cursor(bytes, ctx.space.va(self.to));
            while self.to <= rva {
                self.starts.set(self.to);
                match cursor.step() {
                    step if step.flow == Flow::Invalid => {
                        self.stuck = true;
                        break;
                    }
                    step => self.to += step.len,
                }
            }
        }
        rva < self.to && self.starts.get(rva)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn meet_of_facts() {
        use RegFact::*;
        assert_eq!(meet(Const(5), Const(5)), Const(5));
        assert_eq!(meet(Const(5), Const(6)), Zext(3));
        assert_eq!(meet(Const(5), Zext(32)), Zext(32));
        assert_eq!(meet(Zext(8), Zext(32)), Zext(32));
        assert_eq!(meet(Const(0x1ff), Zext(8)), Zext(9));
        assert_eq!(meet(Const(1 << 40), Zext(32)), Zext(41));
        assert_eq!(meet(Const(u64::MAX), Zext(32)), Unknown);
        assert_eq!(meet(Const(1 << 40), Const(1 << 40)), Const(1 << 40));
        assert_eq!(meet(Unknown, Const(1)), Unknown);
        assert_eq!(meet(Zext(32), Zext(32)), Zext(32));
    }
}
