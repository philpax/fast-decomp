//! The function container: instructions, blocks, edges, sites and the pools they refer to.
//!
//! Everything is index-based and lives in a handful of vectors, so a `Function` can be
//! [`clear`](Function::clear)ed and reused without giving memory back. The layout is described in
//! `docs/internals/IR.md` ("Data model").

use fd_core::{IdxVec, ListRef, Va, define_id};

use crate::ops::{
    FToIMode, FloatCC, IntCC, MemEffect, MinMaxKind, Op, RoundMode, Shape, TrapKind, UndefReason,
};
use crate::{IsaDesc, Lane, RegId, RegSet, Sub, Ty, UnknownReason, Value};

define_id! {
    /// An instruction, and at the same time the value it produces.
    pub struct Inst = "v";
}

define_id! {
    /// A basic block.
    pub struct Block = "b";
}

define_id! {
    /// A successor edge of a terminator: target block, block arguments, switch case value.
    pub struct Edge = "e";
}

define_id! {
    /// A site: the register read list, write set and call facts of an effect instruction.
    pub struct Site = "s";
}

/// The provenance of an instruction that comes from no machine instruction.
pub const SYNTHETIC: Va = Va(u64::MAX);

/// Which of the two forms a function is in.
#[derive(Clone, Copy, PartialEq, Eq, Hash, Debug)]
pub enum Form {
    /// Lifter output: registers are read and written with `GetReg`/`SetReg`.
    Register,
    /// After SSA construction: block parameters, `EntryReg`, snapshots as operands.
    Ssa,
}

/// One instruction: 16 bytes. `args` holds inline operands, an aux word, an immediate or a range
/// of the operand pool depending on the op's [`Shape`]; use the accessors.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
#[repr(C)]
pub struct InstData {
    pub op: Op,
    pub sub: Sub,
    pub ty: Ty,
    args: [Inst; 3],
}

const ZERO: Inst = Inst::from_u32(0);

impl InstData {
    /// An instruction without value operands. `aux` is the op's aux word (0 when it has none).
    pub const fn nullary(op: Op, sub: Sub, ty: Ty, aux: u32) -> InstData {
        InstData { op, sub, ty, args: [ZERO, ZERO, Inst::from_u32(aux)] }
    }

    /// `Const`: the low `ty` bits of `imm`, zero-extended when `ty` is wider than 64 bits.
    pub const fn konst(ty: Ty, imm: u64) -> InstData {
        let imm = if ty.bits() < 64 { imm & ((1 << ty.bits()) - 1) } else { imm };
        let args = [Inst::from_u32(imm as u32), Inst::from_u32((imm >> 32) as u32), ZERO];
        InstData { op: Op::Const, sub: Sub::NONE, ty, args }
    }

    /// `undef.clobber reg` of type `ty` (the register's width).
    pub const fn clobbered(reg: RegId, ty: Ty) -> InstData {
        let sub = Sub::kind_only(UndefReason::Clobber as u8);
        InstData::nullary(Op::Undef, sub, ty, reg.0 as u32)
    }

    pub const fn unary(op: Op, sub: Sub, ty: Ty, a: Inst, aux: u32) -> InstData {
        InstData { op, sub, ty, args: [a, ZERO, Inst::from_u32(aux)] }
    }

    pub const fn binary(op: Op, sub: Sub, ty: Ty, a: Inst, b: Inst, aux: u32) -> InstData {
        InstData { op, sub, ty, args: [a, b, Inst::from_u32(aux)] }
    }

    pub const fn ternary(op: Op, sub: Sub, ty: Ty, a: Inst, b: Inst, c: Inst) -> InstData {
        InstData { op, sub, ty, args: [a, b, c] }
    }

    /// The aux word: bit offset (`Extract`, `Insert`), register (`GetReg`, `SetReg`, `EntryReg`,
    /// `CallDef`, `EffectDef`, `undef.clobber`), site, intrinsic id, result index, pool index (`ConstWide`,
    /// `Shuffle`). Meaningless for ops with three operands and for `Const`.
    #[inline]
    pub const fn aux(&self) -> u32 {
        self.args[2].as_u32()
    }

    /// The immediate of a `Const`.
    #[inline]
    pub const fn imm(&self) -> u64 {
        self.args[0].as_u32() as u64 | (self.args[1].as_u32() as u64) << 32
    }

    /// The register of `GetReg`, `SetReg`, `EntryReg`, `CallDef`, `EffectDef`, `undef.clobber`.
    #[inline]
    pub const fn reg(&self) -> RegId {
        RegId(self.aux() as u16)
    }

    /// The site of an op with [`Op::has_site`].
    #[inline]
    pub const fn site(&self) -> Site {
        Site::from_u32(self.aux())
    }

    #[inline]
    pub const fn lane(&self) -> Lane {
        self.sub.lane()
    }

    pub fn int_cc(&self) -> IntCC {
        IntCC::from_raw(self.sub.kind()).unwrap_or(IntCC::Eq)
    }

    pub fn float_cc(&self) -> FloatCC {
        FloatCC::from_raw(self.sub.kind()).unwrap_or(FloatCC::Oeq)
    }

    pub fn min_max_kind(&self) -> MinMaxKind {
        MinMaxKind::from_raw(self.sub.kind()).unwrap_or(MinMaxKind::X86)
    }

    pub fn round_mode(&self) -> RoundMode {
        RoundMode::from_raw(self.sub.kind()).unwrap_or(RoundMode::NearestEven)
    }

    pub fn ftoi_mode(&self) -> FToIMode {
        FToIMode::from_raw(self.sub.kind()).unwrap_or(FToIMode::new(RoundMode::NearestEven, false))
    }

    pub fn trap_kind(&self) -> TrapKind {
        TrapKind::from_raw(self.sub.kind()).unwrap_or(TrapKind::Other)
    }

    pub fn undef_reason(&self) -> UndefReason {
        UndefReason::from_raw(self.sub.kind()).unwrap_or(UndefReason::Other)
    }
}

#[derive(Clone, Copy, Debug)]
struct InstNode {
    prev: Inst,
    next: Inst,
    block: Block,
}

const DETACHED: InstNode = InstNode { prev: Inst::NONE, next: Inst::NONE, block: Block::NONE };

#[derive(Clone, Copy, Debug)]
struct BlockData {
    first: Inst,
    last: Inst,
    params: u32,
    removed: bool,
}

/// A successor edge.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct EdgeData {
    /// The selector value of a `Switch` case edge; 0 for every other edge.
    pub case: u64,
    pub target: Block,
    args_start: u32,
    args_len: u16,
    args_cap: u16,
}

/// What an effect instruction (`Call`, `Unknown`, `Return`, `TailCall`, `IndirectJump`) reads and
/// writes besides its operands. The ordered read list is stored in the function
/// ([`Function::site_reads`]).
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct SiteData {
    /// `Call`/`TailCall`: the callee when it is known statically.
    pub target: Option<Va>,
    /// `Call`, `Unknown`: registers the instruction gives a meaningful new value (a call's
    /// result registers; an unknown effect's write set), read through `CallDef`/`EffectDef`.
    /// Empty for terminators.
    pub writes: RegSet,
    /// `Call`, `Unknown`: registers the instruction leaves holding nothing meaningful: after it,
    /// each one holds `undef.clobber r` (premise P1). Disjoint from `writes`; empty for
    /// terminators.
    pub clobbers: RegSet,
    /// `Call`, `Unknown`: what may happen to memory.
    pub mem: MemEffect,
    /// `Unknown`: why.
    pub reason: UnknownReason,
    /// `Call`: the callee does not return.
    pub noreturn: bool,
    /// `Return`: immediate stack cleanup in addition to popping the return address.
    pub return_pop: u16,
    reads: ListRef,
}

impl SiteData {
    /// A call site: optional static target, the registers the callee writes, nothing clobbered
    /// (see [`with_clobbers`](Self::with_clobbers)); memory is read and written.
    pub const fn call(target: Option<Va>, noreturn: bool, writes: RegSet) -> SiteData {
        let (mem, reason) = (MemEffect::ReadWrite, UnknownReason::Other);
        let clobbers = RegSet::EMPTY;
        SiteData { target, writes, clobbers, mem, reason, noreturn, return_pop: 0, reads: ListRef::EMPTY }
    }

    /// The site of an `Unknown` effect.
    pub const fn unknown(reason: UnknownReason, mem: MemEffect, writes: RegSet) -> SiteData {
        let clobbers = RegSet::EMPTY;
        SiteData {
            target: None,
            writes,
            clobbers,
            mem,
            reason,
            noreturn: false,
            return_pop: 0,
            reads: ListRef::EMPTY,
        }
    }

    /// The site of a `Return`, `TailCall` or `IndirectJump`.
    pub const fn exit(target: Option<Va>) -> SiteData {
        let (mem, reason) = (MemEffect::None, UnknownReason::Other);
        let (writes, clobbers) = (RegSet::EMPTY, RegSet::EMPTY);
        SiteData {
            target,
            writes,
            clobbers,
            mem,
            reason,
            noreturn: false,
            return_pop: 0,
            reads: ListRef::EMPTY,
        }
    }

    /// The same site with `clobbers` as its clobber set; those registers leave the write set,
    /// which keeps the two disjoint.
    pub const fn with_clobbers(mut self, clobbers: RegSet) -> SiteData {
        self.writes = self.writes.difference(clobbers);
        self.clobbers = clobbers;
        self
    }
}

/// One function in register or SSA form.
#[derive(Clone, Debug)]
pub struct Function {
    isa: &'static IsaDesc,
    /// Which form the function is in. Set by whoever changes it (the SSA builder).
    pub form: Form,
    /// The function's address, for display.
    pub va: Va,
    entry: Block,
    insts: IdxVec<Inst, InstData>,
    nodes: IdxVec<Inst, InstNode>,
    vas: IdxVec<Inst, Va>,
    blocks: IdxVec<Block, BlockData>,
    pool: Vec<Inst>,
    edges: IdxVec<Edge, EdgeData>,
    sites: IdxVec<Site, SiteData>,
    reg_lists: Vec<RegId>,
    wide: Vec<u64>,
    shuffles: Vec<u8>,
    live_insts: u32,
    live_blocks: u32,
    scratch_insts: Vec<Inst>,
    scratch_blocks: Vec<Block>,
    scratch_args: Vec<Inst>,
}

impl Function {
    /// An empty register-form function for `isa`.
    pub fn new(isa: &'static IsaDesc) -> Function {
        Function {
            isa,
            form: Form::Register,
            va: Va(0),
            entry: Block::NONE,
            insts: IdxVec::new(),
            nodes: IdxVec::new(),
            vas: IdxVec::new(),
            blocks: IdxVec::new(),
            pool: Vec::new(),
            edges: IdxVec::new(),
            sites: IdxVec::new(),
            reg_lists: Vec::new(),
            wide: Vec::new(),
            shuffles: Vec::new(),
            live_insts: 0,
            live_blocks: 0,
            scratch_insts: Vec::new(),
            scratch_blocks: Vec::new(),
            scratch_args: Vec::new(),
        }
    }

    /// Empties the function (register form, no blocks) and keeps every allocation.
    pub fn clear(&mut self) {
        self.form = Form::Register;
        self.va = Va(0);
        self.entry = Block::NONE;
        self.insts.clear();
        self.nodes.clear();
        self.vas.clear();
        self.blocks.clear();
        self.pool.clear();
        self.edges.clear();
        self.sites.clear();
        self.reg_lists.clear();
        self.wide.clear();
        self.shuffles.clear();
        self.live_insts = 0;
        self.live_blocks = 0;
    }

    /// [`clear`](Self::clear), then switch to another instruction set.
    pub fn reset(&mut self, isa: &'static IsaDesc) {
        self.clear();
        self.isa = isa;
    }

    #[inline]
    pub fn isa(&self) -> &'static IsaDesc {
        self.isa
    }

    /// Bytes of heap memory currently reserved by the function's vectors.
    pub fn allocated_bytes(&self) -> usize {
        use core::mem::size_of;
        self.insts.capacity() * size_of::<InstData>()
            + self.nodes.capacity() * size_of::<InstNode>()
            + self.vas.capacity() * size_of::<Va>()
            + self.blocks.capacity() * size_of::<BlockData>()
            + self.pool.capacity() * size_of::<Inst>()
            + self.edges.capacity() * size_of::<EdgeData>()
            + self.sites.capacity() * size_of::<SiteData>()
            + self.reg_lists.capacity() * size_of::<RegId>()
            + self.wide.capacity() * size_of::<u64>()
            + self.shuffles.capacity()
    }

    // ---- blocks ----

    /// The entry block ([`Block::NONE`] while the function is empty).
    #[inline]
    pub fn entry(&self) -> Block {
        self.entry
    }

    pub fn set_entry(&mut self, block: Block) {
        self.entry = block;
    }

    /// Adds an empty block. The first block added becomes the entry.
    pub fn add_block(&mut self) -> Block {
        let block =
            self.blocks.push(BlockData { first: Inst::NONE, last: Inst::NONE, params: 0, removed: false });
        if self.entry.is_none() {
            self.entry = block;
        }
        self.live_blocks += 1;
        block
    }

    /// Removes `block` and every instruction in it. Edges to it must be redirected by the caller.
    pub fn remove_block(&mut self, block: Block) {
        let mut cursor = self.blocks[block].first;
        while let Some(inst) = cursor.expand() {
            cursor = self.nodes[inst].next;
            self.nodes[inst] = DETACHED;
            self.insts[inst] = InstData::nullary(Op::Nop, Sub::NONE, Ty::VOID, 0);
            self.live_insts -= 1;
        }
        self.blocks[block] = BlockData { first: Inst::NONE, last: Inst::NONE, params: 0, removed: true };
        self.live_blocks -= 1;
    }

    /// Number of block ids ever allocated (removed blocks included): the size for per-block tables.
    #[inline]
    pub fn num_blocks(&self) -> usize {
        self.blocks.len()
    }

    /// Number of blocks not removed.
    #[inline]
    pub fn num_live_blocks(&self) -> usize {
        self.live_blocks as usize
    }

    #[inline]
    pub fn is_block_live(&self, block: Block) -> bool {
        self.blocks.get(block).is_some_and(|b| !b.removed)
    }

    /// Live blocks by increasing id.
    pub fn blocks(&self) -> impl Iterator<Item = Block> + '_ {
        self.blocks.iter_enumerated().filter(|(_, data)| !data.removed).map(|(block, _)| block)
    }

    #[inline]
    pub fn first_inst(&self, block: Block) -> Option<Inst> {
        self.blocks[block].first.expand()
    }

    #[inline]
    pub fn last_inst(&self, block: Block) -> Option<Inst> {
        self.blocks[block].last.expand()
    }

    /// The block's last instruction when it is a terminator.
    pub fn terminator(&self, block: Block) -> Option<Inst> {
        self.last_inst(block).filter(|&inst| self.insts[inst].op.is_terminator())
    }

    /// The instructions of `block` in order, parameters first.
    pub fn block_insts(&self, block: Block) -> InstIter<'_> {
        InstIter { nodes: &self.nodes, next: self.blocks[block].first }
    }

    /// Number of parameters of `block`.
    #[inline]
    pub fn num_params(&self, block: Block) -> usize {
        self.blocks[block].params as usize
    }

    /// The `Param` instructions of `block`, in order.
    pub fn block_params(&self, block: Block) -> impl Iterator<Item = Inst> + '_ {
        self.block_insts(block).take(self.blocks[block].params as usize)
    }

    /// Appends a parameter of type `ty` to `block` (after its existing parameters).
    pub fn add_param(&mut self, block: Block, ty: Ty) -> Inst {
        let inst = self.create_inst(InstData::nullary(Op::Param, Sub::NONE, ty, 0), SYNTHETIC);
        let before = self.block_insts(block).nth(self.blocks[block].params as usize);
        match before {
            Some(at) => self.insert_before(inst, at),
            None => self.append(block, inst),
        }
        self.blocks[block].params += 1;
        inst
    }

    /// [`add_param`](Self::add_param) in constant time, for a caller that keeps track of the
    /// block's last parameter: `last` is that parameter, or `None` when the block has none.
    pub fn add_param_after(&mut self, block: Block, ty: Ty, last: Option<Inst>) -> Inst {
        let inst = self.create_inst(InstData::nullary(Op::Param, Sub::NONE, ty, 0), SYNTHETIC);
        match (last, self.blocks[block].first.expand()) {
            (Some(last), _) => {
                debug_assert!(self.insts[last].op == Op::Param && self.nodes[last].block == block);
                self.insert_after(inst, last);
            }
            (None, Some(first)) => {
                debug_assert_eq!(self.blocks[block].params, 0);
                self.insert_before(inst, first);
            }
            (None, None) => self.append(block, inst),
        }
        self.blocks[block].params += 1;
        inst
    }

    /// Removes the parameter `param` from its block. The caller removes the matching argument
    /// from every incoming edge ([`edge_remove_arg`](Self::edge_remove_arg)).
    pub fn remove_param(&mut self, param: Inst) {
        debug_assert_eq!(self.insts[param].op, Op::Param);
        let block = self.nodes[param].block;
        self.remove(param);
        self.blocks[block].params -= 1;
    }

    /// Successor edges of `block`'s terminator (none when the block has no terminator yet).
    pub fn block_succs(&self, block: Block) -> impl Iterator<Item = Edge> + use<> {
        self.block_succ_range(block).map(Edge::from_u32)
    }

    /// The ids of [`block_succs`](Self::block_succs): successor edges are numbered
    /// consecutively.
    pub fn block_succ_range(&self, block: Block) -> core::ops::Range<u32> {
        self.terminator(block).map_or(0..0, |inst| self.succ_range(inst))
    }

    // ---- instructions ----

    /// Number of instruction ids ever allocated (removed ones included): the size for
    /// per-instruction tables.
    #[inline]
    pub fn num_insts(&self) -> usize {
        self.insts.len()
    }

    /// Number of instructions currently in a block.
    #[inline]
    pub fn num_live_insts(&self) -> usize {
        self.live_insts as usize
    }

    #[inline]
    pub fn inst(&self, inst: Inst) -> &InstData {
        &self.insts[inst]
    }

    #[inline]
    pub fn op(&self, inst: Inst) -> Op {
        self.insts[inst].op
    }

    #[inline]
    pub fn ty(&self, inst: Inst) -> Ty {
        self.insts[inst].ty
    }

    /// The address of the machine instruction `inst` came from, or [`SYNTHETIC`].
    #[inline]
    pub fn inst_va(&self, inst: Inst) -> Va {
        self.vas[inst]
    }

    pub fn set_inst_va(&mut self, inst: Inst, va: Va) {
        self.vas[inst] = va;
    }

    /// The block containing `inst`; `None` for a removed or not yet inserted instruction.
    #[inline]
    pub fn inst_block(&self, inst: Inst) -> Option<Block> {
        self.nodes[inst].block.expand()
    }

    #[inline]
    pub fn next_inst(&self, inst: Inst) -> Option<Inst> {
        self.nodes[inst].next.expand()
    }

    #[inline]
    pub fn prev_inst(&self, inst: Inst) -> Option<Inst> {
        self.nodes[inst].prev.expand()
    }

    /// Whether deleting `inst` when nothing uses it leaves the function's behaviour unchanged:
    /// pure ops that cannot trap, projections, and intrinsics the ISA declares pure. Everything
    /// else has an effect of its own (state, memory, traps, control flow) or, like `Param` and a
    /// possibly trapping division, needs more than a look at the instruction.
    pub fn is_removable_when_unused(&self, inst: Inst) -> bool {
        let data = &self.insts[inst];
        match data.op {
            Op::CallDef | Op::EffectDef | Op::Result => true,
            Op::Intrinsic => self.isa.intrinsics.get(data.aux() as usize).is_some_and(|desc| desc.pure),
            op => op.is_pure() && !op.may_trap(),
        }
    }

    /// The direct value operands of `inst` (block arguments on its edges are not included; see
    /// [`for_each_use`](Self::for_each_use)).
    #[inline]
    pub fn args(&self, inst: Inst) -> &[Inst] {
        let data = &self.insts[inst];
        match data.op.inline_args() {
            crate::ops::VARIADIC_ARGS => &self.pool[data.args[0].index()..][..data.args[1].index()],
            n => &data.args[..usize::from(n)],
        }
    }

    #[inline]
    pub fn args_mut(&mut self, inst: Inst) -> &mut [Inst] {
        let data = &mut self.insts[inst];
        match data.op.inline_args() {
            crate::ops::VARIADIC_ARGS => &mut self.pool[data.args[0].index()..][..data.args[1].index()],
            n => &mut data.args[..usize::from(n)],
        }
    }

    fn succ_range(&self, inst: Inst) -> core::ops::Range<u32> {
        let data = &self.insts[inst];
        let [_, b, c] = data.args.map(Inst::as_u32);
        match data.op.shape() {
            Shape::Jump => c..c + 1,
            Shape::Branch => b..b + 2,
            Shape::Switch => b..b + c,
            _ => 0..0,
        }
    }

    /// The successor edges of a terminator, in order: `Jump`: one; `Branch`: taken, not taken;
    /// `Switch`: the cases, then the default. Empty for every other instruction.
    pub fn succ_edges(
        &self,
        inst: Inst,
    ) -> impl DoubleEndedIterator<Item = Edge> + ExactSizeIterator + use<> {
        self.succ_range(inst).map(Edge::from_u32)
    }

    /// Calls `f` with every value `inst` uses: its operands, then the arguments on its edges.
    #[inline]
    pub fn for_each_use(&self, inst: Inst, mut f: impl FnMut(Inst)) {
        for &arg in self.args(inst) {
            f(arg);
        }
        for edge in self.succ_range(inst) {
            for &arg in self.edge_args(Edge::from_u32(edge)) {
                f(arg);
            }
        }
    }

    /// Replaces every value `inst` uses (operands and edge arguments) by `f` of it.
    pub fn map_uses(&mut self, inst: Inst, mut f: impl FnMut(Inst) -> Inst) {
        for arg in self.args_mut(inst) {
            *arg = f(*arg);
        }
        for edge in self.succ_range(inst) {
            for arg in self.edge_args_mut(Edge::from_u32(edge)) {
                *arg = f(*arg);
            }
        }
    }

    /// Creates an instruction that is not yet in a block.
    #[inline]
    pub fn create_inst(&mut self, data: InstData, va: Va) -> Inst {
        self.nodes.push(DETACHED);
        self.vas.push(va);
        self.insts.push(data)
    }

    /// Creates an instruction at the end of `block`.
    #[inline]
    pub fn push_inst(&mut self, block: Block, data: InstData, va: Va) -> Inst {
        let inst = self.create_inst(data, va);
        self.append(block, inst);
        inst
    }

    /// Links the detached instruction `inst` at the end of `block`.
    #[inline]
    pub fn append(&mut self, block: Block, inst: Inst) {
        debug_assert!(self.nodes[inst].block.is_none());
        let last = self.blocks[block].last;
        self.nodes[inst] = InstNode { prev: last, next: Inst::NONE, block };
        match last.expand() {
            Some(last) => self.nodes[last].next = inst,
            None => self.blocks[block].first = inst,
        }
        self.blocks[block].last = inst;
        self.live_insts += 1;
    }

    /// Links the detached instruction `inst` just before `at`.
    pub fn insert_before(&mut self, inst: Inst, at: Inst) {
        debug_assert!(self.nodes[inst].block.is_none());
        let InstNode { prev, block, .. } = self.nodes[at];
        self.nodes[inst] = InstNode { prev, next: at, block };
        self.nodes[at].prev = inst;
        match prev.expand() {
            Some(prev) => self.nodes[prev].next = inst,
            None => self.blocks[block].first = inst,
        }
        self.live_insts += 1;
    }

    /// Links the detached instruction `inst` just after `at`.
    pub fn insert_after(&mut self, inst: Inst, at: Inst) {
        debug_assert!(self.nodes[inst].block.is_none());
        let InstNode { next, block, .. } = self.nodes[at];
        self.nodes[inst] = InstNode { prev: at, next, block };
        self.nodes[at].next = inst;
        match next.expand() {
            Some(next) => self.nodes[next].prev = inst,
            None => self.blocks[block].last = inst,
        }
        self.live_insts += 1;
    }

    /// Unlinks `inst` from its block and keeps its data, so that it can be inserted elsewhere.
    pub fn detach(&mut self, inst: Inst) {
        let InstNode { prev, next, block } = self.nodes[inst];
        debug_assert!(block.is_some());
        match prev.expand() {
            Some(prev) => self.nodes[prev].next = next,
            None => self.blocks[block].first = next,
        }
        match next.expand() {
            Some(next) => self.nodes[next].prev = prev,
            None => self.blocks[block].last = prev,
        }
        self.nodes[inst] = DETACHED;
        self.live_insts -= 1;
    }

    /// Removes `inst` from its block for good: its slot becomes a `Nop` tombstone until
    /// [`compact_into`](Self::compact_into). Use [`remove_param`](Self::remove_param) for a `Param`.
    pub fn remove(&mut self, inst: Inst) {
        self.detach(inst);
        self.insts[inst] = InstData::nullary(Op::Nop, Sub::NONE, Ty::VOID, 0);
    }

    /// Overwrites `inst` in place: same id, same position, same provenance, new contents.
    #[inline]
    pub fn replace(&mut self, inst: Inst, data: InstData) {
        self.insts[inst] = data;
    }

    // ---- constructors of instructions that need pool storage ----

    /// A `Variadic` instruction whose operands are `head` followed by `tail` (a call target and
    /// its snapshot, for instance).
    pub fn variadic(&mut self, op: Op, sub: Sub, ty: Ty, head: &[Inst], tail: &[Inst], aux: u32) -> InstData {
        debug_assert_eq!(op.shape(), Shape::Variadic);
        let start = self.pool.len() as u32;
        self.pool.extend_from_slice(head);
        self.pool.extend_from_slice(tail);
        let len = (head.len() + tail.len()) as u32;
        InstData { op, sub, ty, args: [Inst::from_u32(start), Inst::from_u32(len), Inst::from_u32(aux)] }
    }

    /// A new edge to `target` carrying `args`. Edges of one `Branch` or `Switch` must be created
    /// consecutively, in successor order.
    pub fn new_edge(&mut self, target: Block, case: u64, args: &[Inst]) -> Edge {
        let args_start = self.pool.len() as u32;
        self.pool.extend_from_slice(args);
        let len = args.len() as u16;
        self.edges.push(EdgeData { case, target, args_start, args_len: len, args_cap: len })
    }

    /// `Jump` along `edge`.
    pub fn jump_data(edge: Edge) -> InstData {
        InstData::nullary(Op::Jump, Sub::NONE, Ty::VOID, edge.as_u32())
    }

    /// `Branch` on `cond`: `taken` when it is 1, the edge after `taken` when it is 0.
    pub fn branch_data(cond: Inst, taken: Edge) -> InstData {
        let args = [cond, Inst::from_u32(taken.as_u32()), ZERO];
        InstData { op: Op::Branch, sub: Sub::NONE, ty: Ty::VOID, args }
    }

    /// `Switch` on `selector` over `count` consecutive edges starting at `first`; the last one is
    /// the default.
    pub fn switch_data(selector: Inst, first: Edge, count: u32) -> InstData {
        let args = [selector, Inst::from_u32(first.as_u32()), Inst::from_u32(count)];
        InstData { op: Op::Switch, sub: Sub::NONE, ty: Ty::VOID, args }
    }

    // ---- edges ----

    /// Number of edge ids ever allocated (edges of removed terminators included): the size for
    /// per-edge tables.
    #[inline]
    pub fn num_edges(&self) -> usize {
        self.edges.len()
    }

    #[inline]
    pub fn edge(&self, edge: Edge) -> &EdgeData {
        &self.edges[edge]
    }

    #[inline]
    pub fn edge_target(&self, edge: Edge) -> Block {
        self.edges[edge].target
    }

    pub fn set_edge_target(&mut self, edge: Edge, target: Block) {
        self.edges[edge].target = target;
    }

    /// The block arguments `edge` passes to its target's parameters.
    #[inline]
    pub fn edge_args(&self, edge: Edge) -> &[Inst] {
        let data = &self.edges[edge];
        &self.pool[data.args_start as usize..][..data.args_len as usize]
    }

    #[inline]
    pub fn edge_args_mut(&mut self, edge: Edge) -> &mut [Inst] {
        let data = &self.edges[edge];
        &mut self.pool[data.args_start as usize..][..data.args_len as usize]
    }

    /// Appends a block argument to `edge` (amortised constant time).
    pub fn edge_push_arg(&mut self, edge: Edge, arg: Inst) {
        let data = &mut self.edges[edge];
        if data.args_len == data.args_cap {
            let cap = (data.args_cap * 2).max(4);
            let start = self.pool.len();
            self.pool.extend_from_within(
                data.args_start as usize..data.args_start as usize + data.args_len as usize,
            );
            self.pool.resize(start + cap as usize, Inst::NONE);
            data.args_start = start as u32;
            data.args_cap = cap;
        }
        self.pool[data.args_start as usize + data.args_len as usize] = arg;
        data.args_len += 1;
    }

    /// Removes the block argument at `index` from `edge`, shifting the later ones down.
    pub fn edge_remove_arg(&mut self, edge: Edge, index: usize) {
        let data = &mut self.edges[edge];
        let args = &mut self.pool[data.args_start as usize..][..data.args_len as usize];
        args.copy_within(index + 1.., index);
        data.args_len -= 1;
    }

    // ---- sites ----

    /// Stores a site with its ordered register read list.
    pub fn new_site(&mut self, mut data: SiteData, reads: &[RegId]) -> Site {
        data.reads = self.push_reg_list(reads);
        self.sites.push(data)
    }

    fn push_reg_list(&mut self, regs: &[RegId]) -> ListRef {
        let start = self.reg_lists.len() as u32;
        self.reg_lists.extend_from_slice(regs);
        ListRef { start, len: regs.len() as u32 }
    }

    #[inline]
    pub fn site(&self, site: Site) -> &SiteData {
        &self.sites[site]
    }

    /// Like [`site`](Self::site) for an id that may be invalid.
    pub(crate) fn sites_get(&self, site: Site) -> Option<&SiteData> {
        self.sites.get(site)
    }

    /// Mutable access to a site's facts (clobber set, target, `noreturn`, memory effect).
    #[inline]
    pub fn site_mut(&mut self, site: Site) -> &mut SiteData {
        &mut self.sites[site]
    }

    pub fn num_sites(&self) -> usize {
        self.sites.len()
    }

    /// The registers the site's instruction reads, in snapshot order.
    #[inline]
    pub fn site_reads(&self, site: Site) -> &[RegId] {
        let list = self.sites[site].reads;
        &self.reg_lists[list.start as usize..][..list.len()]
    }

    /// Replaces the site's read list. In SSA form the caller rewrites the instruction's snapshot
    /// operands to match.
    pub fn set_site_reads(&mut self, site: Site, reads: &[RegId]) {
        self.sites[site].reads = self.push_reg_list(reads);
    }

    // ---- constants and tables ----

    /// A constant instruction of value `value`: `Const` when it fits 64 bits, `ConstWide` otherwise.
    pub fn const_data(&mut self, value: &Value) -> InstData {
        match value.to_u64() {
            Some(imm) => InstData::konst(value.ty(), imm),
            None => {
                let index = self.wide.len() as u32;
                self.wide.extend_from_slice(&value.limbs()[..value.bits().div_ceil(64) as usize]);
                InstData::nullary(Op::ConstWide, Sub::NONE, value.ty(), index)
            }
        }
    }

    /// The value of a `Const` or `ConstWide` instruction.
    pub fn const_value(&self, inst: Inst) -> Option<Value> {
        let data = &self.insts[inst];
        match data.op {
            Op::Const => Some(Value::from_limbs(data.ty, &[data.imm()])),
            Op::ConstWide => {
                let limbs =
                    self.wide.get(data.aux() as usize..)?.get(..data.ty.bits().div_ceil(64) as usize)?;
                Some(Value::from_limbs(data.ty, limbs))
            }
            _ => None,
        }
    }

    /// The value of a constant instruction that fits 64 bits.
    pub fn const_u64(&self, inst: Inst) -> Option<u64> {
        let data = &self.insts[inst];
        match data.op {
            Op::Const => Some(data.imm()),
            Op::ConstWide => self.const_value(inst)?.to_u64(),
            _ => None,
        }
    }

    /// Stores a shuffle lane table and returns the aux word for a `Shuffle` instruction.
    pub fn new_shuffle_table(&mut self, table: &[u8]) -> u32 {
        let index = self.shuffles.len() as u32;
        self.shuffles.extend_from_slice(table);
        index
    }

    /// The lane table of a `Shuffle` instruction: one entry per result lane. Empty when the
    /// instruction is malformed.
    pub fn shuffle_table(&self, inst: Inst) -> &[u8] {
        let data = &self.insts[inst];
        let lane = data.lane().bits();
        if data.op != Op::Shuffle || lane == 0 {
            return &[];
        }
        let lanes = (data.ty.bits() / lane) as usize;
        self.shuffles.get(data.aux() as usize..).and_then(|t| t.get(..lanes)).unwrap_or(&[])
    }

    // ---- whole-function operations ----

    /// Writes a compacted copy of `self` into `out`: live blocks and instructions only, numbered
    /// densely in layout order, with every pool rebuilt without garbage.
    pub fn compact_into(&self, out: &mut Function) {
        out.reset(self.isa);
        out.form = self.form;
        out.va = self.va;
        let mut inst_map = core::mem::take(&mut out.scratch_insts);
        let mut block_map = core::mem::take(&mut out.scratch_blocks);
        inst_map.clear();
        inst_map.resize(self.insts.len(), Inst::NONE);
        block_map.clear();
        block_map.resize(self.blocks.len(), Block::NONE);
        let mut next = 0;
        for block in self.blocks() {
            block_map[block.index()] = out.add_block();
            out.blocks[block_map[block.index()]].params = self.blocks[block].params;
            for inst in self.block_insts(block) {
                inst_map[inst.index()] = Inst::from_u32(next);
                next += 1;
            }
        }
        out.entry = self.entry.expand().map_or(Block::NONE, |entry| block_map[entry.index()]);
        let map = |inst: Inst| inst_map.get(inst.index()).copied().unwrap_or(Inst::NONE);
        let mut args = core::mem::take(&mut out.scratch_args);
        for block in self.blocks() {
            for inst in self.block_insts(block) {
                let old = self.insts[inst];
                let mut data = old;
                args.clear();
                args.extend(self.args(inst).iter().map(|&arg| map(arg)));
                match old.op.shape() {
                    Shape::Nullary => {}
                    Shape::Fixed(_) | Shape::Branch | Shape::Switch => {
                        data.args[..args.len()].copy_from_slice(&args)
                    }
                    Shape::Variadic => data = out.variadic(old.op, old.sub, old.ty, &args, &[], old.aux()),
                    Shape::Jump => {}
                }
                let edges = self.succ_range(inst);
                let first_edge = out.edges.next_id();
                for edge in edges.clone().map(Edge::from_u32) {
                    let edge_data = self.edges[edge];
                    args.clear();
                    args.extend(self.edge_args(edge).iter().map(|&arg| map(arg)));
                    out.new_edge(block_map[edge_data.target.index()], edge_data.case, &args);
                }
                match old.op.shape() {
                    Shape::Jump => data.args[2] = Inst::from_u32(first_edge.as_u32()),
                    Shape::Branch | Shape::Switch => data.args[1] = Inst::from_u32(first_edge.as_u32()),
                    _ => {}
                }
                if old.op.has_site() {
                    let site = old.site();
                    let new_site = out.new_site(self.sites[site], self.site_reads(site));
                    data.args[2] = Inst::from_u32(new_site.as_u32());
                }
                match old.op {
                    Op::ConstWide => {
                        if let Some(value) = self.const_value(inst) {
                            data.args[2] = Inst::from_u32(out.wide.len() as u32);
                            out.wide.extend_from_slice(&value.limbs()[..old.ty.bits().div_ceil(64) as usize]);
                        }
                    }
                    Op::Shuffle => {
                        data.args[2] = Inst::from_u32(out.new_shuffle_table(self.shuffle_table(inst)))
                    }
                    _ => {}
                }
                out.push_inst(block_map[block.index()], data, self.vas[inst]);
            }
        }
        out.scratch_insts = inst_map;
        out.scratch_blocks = block_map;
        out.scratch_args = args;
    }

    /// Structural equality: same form, address, live blocks and instructions in the same order
    /// with the same contents, up to the numbering of instructions, blocks, edges and sites.
    pub fn structural_eq(&self, other: &Function) -> bool {
        if !core::ptr::eq(self.isa, other.isa) || self.form != other.form || self.va != other.va {
            return false;
        }
        if self.live_blocks != other.live_blocks || self.live_insts != other.live_insts {
            return false;
        }
        // Pair blocks and instructions by position, then compare contents through the pairing.
        let mut block_map = vec![Block::NONE; self.blocks.len()];
        let mut inst_map = vec![Inst::NONE; self.insts.len()];
        for (a, b) in self.blocks().zip(other.blocks()) {
            block_map[a.index()] = b;
            if self.blocks[a].params != other.blocks[b].params {
                return false;
            }
            let (mut xs, mut ys) = (self.block_insts(a), other.block_insts(b));
            loop {
                match (xs.next(), ys.next()) {
                    (Some(x), Some(y)) => inst_map[x.index()] = y,
                    (None, None) => break,
                    _ => return false,
                }
            }
        }
        if self.entry.expand().map(|b| block_map[b.index()]) != other.entry.expand() {
            return false;
        }
        let same_values = |xs: &[Inst], ys: &[Inst]| {
            xs.len() == ys.len()
                && xs
                    .iter()
                    .zip(ys)
                    .all(|(&x, &y)| inst_map.get(x.index()).copied().unwrap_or(Inst::NONE) == y)
        };
        for a in self.blocks() {
            for x in self.block_insts(a) {
                let y = inst_map[x.index()];
                let (dx, dy) = (self.insts[x], other.insts[y]);
                if (dx.op, dx.sub, dx.ty) != (dy.op, dy.sub, dy.ty) || self.vas[x] != other.vas[y] {
                    return false;
                }
                if !same_values(self.args(x), other.args(y)) {
                    return false;
                }
                let (ex, ey) = (self.succ_range(x), other.succ_range(y));
                if ex.len() != ey.len() {
                    return false;
                }
                for (e, f) in ex.map(Edge::from_u32).zip(ey.map(Edge::from_u32)) {
                    let (de, df) = (self.edges[e], other.edges[f]);
                    let same_target = block_map[de.target.index()] == df.target;
                    if !same_target
                        || de.case != df.case
                        || !same_values(self.edge_args(e), other.edge_args(f))
                    {
                        return false;
                    }
                }
                let same_aux = if dx.op.has_site() {
                    let (sx, sy) = (self.sites[dx.site()], other.sites[dy.site()]);
                    (sx.target, sx.writes, sx.clobbers, sx.mem, sx.reason, sx.noreturn)
                        == (sy.target, sy.writes, sy.clobbers, sy.mem, sy.reason, sy.noreturn)
                        && self.site_reads(dx.site()) == other.site_reads(dy.site())
                } else {
                    match dx.op {
                        Op::Const => dx.imm() == dy.imm(),
                        Op::ConstWide => self.const_value(x) == other.const_value(y),
                        Op::Shuffle => self.shuffle_table(x) == other.shuffle_table(y),
                        _ => match dx.op.shape() {
                            Shape::Nullary | Shape::Variadic => dx.aux() == dy.aux(),
                            Shape::Fixed(n) => n == 3 || dx.aux() == dy.aux(),
                            Shape::Jump | Shape::Branch | Shape::Switch => true,
                        },
                    }
                };
                if !same_aux {
                    return false;
                }
            }
        }
        true
    }
}

/// Iterator over the instructions of a block.
#[derive(Clone)]
pub struct InstIter<'a> {
    nodes: &'a IdxVec<Inst, InstNode>,
    next: Inst,
}

impl Iterator for InstIter<'_> {
    type Item = Inst;

    #[inline]
    fn next(&mut self) -> Option<Inst> {
        let inst = self.next.expand()?;
        self.next = self.nodes[inst].next;
        Some(inst)
    }
}

const _: () = assert!(core::mem::size_of::<InstData>() == 16);
const _: () = assert!(core::mem::size_of::<InstNode>() == 12);
const _: () = assert!(core::mem::size_of::<EdgeData>() == 24);
const _: () = assert!(core::mem::size_of::<SiteData>() == 96);
