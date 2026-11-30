//! Promotion of slots to SSA values: placement of block parameters at the pruned iterated dominance
//! frontier, renaming along the dominator tree, removal of the loads and of the stores nothing else
//! can read. STACK.md section 3 ("Renaming", "Which stores are removed").

use fd_ir::{
    AbiDesc, Block, Cfg, DomTree, Function, Inst, InstData, Op, SYNTHETIC, Sub, Ty, UndefReason, Va,
};

use super::frame::{Area, StackInput};
use super::live::{Liveness, observed};
use super::slots::{Decision, Scan};

const NONE: u32 = u32::MAX;

#[derive(Clone, Copy, Debug)]
enum DefKind {
    /// The slot's contents at entry; its value is created when first needed.
    Initial,
    Store(Inst),
    Param,
}

#[derive(Clone, Copy, Debug)]
struct Def {
    kind: DefKind,
    /// The value: the stored operand, the parameter, or the initial value (`Inst::NONE` until made).
    value: Inst,
    /// The promoted slot.
    slot: u32,
}

/// What the promotion did, for the statistics and `FrameInfo`.
#[derive(Clone, Copy, Debug, Default)]
pub(crate) struct Outcome {
    pub(crate) loads_replaced: u32,
    pub(crate) narrow_loads: u32,
    pub(crate) stores_removed: u32,
    pub(crate) stores_kept: u32,
    pub(crate) params: u32,
}

#[derive(Default)]
pub(crate) struct Promoter {
    /// Promoted index per slot (`NONE`: not promoted), and the slot of each promoted index.
    index_of: Vec<u32>,
    promoted: Vec<u32>,
    /// Dominance frontiers, CSR.
    df_start: Vec<u32>,
    df: Vec<Block>,
    df_count: Vec<u32>,
    stamp: Vec<u32>,
    worklist: Vec<Block>,
    /// Parameters placed: (block, def). Sorted by block for lookups.
    placed: Vec<(Block, u32)>,
    placed_start: Vec<u32>,
    def_blocks: Vec<Block>,
    defs: Vec<Def>,
    cur: Vec<u32>,
    undo: Vec<(u32, u32)>,
    /// (parameter def, incoming def) for every edge argument passed.
    incoming: Vec<(u32, u32)>,
    observed: Vec<bool>,
    fwd: Vec<Inst>,
    dead_loads: Vec<Inst>,
    walk: Vec<(Block, u32)>,
    marks: Vec<u32>,
    entry_sp: Option<Inst>,
}

/// The facts the renaming needs beyond the function.
pub(crate) struct Inputs<'a> {
    pub(crate) abi: &'a AbiDesc,
    pub(crate) scan: &'a Scan,
    pub(crate) live: &'a Liveness,
    /// Stores of saved-register slots stay (the stack pointer is lost somewhere).
    pub(crate) keep_saved_stores: bool,
}

impl Promoter {
    /// Promotes every slot whose decision is `Promote` or `Saved`. `inputs_out` receives the stack
    /// inputs that got a canonical entry load.
    pub(crate) fn run(
        &mut self,
        func: &mut Function,
        cfg: &Cfg,
        dom: &DomTree,
        inputs: &Inputs,
        inputs_out: &mut Vec<StackInput>,
    ) -> Outcome {
        let scan = inputs.scan;
        let mut outcome = Outcome::default();
        self.index_of.clear();
        self.promoted.clear();
        for (i, slot) in scan.slots.iter().enumerate() {
            let promote = matches!(slot.decision, Decision::Promote | Decision::Saved(_));
            self.index_of.push(if promote { self.promoted.len() as u32 } else { NONE });
            if promote {
                self.promoted.push(i as u32);
            }
        }
        if self.promoted.is_empty() {
            return outcome;
        }
        self.defs.clear();
        self.cur.clear();
        for p in 0..self.promoted.len() as u32 {
            self.defs.push(Def { kind: DefKind::Initial, value: Inst::NONE, slot: p });
            self.cur.push(p);
        }
        self.entry_sp = None;
        self.frontiers(func, cfg, dom);
        self.place(func, cfg, inputs, &mut outcome);
        self.fwd.clear();
        self.fwd.resize(func.num_insts(), Inst::NONE);
        self.dead_loads.clear();
        self.incoming.clear();
        self.observed.clear();
        self.rename(func, dom, inputs, inputs_out, &mut outcome);
        self.unreachable_edges(func, cfg);
        self.finish(func, scan, inputs.keep_saved_stores, &mut outcome);
        outcome
    }

    /// Dominance frontiers (Cooper, Harvey, Kennedy): for each join block, walk up from each
    /// predecessor to the join's immediate dominator.
    fn frontiers(&mut self, func: &Function, cfg: &Cfg, dom: &DomTree) {
        let n = func.num_blocks();
        self.df_count.clear();
        self.df_count.resize(n, 0);
        // Two passes: count, then fill.
        for pass in 0..2 {
            if pass == 1 {
                self.df_start.clear();
                self.df_start.push(0);
                for b in 0..n {
                    let next = self.df_start[b] + self.df_count[b];
                    self.df_start.push(next);
                }
                self.df.clear();
                self.df.resize(self.df_start[n] as usize, Block::NONE);
                self.df_count.iter_mut().for_each(|c| *c = 0);
            }
            for &block in cfg.rpo() {
                let preds = cfg.preds(block);
                if preds.len() < 2 {
                    continue;
                }
                let idom = dom.idom(block);
                for &pred in preds {
                    if !cfg.is_reachable(pred) {
                        continue;
                    }
                    let mut runner = Some(pred);
                    while let Some(r) = runner {
                        if Some(r) == idom {
                            break;
                        }
                        let slot = &mut self.df_count[r.index()];
                        // A block appears once per frontier: skip a repeat of the last entry.
                        let start = if pass == 1 { self.df_start[r.index()] as usize } else { 0 };
                        if pass == 1 {
                            let filled = &self.df[start..start + *slot as usize];
                            if filled.last() != Some(&block) {
                                self.df[start + *slot as usize] = block;
                                *slot += 1;
                            }
                        } else {
                            *slot += 1;
                        }
                        runner = dom.idom(r);
                    }
                }
            }
        }
    }

    /// Places a parameter for each promoted slot at the blocks of the iterated frontier of its
    /// definitions where the slot is live.
    fn place(&mut self, func: &mut Function, cfg: &Cfg, inputs: &Inputs, outcome: &mut Outcome) {
        let scan = inputs.scan;
        self.stamp.clear();
        self.stamp.resize(func.num_blocks(), NONE);
        self.placed.clear();
        let entry = func.entry();
        for p in 0..self.promoted.len() as u32 {
            let slot = self.promoted[p as usize];
            let ty = Ty::bits_of(scan.slots[slot as usize].size() * 8);
            self.def_blocks.clear();
            self.def_blocks.push(entry);
            self.def_blocks.extend(scan.slot_accesses(slot).filter(|a| a.store).map(|a| a.block));
            self.worklist.clear();
            for &block in &self.def_blocks {
                if self.stamp[block.index()] != p {
                    self.worklist.push(block);
                }
            }
            // `stamp` marks blocks already in the frontier for this slot; definition blocks are
            // pushed once (a repeat in `def_blocks` is harmless: its frontier is visited again).
            while let Some(block) = self.worklist.pop() {
                for i in 0..self.df_count[block.index()] as usize {
                    let y = self.df[self.df_start[block.index()] as usize + i];
                    if self.stamp[y.index()] == p || !cfg.is_reachable(y) {
                        continue;
                    }
                    self.stamp[y.index()] = p;
                    if inputs.live.live_in(y, slot) {
                        let param = func.add_param(y, ty);
                        let def = self.defs.len() as u32;
                        self.defs.push(Def { kind: DefKind::Param, value: param, slot: p });
                        self.placed.push((y, def));
                        outcome.params += 1;
                    }
                    self.worklist.push(y);
                }
            }
        }
        // Stable: within a block, parameters stay in creation order, which is their order.
        self.placed.sort_by_key(|&(block, _)| block.index());
        self.placed_start.clear();
        self.placed_start.resize(func.num_blocks() + 1, 0);
        for &(block, _) in &self.placed {
            self.placed_start[block.index() + 1] += 1;
        }
        for i in 0..func.num_blocks() {
            self.placed_start[i + 1] += self.placed_start[i];
        }
    }

    fn placed_at(&self, block: Block) -> core::ops::Range<usize> {
        match (self.placed_start.get(block.index()), self.placed_start.get(block.index() + 1)) {
            (Some(&a), Some(&b)) => a as usize..b as usize,
            _ => 0..0,
        }
    }

    /// The value of definition `def`, creating an initial value on first use.
    fn value(
        &mut self,
        func: &mut Function,
        inputs: &Inputs,
        def: u32,
        va: Va,
        out: &mut Vec<StackInput>,
    ) -> Inst {
        let d = self.defs[def as usize];
        if d.value != Inst::NONE {
            return d.value;
        }
        let scan = inputs.scan;
        let slot = &scan.slots[self.promoted[d.slot as usize] as usize];
        let ty = Ty::bits_of(slot.size() * 8);
        let entry = func.entry();
        let rab = i64::from(inputs.abi.return_address_bytes);
        let value = if slot.lo >= rab {
            // A stack input: the canonical load of the incoming slot, right after `EntryReg sp`
            // (which every use follows: the replaced loads' addresses are computed from it).
            let entry_sp = match self.entry_sp {
                Some(inst) => inst,
                None => {
                    let sp = inputs.abi.sp;
                    let inst = match func
                        .block_insts(entry)
                        .find(|&i| func.op(i) == Op::EntryReg && func.inst(i).reg() == sp)
                    {
                        Some(inst) => inst,
                        None => {
                            let data =
                                InstData::nullary(Op::EntryReg, Sub::NONE, func.isa().ptr_ty(), sp.0.into());
                            let inst = func.create_inst(data, SYNTHETIC);
                            match func.first_inst(entry) {
                                Some(at) => func.insert_before(inst, at),
                                None => func.append(entry, inst),
                            }
                            inst
                        }
                    };
                    self.entry_sp = Some(inst);
                    inst
                }
            };
            let ptr = func.isa().ptr_ty();
            let offset = func.create_inst(InstData::konst(ptr, slot.lo as u64), va);
            func.insert_after(offset, entry_sp);
            let addr = func.create_inst(InstData::binary(Op::Add, Sub::NONE, ptr, entry_sp, offset, 0), va);
            func.insert_after(addr, offset);
            let load = func.create_inst(InstData::unary(Op::Load, Sub::NONE, ty, addr, 0), va);
            func.insert_after(load, addr);
            let shadow = i64::from(inputs.abi.shadow_space);
            let area = if slot.lo < rab + shadow { Area::Home } else { Area::Incoming };
            out.push(StackInput {
                offset: slot.lo,
                size: slot.size(),
                area,
                address_only: false,
                load: Some(load),
            });
            load
        } else {
            let sub = Sub::kind_only(UndefReason::Uninit as u8);
            let undef = func.create_inst(InstData::nullary(Op::Undef, sub, ty, 0), SYNTHETIC);
            match func.first_inst(entry) {
                Some(at) => func.insert_before(undef, at),
                None => func.append(entry, undef),
            }
            undef
        };
        self.defs[def as usize].value = value;
        value
    }

    fn set_cur(&mut self, p: u32, def: u32) {
        self.undo.push((p, self.cur[p as usize]));
        self.cur[p as usize] = def;
    }

    fn observe(&mut self, def: u32) {
        let def = def as usize;
        if self.observed.len() <= def {
            self.observed.resize(self.defs.len().max(def + 1), false);
        }
        self.observed[def] = true;
    }

    /// Marks the current definitions of the promoted slots a site can read.
    fn observe_site(&mut self, inputs: &Inputs, inst: Inst) {
        let scan = inputs.scan;
        let Some(site) = inputs.live.site_index(inst).and_then(|i| scan.sites.get(i as usize)) else {
            return;
        };
        let shadow = i64::from(inputs.abi.shadow_space);
        let rab = i64::from(inputs.abi.return_address_bytes);
        let area = inputs.live.area_end(inst);
        let Some((lo, hi, saved_too)) = observed(site, area, shadow, rab) else { return };
        for p in 0..self.promoted.len() {
            let slot = &scan.slots[self.promoted[p] as usize];
            if slot.hi <= lo || slot.lo >= hi {
                continue;
            }
            if !saved_too && matches!(slot.decision, Decision::Saved(_)) {
                continue;
            }
            self.observe(self.cur[p]);
        }
    }

    fn rename(
        &mut self,
        func: &mut Function,
        dom: &DomTree,
        inputs: &Inputs,
        out: &mut Vec<StackInput>,
        outcome: &mut Outcome,
    ) {
        let scan = inputs.scan;
        self.undo.clear();
        self.walk.clear();
        self.walk.push((func.entry(), NONE));
        while let Some((block, mark)) = self.walk.pop() {
            if mark != NONE {
                // Leaving `block`: restore the definitions of its dominator.
                while self.undo.len() > mark as usize {
                    if let Some((p, def)) = self.undo.pop() {
                        self.cur[p as usize] = def;
                    }
                }
                continue;
            }
            self.walk.push((block, self.undo.len() as u32));
            for i in self.placed_at(block) {
                let def = self.placed[i].1;
                self.set_cur(self.defs[def as usize].slot, def);
            }
            let mut cursor = func.first_inst(block);
            while let Some(inst) = cursor {
                cursor = func.next_inst(inst);
                let op = func.op(inst);
                match op {
                    Op::Load | Op::Store => {
                        let Some(access) = scan.access(inst) else { continue };
                        let p = self.index_of[access.slot as usize];
                        if p == NONE {
                            continue;
                        }
                        if op == Op::Store {
                            let def = self.defs.len() as u32;
                            let value = func.args(inst)[1];
                            self.defs.push(Def { kind: DefKind::Store(inst), value, slot: p });
                            self.set_cur(p, def);
                            continue;
                        }
                        let slot = &scan.slots[access.slot as usize];
                        let (shift, narrow) = ((access.lo - slot.lo) as u32 * 8, access.size != slot.size());
                        let value = self.value(func, inputs, self.cur[p as usize], func.inst_va(inst), out);
                        outcome.loads_replaced += 1;
                        if narrow {
                            let ty = func.ty(inst);
                            let data = if shift == 0 {
                                InstData::unary(Op::Trunc, Sub::NONE, ty, value, 0)
                            } else {
                                InstData::unary(Op::Extract, Sub::NONE, ty, value, shift)
                            };
                            func.replace(inst, data);
                            outcome.narrow_loads += 1;
                        } else {
                            self.fwd[inst.index()] = value;
                            self.dead_loads.push(inst);
                        }
                    }
                    Op::Call | Op::TailCall | Op::IndirectJump => self.observe_site(inputs, inst),
                    _ => {}
                }
                if op.is_terminator() {
                    self.pass_args(func, inputs, inst, out);
                }
            }
            for &child in dom.children(block).iter().rev() {
                self.walk.push((child, NONE));
            }
        }
    }

    /// Appends the current definitions as arguments on the edges of `term` to blocks with placed
    /// parameters.
    fn pass_args(&mut self, func: &mut Function, inputs: &Inputs, term: Inst, out: &mut Vec<StackInput>) {
        let va = func.inst_va(term);
        for edge in func.succ_edges(term) {
            let target = func.edge_target(edge);
            for i in self.placed_at(target) {
                let param_def = self.placed[i].1;
                let p = self.defs[param_def as usize].slot;
                let def = self.cur[p as usize];
                let value = self.value(func, inputs, def, va, out);
                func.edge_push_arg(edge, value);
                self.incoming.push((param_def, def));
            }
        }
    }

    /// Edges from unreachable blocks into blocks with placed parameters pass a fresh `undef`
    /// (there are none after `optimize`, which removes unreachable blocks).
    fn unreachable_edges(&mut self, func: &mut Function, cfg: &Cfg) {
        for b in 0..func.num_blocks() {
            let block = Block::from_u32(b as u32);
            let range = self.placed_at(block);
            if range.is_empty() {
                continue;
            }
            for (&pred, &edge) in cfg.preds(block).iter().zip(cfg.pred_edges(block)) {
                if cfg.is_reachable(pred) {
                    continue;
                }
                let Some(term) = func.terminator(pred) else { continue };
                for i in range.clone() {
                    let ty = func.ty(self.defs[self.placed[i].1 as usize].value);
                    let sub = Sub::kind_only(UndefReason::Other as u8);
                    let undef = func.create_inst(InstData::nullary(Op::Undef, sub, ty, 0), SYNTHETIC);
                    func.insert_before(undef, term);
                    func.edge_push_arg(edge, undef);
                }
            }
        }
    }

    /// Marks what the observed definitions flow from, removes the unobserved stores and the
    /// forwarded loads, and resolves every operand through the forwarding table.
    fn finish(&mut self, func: &mut Function, scan: &Scan, keep_saved: bool, outcome: &mut Outcome) {
        self.observed.resize(self.defs.len(), false);
        self.incoming.sort_unstable();
        let mut work = core::mem::take(&mut self.marks);
        work.clear();
        work.extend((0..self.defs.len() as u32).filter(|&d| self.observed[d as usize]));
        while let Some(def) = work.pop() {
            if !matches!(self.defs[def as usize].kind, DefKind::Param) {
                continue;
            }
            let start = self.incoming.partition_point(|&(p, _)| p < def);
            for &(p, from) in &self.incoming[start..] {
                if p != def {
                    break;
                }
                if !self.observed[from as usize] {
                    self.observed[from as usize] = true;
                    work.push(from);
                }
            }
        }
        self.marks = work;
        for (i, def) in self.defs.iter().enumerate() {
            let DefKind::Store(store) = def.kind else { continue };
            let slot = &scan.slots[self.promoted[def.slot as usize] as usize];
            let saved = matches!(slot.decision, Decision::Saved(_));
            if self.observed[i] || (saved && keep_saved) {
                outcome.stores_kept += 1;
            } else {
                func.remove(store);
                outcome.stores_removed += 1;
            }
        }
        if !self.dead_loads.is_empty() {
            let fwd = &self.fwd;
            let resolve = |mut v: Inst| {
                while let Some(&next) = fwd.get(v.index()).filter(|n| **n != Inst::NONE) {
                    v = next;
                }
                v
            };
            for b in 0..func.num_blocks() as u32 {
                let block = Block::from_u32(b);
                if !func.is_block_live(block) {
                    continue;
                }
                let mut cursor = func.first_inst(block);
                while let Some(inst) = cursor {
                    cursor = func.next_inst(inst);
                    func.map_uses(inst, resolve);
                }
            }
            for &load in &self.dead_loads {
                func.remove(load);
            }
        }
    }
}
