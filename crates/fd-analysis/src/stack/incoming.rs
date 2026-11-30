//! Evidence for IA-32 incoming words that stay in memory.

use fd_ir::{AbiDesc, Block, Cfg, Edge, Function, Inst, Op, Ty};

use super::classify::Val;
use super::frame::{Area, StackInput};
use super::slots::{Decision, Scan};

const MAX_WITNESS_BLOCKS: usize = 32;
const MAX_WITNESS_INSTS: usize = 1024;

#[derive(Default)]
pub(super) struct IncomingScratch {
    escapes: Vec<(i64, Inst)>,
    seen: Vec<u8>,
    work: Vec<(Block, u8)>,
    entry_offsets: Vec<Option<i32>>,
    path: Vec<Block>,
}

impl IncomingScratch {
    /// A presentation-only witness for a load of the first IA-32 word that was not promoted.
    /// Replay individual entry prefixes, without combining one edge's address with another's
    /// memory history; ordinary slot liveness alone does not identify a particular load.
    pub(super) fn first_read_witness(
        &mut self,
        func: &Function,
        cfg: &Cfg,
        abi: &AbiDesc,
        scan: &Scan,
        vals: &[Val],
    ) -> Option<Inst> {
        if func.isa().ptr_bits != 32
            || abi.stack_slot_bytes != 4
            || abi.shadow_space != 0
            || !cfg.preds(func.entry()).is_empty()
        {
            return None;
        }
        let first = i64::from(abi.return_address_bytes);
        let known_slot = scan.slot_at(first).is_some_and(|id| {
            let slot = &scan.slots[id as usize];
            slot.base == Some(0)
                && slot.lo == first
                && slot.size() == 4
                && matches!(slot.decision, Decision::Memory(_))
        });
        if !known_slot && scan.unclassified == 0 {
            return None;
        }
        self.entry_offsets.clear();
        self.entry_offsets.resize(func.num_insts(), None);
        self.path.clear();
        ReadWitness {
            func,
            abi,
            vals,
            first: first as i32,
            known_slot,
            offsets: &mut self.entry_offsets,
            path: &mut self.path,
            budget: MAX_WITNESS_INSTS,
        }
        .walk(func.entry(), None, false)
    }

    pub(super) fn add_address_inputs(
        &mut self,
        func: &Function,
        cfg: &Cfg,
        abi: &AbiDesc,
        scan: &Scan,
        inputs: &mut Vec<StackInput>,
    ) {
        if func.isa().ptr_bits != 32 || abi.stack_slot_bytes != 4 {
            return;
        }
        let first = i64::from(abi.return_address_bytes) + i64::from(abi.shadow_space);
        let Self { escapes, seen, work, .. } = self;
        escapes.clear();
        escapes.extend(scan.escapes.iter().filter_map(|escape| {
            if !escape.passes_address {
                return None;
            }
            let (off, _) = escape.at?;
            // Match the presentation limit; an escape does not establish the extent of any
            // preceding/following words or turn a known narrow input into a full-word input.
            if !(first..first + 256 * 4).contains(&off) || func.inst_block(escape.inst).is_none() {
                return None;
            }
            Some((first + (off - first) / 4 * 4, escape.inst))
        }));
        // The scan visits each block in execution order. Keep the first escape per word and
        // block: further stores in that block can only reduce which entry bytes may be read.
        escapes.sort_by_key(|&(off, _)| off);
        escapes.dedup_by_key(|&mut (off, inst)| (off, func.inst_block(inst)));
        for group in escapes.chunk_by(|a, b| a.0 == b.0) {
            let off = group[0].0;
            if inputs.iter().any(|i| i.offset < off + 4 && i.offset + i64::from(i.size) > off) {
                continue;
            }
            seen.clear();
            seen.resize(func.num_blocks(), 0);
            work.clear();
            if may_read_entry(func, cfg, scan, group, seen, work) {
                inputs.push(StackInput {
                    offset: off,
                    size: 4,
                    area: Area::Incoming,
                    address_only: true,
                    load: None,
                });
            }
        }
    }
}

struct ReadWitness<'a> {
    func: &'a Function,
    abi: &'a AbiDesc,
    vals: &'a [Val],
    first: i32,
    known_slot: bool,
    offsets: &'a mut [Option<i32>],
    path: &'a mut Vec<Block>,
    budget: usize,
}

impl ReadWitness<'_> {
    fn walk(&mut self, block: Block, incoming: Option<Edge>, conditional: bool) -> Option<Inst> {
        if self.path.len() >= MAX_WITNESS_BLOCKS || self.path.contains(&block) || self.budget == 0 {
            return None;
        }
        self.path.push(block);
        let result = self.visit(block, incoming, conditional);
        self.path.pop();
        result
    }

    fn visit(&mut self, block: Block, incoming: Option<Edge>, conditional: bool) -> Option<Inst> {
        let func = self.func;
        let incoming = incoming.map_or(&[][..], |edge| func.edge_args(edge));
        for (index, inst) in func.block_insts(block).enumerate() {
            self.budget = self.budget.checked_sub(1)?;
            let data = func.inst(inst);
            let args = func.args(inst);
            let offset = |v: Inst| self.offsets[v.index()];
            // Every operand is defined on this acyclic prefix by SSA dominance, including the
            // incoming edge's operands. Re-executing a block overwrites all its values.
            self.offsets[inst.index()] = match data.op {
                Op::EntryReg if data.reg() == self.abi.sp => Some(0),
                Op::Param => incoming.get(index).copied().and_then(offset),
                Op::Add | Op::Sub if data.ty == Ty::I32 && data.lane().is_scalar() => {
                    if let Some(delta) = func.const_u64(args[1]) {
                        offset(args[0]).map(|off| {
                            if data.op == Op::Add {
                                off.wrapping_add(delta as i32)
                            } else {
                                off.wrapping_sub(delta as i32)
                            }
                        })
                    } else if data.op == Op::Add {
                        func.const_u64(args[0])
                            .and_then(|delta| offset(args[1]).map(|off| off.wrapping_add(delta as i32)))
                    } else {
                        None
                    }
                }
                Op::Load
                    if data.ty == Ty::I32
                        && offset(args[0]) == Some(self.first)
                        && (self.vals[args[0].index()] == Val::Derived
                            || (self.known_slot
                                && self.vals[args[0].index()]
                                    == Val::Frame { base: 0, off: i64::from(self.first) })) =>
                {
                    return Some(inst);
                }
                Op::Store => {
                    // Without a disjointness proof this prefix may already have overwritten
                    // the incoming word. A partial overwrite is deliberately not a witness.
                    let off = offset(args[0])?;
                    let size = func.ty(args[1]).bits() / 8;
                    if (0..size)
                        .any(|byte| (off.wrapping_add(byte as i32).wrapping_sub(self.first) as u32) < 4)
                    {
                        return None;
                    }
                    None
                }
                Op::Call | Op::Unknown | Op::TrapIf => return None,
                Op::Intrinsic if !func.is_removable_when_unused(inst) => return None,
                op if op.may_trap() => return None,
                _ => None,
            };
        }
        let term = func.terminator(block)?;
        let mut edges = func.succ_edges(term);
        let mut follow = |edge, conditional| self.walk(func.edge_target(edge), Some(edge), conditional);
        match func.op(term) {
            Op::Jump => follow(edges.next()?, conditional),
            Op::Branch => match func.const_u64(func.args(term)[0]) {
                Some(c) => follow(edges.nth(usize::from(c == 0))?, conditional),
                // The bypass witness needs one unresolved test. Do not combine independent
                // guesses for correlated tests, or search switches and cyclic prefixes.
                None if !conditional => edges.find_map(|edge| follow(edge, true)),
                _ => None,
            },
            _ => None,
        }
    }
}

/// Walk back from the escapes, tracking the bytes not yet covered by exact stores. Effects and
/// uncertain stores may write the bytes, but do not establish a definite overwrite.
fn may_read_entry(
    func: &Function,
    cfg: &Cfg,
    scan: &Scan,
    escapes: &[(i64, Inst)],
    seen: &mut [u8],
    work: &mut Vec<(Block, u8)>,
) -> bool {
    let off = escapes[0].0;
    let visit = |block, mut at, mut bytes, work: &mut Vec<(Block, u8)>| {
        while let Some(inst) = at {
            if let Some(store) = scan.access(inst).filter(|a| a.store && !a.checked_write && a.base == 0) {
                for byte in off.max(store.lo)..(off + 4).min(store.hi) {
                    bytes &= !(1 << (byte - off));
                }
                if bytes == 0 {
                    return false;
                }
            }
            at = func.prev_inst(inst);
        }
        if block == func.entry() {
            return true;
        }
        work.extend(cfg.preds(block).iter().filter(|&&p| cfg.is_reachable(p)).map(|&p| (p, bytes)));
        false
    };
    for &(_, inst) in escapes {
        if let Some(block) = func.inst_block(inst)
            && visit(block, func.prev_inst(inst), 0xf, work)
        {
            return true;
        }
    }
    while let Some((block, bytes)) = work.pop() {
        let seen = &mut seen[block.index()];
        let remaining = bytes & !*seen;
        if remaining != 0 {
            *seen |= remaining;
            if visit(block, func.terminator(block), remaining, work) {
                return true;
            }
        }
    }
    false
}
