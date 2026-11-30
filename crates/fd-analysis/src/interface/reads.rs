//! Which values matter to what the function does: a backward marking from the instructions that
//! have an effect (memory, control, calls, exits) through pure operations and block parameters.
//! The *sound* marking gives the summary's `reads`; the presentation runs the same marking with
//! narrower roots (INTERFACE.md sections 2 and 3).

use fd_ir::{AbiDesc, Cfg, Function, Inst, Op, RegClass, RegSet};

use super::exits::unknown_sets;
use super::{Callee, InterfaceContext};

/// The value matters to the function's behaviour or to a register a caller may read.
pub(crate) const SOUND: u8 = 1;
/// The value has a use that is not passing a register on unchanged (presentation).
pub(crate) const SEMANTIC: u8 = 2;
/// The value reaches the function's printed result.
pub(crate) const RESULT: u8 = 4;
/// The value is passed as a `likely` argument (the prepared-prefix rule) and has no semantic use.
pub(crate) const LIKELY: u8 = 8;
/// The value reaches the primary result on IA-32, not just a forwarded high word.
pub(crate) const PRIMARY_RESULT: u8 = 16;
/// The value has positive evidence as a physical register input outside the ABI slots.
pub(crate) const CUSTOM_INPUT: u8 = 32;
/// An unlifted instruction's operands prove a use of an explicit load, not a register parameter.
pub(crate) const OPAQUE_LOAD_USE: u8 = 64;

/// The markings are bit-precise: each value carries the mask of its low 128 bits that matter (a
/// wider value: all of them), so that `setne r9b` (an `insert` of one byte into the old `r9`)
/// followed by a use of the low byte does not make the old `r9`, the caller's, matter.
#[derive(Default)]
pub(crate) struct Relevance {
    marks: Vec<u8>,
    /// Demanded bits of the marking in progress (`current`).
    masks: Vec<u128>,
    current: u8,
    work: Vec<Inst>,
    pending: Vec<Inst>,
}

const ALL: u128 = u128::MAX;

/// The mask of the low `bits` bits (all for 128 and more).
fn low(bits: u32) -> u128 {
    if bits >= 128 { ALL } else { (1u128 << bits) - 1 }
}

/// The registers a tail call's callee reads, those it preserves, and whether it returns.
pub(crate) fn tail_callee_sets(
    func: &Function,
    abi: &AbiDesc,
    ctx: &InterfaceContext,
    tail: Inst,
) -> (RegSet, RegSet, bool) {
    let site = func.site(func.inst(tail).site());
    let callee = ctx.callees.map_or(Callee::Unknown, |c| c.callee(func.inst_va(tail), site.target, true));
    let all = abi.call_clobbers.union(abi.callee_saved);
    match callee {
        Callee::Summary(s, _) if s.known => {
            (s.reads, all.difference(s.writes).difference(s.clobbers), !s.noreturn)
        }
        Callee::Opaque(s) => (s.reads, all.difference(s.writes).difference(s.clobbers), !s.noreturn),
        Callee::Proto(p, _) => (p.reads, all.difference(p.writes).difference(p.clobbers), !p.noreturn),
        _ => {
            let (writes, clobbers) = unknown_sets(abi, ctx);
            let reads = RegSet::from_regs(abi.int_args).union(RegSet::from_regs(abi.vec_args));
            (reads, all.difference(writes).difference(clobbers), true)
        }
    }
}

/// The callee-saved registers the stack stage removed from a tail call's snapshot as holding
/// their entry value there (`ExitFrame::preserved`) and that the tail callee may read: the
/// function hands their entry values on, so it reads them.
pub(crate) fn passed_on_unchanged(
    func: &Function,
    abi: &AbiDesc,
    ctx: &InterfaceContext,
    frame: &crate::stack::FrameInfo,
) -> RegSet {
    let mut out = RegSet::EMPTY;
    for exit in frame.exits.iter().filter(|e| e.tail_call && !e.preserved.is_empty()) {
        if func.inst_block(exit.inst).is_some() && func.op(exit.inst) == Op::TailCall {
            out = out.union(exit.preserved.intersection(tail_callee_sets(func, abi, ctx, exit.inst).0));
        }
    }
    out
}

impl Relevance {
    pub(crate) fn reset(&mut self, func: &Function) {
        self.marks.clear();
        self.marks.resize(func.num_insts(), 0);
        self.masks.clear();
        self.masks.resize(func.num_insts(), 0);
        self.current = 0;
        self.work.clear();
    }

    /// Whether `value` has the mark `bit` (a finished marking, or the one in progress).
    pub(crate) fn marked(&self, value: Inst, bit: u8) -> bool {
        let i = value.index();
        self.marks.get(i).is_some_and(|m| m & bit != 0)
            || (bit == self.current && self.masks.get(i).is_some_and(|&m| m != 0))
    }

    /// The demanded bits of `value` in the last marking (until the next one starts).
    pub(crate) fn mask(&self, value: Inst) -> u128 {
        self.masks.get(value.index()).copied().unwrap_or(0) & low(128)
    }

    /// Starts marking `bit` when another marking is in progress (whose marks are kept).
    fn select(&mut self, bit: u8) {
        if self.current != bit {
            self.finish();
            self.masks.iter_mut().for_each(|m| *m = 0);
            self.current = bit;
        }
    }

    /// Records the marking in progress in `marks`.
    fn finish(&mut self) {
        let bit = self.current;
        for (mark, &mask) in self.marks.iter_mut().zip(&self.masks) {
            if mask != 0 {
                *mark |= bit;
            }
        }
    }

    fn demand(&mut self, value: Inst, mask: u128) {
        if mask == 0 {
            return;
        }
        if let Some(m) = self.masks.get_mut(value.index()) {
            let new = *m | mask;
            if new != *m {
                *m = new;
                self.work.push(value);
            }
        }
    }

    /// Marks `value` (all its bits) for `bit`.
    pub(crate) fn push(&mut self, value: Inst, bit: u8) {
        self.select(bit);
        self.demand(value, ALL);
    }

    /// Marks every operand of `inst` (not its edges' arguments).
    pub(crate) fn push_args(&mut self, func: &Function, inst: Inst, bit: u8) {
        for i in 0..func.args(inst).len() {
            let value = func.args(inst)[i];
            self.push(value, bit);
        }
    }

    /// Roots every instruction has whatever the presentation decides: memory, control flow,
    /// trapping operations, unknown effects, intrinsics. Returns `false` for the site-carrying
    /// instructions whose roots depend on the callee (`Call`, `TailCall`, `Return`, `IndirectJump`).
    pub(crate) fn common_roots(&mut self, func: &Function, inst: Inst, bit: u8) -> bool {
        match func.op(inst) {
            Op::Call | Op::TailCall | Op::Return | Op::IndirectJump => false,
            // A pure intrinsic (`pshufb`) is computation like a pure operation: for the
            // presentation it matters through the uses of its results (`propagate`).
            Op::Intrinsic if bit != SOUND && pure_intrinsic(func, inst) => true,
            Op::Store
            | Op::StoreCheckedIf
            | Op::Load
            | Op::Unknown
            | Op::Intrinsic
            | Op::TrapIf
            | Op::Branch
            | Op::Switch
            | Op::UDiv
            | Op::SDiv
            | Op::URem
            | Op::SRem => {
                self.push_args(func, inst, bit);
                true
            }
            _ => true,
        }
    }

    /// Marks what a caller can see in `reg` at a return: `value`, except that the register's own
    /// entry value passed back unchanged (directly or through block parameters) is not a read.
    /// The caller gets a `calldef` for `reg` (an arbitrary value as far as its IR says), so the
    /// paths on which `reg` comes back unchanged need nothing from its snapshot.
    fn push_returned(&mut self, func: &Function, cfg: &Cfg, value: Inst, reg: fd_ir::RegId) {
        let mut walked = 0;
        let mut pending = core::mem::take(&mut self.pending);
        pending.clear();
        pending.push(value);
        while let Some(v) = pending.pop() {
            let data = func.inst(v);
            if data.op == Op::EntryReg && data.reg() == reg {
                continue;
            }
            if data.op == Op::Param && walked < 64 && !self.marked(v, SOUND) {
                self.select(SOUND);
                walked += 1;
                // Not marked: the parameter's own value matters only through its arguments here.
                let Some(block) = func.inst_block(v) else { continue };
                let Some(index) = func.block_params(block).position(|p| p == v) else { continue };
                for &edge in cfg.pred_edges(block) {
                    if let Some(&arg) = func.edge_args(edge).get(index)
                        && arg != v
                    {
                        pending.push(arg);
                    }
                }
                continue;
            }
            self.push(v, SOUND);
        }
        self.pending = pending;
    }

    /// Follows marked values back through pure operations and block parameters, bit by bit
    /// where the operation says which operand bits a result bit depends on; then records the
    /// marking as `bit`.
    pub(crate) fn propagate(&mut self, func: &Function, cfg: &Cfg, bit: u8) {
        self.propagate_with_load_sources(func, cfg, bit, |_| None);
    }

    pub(crate) fn propagate_with_load_sources(
        &mut self,
        func: &Function,
        cfg: &Cfg,
        bit: u8,
        load_source: impl Fn(Inst) -> Option<Inst>,
    ) {
        self.select(bit);
        while let Some(value) = self.work.pop() {
            // Only the value's own bits (a root demands "all").
            let mask = self.masks.get(value.index()).copied().unwrap_or(ALL) & low(func.ty(value).bits());
            let data = *func.inst(value);
            let op = data.op;
            if op == Op::Load {
                if let Some(source) = load_source(value) {
                    self.demand(source, mask);
                }
                continue;
            }
            if op == Op::Param {
                // A `likely` argument that is a merge proves nothing about what reaches it on
                // each path (leftovers in argument registers: `sqlite3MutexInit`).
                if bit == LIKELY {
                    continue;
                }
                let Some(block) = func.inst_block(value) else { continue };
                let Some(index) = func.block_params(block).position(|p| p == value) else { continue };
                for i in 0..cfg.pred_edges(block).len() {
                    let edge = cfg.pred_edges(block)[i];
                    if let Some(&arg) = func.edge_args(edge).get(index) {
                        self.demand(arg, mask);
                    }
                }
                continue;
            }
            if op == Op::Result
                && self.current != SOUND
                && let Some(&parent) = func.args(value).first()
                && pure_intrinsic(func, parent)
            {
                // A result of a pure intrinsic needs all of its operands.
                for i in 0..func.args(parent).len() {
                    self.demand(func.args(parent)[i], ALL);
                }
                continue;
            }
            if !op.is_pure() {
                continue;
            }
            let args = func.args(value);
            let width = |v: Inst| func.ty(v).bits();
            let scalar = data.lane().is_scalar();
            match op {
                Op::Trunc if scalar => self.demand(args[0], mask),
                Op::Extract => {
                    let lo = data.aux();
                    let shifted = if lo >= 128 || mask == ALL { ALL } else { mask << lo };
                    self.demand(args[0], shifted & low(width(args[0])));
                }
                Op::ZExt if scalar => self.demand(args[0], mask & low(width(args[0]))),
                Op::SExt if scalar => {
                    let w = width(args[0]);
                    let sign = if mask & !low(w) != 0 && w > 0 && w <= 128 { 1u128 << (w - 1) } else { 0 };
                    self.demand(args[0], (mask & low(w)) | sign);
                }
                Op::Insert => {
                    let (base, part) = (args[0], args[1]);
                    let lo = data.aux();
                    let wp = width(part);
                    if lo + wp <= 128 && width(value) <= 128 {
                        let field = low(wp) << lo;
                        self.demand(base, mask & !field);
                        self.demand(part, (mask & field) >> lo);
                    } else {
                        self.demand(base, ALL);
                        self.demand(part, ALL);
                    }
                }
                Op::Concat => {
                    let (hi, lo_part) = (args[0], args[1]);
                    let wl = width(lo_part);
                    self.demand(lo_part, mask & low(wl));
                    self.demand(hi, if wl >= 128 { 0 } else { mask >> wl });
                    if wl >= 128 {
                        self.demand(hi, ALL);
                    }
                }
                Op::And | Op::Or | Op::Xor | Op::Not if scalar => {
                    for i in 0..args.len() {
                        self.demand(func.args(value)[i], mask);
                    }
                }
                Op::Add | Op::Sub | Op::Mul | Op::Neg | Op::Shl if scalar => {
                    // A result bit depends on the operand bits at and below it.
                    let top = 128 - mask.leading_zeros();
                    let below = low(top);
                    let n = args.len();
                    for i in 0..n {
                        let operand = func.args(value)[i];
                        let m = if op == Op::Shl && i == 1 { ALL } else { below };
                        self.demand(operand, m);
                    }
                }
                _ => {
                    for i in 0..args.len() {
                        self.demand(func.args(value)[i], ALL);
                    }
                }
            }
        }
        self.finish();
    }

    /// Transfer only the currently demanded loads to the custom-input marking, retaining their
    /// bit masks. Other dependencies of the opaque instruction are not custom-input evidence.
    pub(crate) fn seed_custom_from_opaque_loads(&mut self, func: &Function, cfg: &Cfg) {
        self.propagate(func, cfg, OPAQUE_LOAD_USE);
        self.current = CUSTOM_INPUT;
        for (i, mask) in self.masks.iter_mut().enumerate() {
            if *mask == 0 {
                continue;
            }
            let inst = Inst::from_u32(i as u32);
            if func.op(inst) == Op::Load {
                self.work.push(inst);
            } else {
                *mask = 0;
            }
        }
    }

    /// The sound marking: a value is relevant when the function's effects or a register in
    /// `writes` at some exit may depend on it.
    pub(crate) fn sound(
        &mut self,
        func: &Function,
        cfg: &Cfg,
        abi: &AbiDesc,
        ctx: &InterfaceContext,
        writes: RegSet,
        _has_ijump: bool,
    ) {
        self.reset(func);
        for &block in cfg.rpo() {
            for inst in func.block_insts(block) {
                if self.common_roots(func, inst, SOUND) {
                    continue;
                }
                match func.op(inst) {
                    Op::Call => {
                        // A callee that reads only the low bits of an argument register needs
                        // nothing more of the value passed there.
                        let site = func.site(func.inst(inst).site());
                        let callee = ctx
                            .callees
                            .map_or(Callee::Unknown, |c| c.callee(func.inst_va(inst), site.target, false));
                        let regs = func.site_reads(func.inst(inst).site());
                        let head = func.args(inst).len() - regs.len();
                        for i in 0..func.args(inst).len() {
                            let bits = match i.checked_sub(head).and_then(|k| regs.get(k)) {
                                // The function's own entry value of the register at a
                                // position the callee does not read: handed on, not read.
                                Some(&reg)
                                    if func.op(func.args(inst)[i]) == Op::EntryReg
                                        && func.inst(func.args(inst)[i]).reg() == reg
                                        && super::unread_entry(ctx.callees, abi, func, inst, reg) =>
                                {
                                    continue;
                                }
                                Some(&reg) => callee_read_bits(abi, &callee, reg).map_or(128, u32::from),
                                None => 128,
                            };
                            self.push_low(func.args(inst)[i], SOUND, bits);
                        }
                    }
                    Op::IndirectJump => {
                        // The continuation is code nothing is known about, which may read every
                        // register the snapshot lists (every general register; `read_set` adds
                        // the vector argument registers, which it does not list).
                        self.push_args(func, inst, SOUND);
                    }
                    Op::Return => {
                        let reads = func.site_reads(func.inst(inst).site());
                        for (i, &reg) in reads.iter().enumerate() {
                            let value = func.args(inst)[i];
                            if reg == abi.sp {
                                self.push(value, SOUND);
                            } else if writes.contains(reg) {
                                self.push_returned(func, cfg, value, reg);
                            }
                        }
                    }
                    Op::TailCall => {
                        let (reads_t, preserves_t, _) = tail_callee_sets(func, abi, ctx, inst);
                        let regs = func.site_reads(func.inst(inst).site());
                        let head = func.args(inst).len() - regs.len();
                        for i in 0..head {
                            let value = func.args(inst)[i];
                            self.push(value, SOUND);
                        }
                        let site = func.site(func.inst(inst).site());
                        let callee = ctx
                            .callees
                            .map_or(Callee::Unknown, |c| c.callee(func.inst_va(inst), site.target, true));
                        // With an assumed callee (a fixpoint round), a register the function
                        // writes counts as passed back whatever the assumption says the callee
                        // does with it: the marking then only grows with the assumption.
                        let assumed = matches!(callee, Callee::Opaque(_));
                        for (i, &reg) in regs.iter().enumerate() {
                            let value = func.args(inst)[head + i];
                            let returned = (preserves_t.contains(reg) || assumed) && writes.contains(reg);
                            let narrow = callee_read_bits(abi, &callee, reg);
                            if reg == abi.sp || (reads_t.contains(reg) && (narrow.is_none() || returned)) {
                                self.push(value, SOUND);
                            } else if let (true, Some(narrow)) = (reads_t.contains(reg), narrow) {
                                self.push_low(value, SOUND, u32::from(narrow));
                            } else if returned {
                                self.push_returned(func, cfg, value, reg);
                            }
                        }
                    }
                    _ => {}
                }
            }
        }
        self.propagate(func, cfg, SOUND);
    }

    /// The summary's `reads`: registers whose `EntryReg` is relevant, except the stack pointer and
    /// the status flags (compiled code reads no flag at entry; the lifter never passes them). With
    /// an unresolved jump, whose continuation may read any argument register although its
    /// snapshot lists only the general registers, also every argument register.
    pub(crate) fn read_set(&self, func: &Function, abi: &AbiDesc, has_ijump: bool) -> RegSet {
        let mut reads = RegSet::EMPTY;
        for inst in func.block_insts(func.entry()) {
            let data = func.inst(inst);
            if data.op == Op::EntryReg && self.marked(inst, SOUND) {
                reads.insert(data.reg());
            }
        }
        if has_ijump {
            reads = reads.union(RegSet::from_regs(abi.int_args)).union(RegSet::from_regs(abi.vec_args));
        }
        reads.remove(abi.sp);
        for reg in reads.iter() {
            if func.isa().reg(reg).is_some_and(|d| d.class == RegClass::Flag) {
                reads.remove(reg);
            }
        }
        reads
    }

    /// The summary's `read_widths` from the sound marking just finished (before any other
    /// marking starts): per argument register, the low bits of its entry value that matter,
    /// rounded up to a width of [`super::INT_READ_WIDTHS`] / [`super::VEC_READ_WIDTHS`].
    pub(crate) fn read_widths(&self, func: &Function, abi: &AbiDesc) -> u32 {
        let mut masks = [0u128; 16];
        for inst in func.block_insts(func.entry()) {
            let data = func.inst(inst);
            if data.op != Op::EntryReg {
                continue;
            }
            if let Some(k) = super::ParamShape::slot_of(abi, data.reg())
                && let Some(slot) = masks.get_mut(k)
            {
                *slot |= self.mask(inst);
            }
        }
        let slots = (abi.int_args.len() + abi.vec_args.len()).min(16);
        let mut widths = 0u32;
        for (k, &mask) in masks.iter().enumerate().take(slots) {
            widths |= super::width_code(mask, k >= abi.int_args.len()) << (2 * k);
        }
        widths
    }

    /// Marks the low `bits` bits of `value` for `bit`.
    pub(crate) fn push_low(&mut self, value: Inst, bit: u8, bits: u32) {
        self.select(bit);
        self.demand(value, low(bits));
    }
}

/// How many low bits of the argument register `reg` the callee of the call `inst` may read: the
/// callee summary's `read_widths`, or a parameter of a prototype the call was lifted with (an
/// integer: at least 32 bits, compilers extend `bool`, `char` and `short` arguments to 32 bits
/// and rely on it; a `double` or `float` in a vector register: its width); the register's width
/// when nothing narrower is known. Sound in
/// the way the lifter's read sets are.
pub(crate) fn callee_read_bits(abi: &AbiDesc, callee: &Callee, reg: fd_ir::RegId) -> Option<u16> {
    let vector = abi.vec_args.contains(&reg);
    let full = if vector { 128 } else { (abi.stack_slot_bytes * 8) as u16 };
    let bits = match callee {
        Callee::Summary(s, _) if s.known => s.read_bits(abi, reg),
        Callee::Opaque(s) => s.read_bits(abi, reg),
        Callee::Proto(p, _) if p.lifted => {
            p.params.iter().find(|q| q.loc == super::Loc::Reg(reg)).map_or(full, |q| match q.class {
                super::ValueClass::Int if abi.int_args.contains(&reg) => q.bits.clamp(32, full),
                super::ValueClass::Float if vector && matches!(q.bits, 32 | 64) => q.bits,
                _ => full,
            })
        }
        _ => full,
    };
    (bits < full).then_some(bits)
}

/// Whether `inst` is an intrinsic without side effects.
fn pure_intrinsic(func: &Function, inst: Inst) -> bool {
    func.op(inst) == Op::Intrinsic
        && func.isa().intrinsics.get(func.inst(inst).aux() as usize).is_some_and(|d| d.pure)
}
