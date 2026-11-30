//! Which values are addresses in the frame: `entry_sp + c`, a realigned base plus `c`, derived from
//! the stack pointer without a provable offset, or none of these. STACK.md section 1.

use fd_ir::{Block, Cfg, Function, Inst, Op, RegId};

use super::frame::AlignedBase;
use crate::signed_const;

/// The class of one value. `Top` is "not computed yet" (an edge argument along a back edge during the
/// first sweep); the lattice is `Top > {None, Frame(..)} > Derived`.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub(crate) enum Val {
    Top,
    /// Not derived from the stack pointer.
    None,
    /// `base + off`; base 0 is `entry_sp`, base `k + 1` the `k`-th aligned base.
    Frame {
        base: u8,
        off: i64,
    },
    /// `base + off + x` for a run-time index `x` (an indexed local array); `nonneg`: `x` is provably
    /// non-negative.
    Indexed {
        base: u8,
        off: i64,
        nonneg: bool,
    },
    /// Derived from the stack pointer, at or below `base + off`: a stack pointer moved down by a
    /// run-time amount (dynamic allocation, premise P8(d)).
    Below {
        base: u8,
        off: i64,
    },
    /// Derived from the stack pointer, offset not provable.
    Derived,
}

impl Val {
    pub(crate) fn is_stack(self) -> bool {
        matches!(self, Val::Frame { .. } | Val::Indexed { .. } | Val::Below { .. } | Val::Derived)
    }

    fn meet(self, other: Val) -> Val {
        match (self, other) {
            (Val::Top, x) | (x, Val::Top) => x,
            (a, b) if a == b => a,
            _ => Val::Derived,
        }
    }
}

/// Offsets beyond 16 MB either way are not frame offsets: no frame or incoming argument area is
/// that large, and such arithmetic is better left `Derived` (an unbounded escape) than taken for a
/// slot. Small offsets also keep every later range computation in plain `i64` arithmetic.
const MAX_OFFSET: i64 = 1 << 24;

/// Most aligned bases a function may have; more become `Derived`.
const MAX_ALIGNED: usize = 8;

/// Largest realignment recognised: `and x, -2^j` for `1 <= j <= MAX_ALIGN_BITS`.
const MAX_ALIGN_BITS: u32 = 16;

#[derive(Default)]
pub(crate) struct Classifier {
    pub(crate) vals: Vec<Val>,
    /// The parameters of the reachable blocks, as met in the last sweep.
    params: Vec<(Block, usize, Inst)>,
}

impl Classifier {
    /// Classifies every value of the reachable blocks of `func` (in `cfg.rpo()` order). Values of
    /// unreachable blocks stay `None`.
    pub(crate) fn run(&mut self, func: &Function, cfg: &Cfg, sp: RegId, aligned: &mut Vec<AlignedBase>) {
        self.vals.clear();
        self.vals.resize(func.num_insts(), Val::Top);
        aligned.clear();
        // Sweeps in reverse postorder until every parameter is the meet of its arguments (a
        // parameter computed from a `Top` back-edge argument may have been too optimistic). Every
        // other value is a function of operands computed before it in the same sweep. Classes only
        // go down a lattice of height 2, so this ends; on lifted code one or two sweeps suffice.
        loop {
            self.params.clear();
            for &block in cfg.rpo() {
                self.sweep_block(func, cfg, block, sp, aligned);
            }
            let settled = self.params.iter().all(|&(block, index, param)| {
                self.param_val(func, cfg, block, index) == self.vals[param.index()]
            });
            if settled {
                break;
            }
        }
        for val in &mut self.vals {
            if *val == Val::Top {
                *val = Val::None;
            }
        }
    }

    fn sweep_block(
        &mut self,
        func: &Function,
        cfg: &Cfg,
        block: Block,
        sp: RegId,
        aligned: &mut Vec<AlignedBase>,
    ) {
        for (index, inst) in func.block_insts(block).enumerate() {
            let val = match func.op(inst) {
                Op::Param => {
                    self.params.push((block, index, inst));
                    self.param_val(func, cfg, block, index)
                }
                _ => self.inst_val(func, inst, sp, aligned),
            };
            self.vals[inst.index()] = val;
        }
    }

    /// The meet of the arguments passed to parameter `index` of `block` by its reachable
    /// predecessors (`None` when there are none).
    fn param_val(&self, func: &Function, cfg: &Cfg, block: Block, index: usize) -> Val {
        let mut val = Val::Top;
        for (&pred, &edge) in cfg.preds(block).iter().zip(cfg.pred_edges(block)) {
            if !cfg.is_reachable(pred) {
                continue;
            }
            if let Some(&arg) = func.edge_args(edge).get(index) {
                val = val.meet(self.vals[arg.index()]);
            }
        }
        if val == Val::Top { Val::None } else { val }
    }

    fn inst_val(&self, func: &Function, inst: Inst, sp: RegId, aligned: &mut Vec<AlignedBase>) -> Val {
        let data = func.inst(inst);
        match data.op {
            Op::EntryReg if data.reg() == sp => return Val::Frame { base: 0, off: 0 },
            // A register write of the stack pointer by an effect: a stack pointer of unknown offset.
            Op::CallDef | Op::EffectDef if data.reg() == sp => return Val::Derived,
            _ => {}
        }
        if !data.op.is_pure() {
            return Val::None;
        }
        let args = func.args(inst);
        let val = |i: usize| args.get(i).map_or(Val::None, |a| self.vals[a.index()]);
        let konst = |i: usize| args.get(i).and_then(|&a| signed_const(func, a));
        let offset = |base: u8, off: i64, delta: Option<i64>| match delta.and_then(|d| off.checked_add(d)) {
            Some(off) if (-MAX_OFFSET..=MAX_OFFSET).contains(&off) => Val::Frame { base, off },
            _ => Val::Derived,
        };
        let any_stack = args.iter().any(|a| self.vals[a.index()].is_stack());
        if !any_stack {
            return Val::None;
        }
        let wide = data.ty == func.isa().ptr_ty() && data.sub.lane().bits() == 0;
        // A narrower result cannot be an address; the use is recorded as an escape all the same.
        match (data.op, val(0), val(1)) {
            _ if !wide => Val::None,
            (Op::Add, Val::Frame { base, off }, Val::None) if konst(1).is_some() => {
                offset(base, off, konst(1))
            }
            (Op::Add, Val::None, Val::Frame { base, off }) if konst(0).is_some() => {
                offset(base, off, konst(0))
            }
            (Op::Add, Val::Frame { base, off }, Val::None) => {
                Val::Indexed { base, off, nonneg: non_negative(func, args[1]) }
            }
            (Op::Add, Val::None, Val::Frame { base, off }) => {
                Val::Indexed { base, off, nonneg: non_negative(func, args[0]) }
            }
            (Op::Add | Op::Sub, Val::Indexed { base, off, nonneg }, Val::None) if konst(1).is_some() => {
                let delta = konst(1).map(|c| if data.op == Op::Sub { c.wrapping_neg() } else { c });
                match delta.and_then(|d| off.checked_add(d)) {
                    Some(off) if (-MAX_OFFSET..=MAX_OFFSET).contains(&off) => {
                        Val::Indexed { base, off, nonneg }
                    }
                    _ => Val::Derived,
                }
            }
            (Op::Sub, Val::Frame { base, off }, Val::None) if konst(1).is_some() => {
                offset(base, off, konst(1).map(i64::wrapping_neg))
            }
            (Op::And, Val::Frame { base: 0, off }, Val::None) => match konst(1) {
                Some(mask) => align(inst, off, mask, aligned),
                None => Val::Derived,
            },
            // A run-time amount subtracted, or an alignment rounding down: the value only moves down.
            (Op::Sub, Val::Frame { base, off } | Val::Below { base, off }, Val::None) => {
                Val::Below { base, off }
            }
            (Op::And, Val::Below { base, off }, Val::None) if konst(1).is_some_and(|m| m < 0) => {
                Val::Below { base, off }
            }
            (Op::Add, Val::Below { base, off }, Val::None) => match konst(1).and_then(|c| off.checked_add(c))
            {
                Some(off) if (-MAX_OFFSET..=MAX_OFFSET).contains(&off) => Val::Below { base, off },
                _ => Val::Derived,
            },
            _ => Val::Derived,
        }
    }
}

/// `and(entry_sp + off, mask)` with `mask = -2^j`: a realigned base in `entry_sp + [off - 2^j + 1, off]`.
fn align(inst: Inst, off: i64, mask: i64, aligned: &mut Vec<AlignedBase>) -> Val {
    let align = mask.wrapping_neg();
    if align < 2 || !(align as u64).is_power_of_two() || align.trailing_zeros() > MAX_ALIGN_BITS {
        return Val::Derived;
    }
    let index = match aligned.iter().position(|base| base.inst == inst) {
        Some(index) => index,
        None if aligned.len() < MAX_ALIGNED => {
            aligned.push(AlignedBase { inst, lo: off - (align - 1), hi: off });
            aligned.len() - 1
        }
        None => return Val::Derived,
    };
    Val::Frame { base: index as u8 + 1, off: 0 }
}

/// Whether `value` is provably non-negative as a signed number of its width.
pub(crate) fn non_negative(func: &Function, value: Inst) -> bool {
    let args = func.args(value);
    let bits = func.ty(value).bits();
    match func.op(value) {
        Op::ZExt => true,
        Op::And => args.iter().any(|&a| func.const_u64(a).is_some_and(|c| c >> (bits - 1) == 0)),
        Op::LShr => args.get(1).and_then(|&a| func.const_u64(a)).is_some_and(|c| c >= 1),
        Op::Shl => match (args.first(), args.get(1).and_then(|&a| func.const_u64(a))) {
            (Some(&x), Some(k)) if func.op(x) == Op::ZExt => {
                let narrow = func.args(x).first().map_or(64, |&y| func.ty(y).bits());
                u64::from(narrow) + k < u64::from(bits)
            }
            _ => false,
        },
        _ => false,
    }
}
