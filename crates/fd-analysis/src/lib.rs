//! Per-function analysis after `fd_opt::optimize`: the stack frame (`stack`, see `docs/internals/STACK.md`),
//! then the function's interface (`interface`, see `docs/internals/INTERFACE.md`): the summary its callers are
//! lifted with, and the parameters, arguments and results to print. Types follow in the same
//! driver. `docs/ARCHITECTURE.md` gives this crate's role.
//!
//! - [`analyze`]: the driver the pipeline calls per function.
//! - [`stack`]: frame addresses, slot promotion, saved registers, balance, call-site stack facts,
//!   stack inputs, stack protector.
//! - [`interface`]: summary (sound) and interface (presentation).
//! - [`types`]: kinds, signedness, structures (presentation), and their whole-program merge.
//! - [`check`]: the frame-aware equivalence check (validity check V3) for tests and self checks.

pub mod check;
mod dead;
pub mod interface;
pub mod stack;
pub mod types;

use fd_ir::{AbiDesc, Function};
use fd_opt::{SimplifyScratch, SimplifyStats, simplify};

use interface::{Interface, InterfaceContext, InterfaceScratch, InterfaceStats, Summary, analyze_interface};
use stack::{FrameInfo, StackContext, StackScratch, StackStats};
use types::{TypeContext, TypeScratch, Types, analyze_types};

/// What the pipeline tells the analysis about the image.
#[derive(Clone, Copy, Default)]
pub struct Context<'a> {
    pub stack: StackContext<'a>,
    pub interface: InterfaceContext<'a>,
    pub types: TypeContext<'a>,
}

/// What the analysis found out about one function. Reused across functions.
#[derive(Clone, Debug, Default)]
pub struct Facts {
    pub frame: FrameInfo,
    pub summary: Summary,
    pub interface: Interface,
    pub types: Types,
}

/// Reusable state: one per worker thread.
#[derive(Default)]
pub struct AnalysisScratch {
    dead: dead::DeadScratch,
    pub stack: StackScratch,
    pub interface: InterfaceScratch,
    pub simplify: SimplifyScratch,
    pub types: TypeScratch,
}

impl AnalysisScratch {
    pub fn new() -> Self {
        Self::default()
    }

    /// Hands over the control-flow graph the interface stage computed, when it still describes
    /// the function: `stats` are those of the last [`analyze_interface_stage`], which leaves the
    /// blocks and edges alone unless its re-simplification ran. Swapped into `cfg` (the
    /// scratch gets `cfg`'s old buffers); returns whether it did.
    pub fn take_cfg(&mut self, stats: &AnalysisStats, cfg: &mut fd_ir::Cfg) -> bool {
        let current = stats.simplify_interface.is_none();
        if current {
            std::mem::swap(&mut self.interface.cfg, cfg);
        }
        current
    }
}

#[derive(Clone, Copy, PartialEq, Eq, Debug, Default)]
pub struct AnalysisStats {
    pub input_insts: u32,
    pub output_insts: u32,
    /// Dead parameter cycles and the pure values only they used, removed before the stack stage.
    pub dead_removed: u32,
    pub stack: StackStats,
    pub interface: InterfaceStats,
    /// The re-simplification, when the stack analysis changed the function.
    pub simplify: Option<SimplifyStats>,
    /// The re-simplification after the interface stage narrowed the exits.
    pub simplify_interface: Option<SimplifyStats>,
}

/// Analyses one SSA-form function in place: stack analysis, then re-simplification when it
/// changed something. Instruction ids in `out` refer to `func` as it is afterwards (the function is
/// not compacted; ids the simplifier removed are dropped from `out`).
pub fn analyze(
    func: &mut Function,
    abi: &AbiDesc,
    ctx: &Context,
    out: &mut Facts,
    scratch: &mut AnalysisScratch,
) -> AnalysisStats {
    let mut stats = analyze_stack_stage(func, abi, ctx, out, scratch);
    analyze_interface_stage(func, abi, ctx, out, scratch, &mut stats);
    analyze_types_stage(func, abi, ctx, out, scratch);
    stats
}

/// The first half of [`analyze`]: the stack stage and its re-simplification. With
/// [`analyze_interface_stage`] after it, the same as `analyze`; split so that a checker can look at
/// the function between the two.
pub fn analyze_stack_stage(
    func: &mut Function,
    abi: &AbiDesc,
    ctx: &Context,
    out: &mut Facts,
    scratch: &mut AnalysisScratch,
) -> AnalysisStats {
    let mut stats = AnalysisStats { input_insts: func.num_live_insts() as u32, ..AnalysisStats::default() };
    // One control-flow graph for both: removing dead values removes no block or edge.
    let t = fd_core::phase!("stack.cfg");
    scratch.stack.cfg.compute(func);
    drop(t);
    let t = fd_core::phase!("analyze.dead");
    stats.dead_removed = dead::remove_dead_values(func, &scratch.stack.cfg, &mut scratch.dead);
    drop(t);
    let t = fd_core::phase!("analyze.stack");
    stats.stack = stack::analyze_stack_with_cfg(
        func,
        abi,
        &ctx.stack,
        ctx.interface.callees,
        &mut out.frame,
        &mut scratch.stack,
    );
    drop(t);
    if stats.stack.changed {
        let only_exits = stats.dead_removed == 0
            && stats.stack.canaries == 0
            && stats.stack.loads_replaced + stats.stack.stores_removed + stats.stack.params_added == 0;
        let _t = if only_exits {
            fd_core::phase!("analyze.stack.resimplify (exits only)")
        } else {
            fd_core::phase!("analyze.stack.resimplify")
        };
        stats.simplify = Some(simplify(func, &mut scratch.simplify));
        out.frame.retain_live(func);
    }
    stats.output_insts = func.num_live_insts() as u32;
    stats
}

/// The second half of [`analyze`]: summary and interface, then re-simplification when the exits
/// were narrowed (the instruction ids in `out` are brought up to date).
pub fn analyze_interface_stage(
    func: &mut Function,
    abi: &AbiDesc,
    ctx: &Context,
    out: &mut Facts,
    scratch: &mut AnalysisScratch,
    stats: &mut AnalysisStats,
) {
    let t = fd_core::phase!("analyze.interface");
    stats.interface = analyze_interface(
        func,
        abi,
        &ctx.interface,
        &out.frame,
        &mut out.summary,
        &mut out.interface,
        &mut scratch.interface,
    );
    drop(t);
    if stats.interface.changed {
        let _t = fd_core::phase!("analyze.interface.resimplify");
        stats.simplify_interface = Some(simplify(func, &mut scratch.simplify));
        out.frame.retain_live(func);
        out.interface.refresh(func, &out.frame);
    }
    stats.output_insts = func.num_live_insts() as u32;
}

/// The type stage (after [`analyze_interface_stage`]): fills `out.types` and the type shape of
/// `out.summary`. Changes nothing in `func`.
pub fn analyze_types_stage(
    func: &Function,
    abi: &AbiDesc,
    ctx: &Context,
    out: &mut Facts,
    scratch: &mut AnalysisScratch,
) {
    analyze_types(
        func,
        abi,
        &ctx.types,
        &ctx.interface,
        &out.interface,
        &mut out.summary,
        &mut out.types,
        &mut scratch.types,
    );
    if abi.stack_slot_bytes < 8 && ctx.interface.own.is_none() {
        // Only promoted entry loads denote a parameter value, not a reload of a slot
        // overwritten later. A multi-word input is not the value of any one inferred slot.
        for (i, param) in out.interface.params.iter_mut().enumerate() {
            let interface::Loc::Stack(offset) = param.loc else { continue };
            let Some(load) =
                out.frame.inputs.binary_search_by_key(&offset, |input| input.offset).ok().and_then(|i| {
                    let input = &out.frame.inputs[i];
                    (input.size * 8 == u32::from(param.bits)).then_some(input.load).flatten()
                })
            else {
                continue;
            };
            let Some(ty) = out.types.value(load) else { continue };
            if ty.kind == types::Kind::Ptr {
                param.class = interface::ValueClass::Pointer;
                if ty.evidence == interface::Evidence::Likely {
                    param.evidence = ty.evidence;
                }
            }
            out.types.params[i] = ty;
        }
    }
}

/// An integer displacement in the signed representation of its IR width.
pub(crate) fn signed_const(func: &Function, inst: fd_ir::Inst) -> Option<i64> {
    let bits = func.ty(inst).bits();
    let value = func.const_u64(inst)?;
    let shift = 64 - bits.min(64);
    Some(((value << shift) as i64) >> shift)
}
