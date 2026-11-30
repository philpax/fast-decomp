//! The C-like emitter: an SSA function and its region tree become text.
//!
//! Two layers, so that validity is checkable (`docs/internals/EMIT.md`):
//!
//! 1. [`lower`]: IR + regions -> [`Ast`], a small statement/expression tree. This is where the
//!    decisions with a meaning are taken: block parameters become variables and parallel copies,
//!    single-use values are inlined into their user, the region tree becomes statements.
//! 2. [`print`]: `Ast` -> text. Formatting only: types, casts, precedence, names.
//!
//! [`AstInterp`] executes an `Ast` with the IR's own evaluation function, memory and oracle, and
//! [`check_ast`] compares its trace with the IR interpreter's on random inputs.
//!
//! ```
//! use fd_emit::{EmitInput, EmitOptions, EmitScratch, Facts, NoNames, emit};
//! use fd_ir::{Cfg, DomTree, test_isa};
//! use fd_structure::{Regions, StructureScratch, structure};
//!
//! let func = fd_ir::parse(
//!     "func @0x1000 isa=test form=ssa {
//!      b0:
//!        v0:64 = entryreg r1
//!        v1:64 = const 0
//!        jump b1(v1)
//!      b1(v2:64):
//!        v3:64 = const 1
//!        v4:64 = add v2, v3
//!        v5:1 = ult v4, v0
//!        branch v5, b1(v4), b2
//!      b2:
//!        return [r0=v4]
//!      }",
//!     &test_isa::ISA,
//! )
//! .unwrap();
//! let (mut cfg, mut dom) = (Cfg::new(), DomTree::new());
//! cfg.compute(&func);
//! dom.compute(&func, &cfg);
//! let (mut regions, mut structure_scratch) = (Regions::new(), StructureScratch::new());
//! structure(&func, &cfg, &dom, &mut regions, &mut structure_scratch);
//!
//! let facts = Facts::default();
//! let input = EmitInput {
//!     func: &func,
//!     cfg: &cfg,
//!     dom: &dom,
//!     regions: &regions,
//!     abi: &test_isa::ABI,
//!     facts: &facts,
//!     names: &NoNames,
//!     options: EmitOptions::default(),
//! };
//! let mut text = String::new();
//! emit(&input, &mut text, &mut EmitScratch::new());
//! assert!(text.contains("v1 = v1 + 1;"), "{text}");
//! fd_emit::check_ast(&input, &[1, 2, 3]).unwrap();
//! ```

mod assigned;
mod ast;
mod check;
mod facts;
mod interp;
mod lower;
mod print;

use fd_ir::{AbiDesc, Cfg, DomTree, Function};
use fd_structure::Regions;

pub use assigned::{AssignedScratch, check_assigned};
pub use ast::{
    Arg, Ast, Case, Effect, EffectId, EffectKind, Expr, ExprId, ExprNode, FrameObject, NO_REG, Out, Stmt,
    StmtId, StmtNode, UndefSite, Var, VarClass, VarId, VarKind,
};
pub use check::{
    AstChecker, LikelyScratch, check_ast, check_frame, check_likely, check_likely_lowered, with_proven_facts,
    with_withdrawn_facts, withdrawn,
};
pub use facts::{
    AddressKind, CallFact, ConventionLabel, EnumFact, Facts, FieldFact, Names, NoNames, ParamFact, ParamLoc,
    ResultFact, StackArgLoad, StructFact, TypeHint, UnsetArg, ValueFact, VcallFact, VptrFact,
};
pub use interp::AstInterp;
pub use lower::LowerScratch;
pub use print::PrintScratch;

/// Definitions of the types and helper functions the emitted text uses, as a C header
/// (`#include "fd_prelude.h"`). With it, text that uses only integer operations compiles with
/// `gcc -fwrapv -fno-strict-aliasing`.
pub const PRELUDE: &str = include_str!("fd_prelude.h");

/// The C header for IA-32 output, including its multi-register result helper.
pub const PRELUDE_IA32: &str = concat!(include_str!("fd_prelude.h"), "\n", include_str!("fd_prelude_ia32.h"));

/// Presentation choices. None of them changes what the text means.
#[derive(Clone, Copy, PartialEq, Eq, Debug, Default)]
pub struct EmitOptions {
    /// End every statement with the address of the machine instruction it comes from.
    pub addr_comments: bool,
    /// The raw presentation: facts about parameters, results and calls are ignored, and every
    /// register of every snapshot is printed.
    pub raw: bool,
    /// Every block parameter keeps a variable of its own and every edge prints its copies
    /// (for debugging the emitter).
    pub no_coalesce: bool,
}

/// Everything [`emit`] reads.
#[derive(Clone, Copy)]
pub struct EmitInput<'a> {
    /// The function, in SSA form.
    pub func: &'a Function,
    /// Its CFG, dominator tree and region tree, all up to date.
    pub cfg: &'a Cfg,
    pub dom: &'a DomTree,
    pub regions: &'a Regions,
    pub abi: &'a AbiDesc,
    pub facts: &'a Facts<'a>,
    pub names: &'a dyn Names,
    pub options: EmitOptions,
}

/// Counters of one emitted function.
#[derive(Clone, Copy, PartialEq, Eq, Debug, Default)]
pub struct EmitStats {
    pub statements: u32,
    pub vars: u32,
    /// Assignments printed for block arguments, and how many (parameter, argument) classes were
    /// merged instead.
    pub copies: u32,
    pub coalesced: u32,
    /// Temporaries introduced to break cycles of parallel copies.
    pub temps: u32,
    pub gotos: u32,
    /// Statements written for copies of blocks (`fd_structure::Regions::is_copy`): the text
    /// the copies of exit tails add; and those of them that call.
    pub copied_statements: u32,
    pub copied_calls: u32,
    /// Things printed as explicit unknowns.
    pub unknowns: u32,
    pub indirect_jumps: u32,
    /// Guarded `do-while` loops printed as `while` (rotated loops).
    pub rotated: u32,
    pub undefs: u32,
    /// Facts printed with a `likely` mark.
    pub likely: u32,
    /// Assignments of variables nothing reads, left out (`lower::prune_dead_assigns`).
    pub dead_assigns: u32,
    /// Register outputs of calls and unknown effects nothing reads, left out (the same).
    pub dead_outs: u32,
    /// The function was too large to compute live ranges within the budget: nothing was
    /// coalesced.
    pub coalesce_skipped: bool,
    /// Bytes of text written.
    pub bytes: u32,
    /// Virtual calls printed through the receiver's class (`p->vt->vf35(..)`), generically
    /// (`VCALL(p, 35)(..)`) and resolved to their one target.
    pub vcalls_class: u32,
    pub vcalls_generic: u32,
    pub vcalls_resolved: u32,
    /// Byte arithmetic printed on a pointer without a cast (`p + x`, `local_40 + x`), and how many
    /// of those pointers are not declared as pointers to bytes (`void`, `char`, `uint8_t`): an
    /// invariant, always 0 (EMIT.md section 2, "Pointers").
    pub pointer_sums: u32,
    pub pointer_sums_bad: u32,
}

/// Per-thread buffers of [`emit`]: one instance serves every function.
#[derive(Default)]
pub struct EmitScratch {
    pub ast: Ast,
    pub lower: LowerScratch,
    pub print: PrintScratch,
}

impl EmitScratch {
    pub fn new() -> EmitScratch {
        EmitScratch { ast: Ast::new(), ..EmitScratch::default() }
    }
}

/// Lowers the function into `scratch.ast`.
pub fn lower(input: &EmitInput<'_>, scratch: &mut EmitScratch) -> EmitStats {
    let mut stats = EmitStats::default();
    lower::lower(input, &mut scratch.lower, &mut scratch.ast, &mut stats);
    stats
}

/// Prints `ast` (the result of [`lower`] for the same input) to `out`.
pub fn print(input: &EmitInput<'_>, ast: &Ast, out: &mut String, scratch: &mut PrintScratch) {
    print::print(input, ast, out, scratch);
}

/// Lowers and prints one function, appending its text to `out`.
pub fn emit(input: &EmitInput<'_>, out: &mut String, scratch: &mut EmitScratch) -> EmitStats {
    let mut stats = lower(input, scratch);
    let before = out.len();
    let _t = fd_core::phase!("emit.print");
    print::print(input, &scratch.ast, out, &mut scratch.print);
    stats.bytes = (out.len() - before) as u32;
    [stats.vcalls_class, stats.vcalls_generic, stats.vcalls_resolved] = scratch.print.vcalls();
    [stats.pointer_sums, stats.pointer_sums_bad] = scratch.print.pointer_sums();
    stats
}
