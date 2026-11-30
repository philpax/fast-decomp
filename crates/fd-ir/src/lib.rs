//! The fast-decomp IR: data model, builder, text form, verifier, evaluation function and
//! interpreter. `docs/internals/IR.md` is the normative description; this crate implements it.

mod builder;
mod cfg;
mod eval;
mod function;
mod interp;
mod isa;
mod ops;
mod text;
mod types;
mod uses;
mod value;
mod verify;
mod x87_arith;
mod x87_store;

pub use builder::Builder;
pub use cfg::{Cfg, DomTree};
pub use eval::{eval, eval_small};
pub use function::{
    Block, Edge, EdgeData, Form, Function, Inst, InstData, InstIter, SYNTHETIC, Site, SiteData,
};
pub use interp::{
    Access, Effect, EffectKind, Event, EventKind, HashOracle, Interp, Memory, Oracle, RegState, RunStats,
    Trace, TraceCompare,
};
pub use isa::{AbiDesc, IntrinsicDesc, IsaDesc, RegClass, RegDesc, RegId, RegSet, test_isa};
pub use ops::{
    FToIMode, FloatCC, IntCC, MemEffect, MinMaxKind, Op, RoundMode, Shape, SubKind, TrapKind, UndefReason,
    UnknownReason,
};
pub use text::{ParseError, parse, parse_into, print, print_canonical};
pub use types::{Lane, Sub, Ty};
pub use uses::Uses;
pub use value::Value;
pub use verify::{Rule, Verifier, Violation, check_inst, verify};
pub use x87_arith::X87ArithmeticM32 as X87MulM32;
pub use x87_arith::{X87ArithmeticM32, eval_x87_add_m32, eval_x87_mul_m32};
pub use x87_store::{X87StoreM32, eval_x87_store_m32};

pub use fd_core::Va;
