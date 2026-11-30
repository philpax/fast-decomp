//! The x86 lifter of fast-decomp: register models, calling conventions, and
//! `lift`, which turns a `FuncGraph` and its code bytes into register-form IR.
//! See `docs/internals/X86.md`.

mod abi;
mod cx;
mod flags;
pub mod intrinsics;
mod lift;
pub mod regs;
mod sem_int;
mod sem_str;
mod sem_vec;
mod sem_x87;
mod split_frame;

pub use abi::{SYSV, SYSV32, WIN32, WIN64, call_sets};
pub use fd_ir::{X87StoreM32, eval_x87_store_m32};
/// The mnemonics [`LiftScratch::unlifted`] counts by.
pub use iced_x86::Mnemonic;
pub use lift::{
    CallNormalReturn, CallResolver, CallSpec, CodeSlice, CodeSource, LiftOptions, LiftScratch, LiftStats,
    Mode, lift, lift_mode, lift_with,
};
pub use regs::{ISA, ISA32};
