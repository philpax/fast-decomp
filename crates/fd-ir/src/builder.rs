//! The builder: how a lifter (or a test) emits instructions.
//!
//! A [`Builder`] borrows a [`Function`] and keeps a current block and a current provenance
//! address. Every helper appends one instruction to the current block and returns it. Result
//! types are inferred where the op determines them. In debug builds each emitted instruction is
//! checked with [`check_inst`](crate::check_inst); release builds trust the caller.

use fd_core::Va;

use crate::ops::{FToIMode, FloatCC, IntCC, MinMaxKind, Op, RoundMode, TrapKind, UndefReason};
#[cfg(debug_assertions)]
use crate::verify::check_inst;
use crate::{Block, Function, Inst, InstData, Lane, RegId, SYNTHETIC, SiteData, Sub, Ty, Value};

pub struct Builder<'f> {
    func: &'f mut Function,
    block: Block,
    va: Va,
}

macro_rules! binary_ops {
    ($($method:ident $op:ident;)*) => {
        $(
            #[doc = concat!("`", stringify!($op), "` of two operands; the result has the type of `a`.")]
            #[inline]
            pub fn $method(&mut self, a: Inst, b: Inst) -> Inst {
                self.binary(Op::$op, a, b)
            }
        )*
    };
}

macro_rules! unary_ops {
    ($($method:ident $op:ident;)*) => {
        $(
            #[doc = concat!("`", stringify!($op), "`; the result has the type of `a`.")]
            #[inline]
            pub fn $method(&mut self, a: Inst) -> Inst {
                self.unary(Op::$op, a)
            }
        )*
    };
}

macro_rules! flag_ops {
    ($($method:ident $op:ident;)*) => {
        $(
            #[doc = concat!("`", stringify!($op), "` of `a`, `b` and a 1-bit carry/borrow in; 1-bit result.")]
            #[inline]
            pub fn $method(&mut self, a: Inst, b: Inst, carry_in: Inst) -> Inst {
                self.emit(InstData::ternary(Op::$op, Sub::NONE, Ty::I1, a, b, carry_in))
            }
        )*
    };
}

macro_rules! cast_ops {
    ($($method:ident $op:ident;)*) => {
        $(
            #[doc = concat!("`", stringify!($op), "` of `a` to type `ty`.")]
            #[inline]
            pub fn $method(&mut self, ty: Ty, a: Inst) -> Inst {
                self.emit(InstData::unary(Op::$op, Sub::NONE, ty, a, 0))
            }
        )*
    };
}

impl<'f> Builder<'f> {
    /// A builder with no current block and synthetic provenance.
    pub fn new(func: &'f mut Function) -> Self {
        Builder { func, block: Block::NONE, va: SYNTHETIC }
    }

    #[inline]
    pub fn func(&self) -> &Function {
        self.func
    }

    #[inline]
    pub fn func_mut(&mut self) -> &mut Function {
        self.func
    }

    /// Adds a block to the function (the first one becomes the entry). Does not switch to it.
    pub fn new_block(&mut self) -> Block {
        self.func.add_block()
    }

    /// Makes `block` the block instructions are appended to.
    #[inline]
    pub fn switch_to(&mut self, block: Block) {
        self.block = block;
    }

    #[inline]
    pub fn current_block(&self) -> Block {
        self.block
    }

    /// Sets the provenance address of the instructions emitted from now on.
    #[inline]
    pub fn set_va(&mut self, va: Va) {
        self.va = va;
    }

    /// Whether the current block already ends with a terminator.
    pub fn is_terminated(&self) -> bool {
        self.func.terminator(self.block).is_some()
    }

    #[inline]
    pub fn ty(&self, value: Inst) -> Ty {
        self.func.ty(value)
    }

    /// Appends a ready-made instruction to the current block.
    #[inline]
    pub fn emit(&mut self, data: InstData) -> Inst {
        let inst = self.func.push_inst(self.block, data, self.va);
        #[cfg(debug_assertions)]
        if let Err(rule) = check_inst(self.func, inst) {
            panic!("builder emitted an invalid {:?} ({inst}): {rule}", data.op);
        }
        inst
    }

    // ---- values ----

    /// The constant `value` (its low `ty` bits; zero-extended when `ty` is wider than 64 bits).
    #[inline]
    pub fn iconst(&mut self, ty: Ty, value: u64) -> Inst {
        self.emit(InstData::konst(ty, value))
    }

    /// A constant of any width.
    pub fn const_value(&mut self, value: &Value) -> Inst {
        let data = self.func.const_data(value);
        self.emit(data)
    }

    pub fn undef(&mut self, ty: Ty, reason: UndefReason) -> Inst {
        self.emit(InstData::nullary(Op::Undef, Sub::kind_only(reason as u8), ty, 0))
    }

    /// `undef.clobber reg`: what `reg` holds after a call or unknown effect that clobbers it.
    pub fn clobbered(&mut self, reg: RegId) -> Inst {
        let ty = self.func.isa().reg_ty(reg).unwrap_or(Ty::VOID);
        self.emit(InstData::clobbered(reg, ty))
    }

    /// Appends a parameter of type `ty` to `block` (SSA form).
    pub fn param(&mut self, block: Block, ty: Ty) -> Inst {
        self.func.add_param(block, ty)
    }

    /// Reads register `reg` (register form). The type is the register's width.
    #[inline]
    pub fn get_reg(&mut self, reg: RegId) -> Inst {
        let ty = self.func.isa().reg_ty(reg).unwrap_or(Ty::VOID);
        self.emit(InstData::nullary(Op::GetReg, Sub::NONE, ty, u32::from(reg.0)))
    }

    /// Writes register `reg` (register form).
    #[inline]
    pub fn set_reg(&mut self, reg: RegId, value: Inst) -> Inst {
        self.emit(InstData::unary(Op::SetReg, Sub::NONE, Ty::VOID, value, u32::from(reg.0)))
    }

    /// The value of register `reg` at function entry (SSA form, entry block only).
    pub fn entry_reg(&mut self, reg: RegId) -> Inst {
        let ty = self.func.isa().reg_ty(reg).unwrap_or(Ty::VOID);
        self.emit(InstData::nullary(Op::EntryReg, Sub::NONE, ty, u32::from(reg.0)))
    }

    /// Any one-operand op whose result has the operand's type.
    #[inline]
    pub fn unary(&mut self, op: Op, a: Inst) -> Inst {
        let ty = self.func.ty(a);
        self.emit(InstData::unary(op, Sub::NONE, ty, a, 0))
    }

    /// Any two-operand op whose result has the first operand's type.
    #[inline]
    pub fn binary(&mut self, op: Op, a: Inst, b: Inst) -> Inst {
        let ty = self.func.ty(a);
        self.emit(InstData::binary(op, Sub::NONE, ty, a, b, 0))
    }

    binary_ops! {
        add Add; sub Sub; mul Mul; mulhiu MulHiU; mulhis MulHiS;
        udiv UDiv; sdiv SDiv; urem URem; srem SRem;
        and And; or Or; xor Xor; shl Shl; lshr LShr; ashr AShr; rol Rol; ror Ror;
        umin UMin; umax UMax; smin SMin; smax SMax;
        add_sat_u AddSatU; add_sat_s AddSatS; sub_sat_u SubSatU; sub_sat_s SubSatS;
        fadd FAdd; fsub FSub; fmul FMul; fdiv FDiv;
    }

    unary_ops! {
        not Not; neg Neg; clz Clz; ctz Ctz; popcnt Popcnt; bswap Bswap;
        fsqrt FSqrt; fneg FNeg; fabs FAbs;
    }

    flag_ops! {
        add_carry AddCarry; add_overflow AddOverflow; sub_borrow SubBorrow; sub_overflow SubOverflow;
    }

    cast_ops! {
        zext ZExt; sext SExt; trunc Trunc; trunc_sat_u TruncSatU; trunc_sat_s TruncSatS; trunc_sat_su TruncSatSU;
        fconvert FConvert; sitof SIToF; uitof UIToF;
    }

    /// Converts the binary80 payload under FCW, or reports stack underflow when `empty` is set.
    /// Result bits 0..31 are the binary32 encoding (zero if suppressed), bits 32..47 are the new
    /// FSW bits (C1 and raised exception bits, including ES/B), and bit 48 enables the store.
    pub fn x87_store_m32(&mut self, payload: Inst, control: Inst, empty: Inst) -> Inst {
        self.emit(InstData::ternary(Op::X87StoreM32, Sub::NONE, Ty::I64, payload, control, empty))
    }

    /// Packages the pure FMUL m32 outputs and markers for precision/NaN uncertainty.
    pub fn x87_mul_m32(&mut self, payload: Inst, source: Inst, control: Inst, empty: Inst) -> Inst {
        let env = self.concat(empty, control);
        self.emit(InstData::ternary(Op::X87MulM32, Sub::NONE, Ty::I128, payload, source, env))
    }

    /// Packages the pure FADD m32 outputs and markers for precision/NaN uncertainty.
    pub fn x87_add_m32(&mut self, payload: Inst, source: Inst, control: Inst, empty: Inst) -> Inst {
        let env = self.concat(empty, control);
        self.emit(InstData::ternary(Op::X87AddM32, Sub::NONE, Ty::I128, payload, source, env))
    }

    /// `a` zero-extended or truncated to `ty`, or `a` itself when it already has that type.
    pub fn zext_or_trunc(&mut self, ty: Ty, a: Inst) -> Inst {
        match self.func.ty(a).bits().cmp(&ty.bits()) {
            core::cmp::Ordering::Less => self.zext(ty, a),
            core::cmp::Ordering::Equal => a,
            core::cmp::Ordering::Greater => self.trunc(ty, a),
        }
    }

    /// Even parity of the low 8 bits of `a` (1 bit).
    pub fn parity(&mut self, a: Inst) -> Inst {
        self.emit(InstData::unary(Op::Parity, Sub::NONE, Ty::I1, a, 0))
    }

    /// Integer comparison; 1-bit result.
    #[inline]
    pub fn icmp(&mut self, cc: IntCC, a: Inst, b: Inst) -> Inst {
        self.emit(InstData::binary(Op::ICmp, Sub::kind_only(cc as u8), Ty::I1, a, b, 0))
    }

    /// Float comparison; 1-bit result.
    pub fn fcmp(&mut self, cc: FloatCC, a: Inst, b: Inst) -> Inst {
        self.emit(InstData::binary(Op::FCmp, Sub::kind_only(cc as u8), Ty::I1, a, b, 0))
    }

    /// The `ty` bits of `a` starting at bit `lo`.
    #[inline]
    pub fn extract(&mut self, ty: Ty, a: Inst, lo: u32) -> Inst {
        self.emit(InstData::unary(Op::Extract, Sub::NONE, ty, a, lo))
    }

    /// `base` with the bits starting at `lo` replaced by `part`.
    #[inline]
    pub fn insert(&mut self, base: Inst, part: Inst, lo: u32) -> Inst {
        let ty = self.func.ty(base);
        self.emit(InstData::binary(Op::Insert, Sub::NONE, ty, base, part, lo))
    }

    /// `high` above `low`.
    pub fn concat(&mut self, high: Inst, low: Inst) -> Inst {
        let bits = self.func.ty(high).bits() + self.func.ty(low).bits();
        self.emit(InstData::binary(Op::Concat, Sub::NONE, Ty::new(bits).unwrap_or(Ty::VOID), high, low, 0))
    }

    /// `cond ? if_true : if_false` for a 1-bit `cond`.
    #[inline]
    pub fn select(&mut self, cond: Inst, if_true: Inst, if_false: Inst) -> Inst {
        let ty = self.func.ty(if_true);
        self.emit(InstData::ternary(Op::Select, Sub::NONE, ty, cond, if_true, if_false))
    }

    pub fn fmin(&mut self, kind: MinMaxKind, a: Inst, b: Inst) -> Inst {
        let ty = self.func.ty(a);
        self.emit(InstData::binary(Op::FMin, Sub::kind_only(kind as u8), ty, a, b, 0))
    }

    pub fn fmax(&mut self, kind: MinMaxKind, a: Inst, b: Inst) -> Inst {
        let ty = self.func.ty(a);
        self.emit(InstData::binary(Op::FMax, Sub::kind_only(kind as u8), ty, a, b, 0))
    }

    pub fn fround(&mut self, mode: RoundMode, a: Inst) -> Inst {
        let ty = self.func.ty(a);
        self.emit(InstData::unary(Op::FRound, Sub::kind_only(mode as u8), ty, a, 0))
    }

    /// Fused `a * b + c`.
    pub fn fmul_add(&mut self, a: Inst, b: Inst, c: Inst) -> Inst {
        let ty = self.func.ty(a);
        self.emit(InstData::ternary(Op::FMulAdd, Sub::NONE, ty, a, b, c))
    }

    /// Float to signed integer of type `ty`.
    pub fn ftosi(&mut self, mode: FToIMode, ty: Ty, a: Inst) -> Inst {
        self.emit(InstData::unary(Op::FToSI, Sub::kind_only(mode.raw()), ty, a, 0))
    }

    /// Float to unsigned integer of type `ty`.
    pub fn ftoui(&mut self, mode: FToIMode, ty: Ty, a: Inst) -> Inst {
        self.emit(InstData::unary(Op::FToUI, Sub::kind_only(mode.raw()), ty, a, 0))
    }

    // ---- lane-wise ----

    /// Lane-wise one-operand op (`Not`, `Neg`, `FSqrt`, ...) on lanes of `lane` bits.
    pub fn vunary(&mut self, op: Op, lane: Lane, a: Inst) -> Inst {
        let ty = self.func.ty(a);
        self.emit(InstData::unary(op, Sub::lane_only(lane), ty, a, 0))
    }

    /// Lane-wise two-operand op (`Add`, `FMul`, shifts, ...) on lanes of `lane` bits.
    pub fn vbinary(&mut self, op: Op, lane: Lane, a: Inst, b: Inst) -> Inst {
        let ty = self.func.ty(a);
        self.emit(InstData::binary(op, Sub::lane_only(lane), ty, a, b, 0))
    }

    /// Lane-wise op with a sub-kind (`ICmp` with an `IntCC`, `FCmp`, `FMin`/`FMax`, `FRound`):
    /// `kind` is the kind enum's discriminant. Comparisons give all-ones or all-zero lanes.
    pub fn vbinary_kind(&mut self, op: Op, kind: u8, lane: Lane, a: Inst, b: Inst) -> Inst {
        let ty = self.func.ty(a);
        self.emit(InstData::binary(op, Sub::new(kind, lane), ty, a, b, 0))
    }

    /// Lane-wise conversion (`ZExt`, `Trunc*`, `FConvert`, `SIToF`, `FToSI`, ...) to a vector of
    /// type `ty` with lanes of `lane` bits; `kind` is the sub-kind (0 when the op has none).
    pub fn vcast(&mut self, op: Op, kind: u8, lane: Lane, ty: Ty, a: Inst) -> Inst {
        self.emit(InstData::unary(op, Sub::new(kind, lane), ty, a, 0))
    }

    /// Lane-wise select: each lane comes from `if_true` when the top bit of the `mask` lane is set.
    pub fn vselect(&mut self, lane: Lane, mask: Inst, if_true: Inst, if_false: Inst) -> Inst {
        let ty = self.func.ty(if_true);
        self.emit(InstData::ternary(Op::Select, Sub::lane_only(lane), ty, mask, if_true, if_false))
    }

    /// Result lane `i` is lane `table[i]` of `a`'s lanes followed by `b`'s; `0xff` gives zero.
    pub fn shuffle(&mut self, lane: Lane, a: Inst, b: Inst, table: &[u8]) -> Inst {
        let ty = self.func.ty(a);
        let index = self.func.new_shuffle_table(table);
        self.emit(InstData::binary(Op::Shuffle, Sub::lane_only(lane), ty, a, b, index))
    }

    // ---- memory and effects ----

    /// Little-endian load of `ty` from `addr`.
    #[inline]
    pub fn load(&mut self, ty: Ty, addr: Inst) -> Inst {
        self.emit(InstData::unary(Op::Load, Sub::NONE, ty, addr, 0))
    }

    /// Little-endian store of `value` at `addr`.
    #[inline]
    pub fn store(&mut self, addr: Inst, value: Inst) -> Inst {
        self.emit(InstData::binary(Op::Store, Sub::NONE, Ty::VOID, addr, value, 0))
    }

    /// Checks write permission on all four bytes, then stores `value` (I32) only if `commit`
    /// (I1) is true. On denial execution stops before any byte or later effect changes.
    #[inline]
    pub fn store_checked_if(&mut self, addr: Inst, value: Inst, commit: Inst) -> Inst {
        self.emit(InstData::ternary(Op::StoreCheckedIf, Sub::NONE, Ty::VOID, addr, value, commit))
    }

    /// A call to `target`. `reads` is the snapshot register list. In register form `snapshot` is
    /// empty; in SSA form it holds one value per register of `reads`.
    pub fn call(&mut self, target: Inst, site: SiteData, reads: &[RegId], snapshot: &[Inst]) -> Inst {
        let site = self.func.new_site(site, reads);
        let data = self.func.variadic(Op::Call, Sub::NONE, Ty::VOID, &[target], snapshot, site.as_u32());
        self.emit(data)
    }

    /// The value of `reg` after `call` (SSA form). Must directly follow the call or another of its
    /// `CallDef`s.
    pub fn call_def(&mut self, call: Inst, reg: RegId) -> Inst {
        let ty = self.func.isa().reg_ty(reg).unwrap_or(Ty::VOID);
        self.emit(InstData::unary(Op::CallDef, Sub::NONE, ty, call, u32::from(reg.0)))
    }

    /// An unknown effect reading `reads` (with their values in `snapshot` in SSA form) and writing
    /// `site.writes`.
    pub fn unknown(&mut self, site: SiteData, reads: &[RegId], snapshot: &[Inst]) -> Inst {
        let site = self.func.new_site(site, reads);
        let data = self.func.variadic(Op::Unknown, Sub::NONE, Ty::VOID, &[], snapshot, site.as_u32());
        self.emit(data)
    }

    /// The value of `reg` after the unknown effect `unknown` (SSA form).
    pub fn effect_def(&mut self, unknown: Inst, reg: RegId) -> Inst {
        let ty = self.func.isa().reg_ty(reg).unwrap_or(Ty::VOID);
        self.emit(InstData::unary(Op::EffectDef, Sub::NONE, ty, unknown, u32::from(reg.0)))
    }

    /// The intrinsic `id` (an index into the ISA's intrinsic table) applied to `args`.
    pub fn intrinsic(&mut self, id: u32, args: &[Inst]) -> Inst {
        let data = self.func.variadic(Op::Intrinsic, Sub::NONE, Ty::VOID, args, &[], id);
        self.emit(data)
    }

    /// Result `index` of `intrinsic`. Must directly follow it or another of its `Result`s.
    pub fn result(&mut self, intrinsic: Inst, index: u32) -> Inst {
        let id = self.func.inst(intrinsic).aux() as usize;
        let ty = self.func.isa().intrinsics.get(id).and_then(|desc| desc.results.get(index as usize));
        self.emit(InstData::unary(Op::Result, Sub::NONE, ty.copied().unwrap_or(Ty::VOID), intrinsic, index))
    }

    /// Traps with `kind` when the 1-bit `cond` is 1.
    pub fn trap_if(&mut self, cond: Inst, kind: TrapKind) -> Inst {
        self.emit(InstData::unary(Op::TrapIf, Sub::kind_only(kind as u8), Ty::VOID, cond, 0))
    }

    // ---- terminators ----

    pub fn jump(&mut self, target: Block) -> Inst {
        self.jump_args(target, &[])
    }

    /// Jump passing block arguments (SSA form).
    pub fn jump_args(&mut self, target: Block, args: &[Inst]) -> Inst {
        let edge = self.func.new_edge(target, 0, args);
        self.emit(Function::jump_data(edge))
    }

    pub fn branch(&mut self, cond: Inst, taken: Block, not_taken: Block) -> Inst {
        self.branch_args(cond, taken, &[], not_taken, &[])
    }

    /// Branch passing block arguments (SSA form).
    pub fn branch_args(
        &mut self,
        cond: Inst,
        taken: Block,
        taken_args: &[Inst],
        not_taken: Block,
        not_taken_args: &[Inst],
    ) -> Inst {
        let edge = self.func.new_edge(taken, 0, taken_args);
        self.func.new_edge(not_taken, 0, not_taken_args);
        self.emit(Function::branch_data(cond, edge))
    }

    /// Switch on `selector`: `(case value, target)` pairs, and the default target. Block arguments
    /// can be added to the edges afterwards with [`Function::edge_push_arg`].
    pub fn switch(&mut self, selector: Inst, cases: &[(u64, Block)], default: Block) -> Inst {
        let mut first = None;
        for &(case, target) in cases {
            let edge = self.func.new_edge(target, case, &[]);
            first.get_or_insert(edge);
        }
        let default_edge = self.func.new_edge(default, 0, &[]);
        let first = first.unwrap_or(default_edge);
        self.emit(Function::switch_data(selector, first, cases.len() as u32 + 1))
    }

    /// Return. `reads` is the snapshot register list; `snapshot` their values in SSA form.
    pub fn ret(&mut self, reads: &[RegId], snapshot: &[Inst]) -> Inst {
        self.ret_with_pop(reads, snapshot, 0)
    }

    pub fn ret_with_pop(&mut self, reads: &[RegId], snapshot: &[Inst], pop: u16) -> Inst {
        let mut site = SiteData::exit(None);
        site.return_pop = pop;
        let site = self.func.new_site(site, reads);
        let data = self.func.variadic(Op::Return, Sub::NONE, Ty::VOID, &[], snapshot, site.as_u32());
        self.emit(data)
    }

    /// Jump to another function; `direct` is the callee when known statically.
    pub fn tail_call(
        &mut self,
        target: Inst,
        direct: Option<Va>,
        reads: &[RegId],
        snapshot: &[Inst],
    ) -> Inst {
        let site = self.func.new_site(SiteData::exit(direct), reads);
        let data = self.func.variadic(Op::TailCall, Sub::NONE, Ty::VOID, &[target], snapshot, site.as_u32());
        self.emit(data)
    }

    /// An indirect jump whose targets are not known.
    pub fn indirect_jump(&mut self, target: Inst, reads: &[RegId], snapshot: &[Inst]) -> Inst {
        let site = self.func.new_site(SiteData::exit(None), reads);
        let data =
            self.func.variadic(Op::IndirectJump, Sub::NONE, Ty::VOID, &[target], snapshot, site.as_u32());
        self.emit(data)
    }

    pub fn trap(&mut self, kind: TrapKind) -> Inst {
        self.emit(InstData::nullary(Op::Trap, Sub::kind_only(kind as u8), Ty::VOID, 0))
    }

    /// The point after a call that does not return.
    pub fn unreachable(&mut self) -> Inst {
        self.emit(InstData::nullary(Op::Unreachable, Sub::NONE, Ty::VOID, 0))
    }
}
