//! Per-function type inference (TYPES.md sections 1 and 2).
//!
//! Values that are copies of each other (block parameters and their arguments, `select` arms and
//! their result, the values a function returns) form one *class* (union-find); evidence is a set
//! of flags per class, collected from the operations that use or define its values, from the
//! callees' type shapes and prototypes, and from memory accesses (an address's base is a
//! pointer). Pointer arithmetic then propagates pointer-ness forward (`p + 8` is a pointer into
//! the same object) and backward (`p + 8` used as a pointer makes `p` one) to a fixpoint, and
//! `shapes` groups the accesses through each pointer class into a structure view.

use fd_core::Va;
use fd_ir::{AbiDesc, Function, Inst, IntCC, Op};

use super::shapes::{self, Access};
use super::{
    CType, CallKinds, Kind, Link, ObjectKey, ObjectPass, ProtoTypes, RESULT_SLOT, Tag, TypeContext,
    TypeShape, Types, ValueType,
};
use crate::interface::{
    Callee, CalleeKind, Evidence, Interface, InterfaceContext, Loc, ParamShape, ResultKind, Summary,
    ValueClass,
};

// Evidence flags of a class.
/// Used as the base of a memory address.
pub(super) const ADDR: u16 = 1 << 0;
/// A pointer by flow: a prototype or callee pointer parameter or result, pointer arithmetic.
pub(super) const PTR: u16 = 1 << 1;
/// A pointer by name evidence only.
pub(super) const PTR_LIKELY: u16 = 1 << 2;
pub(super) const FLOAT: u16 = 1 << 3;
pub(super) const SIGNED: u16 = 1 << 4;
pub(super) const UNSIGNED: u16 = 1 << 5;
/// Not an address: a product, a quotient, a difference of two pointers, an integer parameter.
pub(super) const NOT_PTR: u16 = 1 << 6;
/// Derived from the stack pointer: a frame address (the emitter names frame locations itself).
pub(super) const FRAME: u16 = 1 << 7;
/// Holds a value the function receives (a parameter, a call result, a loaded value, a block
/// parameter): a base a structure can be anchored at.
pub(super) const ORIGIN: u16 = 1 << 8;
/// The function's result.
pub(super) const RETURNED: u16 = 1 << 9;
/// A float by name evidence only.
pub(super) const FLOAT_LIKELY: u16 = 1 << 10;
/// A block parameter of the class receives a constant on some edge.
pub(super) const INIT_CONST: u16 = 1 << 11;
/// The class adds a constant to itself (a loop counter, an array cursor).
pub(super) const STEPPED: u16 = 1 << 12;

pub(super) const POINTER: u16 = ADDR | PTR;

/// Rounds of the pointer-arithmetic fixpoint (chains of block parameters need one per link;
/// real code settles in two).
const ARITH_ROUNDS: u32 = 6;

/// Rounds of the use propagation through block parameters (one per link of a chain of
/// parameters; what is not reached by then counts as unused, which only keeps classes apart).
const USE_ROUNDS: u32 = 8;

/// Reusable buffers: one per worker thread.
#[derive(Default)]
pub struct TypeScratch {
    pub(super) parent: Vec<u32>,
    pub(super) flags: Vec<u16>,
    pub(super) accesses: Vec<Access>,
    /// (value, tag) a callee's shape gives the value's structure.
    pub(super) adopted: Vec<(Inst, Tag)>,
    /// (value, library record) a prototype gives.
    pub(super) records: Vec<(Inst, u32)>,
    pub(super) shapes: shapes::ShapeScratch,
    entry_regs: Vec<(u16, Inst)>,
    /// Per value: read by something other than a snapshot (see `used_values`).
    used: Vec<bool>,
    /// The non-constant values the returns hand back in the result register.
    pub(super) returned: Vec<Inst>,
    /// The entry value of `this` and its class (`TypeContext::this_class`), and its register.
    pub(super) this_value: Option<(Inst, u32)>,
    pub(super) this_reg: Option<fd_ir::RegId>,
    /// The classes of the vtable pointers of virtual calls (no structure views), sorted.
    pub(super) vptr_roots: Vec<u32>,
    /// (value, class) of `TypeContext::flow`; the values become their classes' roots when the
    /// views are built.
    pub(super) flow_roots: Vec<(u32, u32)>,
    pub(super) flow: super::flow::FlowScratch,
    /// (offset from the entry stack pointer, class) of the objects of the function's own frame
    /// whose vtable pointer it stores, sorted: their addresses are objects for the class flow.
    pub(super) frame_objects: Vec<(i64, u32)>,
    /// (value, class) of the results of `dynamic_cast`s (`ClassFacts::type_info_class`).
    pub(super) casts: Vec<(u32, u32)>,
    /// (call, the callee's type shape) of the calls of callees with a summary, sorted.
    pub(super) call_shapes: Vec<(Inst, TypeShape)>,
}

impl TypeScratch {
    pub fn new() -> Self {
        Self::default()
    }

    pub(super) fn find(&mut self, v: Inst) -> u32 {
        find(&mut self.parent, v.as_u32())
    }

    pub(super) fn union(&mut self, a: u32, b: u32) -> bool {
        let (ra, rb) = (find(&mut self.parent, a), find(&mut self.parent, b));
        if ra == rb {
            return false;
        }
        // The smaller id is the root: the result does not depend on the order of unions.
        let (root, child) = if ra < rb { (ra, rb) } else { (rb, ra) };
        self.parent[child as usize] = root;
        let child_flags = self.flags[child as usize];
        self.flags[root as usize] |= child_flags;
        true
    }

    pub(super) fn flags_of(&mut self, v: Inst) -> u16 {
        let root = self.find(v);
        self.flags[root as usize]
    }

    fn mark(&mut self, func: &Function, v: Inst, flags: u16) {
        if v.is_none() || v.index() >= self.parent.len() || is_const(func, v) {
            return;
        }
        let root = self.find(v);
        self.flags[root as usize] |= flags;
    }
}

pub(super) fn find(parent: &mut [u32], mut x: u32) -> u32 {
    while let Some(&p) = parent.get(x as usize) {
        if p == x {
            break;
        }
        // Path halving.
        let grand = parent.get(p as usize).copied().unwrap_or(p);
        parent[x as usize] = grand;
        x = grand;
    }
    x
}

pub(super) fn is_const(func: &Function, v: Inst) -> bool {
    matches!(func.op(v), Op::Const | Op::ConstWide | Op::Undef)
}

/// Infers the types of `func` (SSA form, after the interface stage: `interface` and `summary`
/// describe it) and fills `out` and `summary.types`.
#[allow(clippy::too_many_arguments)]
pub fn analyze_types(
    func: &Function,
    abi: &AbiDesc,
    ctx: &TypeContext,
    interface_ctx: &InterfaceContext,
    interface: &Interface,
    summary: &mut Summary,
    out: &mut Types,
    s: &mut TypeScratch,
) {
    out.clear();
    summary.types = TypeShape::default();
    if func.terminator(func.entry()).is_none() {
        return;
    }
    let n = func.num_insts();
    s.parent.clear();
    s.parent.extend(0..n as u32);
    if ctx.disabled {
        // Without types the virtual calls are still calls through a slot (their receiver is
        // the first argument); only their classes are unknown.
        s.shapes.clear_views(n);
        super::vcalls::virtual_calls(func, abi, s, out);
        return;
    }
    s.flags.clear();
    s.flags.resize(n, 0);
    s.accesses.clear();
    s.adopted.clear();
    s.records.clear();
    s.entry_regs.clear();
    for inst in func.block_insts(func.entry()) {
        if func.op(inst) == Op::EntryReg {
            s.entry_regs.push((func.inst(inst).reg().0, inst));
        }
    }

    let t = fd_core::phase!("types.evidence");
    copies(func, ctx, interface, s);
    mark_steps(func, s);
    op_evidence(func, abi, s);
    call_evidence(func, abi, ctx, interface_ctx, interface, s);
    own_evidence(func, ctx, interface_ctx, s);
    demand_evidence(func, abi, ctx, interface, s);
    this_evidence(func, abi, ctx, s);
    flow_evidence(func, ctx, s);
    drop(t);
    let t = fd_core::phase!("types.memory");
    memory(func, s);
    arithmetic(func, s);
    drop(t);
    let t = fd_core::phase!("types.fields");
    out.stats.field_rounds = shapes::unify_fields(func, s);
    super::vcalls::virtual_calls(func, abi, s, out);
    shapes::views(func, abi, ctx, s, out);
    super::vcalls::classes(func, s, out);
    drop(t);
    let _t = fd_core::phase!("types.outputs");
    outputs(func, abi, interface, s, out);
    flow_result(ctx, s, out);
    call_kinds(func, abi, interface, s, out);
    out.first_role = shape(func, abi, interface, s, out, summary);
    links(func, abi, interface, s, out);
    passes(func, abi, ctx, interface, s, out);
    drop(_t);
    let _t = fd_core::phase!("types.flow");
    super::flow::record(func, abi, ctx, interface, s, out, &mut summary.types);
}

/// Classes from copies: block parameters with their arguments, `select` with its arms. A block
/// parameter whose value only reaches exits (a register merged at a join and then returned or
/// passed on unchanged, often unrelated values left in `rax` on different paths) is no variable of
/// the source: it joins nothing. The values returned in the result register are listed.
fn copies(func: &Function, ctx: &TypeContext, interface: &Interface, s: &mut TypeScratch) {
    used_values(func, interface, s);
    s.returned.clear();
    let result_reg = match interface.result.shape {
        crate::interface::ResultShape { kind: ResultKind::Value, reg: Some(reg), .. } => Some(reg),
        _ => None,
    };
    for block in func.blocks() {
        let Some(term) = func.terminator(block) else { continue };
        for edge in func.block_succs(block) {
            let target = func.edge_target(edge);
            for (param, &arg) in func.block_params(target).zip(func.edge_args(edge)) {
                if !s.used[param.index()] || func.ty(param) != func.ty(arg) {
                    continue;
                }
                if is_const(func, arg) {
                    // A cursor that starts at an address of the image (`lea rdi, [table]` before
                    // a `rep stos`, a walk over a global array) is no counter that starts at a
                    // constant: its steps leave it a pointer.
                    let address = ctx.address.is_some_and(|is_address| {
                        func.const_u64(arg).is_some_and(|c| is_address(func.inst_va(arg), c))
                    });
                    if !address {
                        s.mark(func, param, INIT_CONST);
                    }
                } else {
                    s.union(param.as_u32(), arg.as_u32());
                }
            }
        }
        if func.op(term) == Op::Return
            && let Some(reg) = result_reg
            && let Some(value) = snapshot_value(func, term, reg)
            && !is_const(func, value)
        {
            s.mark(func, value, RETURNED);
            s.returned.push(value);
        }
        for inst in func.block_insts(block) {
            let data = func.inst(inst);
            if data.op == Op::Select && data.lane().is_scalar() && s.used[inst.index()] {
                let args = func.args(inst);
                for &arm in &args[1..] {
                    if !is_const(func, arm) {
                        s.union(inst.as_u32(), arm.as_u32());
                    }
                }
            }
        }
    }
}

/// Classes that add a constant to themselves (after the copies are unified).
fn mark_steps(func: &Function, s: &mut TypeScratch) {
    for block in func.blocks() {
        for inst in func.block_insts(block) {
            let data = func.inst(inst);
            if !matches!(data.op, Op::Add | Op::Sub) || !data.lane().is_scalar() {
                continue;
            }
            let (a, b) = (func.args(inst)[0], func.args(inst)[1]);
            let x = match (is_const(func, a), is_const(func, b)) {
                (false, true) => a,
                (true, false) if data.op == Op::Add => b,
                _ => continue,
            };
            if s.find(x) == s.find(inst) {
                s.mark(func, inst, STEPPED);
            }
        }
    }
}

/// `TypeScratch::used`: the values something other than an exit or call snapshot reads (an
/// operation, an address, a stored value, a call target or an argument the interface stage
/// lists), through block parameters and `select`s (bounded rounds).
fn used_values(func: &Function, interface: &Interface, s: &mut TypeScratch) {
    let n = func.num_insts();
    s.used.clear();
    s.used.resize(n, false);
    for block in func.blocks() {
        for inst in func.block_insts(block) {
            let op = func.op(inst);
            let args = func.args(inst);
            let fixed = match op {
                Op::Return => 0,
                Op::Call | Op::TailCall | Op::IndirectJump | Op::Unknown => {
                    args.len() - func.site_reads(func.inst(inst).site()).len()
                }
                Op::Param => 0,
                // A `select` passes its arms on: they are used when it is.
                Op::Select => 1,
                _ => args.len(),
            };
            for &a in &args[..fixed.min(args.len())] {
                s.used[a.index()] = true;
            }
            // An unknown effect reads its snapshot.
            if op == Op::Unknown {
                for &a in args {
                    s.used[a.index()] = true;
                }
            }
        }
    }
    for call in &interface.calls {
        for arg in interface.call_args(call) {
            if let Some(v) = arg.value.filter(|v| v.index() < n) {
                s.used[v.index()] = true;
            }
        }
    }
    for _ in 0..USE_ROUNDS {
        let mut changed = false;
        for block in func.blocks() {
            for inst in func.block_insts(block) {
                if func.op(inst) == Op::Select && s.used[inst.index()] {
                    for &arm in &func.args(inst)[1..] {
                        changed |= !core::mem::replace(&mut s.used[arm.index()], true);
                    }
                }
            }
            for edge in func.block_succs(block) {
                let target = func.edge_target(edge);
                for (param, &arg) in func.block_params(target).zip(func.edge_args(edge)) {
                    if s.used[param.index()] {
                        changed |= !core::mem::replace(&mut s.used[arg.index()], true);
                    }
                }
            }
        }
        if !changed {
            break;
        }
    }
}

/// Evidence from the operations: float operations, signed and unsigned operations, products and
/// quotients (not addresses), the stack pointer, the origins of structures.
fn op_evidence(func: &Function, abi: &AbiDesc, s: &mut TypeScratch) {
    let ptr_bits = func.isa().ptr_ty().bits();
    for block in func.blocks() {
        for inst in func.block_insts(block) {
            let data = *func.inst(inst);
            let args = func.args(inst);
            let scalar = data.lane().is_scalar();
            let float_width = matches!(data.ty.bits(), 32 | 64);
            let all = |s: &mut TypeScratch, flags: u16| {
                for &a in args {
                    s.mark(func, a, flags);
                }
            };
            match data.op {
                Op::EntryReg if data.reg() == abi.sp => s.mark(func, inst, FRAME),
                Op::EntryReg | Op::CallDef | Op::EffectDef | Op::Param => s.mark(func, inst, ORIGIN),
                Op::Load if data.ty.bits() == ptr_bits => s.mark(func, inst, ORIGIN),
                Op::FAdd
                | Op::FSub
                | Op::FMul
                | Op::FDiv
                | Op::FMin
                | Op::FMax
                | Op::FSqrt
                | Op::FNeg
                | Op::FAbs
                | Op::FRound
                | Op::FMulAdd
                | Op::FConvert
                    if scalar =>
                {
                    if float_width {
                        s.mark(func, inst, FLOAT);
                    }
                    all(s, FLOAT);
                }
                Op::FCmp if scalar => all(s, FLOAT),
                Op::SIToF | Op::UIToF if scalar => {
                    s.mark(func, inst, FLOAT);
                    all(s, if data.op == Op::SIToF { SIGNED } else { UNSIGNED });
                }
                Op::FToSI | Op::FToUI if scalar => {
                    all(s, FLOAT);
                    s.mark(func, inst, if data.op == Op::FToSI { SIGNED } else { UNSIGNED });
                }
                Op::ICmp if scalar => match data.int_cc() {
                    IntCC::Slt | IntCC::Sle | IntCC::Sgt | IntCC::Sge => all(s, SIGNED),
                    IntCC::Ult | IntCC::Ule | IntCC::Ugt | IntCC::Uge => all(s, UNSIGNED),
                    IntCC::Eq | IntCC::Ne => {}
                },
                Op::SDiv | Op::SRem => {
                    all(s, SIGNED | NOT_PTR);
                    s.mark(func, inst, SIGNED | NOT_PTR);
                }
                Op::UDiv | Op::URem => {
                    all(s, UNSIGNED);
                    s.mark(func, inst, UNSIGNED | NOT_PTR);
                }
                Op::SMin | Op::SMax | Op::AddSatS | Op::SubSatS | Op::MulHiS if scalar => all(s, SIGNED),
                Op::UMin | Op::UMax | Op::AddSatU | Op::SubSatU | Op::MulHiU if scalar => all(s, UNSIGNED),
                Op::AShr if scalar => s.mark(func, args[0], SIGNED),
                Op::LShr if scalar => s.mark(func, args[0], UNSIGNED),
                Op::SExt if scalar => s.mark(func, args[0], SIGNED),
                // A product or a shifted value is no address (an operand may be: a pointer hashed).
                Op::Mul | Op::Shl if scalar => s.mark(func, inst, NOT_PTR),
                _ => {}
            }
        }
    }
}

/// Evidence from the callees: the kinds of a summary callee's parameters and result, a
/// prototype's classes and C types, and the structure tags their pointers have.
fn call_evidence(
    func: &Function,
    abi: &AbiDesc,
    ctx: &TypeContext,
    interface_ctx: &InterfaceContext,
    interface: &Interface,
    s: &mut TypeScratch,
) {
    s.casts.clear();
    s.call_shapes.clear();
    for call in &interface.calls {
        let result = call.results[0].and_then(|reg| call_def(func, call.call, reg));
        if let (Some(value), Some(class)) = (result, cast_class(func, abi, ctx, interface, call)) {
            s.mark(func, value, PTR_LIKELY);
            s.casts.push((value.as_u32(), class));
        }
    }
    let Some(callees) = interface_ctx.callees else { return };
    for call in &interface.calls {
        let site = func.inst_va(call.call);
        let args = interface.call_args(call);
        let result = call.results[0].and_then(|reg| call_def(func, call.call, reg));
        match callees.callee(site, call.target, call.tail) {
            Callee::Summary(summary, evidence) => {
                let shape = &summary.types;
                s.call_shapes.push((call.call, *shape));
                for arg in args {
                    let (Loc::Reg(reg), Some(value)) = (arg.loc, arg.value) else { continue };
                    let Some(slot) = ParamShape::slot_of(abi, reg) else { continue };
                    let likely = evidence == Evidence::Likely || shape.likely & (1 << slot) != 0;
                    let signed = shape.signed & (1 << slot) != 0;
                    s.mark(func, value, kind_flags(shape.kind(slot), signed, likely));
                    let tag = shape.tag(slot);
                    if !tag.is_none() && func.ty(value) == func.isa().ptr_ty() && !is_const(func, value) {
                        s.adopted.push((value, tag));
                    }
                }
                if let Some(value) = result {
                    let likely = evidence == Evidence::Likely || shape.result_likely;
                    s.mark(func, value, kind_flags(shape.result, shape.result_signed, likely));
                    if !shape.result_tag.is_none() {
                        s.adopted.push((value, shape.result_tag));
                    }
                }
            }
            Callee::Proto(proto, evidence) => {
                let types = ctx.facts.and_then(|facts| facts.call_types(site, call.target));
                let likely = evidence == Evidence::Likely;
                for (i, (arg, param)) in args.iter().zip(proto.params).enumerate() {
                    let Some(value) = arg.value else { continue };
                    let ctype = types.and_then(|t| t.params.get(i).copied());
                    proto_value(func, s, value, param.class, param.bits, ctype, likely);
                }
                if let (Some(value), Some((_, bits, class))) = (result, proto.result) {
                    let ctype = types.and_then(|t| t.result);
                    proto_value(func, s, value, class, bits, ctype, likely);
                }
            }
            Callee::Opaque(_) | Callee::Unknown => {}
        }
    }
    s.call_shapes.sort_unstable_by_key(|c| c.0);
}

/// The class a call casts to, when it is a `dynamic_cast` (`ClassFacts::type_info_class`): the
/// RTTI records of two classes in the integer argument slots 1 and 2 (Itanium) or 2 and 3
/// (MSVC), the target the second.
fn cast_class(
    func: &Function,
    abi: &AbiDesc,
    ctx: &TypeContext,
    interface: &Interface,
    call: &crate::interface::CallArgs,
) -> Option<u32> {
    let classes = ctx.classes?;
    call.target?;
    let mut infos = [None; 4];
    for arg in interface.call_args(call) {
        let (Loc::Reg(reg), Some(value)) = (arg.loc, arg.value) else { continue };
        let Some(slot) = ParamShape::slot_of(abi, reg).filter(|&k| k < 4) else { continue };
        infos[slot] = func.const_u64(value).filter(|&c| c != 0).and_then(|c| classes.type_info_class(c));
    }
    match infos {
        [_, Some(_), Some(to), _] => Some(to),
        [_, _, Some(_), Some(to)] => Some(to),
        _ => None,
    }
}

/// Evidence of a value passed to, or returned by, a prototype's parameter of class `class`.
fn proto_value(
    func: &Function,
    s: &mut TypeScratch,
    value: Inst,
    class: ValueClass,
    bits: u16,
    ctype: Option<CType>,
    likely: bool,
) {
    let width = func.ty(value).bits();
    let flags = match class {
        ValueClass::Pointer if func.ty(value) == func.isa().ptr_ty() => {
            if let Some(record) = ctype.and_then(|c| c.record)
                && !is_const(func, value)
            {
                s.records.push((value, record));
            }
            if likely { PTR_LIKELY } else { PTR }
        }
        ValueClass::Float if likely => FLOAT_LIKELY,
        ValueClass::Float => FLOAT,
        // An integer parameter as wide as the value: not an address.
        ValueClass::Int if u32::from(bits) == width => {
            let sign = match ctype {
                Some(CType { signed: true, .. }) => SIGNED,
                Some(_) => UNSIGNED,
                None => 0,
            };
            if likely { sign } else { NOT_PTR | sign }
        }
        _ => 0,
    };
    s.mark(func, value, flags);
}

fn kind_flags(kind: Kind, signed: bool, likely: bool) -> u16 {
    match kind {
        Kind::Ptr if likely => PTR_LIKELY,
        Kind::Ptr => PTR,
        Kind::Float if likely => FLOAT_LIKELY,
        Kind::Float => FLOAT,
        Kind::Int if signed => SIGNED,
        Kind::Int | Kind::Unknown => 0,
    }
}

/// The function's own prototype (name evidence): its parameters' and result's classes.
fn own_evidence(func: &Function, ctx: &TypeContext, interface_ctx: &InterfaceContext, s: &mut TypeScratch) {
    let Some((proto, evidence)) = interface_ctx.own else { return };
    let likely = evidence == Evidence::Likely;
    for (i, param) in proto.params.iter().enumerate() {
        let Loc::Reg(reg) = param.loc else { continue };
        let Some(value) = entry_reg(s, reg.0) else { continue };
        let ctype = ctx.own.and_then(|t: ProtoTypes| t.params.get(i).copied());
        proto_value(func, s, value, param.class, param.bits, ctype, likely);
    }
    if let Some((_, bits, class)) = proto.result {
        let ctype = ctx.own.and_then(|t| t.result);
        for i in 0..s.returned.len() {
            let value = s.returned[i];
            proto_value(func, s, value, class, bits, ctype, likely);
        }
    }
}

/// Kind demand (TYPES.md section 3a): the callers use the result as a pointer, or pass
/// pointers in a parameter: name-like evidence (`likely`) for the returned values and the
/// entry values.
fn demand_evidence(
    func: &Function,
    abi: &AbiDesc,
    ctx: &TypeContext,
    interface: &Interface,
    s: &mut TypeScratch,
) {
    let demand = ctx.demand;
    if demand.param_ptr != 0 {
        for param in &interface.params {
            let Loc::Reg(reg) = param.loc else { continue };
            let Some(slot) = ParamShape::slot_of(abi, reg) else { continue };
            if demand.param_ptr & (1 << slot) != 0
                && let Some(value) = entry_reg(s, reg.0)
            {
                s.mark(func, value, PTR_LIKELY);
            }
        }
    }
    if demand.result_ptr {
        for i in 0..s.returned.len() {
            let value = s.returned[i];
            s.mark(func, value, PTR_LIKELY);
        }
    }
}

/// The class model's `this` (CLASSES.md part 2): the first integer argument of a method, a
/// constructor or a destructor points to an object of the class. Name-like evidence
/// (`likely`): a conflict with what the code proves (a float) still makes an integer.
fn this_evidence(func: &Function, abi: &AbiDesc, ctx: &TypeContext, s: &mut TypeScratch) {
    s.this_value = None;
    s.this_reg = None;
    let Some(class) = ctx.this_class else { return };
    let first = abi.int_args.first().and_then(|reg| entry_reg(s, reg.0).map(|v| (*reg, v)));
    // A method returning a class or structure by value returns the address of its hidden
    // result, which comes first: `this` is the next argument.
    let returns_first =
        first.is_some_and(|(_, v)| !s.returned.is_empty() && s.returned.iter().all(|&r| r == v));
    let chosen = if ctx.return_slot_first && returns_first {
        abi.int_args.get(1).and_then(|reg| entry_reg(s, reg.0).map(|v| (*reg, v)))
    } else {
        first
    };
    let Some((reg, value)) = chosen else { return };
    if func.ty(value) != func.isa().ptr_ty() {
        return;
    }
    s.mark(func, value, PTR_LIKELY);
    s.this_value = Some((value, class));
    s.this_reg = Some(reg);
}

/// The whole-program class flow's classes (a second pass): `likely` pointers, whose views are
/// the classes' layouts (`shapes::views`).
fn flow_evidence(func: &Function, ctx: &TypeContext, s: &mut TypeScratch) {
    s.flow_roots.clear();
    for &(value, class) in ctx.flow {
        if value.index() < s.parent.len()
            && func.inst_block(value).is_some()
            && func.ty(value) == func.isa().ptr_ty()
        {
            s.mark(func, value, PTR_LIKELY);
            s.flow_roots.push((value.as_u32(), class));
        }
    }
}

/// What every direct call passes and how its result is used, by this function's own decisions:
/// a pointer only with proven evidence.
fn call_kinds(func: &Function, abi: &AbiDesc, interface: &Interface, s: &mut TypeScratch, out: &mut Types) {
    let kind = |s: &mut TypeScratch, v: Inst| {
        let vt = type_of(func, s, v);
        match vt.kind {
            Kind::Ptr if vt.evidence == Evidence::Proven => Some(true),
            Kind::Int | Kind::Float => Some(false),
            _ => None,
        }
    };
    for call in &interface.calls {
        let Some(target) = call.target else { continue };
        if call.callee != crate::interface::CalleeKind::Summary {
            continue;
        }
        let (mut ptr_args, mut other_args) = (0u16, 0u16);
        for arg in interface.call_args(call) {
            let (Loc::Reg(reg), Some(value)) = (arg.loc, arg.value) else { continue };
            let Some(slot) = ParamShape::slot_of(abi, reg) else { continue };
            // A constant says nothing here (0 is a null pointer or a number, an address a
            // pointer or a key).
            if func.ty(value) != func.isa().ptr_ty() || is_const(func, value) {
                continue;
            }
            match kind(s, value) {
                Some(true) => ptr_args |= 1 << slot,
                Some(false) => other_args |= 1 << slot,
                None => {}
            }
        }
        let mut result = None;
        if !call.tail
            && let Some(reg) = call.results[0]
        {
            let mut cursor = func.next_inst(call.call);
            while let Some(inst) = cursor {
                if func.op(inst) != Op::CallDef || func.args(inst).first() != Some(&call.call) {
                    break;
                }
                if func.inst(inst).reg() == reg && func.ty(inst) == func.isa().ptr_ty() {
                    result = kind(s, inst);
                }
                cursor = func.next_inst(inst);
            }
        }
        out.calls.push(CallKinds { target, ptr_args, other_args, result });
    }
}

/// Memory accesses: the base of every address is a pointer; accesses through constant offsets
/// (and through indexed ones) are recorded for the structure views.
fn memory(func: &Function, s: &mut TypeScratch) {
    let ptr_ty = func.isa().ptr_ty();
    for block in func.blocks() {
        for inst in func.block_insts(block) {
            let (addr, value, write) = match func.op(inst) {
                Op::Load => (func.args(inst)[0], inst, false),
                Op::Store | Op::StoreCheckedIf => (func.args(inst)[0], func.args(inst)[1], true),
                _ => continue,
            };
            if func.ty(addr) != ptr_ty {
                continue;
            }
            let Some((base, offset, stride)) = decompose(func, s, addr) else { continue };
            if s.flags_of(base) & FRAME != 0 {
                continue;
            }
            s.mark(func, base, ADDR);
            let bits = func.ty(value).bits();
            // A 128-bit access is a block copy of several members (`movups`), not a field.
            if matches!(bits, 8 | 16 | 32 | 64) {
                s.accesses.push(Access { base, offset, bits: bits as u16, write, value, stride, root: 0 });
            }
        }
    }
}

/// `addr` as `base + offset` (+ `index * stride` when `stride` is not 0), following additions of
/// constants and of scaled indexes. `None` when the address has no base value (a constant, an
/// index alone).
fn decompose(func: &Function, s: &mut TypeScratch, addr: Inst) -> Option<(Inst, i64, u32)> {
    let mut v = addr;
    let mut offset = 0i64;
    let mut stride = 0u32;
    for _ in 0..16 {
        match func.op(v) {
            Op::Add if func.inst(v).lane().is_scalar() => {
                let (a, b) = (func.args(v)[0], func.args(v)[1]);
                if let Some(c) = crate::signed_const(func, b) {
                    offset = offset.wrapping_add(c);
                    v = a;
                } else if let Some(c) = crate::signed_const(func, a) {
                    offset = offset.wrapping_add(c);
                    v = b;
                } else {
                    let (ia, ib) = (index_like(func, s, a), index_like(func, s, b));
                    let (pa, pb) =
                        (s.flags_of(a) & (POINTER | PTR_LIKELY), s.flags_of(b) & (POINTER | PTR_LIKELY));
                    let base_is_a = match (ia, ib) {
                        (None, Some(_)) => true,
                        (Some(_), None) => false,
                        _ if pa != 0 && pb == 0 => true,
                        _ if pb != 0 && pa == 0 => false,
                        // Two plain values: the sum is an address, neither side is known to be
                        // its base.
                        _ => return Some((v, offset, stride)),
                    };
                    let index = if base_is_a { ib } else { ia };
                    stride = stride.max(index.unwrap_or(1));
                    v = if base_is_a { a } else { b };
                }
            }
            Op::Sub if func.inst(v).lane().is_scalar() => {
                let (a, b) = (func.args(v)[0], func.args(v)[1]);
                let c = crate::signed_const(func, b)?;
                offset = offset.wrapping_sub(c);
                v = a;
            }
            Op::Const | Op::ConstWide => return None,
            _ => break,
        }
    }
    // An index alone (an index with a constant base: a global table) has no base value.
    if index_like(func, s, v).is_some() {
        return None;
    }
    Some((v, offset, stride))
}

/// [`index_stride`], or 1 for a value whose class is an integer: a counter (a block parameter
/// that starts at a constant and steps by one), or a value with integer evidence.
fn index_like(func: &Function, s: &mut TypeScratch, v: Inst) -> Option<u32> {
    if let Some(stride) = index_stride(func, v) {
        return Some(stride);
    }
    let flags = s.flags_of(v);
    let counter = flags & (INIT_CONST | STEPPED) == INIT_CONST | STEPPED && flags & POINTER == 0;
    (counter || flags & (NOT_PTR | SIGNED) != 0 && flags & POINTER == 0).then_some(1)
}

/// The element size of an index term: `x * c`, `x << c`; 1 for an extended value.
fn index_stride(func: &Function, v: Inst) -> Option<u32> {
    let data = func.inst(v);
    if !data.lane().is_scalar() {
        return None;
    }
    match data.op {
        Op::Mul => {
            let (a, b) = (func.args(v)[0], func.args(v)[1]);
            let c = func.const_u64(b).or_else(|| func.const_u64(a))?;
            u32::try_from(c).ok().filter(|&c| c > 0)
        }
        Op::Shl => {
            let c = func.const_u64(func.args(v)[1])?;
            (c < 31).then(|| 1u32 << c)
        }
        Op::ZExt | Op::SExt => Some(1),
        _ => None,
    }
}

/// Pointer arithmetic to a fixpoint: `p ± int` is a pointer, an address's base is a pointer,
/// `p - q` of two pointers is an integer, anything derived from the stack pointer is a frame
/// address.
fn arithmetic(func: &Function, s: &mut TypeScratch) {
    let ptr_bits = func.isa().ptr_ty().bits();
    for _ in 0..ARITH_ROUNDS {
        let mut changed = false;
        for block in func.blocks() {
            for inst in func.block_insts(block) {
                let data = *func.inst(inst);
                // Two values compared for equality, one a pointer: the other is one too.
                if data.op == Op::ICmp
                    && data.lane().is_scalar()
                    && matches!(data.int_cc(), IntCC::Eq | IntCC::Ne)
                {
                    let (a, b) = (func.args(inst)[0], func.args(inst)[1]);
                    if func.ty(a).bits() == ptr_bits && !is_const(func, a) && !is_const(func, b) {
                        let (fa, fb) = (s.flags_of(a), s.flags_of(b));
                        for (x, fx, fy) in [(a, fa, fb), (b, fb, fa)] {
                            if fy & POINTER != 0 && fx & (POINTER | NOT_PTR | FLOAT) == 0 {
                                s.mark(func, x, PTR);
                                changed = true;
                            }
                        }
                    }
                    continue;
                }
                if !matches!(data.op, Op::Add | Op::Sub | Op::And)
                    || !data.lane().is_scalar()
                    || data.ty.bits() != ptr_bits
                {
                    continue;
                }
                let (a, b) = (func.args(inst)[0], func.args(inst)[1]);
                let (fa, fb, fr) = (s.flags_of(a), s.flags_of(b), s.flags_of(inst));
                let mut set = |s: &mut TypeScratch, v: Inst, old: u16, new: u16| {
                    if !is_const(func, v) && old | new != old {
                        s.mark(func, v, new);
                        changed = true;
                    }
                };
                let (ca, cb) = (is_const(func, a), is_const(func, b));
                match data.op {
                    // `and rsp, -32`, `and p, -16`: alignment keeps what the value is.
                    Op::And => {
                        if cb {
                            set(s, inst, fr, fa & (FRAME | POINTER | PTR_LIKELY));
                        } else if ca {
                            set(s, inst, fr, fb & (FRAME | POINTER | PTR_LIKELY));
                        }
                    }
                    Op::Add => {
                        if (fa | fb) & FRAME != 0 {
                            set(s, inst, fr, FRAME);
                            continue;
                        }
                        for (x, fx, y, fy, cy) in [(a, fa, b, fb, cb), (b, fb, a, fa, ca)] {
                            let _ = x;
                            // Forward: pointer plus an integer.
                            if fy & (POINTER | PTR_LIKELY) == 0 {
                                if fx & POINTER != 0 {
                                    set(s, inst, fr, PTR);
                                } else if fx & PTR_LIKELY != 0 {
                                    set(s, inst, fr, PTR_LIKELY);
                                }
                            }
                            // Backward: a pointer sum of a value and an integer term.
                            if (cy || index_stride(func, y).is_some() || fy & NOT_PTR != 0)
                                && fx & (POINTER | PTR_LIKELY) == 0
                            {
                                if fr & POINTER != 0 {
                                    set(s, x, fx, PTR);
                                } else if fr & PTR_LIKELY != 0 {
                                    set(s, x, fx, PTR_LIKELY);
                                }
                            }
                        }
                    }
                    Op::Sub => {
                        if fa & FRAME != 0 {
                            set(s, inst, fr, FRAME);
                            continue;
                        }
                        if fa & POINTER != 0 && fb & POINTER != 0 {
                            set(s, inst, fr, NOT_PTR);
                        } else if fb & (POINTER | PTR_LIKELY) == 0 {
                            if fa & POINTER != 0 {
                                set(s, inst, fr, PTR);
                            } else if fa & PTR_LIKELY != 0 {
                                set(s, inst, fr, PTR_LIKELY);
                            }
                            if cb && fa & (POINTER | PTR_LIKELY) == 0 {
                                if fr & POINTER != 0 {
                                    set(s, a, fa, PTR);
                                } else if fr & PTR_LIKELY != 0 {
                                    set(s, a, fa, PTR_LIKELY);
                                }
                            }
                        }
                    }
                    _ => {}
                }
            }
        }
        if !changed {
            break;
        }
    }
}

/// The type a class's evidence gives a value of `bits` bits, and whether it is a conflict.
pub(super) fn decide(flags: u16, bits: u32, pointer_bits: u32) -> (ValueType, bool) {
    let mut vt = ValueType::UNKNOWN;
    if flags & FRAME != 0 || bits == 1 {
        return (vt, false);
    }
    let pointer = flags & POINTER != 0;
    let pointer_likely = flags & PTR_LIKELY != 0;
    let float = flags & FLOAT != 0;
    let float_likely = flags & FLOAT_LIKELY != 0;
    let any_pointer = pointer || pointer_likely;
    if any_pointer && bits == pointer_bits && !float && flags & NOT_PTR == 0 {
        vt.kind = Kind::Ptr;
        vt.evidence = if pointer { Evidence::Proven } else { Evidence::Likely };
        return (vt, false);
    }
    if (float || float_likely) && !any_pointer && matches!(bits, 32 | 64) {
        vt.kind = Kind::Float;
        vt.evidence = if float { Evidence::Proven } else { Evidence::Likely };
        return (vt, false);
    }
    let conflict = any_pointer || float;
    if conflict || flags & (SIGNED | UNSIGNED | NOT_PTR) != 0 {
        vt.kind = Kind::Int;
        vt.signed = flags & SIGNED != 0 && flags & UNSIGNED == 0 && !conflict;
    }
    (vt, conflict)
}

/// `Types::values`, `params` and `result`, and the counters.
fn outputs(func: &Function, abi: &AbiDesc, interface: &Interface, s: &mut TypeScratch, out: &mut Types) {
    let _ = abi;
    let n = func.num_insts();
    let mut last_root = u32::MAX;
    let mut last = (ValueType::UNKNOWN, false);
    for i in 0..n as u32 {
        let inst = Inst::from_u32(i);
        if func.inst_block(inst).is_none() || is_const(func, inst) {
            continue;
        }
        let bits = func.ty(inst).bits();
        if bits == 0 {
            continue;
        }
        let root = s.find(inst);
        let (mut vt, conflict) = if root == last_root {
            last
        } else {
            let decided = decide(s.flags[root as usize], bits, u32::from(func.isa().ptr_bits));
            if decided.1 && root == i {
                out.stats.conflicts += 1;
            }
            decided
        };
        last_root = root;
        last = (vt, conflict);
        if vt.kind == Kind::Ptr {
            vt.pointee = s.shapes.view_of(root);
        }
        let interesting = match vt.kind {
            Kind::Ptr => {
                out.stats.pointer_values += 1;
                true
            }
            Kind::Float => {
                out.stats.float_values += 1;
                true
            }
            Kind::Int if vt.signed => {
                out.stats.signed_values += 1;
                true
            }
            _ => false,
        };
        if interesting {
            out.values.push((inst, vt));
        }
    }
    for param in &interface.params {
        let entry = match param.loc {
            Loc::Reg(reg) => entry_reg(s, reg.0),
            Loc::Stack(_) => None,
        };
        let mut vt = entry.map_or(ValueType::UNKNOWN, |v| type_of(func, s, v));
        // A parameter narrower than its register: the type of its truncation, else (a value only
        // passed on to callees that read as many bits) the entry value's own.
        if let Some(entry) = entry
            && param.class == ValueClass::Int
            && u32::from(param.bits) < func.ty(entry).bits()
        {
            vt = match narrow_use(func, entry, param.bits) {
                // The truncation's uses, and the signedness the entry value is read with by
                // callees it is passed to whole.
                Some(t) => {
                    let (entry_root, own_root) = (s.find(entry) as usize, s.find(t) as usize);
                    let flags = s.flags[own_root] | (s.flags[entry_root] & (SIGNED | UNSIGNED));
                    decide(flags, u32::from(param.bits), u32::from(func.isa().ptr_bits)).0
                }
                None => vt,
            };
            if vt.kind != Kind::Int {
                vt = ValueType::UNKNOWN;
            }
        }
        let vt = if vt.kind == Kind::Unknown && param.class == ValueClass::Float {
            ValueType { kind: Kind::Float, ..vt }
        } else {
            vt
        };
        out.params.push(vt);
    }
    // The meet of the returned values: one kind when they all agree. An integer result is
    // signed when some returned value has signed evidence and none unsigned evidence (a value
    // without either says nothing about the sign).
    out.result = ValueType::UNKNOWN;
    let (mut signed, mut unsigned) = (false, false);
    for i in 0..s.returned.len() {
        let (vt, sign) = returned_type(func, interface, s, s.returned[i]);
        signed |= sign & SIGNED != 0;
        unsigned |= sign & UNSIGNED != 0;
        if i == 0 {
            out.result = vt;
        } else if vt.kind != out.result.kind {
            out.result = ValueType::UNKNOWN;
            break;
        } else {
            if vt.evidence == Evidence::Likely {
                out.result.evidence = Evidence::Likely;
            }
            if vt.pointee != out.result.pointee {
                out.result.pointee = None;
            }
        }
    }
    if out.result.kind == Kind::Int {
        out.result.signed = signed && !unsigned;
    }
    out.result_sign = (signed || unsigned).then_some(signed && !unsigned);
    if out.result.kind == Kind::Unknown
        && let Some(reg) = interface.result.shape.reg
        && interface.result.shape.kind == ResultKind::Value
        && abi.vec_results.contains(&reg)
    {
        out.result.kind = Kind::Float;
    }
}

/// The class the whole-program flow gives the result (`TypeContext::flow`'s `Inst::NONE`
/// entry): the result points to its layout when every returned object's class derives from it
/// (or has none), and `Types::result_class` says what the result's structure is.
fn flow_result(ctx: &TypeContext, s: &mut TypeScratch, out: &mut Types) {
    if let Some(&(_, class)) = ctx.flow.last().filter(|f| f.0 == Inst::NONE)
        && out.result.kind == Kind::Ptr
        && let Some(classes) = ctx.classes
    {
        let mut derived = true;
        for i in 0..s.returned.len() {
            let root = s.find(s.returned[i]);
            let view = s.shapes.view_of(root).and_then(|v| out.views.get(v as usize));
            derived &= view.is_none_or(|v| v.tag.class_id().is_some_and(|c| classes.derives(c, class)));
        }
        if derived {
            let tag = Tag::class(class);
            let view = match out.views.iter().position(|v| v.tag == tag) {
                Some(i) => i as u32,
                None => {
                    let at = (out.fields.len() as u32, 0);
                    out.views.push(super::StructView {
                        tag,
                        fields: at,
                        arrays: (out.arrays.len() as u32, 0),
                        size: 0,
                    });
                    out.stats.views += 1;
                    out.views.len() as u32 - 1
                }
            };
            out.result.pointee = Some(view);
        }
    }
    out.result_class =
        out.result.pointee.and_then(|v| out.views.get(v as usize)).and_then(|v| v.tag.class_id());
}

/// The type of a returned value and its sign evidence (`SIGNED`, `UNSIGNED`). A result
/// narrower than its register is the narrow value the register is extended from (the `int` in
/// `eax` is zero-extended into `rax`), as for a narrow parameter; a sign extension reads its
/// operand as signed.
fn returned_type(func: &Function, interface: &Interface, s: &mut TypeScratch, v: Inst) -> (ValueType, u16) {
    let bits = u32::from(interface.result.shape.bits);
    let data = func.inst(v);
    let narrow = match data.op {
        Op::ZExt | Op::SExt if data.lane().is_scalar() && func.ty(func.args(v)[0]).bits() == bits => {
            Some(func.args(v)[0])
        }
        _ => None,
    };
    let value = narrow.unwrap_or(v);
    let root = s.find(value);
    let mut flags = s.flags[root as usize];
    if narrow.is_some() && data.op == Op::SExt {
        flags |= SIGNED;
    }
    let mut vt = decide(flags, func.ty(value).bits(), u32::from(func.isa().ptr_bits)).0;
    if vt.kind == Kind::Ptr {
        vt.pointee = s.shapes.view_of(root);
    }
    (vt, flags & (SIGNED | UNSIGNED))
}

/// The type of one value, from its class.
fn type_of(func: &Function, s: &mut TypeScratch, v: Inst) -> ValueType {
    let root = s.find(v);
    let mut vt = decide(s.flags[root as usize], func.ty(v).bits(), u32::from(func.isa().ptr_bits)).0;
    if vt.kind == Kind::Ptr {
        vt.pointee = s.shapes.view_of(root);
    }
    vt
}

/// The summary's type shape: what callers read about the parameters and the result.
fn shape(
    func: &Function,
    abi: &AbiDesc,
    interface: &Interface,
    s: &mut TypeScratch,
    out: &Types,
    summary: &mut Summary,
) -> u8 {
    let _ = (func, s);
    let mut shape = TypeShape::default();
    let mut first = 0;
    for (param, vt) in interface.params.iter().zip(&out.params) {
        let Loc::Reg(reg) = param.loc else { continue };
        let Some(slot) = ParamShape::slot_of(abi, reg) else { continue };
        shape.set_kind(slot, vt.kind);
        if vt.signed {
            shape.signed |= 1 << slot;
        }
        if vt.evidence == Evidence::Likely && vt.kind != Kind::Unknown {
            shape.likely |= 1 << slot;
        }
        if let (Some(view), Some(tag)) = (vt.pointee, shape.tags.get_mut(slot)) {
            *tag = out.views.get(view as usize).map_or(Tag::NONE, |v| v.tag);
        }
        if let (0, Some(view)) = (slot, vt.pointee.and_then(|v| out.views.get(v as usize))) {
            let fields = out.view_fields(view);
            if fields.len() >= 2 && fields.iter().all(|f| f.written && !f.read) {
                first |= super::FIRST_WRITE_ONLY;
            }
            if out.result.pointee == vt.pointee && interface.result.shape.kind == ResultKind::Value {
                first |= super::FIRST_RETURNED;
            }
        }
    }
    if interface.result.shape.kind == ResultKind::Value {
        shape.result = out.result.kind;
        shape.result_signed = out.result.signed;
        shape.result_likely = out.result.evidence == Evidence::Likely;
        if let Some(view) = out.result.pointee {
            shape.result_tag = out.views.get(view as usize).map_or(Tag::NONE, |v| v.tag);
        }
    }
    summary.types = shape;
    first
}

/// The connections the whole-program pass resolves: structures passed to, or returned by, a
/// direct callee whose facts were not known here (a member of the function's own cycle).
fn links(func: &Function, abi: &AbiDesc, interface: &Interface, s: &mut TypeScratch, out: &mut Types) {
    for call in &interface.calls {
        if call.callee != CalleeKind::Unknown {
            continue;
        }
        let Some(callee) = call.target else { continue };
        let link = |s: &mut TypeScratch, out: &mut Types, value: Inst, slot: u8| {
            let root = s.find(value);
            if let Some(view) = s.shapes.view_of(root)
                && let Some(v) = out.views.get(view as usize)
                && v.tag.record().is_none()
            {
                out.links.push(Link { tag: v.tag, callee, slot });
            }
        };
        for arg in interface.call_args(call) {
            let (Loc::Reg(reg), Some(value)) = (arg.loc, arg.value) else { continue };
            let Some(slot) = ParamShape::slot_of(abi, reg).filter(|&k| k < 6) else { continue };
            if !is_const(func, value) {
                link(s, out, value, slot as u8);
            }
        }
        if let Some(value) = call.results[0].and_then(|reg| call_def(func, call.call, reg)) {
            link(s, out, value, RESULT_SLOT);
        }
    }
    out.links.sort_unstable();
    out.links.dedup();
}

/// Fields of a structure are below 1 MiB (`shapes.rs`); so are the member objects named here.
const MAX_MEMBER_OFFSET: i64 = 1 << 20;

/// The objects passed as the first argument of direct calls of functions of the image
/// ([`ObjectPass`]): an object of the frame, a member object of a structure, a global object,
/// or what a pointer with a structure points to when the callee's parameter has none.
fn passes(
    func: &Function,
    abi: &AbiDesc,
    ctx: &TypeContext,
    interface: &Interface,
    s: &mut TypeScratch,
    out: &mut Types,
) {
    for call in &interface.calls {
        let (Some(callee), CalleeKind::Summary | CalleeKind::Unknown) = (call.target, call.callee) else {
            continue;
        };
        let first = interface.call_args(call).iter().find_map(|arg| match (arg.loc, arg.value) {
            (Loc::Reg(reg), Some(value)) if ParamShape::slot_of(abi, reg) == Some(0) => Some(value),
            _ => None,
        });
        let Some(value) = first.filter(|&v| func.ty(v) == func.isa().ptr_ty()) else { continue };
        // (A member object of a class is named by the class; a library record has none.)
        let tag_of = |s: &mut TypeScratch, v: Inst| {
            let root = s.find(v);
            let view = s.shapes.view_of(root)?;
            out.views.get(view as usize).map(|v| v.tag).filter(|t| t.record().is_none())
        };
        let key = if let Some(address) = func.const_u64(value) {
            let materialised = ctx.address.is_some_and(|is| is(func.inst_va(value), address));
            materialised.then_some(ObjectKey::Global(Va(address)))
        } else {
            match super::vcalls::constant_offset(func, value) {
                Some((base, offset)) if func.op(base) == Op::EntryReg && func.inst(base).reg() == abi.sp => {
                    i32::try_from(offset).ok().filter(|&o| o < 0).map(ObjectKey::Frame)
                }
                Some((base, offset)) if offset != 0 => (0..MAX_MEMBER_OFFSET)
                    .contains(&offset)
                    .then(|| tag_of(s, base))
                    .flatten()
                    .map(|tag| ObjectKey::Member { tag, offset: offset as u32 }),
                _ => {
                    // Where the callee's parameter has a structure, `merges` has the pair.
                    let known = s
                        .call_shapes
                        .binary_search_by_key(&call.call, |c| c.0)
                        .is_ok_and(|i| !s.call_shapes[i].1.tag(0).is_none());
                    if known {
                        None
                    } else {
                        tag_of(s, value).filter(|t| t.is_local()).map(ObjectKey::Struct)
                    }
                }
            }
        };
        if let Some(key) = key {
            out.passes.push(ObjectPass { key, callee });
        }
    }
    out.passes.sort_unstable();
    out.passes.dedup();
}

/// A truncation of `entry` to `bits` bits (the narrow parameter's own value).
fn narrow_use(func: &Function, entry: Inst, bits: u16) -> Option<Inst> {
    let block = func.inst_block(entry)?;
    // Truncations of an entry value are usually in the entry block; look there first.
    let search = |b| {
        func.block_insts(b).find(|&i| {
            func.op(i) == Op::Trunc && func.args(i)[0] == entry && func.ty(i).bits() == u32::from(bits)
        })
    };
    search(block).or_else(|| func.blocks().filter(|&b| b != block).find_map(search))
}

pub(super) fn entry_reg(s: &TypeScratch, reg: u16) -> Option<Inst> {
    s.entry_regs.iter().find(|e| e.0 == reg).map(|e| e.1)
}

/// The value of register `reg` in the snapshot of `inst`.
fn snapshot_value(func: &Function, inst: Inst, reg: fd_ir::RegId) -> Option<Inst> {
    let regs = func.site_reads(func.inst(inst).site());
    let args = func.args(inst);
    let head = args.len().checked_sub(regs.len())?;
    regs.iter().position(|&r| r == reg).and_then(|i| args.get(head + i).copied())
}

/// The `calldef` of `reg` after `call` (projections follow their instruction).
pub(super) fn call_def(func: &Function, call: Inst, reg: fd_ir::RegId) -> Option<Inst> {
    let mut next = func.next_inst(call);
    while let Some(inst) = next {
        if func.op(inst) != Op::CallDef {
            break;
        }
        if func.inst(inst).reg() == reg {
            return Some(inst);
        }
        next = func.next_inst(inst);
    }
    None
}
