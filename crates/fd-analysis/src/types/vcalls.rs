//! Virtual calls (CLASSES.md part 2): a call whose target is `load(load(object + d) + pointer_bytes·k)`,
//! the vtable pointer of `object`'s subobject at `d` and then its slot `k`, with the object (or
//! a pointer into it) passed as the first argument. Found on the SSA form after simplification;
//! presentation only, like the rest of the type stage.

use fd_ir::{AbiDesc, Function, Inst, Op, RegId};

use crate::interface::snapshot_value;
use crate::stack::local_stack_top_store;

use super::infer::{FRAME, TypeScratch, find, is_const};
use super::{Origin, Types, VirtualCall};

/// Slots beyond this are not taken for a vtable slot (the largest tables have a few hundred).
const MAX_SLOT: u64 = 1 << 14;

/// Records every virtual call of `func` in `out.vcalls` (without classes: see [`classes`]), and
/// the classes of their vtable pointers in `s.vptr_roots` (a vtable is no structure view).
pub(super) fn virtual_calls(func: &Function, abi: &AbiDesc, s: &mut TypeScratch, out: &mut Types) {
    s.vptr_roots.clear();
    let Some(&this_reg) = abi.int_args.first() else { return };
    for block in func.blocks() {
        for call in func.block_insts(block) {
            if !matches!(func.op(call), Op::Call | Op::TailCall) {
                continue;
            }
            let Some(receiver) = snapshot_value(func, call, this_reg) else { continue };
            let Some((vptr, slot)) = slot_load(func, func.args(call)[0]) else { continue };
            let subobject = func.args(vptr)[0];
            let Some((object, offset)) = constant_offset(func, subobject) else { continue };
            // The object, or a pointer into it (the subobject whose table it is), is `this`.
            let passed = receiver == object
                || receiver == subobject
                || constant_offset(func, receiver).is_some_and(|(base, _)| base == object);
            if !passed {
                if receiver == vptr && stack_receiver(func, abi, call, subobject) {
                    out.stack_vcalls.push((call, slot));
                }
                continue;
            }
            let exact = stored_vptr(func, abi.sp, vptr, object, offset);
            out.vcalls.push(VirtualCall { call, receiver, object, offset, slot, class: None, exact });
            let root = find(&mut s.parent, vptr.as_u32());
            s.vptr_roots.push(root);
        }
    }
    s.vptr_roots.sort_unstable();
    s.vptr_roots.dedup();
}

/// In the PE32 stack-receiver pattern, the vptr occupies ECX and a local store must put the
/// same object that supplied the vptr at pre-call ESP. This proves neither a callee read nor
/// a purge, and keeps these calls out of class flow's register-receiver model.
fn stack_receiver(func: &Function, abi: &AbiDesc, call: Inst, subobject: Inst) -> bool {
    func.isa().ptr_bits == 32
        && abi.name == "windows-x86"
        && func.op(call) == Op::Call
        && func.site(func.inst(call).site()).target.is_none()
        && local_stack_top_store(func, abi, call).is_some_and(|store| func.args(store)[1] == subobject)
}

/// The class of each virtual call's object: its view's class (after the views are built).
pub(super) fn classes(func: &Function, s: &mut TypeScratch, out: &mut Types) {
    for i in 0..out.vcalls.len() {
        let root = find(&mut s.parent, out.vcalls[i].object.as_u32());
        out.vcalls[i].class =
            s.shapes.view_of(root).and_then(|v| out.views.get(v as usize)).and_then(|v| v.tag.class_id());
    }
    for i in 0..out.vcalls.len() {
        if out.vcalls[i].class.is_none() {
            let origin = origin(func, s, out.vcalls[i].object);
            out.stats.untyped_receivers[origin as usize] += 1;
        }
    }
    out.stats.vcalls = out.vcalls.len() as u32;
    out.stats.vcalls_class = out.vcalls.iter().filter(|v| v.class.is_some()).count() as u32;
    out.stats.vcalls_exact = out.vcalls.iter().filter(|v| v.exact.is_some()).count() as u32;
    out.stats.class_views = out.views.iter().filter(|v| v.tag.class_id().is_some()).count() as u32;
    if let Some((value, class)) = s.this_value {
        let root = find(&mut s.parent, value.as_u32());
        let view = s.shapes.view_of(root).and_then(|v| out.views.get(v as usize));
        out.stats.this_typed = u32::from(view.is_some_and(|v| v.tag == super::Tag::class(class)));
        if out.stats.this_typed == 1 {
            out.this_reg = s.this_reg;
        }
    }
}

/// Where the object of a virtual call without a class comes from (`TypeStats::untyped_receivers`).
fn origin(func: &Function, s: &mut TypeScratch, object: Inst) -> Origin {
    match func.op(object) {
        Op::EntryReg => Origin::Parameter,
        Op::Param => Origin::Merge,
        Op::CallDef => {
            let call = func.args(object)[0];
            let target = func.args(call)[0];
            if is_const(func, target) {
                Origin::DirectResult
            } else if slot_load(func, target).is_some() {
                Origin::VirtualResult
            } else {
                Origin::IndirectResult
            }
        }
        Op::Load => {
            let addr = func.args(object)[0];
            match constant_offset(func, addr) {
                None => Origin::Global,
                Some((base, _)) if s.flags_of(base) & FRAME != 0 => Origin::Stack,
                Some((base, _)) => {
                    let root = find(&mut s.parent, base.as_u32());
                    let class = s.shapes.view_of(root).is_some();
                    if matches!(func.op(base), Op::Add | Op::Sub | Op::Shl | Op::Mul) {
                        Origin::Element
                    } else if class {
                        Origin::FieldOfTyped
                    } else {
                        Origin::Field
                    }
                }
            }
        }
        _ => Origin::Other,
    }
}

/// A pointer-sized `load(vptr + pointer_bytes·k)` of `vptr = load(..)`: (the vptr's load, k).
fn slot_load(func: &Function, target: Inst) -> Option<(Inst, u32)> {
    let ptr = func.isa().ptr_ty();
    let stride = i64::from(ptr.bits() / 8);
    if func.op(target) != Op::Load || func.ty(target) != ptr {
        return None;
    }
    let (vptr, byte) = constant_offset(func, func.args(target)[0])?;
    if func.op(vptr) != Op::Load || func.ty(vptr) != ptr || byte < 0 || byte % stride != 0 {
        return None;
    }
    let slot = (byte / stride) as u64;
    (slot < MAX_SLOT).then_some((vptr, slot as u32))
}

/// `value` as `base + c` (through additions and subtractions of constants), `c` may be 0.
pub(super) fn constant_offset(func: &Function, value: Inst) -> Option<(Inst, i64)> {
    let mut v = value;
    let mut offset = 0i64;
    for _ in 0..8 {
        let data = func.inst(v);
        if !data.lane().is_scalar() {
            break;
        }
        match data.op {
            Op::Add => {
                let (a, b) = (func.args(v)[0], func.args(v)[1]);
                if let Some(c) = crate::signed_const(func, b) {
                    offset = offset.wrapping_add(c);
                    v = a;
                } else if let Some(c) = crate::signed_const(func, a) {
                    offset = offset.wrapping_add(c);
                    v = b;
                } else {
                    break;
                }
            }
            Op::Sub => match crate::signed_const(func, func.args(v)[1]) {
                Some(c) => {
                    offset = offset.wrapping_sub(c);
                    v = func.args(v)[0];
                }
                None => break,
            },
            _ => break,
        }
    }
    (!is_const(func, v)).then_some((v, offset))
}

/// The address point this function stored into the vptr at `object + offset` before `vptr`
/// (its load) in the same block, with nothing between them that can change those bytes: no
/// call, unknown effect or impure intrinsic, and every store either to `object` at bytes
/// disjoint from the vptr or to the function's own frame (premise P6) while `object` is not a
/// frame address. A constructor *call* in between proves nothing: only direct stores count.
fn stored_vptr(func: &Function, sp: RegId, vptr: Inst, object: Inst, offset: i64) -> Option<u64> {
    let frame = |v: Inst| is_stack_pointer(func, sp, v);
    let object_in_frame = is_stack_pointer(func, sp, object);
    // `prev_inst` stays in the block.
    let width = i64::from(func.isa().ptr_bits / 8);
    let mut cursor = func.prev_inst(vptr);
    while let Some(inst) = cursor {
        cursor = func.prev_inst(inst);
        match func.op(inst) {
            op @ (Op::Store | Op::StoreCheckedIf) => {
                let addr = func.args(inst)[0];
                let value = func.args(inst)[1];
                let bytes = i64::from(func.ty(value).bits() / 8);
                match constant_offset(func, addr) {
                    Some((base, at)) if base == object => {
                        if op == Op::Store && at == offset && bytes == width {
                            return func.const_u64(value).filter(|&c| c != 0);
                        }
                        // Disjoint bytes of the same object.
                        if at.saturating_add(bytes) <= offset || at >= offset.saturating_add(width) {
                            continue;
                        }
                        return None;
                    }
                    _ if !object_in_frame && frame(addr) => continue,
                    _ => return None,
                }
            }
            Op::Call | Op::TailCall | Op::Unknown => return None,
            Op::Intrinsic if !func.is_removable_when_unused(inst) => return None,
            _ => {}
        }
    }
    None
}

/// The function's entry stack pointer, or a value computed from it by constants.
fn is_stack_pointer(func: &Function, sp: RegId, v: Inst) -> bool {
    let base = constant_offset(func, v).map_or(v, |(b, _)| b);
    func.op(base) == Op::EntryReg && func.inst(base).reg() == sp
}
