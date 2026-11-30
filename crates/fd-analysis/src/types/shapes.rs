//! Structures from accesses (TYPES.md section 2): the constant-offset accesses through each
//! pointer class, pointer fields unified Steensgaard-style (two loads of one field of one
//! structure have one type, so `p = p->next` makes the field point to its own structure), and
//! one view per structured class with its tag.

use fd_ir::{AbiDesc, Function, Inst, Op};

use super::infer::{ORIGIN, POINTER, PTR_LIKELY, RETURNED, TypeScratch, decide, find, is_const};
use super::{ArrayAccess, Field, Kind, StructView, Tag, TypeContext, Types};
use crate::interface::ParamShape;

/// Offsets at or above this are not structure fields (a base that is not the object's start, an
/// index folded into the constant).
const MAX_OFFSET: i64 = 1 << 20;

/// Rounds of field unification (each round follows one more level of pointer fields).
const FIELD_ROUNDS: u32 = 8;

/// One memory access through a base value.
#[derive(Clone, Copy, Debug)]
pub(super) struct Access {
    pub base: Inst,
    pub offset: i64,
    pub bits: u16,
    pub write: bool,
    /// The loaded value (the load itself) or the stored value.
    pub value: Inst,
    /// Element size of a run-time index in the address; 0 for a constant offset.
    pub stride: u32,
    /// The base's class (filled when the views are built).
    pub root: u32,
}

#[derive(Default)]
pub(super) struct ShapeScratch {
    /// (class, offset, value) of the pointer-valued field accesses.
    keys: Vec<(u32, i64, u32)>,
    /// Per class root: its view, or `u32::MAX`.
    view: Vec<u32>,
    candidates: Vec<u32>,
    /// (field index in `Types::fields`, class of a value stored in or loaded from it).
    pointees: Vec<(u32, u32)>,
    /// (class, step) of the classes that add a constant to themselves.
    steps: Vec<(u32, u32)>,
    /// (value class, C++ class, why) of the views with a class layout, in view order.
    pub(super) classed: Vec<(u32, u32, ClassSource)>,
}

/// Why a value's view is a class layout (CLASSES.md part 2).
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub(super) enum ClassSource {
    /// `this` by the function's roles in the class model.
    This,
    /// An object whose vtable pointer the function stores (an inlined constructor).
    Built,
    /// The whole-program class flow (`TypeContext::flow`).
    Flow,
    /// A value passed as `this` to a method or structor of the class: a lower bound.
    Bound,
}

impl ShapeScratch {
    /// No class has a view (for a function whose views are not built).
    pub(super) fn clear_views(&mut self, n: usize) {
        self.view.clear();
        self.view.resize(n, u32::MAX);
    }

    pub(super) fn view_of(&self, root: u32) -> Option<u32> {
        self.view.get(root as usize).copied().filter(|&v| v != u32::MAX)
    }
}

/// Unifies the values read from or written to the same pointer field of the same class, to a
/// fixpoint (bounded). Returns the number of rounds that merged something.
pub(super) fn unify_fields(func: &Function, s: &mut TypeScratch) -> u32 {
    let mut rounds = 0;
    for _ in 0..FIELD_ROUNDS {
        let mut keys = core::mem::take(&mut s.shapes.keys);
        keys.clear();
        for i in 0..s.accesses.len() {
            let a = s.accesses[i];
            if a.stride != 0 || u32::from(a.bits) != u32::from(func.isa().ptr_bits) || is_const(func, a.value)
            {
                continue;
            }
            if s.flags_of(a.value) & (POINTER | PTR_LIKELY) == 0 {
                continue;
            }
            let base = s.find(a.base);
            let value = s.find(a.value);
            keys.push((base, a.offset, value));
        }
        keys.sort_unstable();
        let mut merged = false;
        for pair in keys.windows(2) {
            if pair[0].0 == pair[1].0 && pair[0].1 == pair[1].1 {
                merged |= s.union(pair[0].2, pair[1].2);
            }
        }
        s.shapes.keys = keys;
        if !merged {
            break;
        }
        rounds += 1;
    }
    rounds
}

/// One view per pointer class that has field-like accesses (several distinct offsets, or an
/// offset other than 0), a structure tag from a callee, or a library record.
pub(super) fn views(func: &Function, abi: &AbiDesc, ctx: &TypeContext, s: &mut TypeScratch, out: &mut Types) {
    let n = func.num_insts();
    let mut sh = core::mem::take(&mut s.shapes);
    sh.view.clear();
    sh.view.resize(n, u32::MAX);
    sh.pointees.clear();
    sh.classed.clear();

    // Accesses grouped by class, constant offsets first, then by offset and width.
    let mut accesses = core::mem::take(&mut s.accesses);
    for a in accesses.iter_mut() {
        a.root = find(&mut s.parent, a.base.as_u32());
    }
    accesses.sort_unstable_by_key(|a| (a.root, a.stride != 0, a.offset, a.bits, a.write, a.value));
    // (class, tag) and (class, record), sorted.
    for (v, _) in s.adopted.iter_mut() {
        *v = Inst::from_u32(find(&mut s.parent, v.as_u32()));
    }
    s.adopted.sort_unstable();
    s.adopted.dedup();
    for (v, _) in s.records.iter_mut() {
        *v = Inst::from_u32(find(&mut s.parent, v.as_u32()));
    }
    s.records.sort_unstable();

    // Candidate classes, in id order (deterministic view numbering).
    sh.candidates.clear();
    sh.candidates.extend(accesses.iter().map(|a| a.root));
    sh.candidates.extend(s.adopted.iter().map(|a| a.0.as_u32()));
    sh.candidates.extend(s.records.iter().map(|a| a.0.as_u32()));
    // `this` of a method has its class's layout even when the function accesses nothing.
    let this = s.this_value.map(|(v, class)| (find(&mut s.parent, v.as_u32()), class));
    sh.candidates.extend(this.map(|t| t.0));
    // So do the results of `dynamic_cast`s (several to different classes: none) and the
    // values the whole-program flow gives a class.
    for c in s.casts.iter_mut() {
        c.0 = find(&mut s.parent, c.0);
    }
    s.casts.sort_unstable();
    s.casts.dedup();
    let mut i = 0;
    while i < s.casts.len() {
        let j = i + s.casts[i..].iter().take_while(|c| c.0 == s.casts[i].0).count();
        if j - i > 1 {
            s.casts.drain(i..j);
        } else {
            i = j;
        }
    }
    sh.candidates.extend(s.casts.iter().map(|c| c.0));
    for f in s.flow_roots.iter_mut() {
        f.0 = find(&mut s.parent, f.0);
    }
    s.flow_roots.sort_unstable();
    s.flow_roots.dedup_by_key(|f| f.0);
    sh.candidates.extend(s.flow_roots.iter().map(|f| f.0));
    sh.candidates.sort_unstable();
    sh.candidates.dedup();

    // Classes that step themselves by a constant (`p = p + 16` in a loop): array cursors.
    sh.steps.clear();
    for block in func.blocks() {
        for inst in func.block_insts(block) {
            let data = func.inst(inst);
            if !matches!(data.op, Op::Add | Op::Sub) || !data.lane().is_scalar() {
                continue;
            }
            let (a, b) = (func.args(inst)[0], func.args(inst)[1]);
            let (x, c) = match (func.const_u64(a), func.const_u64(b)) {
                (None, Some(c)) => (a, c),
                (Some(c), None) if data.op == Op::Add => (b, c),
                _ => continue,
            };
            let step = if data.op == Op::Sub { c.wrapping_neg() } else { c } as i64;
            let root = find(&mut s.parent, inst.as_u32());
            if step != 0 && find(&mut s.parent, x.as_u32()) == root {
                sh.steps.push((root, step.unsigned_abs().min(u64::from(u32::MAX)) as u32));
            }
        }
    }
    sh.steps.sort_unstable();

    let va = func.va;
    let mut locals = 0u16;
    for ci in 0..sh.candidates.len() {
        let root = sh.candidates[ci];
        // A vtable pointer of a virtual call: the table is the class's, not a structure.
        if s.vptr_roots.binary_search(&root).is_ok() {
            continue;
        }
        let flags = s.flags[root as usize];
        let (vt, _) = decide(flags, u32::from(func.isa().ptr_bits), u32::from(func.isa().ptr_bits));
        if vt.kind != Kind::Ptr || flags & ORIGIN == 0 && flags & RETURNED == 0 {
            continue;
        }
        let start = accesses.partition_point(|a| a.root < root);
        let end = accesses.partition_point(|a| a.root <= root);
        let group = &accesses[start..end];
        let mut distinct = 0;
        let mut nonzero = false;
        let mut last = None;
        for a in group.iter().filter(|a| a.stride == 0 && (0..MAX_OFFSET).contains(&a.offset)) {
            if last != Some(a.offset) {
                distinct += 1;
                last = Some(a.offset);
            }
            nonzero |= a.offset != 0;
        }
        let field_like = distinct >= 2 || nonzero;
        let key = Inst::from_u32(root);
        let tags = s.adopted.partition_point(|t| t.0 < key)..s.adopted.partition_point(|t| t.0 <= key);
        // Sorted: the first is the smallest tag.
        let adopted = s.adopted[tags.clone()].first().map_or(Tag::NONE, |t| t.1);
        let record =
            s.records.get(s.records.partition_point(|r| r.0 < key)).filter(|r| r.0 == key).map(|r| r.1);
        // A class (CLASSES.md part 2): `this` by the function's roles, else an object whose
        // vtable pointer the function installs, else a value passed as `this` to a method or
        // structor of a class (the smallest such tag) whose fields all lie inside the class's
        // known size, or that has none. The first two are the object's own class, and its
        // fields are evidence about the class's layout, whatever their pattern; the last is
        // only a lower bound (a derived class's destructor passes `this` to its base's), so a
        // value with fields beyond it keeps its own structure and the whole-program merge
        // decides.
        // The whole-program flow (second pass) comes after the function's own evidence of the
        // object's class and before the lower bound; its fit was checked when it was solved.
        let flow = || {
            let at = s.flow_roots.partition_point(|f| f.0 < root);
            s.flow_roots.get(at).filter(|f| f.0 == root).map(|f| (f.1, ClassSource::Flow))
        };
        let cast = || {
            let at = s.casts.partition_point(|c| c.0 < root);
            s.casts.get(at).filter(|c| c.0 == root).map(|c| (c.1, ClassSource::Built))
        };
        let class = this
            .filter(|t| t.0 == root)
            .map(|t| (t.1, ClassSource::This))
            .or_else(|| stored_class(func, ctx, group).map(|c| (c, ClassSource::Built)))
            .or_else(cast)
            .or_else(flow)
            .or_else(|| {
                let adopted = s.adopted[tags.clone()].iter().map(|t| t.1);
                adopted
                    .filter(|t| t.class_id().is_some())
                    .find(|t| distinct == 0 || fits(ctx, *t, group))
                    .and_then(|t| Some((t.class_id()?, ClassSource::Bound)))
            });
        if let Some((id, why)) = class {
            sh.classed.push((root, id, why));
            let class = Tag::class(id);
            out.merges.extend(
                s.adopted[tags.clone()].iter().filter(|t| t.1.class_id().is_none()).map(|t| (class, t.1)),
            );
            match why {
                ClassSource::This => {}
                ClassSource::Flow => out.stats.flow_views += 1,
                ClassSource::Built | ClassSource::Bound => out.stats.adopted += 1,
            }
            push_view(func, ctx, s, &mut sh, out, root, group, class, None);
            continue;
        }
        if !field_like && adopted.is_none() && record.is_none() {
            continue;
        }
        // A cursor stepping through an array of one element type, its accesses those of the
        // elements an unrolled loop touches (`v[i]`, `v[i + 1]` with `p += 16`): no structure.
        let step =
            sh.steps.get(sh.steps.partition_point(|t| t.0 < root)).filter(|t| t.0 == root).map(|t| t.1);
        if let Some(step) = step
            && adopted.is_none()
            && record.is_none()
            && uniform_elements(group, step)
        {
            continue;
        }
        // Bytes read at several offsets (`p[0]`, `p[1]`, ... of a varint, a header): a byte
        // buffer far more often than a structure of bytes only.
        let fields_of = || group.iter().filter(|a| a.stride == 0 && (0..MAX_OFFSET).contains(&a.offset));
        if adopted.is_none() && record.is_none() && distinct >= 2 && fields_of().all(|a| a.bits == 8) {
            continue;
        }
        if adopted.is_none() && record.is_none() && array_like(s, root, group) {
            continue;
        }
        let library = record.and_then(|r| ctx.records.and_then(|records| records.get(r)).map(|rec| (r, rec)));
        // A class with no field of its own prints its callee's structure; one with fields has
        // its own tag, and the whole-program merge decides whether the two layouts agree.
        let tag = if let Some((r, _)) = library {
            // A callee that received the record pointer has its own tag for it: one structure.
            out.merges.extend(s.adopted[tags.clone()].iter().map(|t| (Tag::library(r), t.1)));
            Tag::library(r)
        } else if !adopted.is_none() && distinct == 0 {
            out.stats.adopted += 1;
            out.merges.extend(s.adopted[tags.clone()].iter().skip(1).map(|t| (adopted, t.1)));
            adopted
        } else {
            let own_slot = own_param_slot(func, abi, s, root);
            let index = match own_slot {
                Some(slot) => slot as u16,
                None if flags & RETURNED != 0 => Tag::RESULT_INDEX,
                None => {
                    locals = locals.saturating_add(1);
                    Tag::LOCAL_BASE.saturating_add(locals - 1)
                }
            };
            match Tag::new(va, index) {
                Some(tag) => {
                    if !adopted.is_none() {
                        out.stats.adopted += 1;
                    }
                    out.merges.extend(s.adopted[tags.clone()].iter().map(|t| (tag, t.1)));
                    tag
                }
                None => continue,
            }
        };
        push_view(func, ctx, s, &mut sh, out, root, group, tag, library);
    }
    for &(field, root) in &sh.pointees {
        let view = sh.view.get(root as usize).copied().filter(|&v| v != u32::MAX);
        if let (Some(view), Some(f)) = (view, out.fields.get_mut(field as usize))
            && f.pointee.is_none_or(|old| view < old)
        {
            f.pointee = Some(view);
        }
    }
    out.merges.sort_unstable();
    out.merges.dedup();
    s.accesses = accesses;
    s.shapes = sh;
}

/// Appends the view of class `root` with the fields of its accesses `group`.
#[allow(clippy::too_many_arguments)]
fn push_view(
    func: &Function,
    ctx: &TypeContext,
    s: &mut TypeScratch,
    sh: &mut ShapeScratch,
    out: &mut Types,
    root: u32,
    group: &[Access],
    tag: Tag,
    library: Option<(u32, &super::Record)>,
) {
    let view = out.views.len() as u32;
    sh.view[root as usize] = view;
    let f0 = out.fields.len() as u32;
    // A class's layout ends at its known size: what an object typed with the class is
    // accessed at beyond it is a field of a derived class the object's type does not name
    // (a destructor that kept only its base's vtable store, a method shared by folding), and
    // prints by offset (CLASSES.md section 13).
    let limit = tag.class_id().and_then(|c| ctx.classes?.size(c)).map_or(MAX_OFFSET, i64::from);
    let mut i = 0;
    while i < group.len() {
        let a = group[i];
        if a.stride != 0 || !(0..MAX_OFFSET).contains(&a.offset) {
            i += 1;
            continue;
        }
        if a.offset >= limit {
            i += 1;
            continue;
        }
        let mut field = Field {
            offset: a.offset as u32,
            bits: a.bits,
            kind: Kind::Unknown,
            read: false,
            written: false,
            pointee: None,
            name: None,
        };
        let mut kinds = Kind::Unknown;
        let mut mixed = false;
        let mut j = i;
        while j < group.len()
            && group[j].stride == 0
            && group[j].offset == a.offset
            && group[j].bits == a.bits
        {
            let b = group[j];
            let value_root = find(&mut s.parent, b.value.as_u32());
            let vf = if is_const(func, b.value) { 0 } else { s.flags[value_root as usize] };
            let (mut vk, _) = decide(vf, u32::from(b.bits), u32::from(func.isa().ptr_bits));
            // A constant address stored there (a vtable, a global's address): a pointer.
            if b.write
                && u32::from(b.bits) == u32::from(func.isa().ptr_bits)
                && is_const_address(func, ctx, b.value)
            {
                vk.kind = Kind::Ptr;
            }
            if vk.kind != Kind::Unknown {
                mixed |= kinds != Kind::Unknown && kinds != vk.kind;
                kinds = vk.kind;
            }
            if b.write {
                field.written = true;
            } else {
                field.read = true;
            }
            if u32::from(b.bits) == u32::from(func.isa().ptr_bits)
                && !is_const(func, b.value)
                && vf & (POINTER | PTR_LIKELY) != 0
            {
                sh.pointees.push((out.fields.len() as u32, value_root));
            }
            j += 1;
        }
        field.kind = if mixed { Kind::Unknown } else { kinds };
        if let Some((_, rec)) = library {
            let records = ctx.records.map(|r| r.fields(rec)).unwrap_or(&[]);
            field.name =
                records.iter().find(|f| f.offset == field.offset && f.bits == field.bits).map(|f| f.name);
        }
        out.fields.push(field);
        i = j;
    }
    let a0 = out.arrays.len() as u32;
    for a in group.iter().filter(|a| a.stride != 0) {
        let entry = ArrayAccess { offset: a.offset, stride: a.stride, bits: a.bits };
        if out.arrays[a0 as usize..].last() != Some(&entry) {
            out.arrays.push(entry);
        }
    }
    out.arrays[a0 as usize..].sort_unstable_by_key(|a| (a.offset, a.stride, a.bits));
    let mut arrays_end = a0 as usize;
    for k in a0 as usize..out.arrays.len() {
        if k == a0 as usize || out.arrays[k] != out.arrays[arrays_end - 1] {
            out.arrays[arrays_end] = out.arrays[k];
            arrays_end += 1;
        }
    }
    out.arrays.truncate(arrays_end);
    let size = library.map_or(0, |(_, rec)| rec.size);
    out.views.push(StructView {
        tag,
        fields: (f0, out.fields.len() as u32 - f0),
        arrays: (a0, out.arrays.len() as u32 - a0),
        size,
    });
    out.stats.views += 1;
    out.stats.fields += out.fields.len() as u32 - f0;
    if library.is_some() {
        out.stats.library_views += 1;
    }
}

/// Elements of an array rather than fields (`argv[1]` next to `argv[i]`): the base is also
/// indexed with stride `w`, and every constant-offset access reads `w` bytes (4 or 8) at a
/// multiple of `w`, none of them a pointer to the base's own class (a linked structure). Taken
/// alone, "every element read is a pointer" also fires on about 1,000 SQLite views and loses
/// real fields (`scripts/types_check.py --structs`); the index is the evidence kept.
fn array_like(s: &mut TypeScratch, root: u32, group: &[Access]) -> bool {
    let mut width = 0i64;
    for a in group.iter().filter(|a| a.stride == 0 && (0..MAX_OFFSET).contains(&a.offset)) {
        let w = i64::from(a.bits / 8);
        if a.write || !matches!(w, 4 | 8) || (width != 0 && w != width) || a.offset % w != 0 {
            return false;
        }
        width = w;
        if find(&mut s.parent, a.value.as_u32()) == root {
            return false;
        }
    }
    width != 0
        && group
            .iter()
            .any(|a| a.stride != 0 && i64::from(a.stride) == width && i64::from(a.bits / 8) == width)
}

/// Every constant-offset access of `group` lies inside the known size of class `tag`.
fn fits(ctx: &TypeContext, tag: Tag, group: &[Access]) -> bool {
    let Some(size) = tag.class_id().and_then(|c| ctx.classes?.size(c)) else { return false };
    group
        .iter()
        .filter(|a| a.stride == 0)
        .all(|a| a.offset >= 0 && a.offset.saturating_add(i64::from(a.bits / 8)) <= i64::from(size))
}

/// The class of an object whose vtable pointer (offset 0) the function stores a constant
/// vtable address into: the most derived of the classes stored (a constructor stores its
/// bases' tables first, a destructor last); none when they are unrelated.
fn stored_class(func: &Function, ctx: &TypeContext, group: &[Access]) -> Option<u32> {
    let classes = ctx.classes?;
    let mut best: Option<u32> = None;
    for a in group.iter().filter(|a| {
        a.write && a.offset == 0 && u32::from(a.bits) == u32::from(func.isa().ptr_bits) && a.stride == 0
    }) {
        let Some(class) = func.const_u64(a.value).and_then(|c| classes.vtable_class(c)) else { continue };
        best = match best {
            None => Some(class),
            Some(b) if classes.derives(class, b) => Some(class),
            Some(b) if classes.derives(b, class) => Some(b),
            Some(_) => return None,
        };
    }
    best
}

/// `value` is a non-zero constant that the instruction it comes from materialises as an address
/// of the image (`TypeContext::address`).
fn is_const_address(func: &Function, ctx: &TypeContext, value: Inst) -> bool {
    let Some(address) = ctx.address else { return false };
    match func.const_u64(value) {
        Some(c) if c != 0 && func.ty(value) == func.isa().ptr_ty() => address(func.inst_va(value), c),
        _ => false,
    }
}

/// The constant-offset accesses all have one width `w`, at multiples of `w`, and `step` is a
/// multiple of `w`: elements of an array of `w`-byte values.
fn uniform_elements(group: &[Access], step: u32) -> bool {
    let mut width = None;
    for a in group.iter().filter(|a| a.stride == 0) {
        let w = i64::from(a.bits / 8);
        if *width.get_or_insert(w) != w || w == 0 || a.offset.rem_euclid(w) != 0 {
            return false;
        }
    }
    width.is_some_and(|w| i64::from(step) % w == 0)
}

/// The lowest integer argument slot whose entry value is in class `root`.
fn own_param_slot(func: &Function, abi: &AbiDesc, s: &mut TypeScratch, root: u32) -> Option<usize> {
    let _ = func;
    let mut best = None;
    for k in 0..abi.int_args.len() {
        let Some(&reg) = abi.int_args.get(k) else { continue };
        let Some(v) = super::infer::entry_reg(s, reg.0) else { continue };
        if find(&mut s.parent, v.as_u32()) == root && ParamShape::slot_of(abi, reg) == Some(k) {
            best = Some(k);
            break;
        }
    }
    best
}
