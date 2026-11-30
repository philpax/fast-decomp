//! Layouts: member offsets and record sizes on the store's ABI (C's rules, `@ offset` placing a
//! member exactly, `@size(N)` fixing the size, `packed`, `aligned` and Win32 `#pragma pack`
//! honoured), field records merged in, and the *leaves*: every scalar a record's bytes hold,
//! with the member path that names it (`pos.x`, `items[2].count`). The text names an access by
//! the leaf of its offset and width; an access that is no leaf prints raw.

use super::parse::{CProblem, Level};
use super::{EnumId, Loc, Member, Origin, RecordId, Scalar, Type, TypeId, TypeStore};

/// Elements of an array expanded into leaves (`m[0]` .. `m[255]`); a longer array is one
/// opaque member (accesses inside it print raw).
pub const ARRAY_LEAVES: u64 = 256;
/// Leaves of one record at most; beyond, the rest of the record has none.
pub const MAX_LEAVES: usize = 65_536;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum LeafKind {
    Int { signed: bool },
    Float,
    Bool,
    Pointer,
    Enum(EnumId),
}

/// One scalar inside a record.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Leaf {
    pub offset: u64,
    pub bits: u16,
    /// The member path from the record (`health`, `pos.x`, `items[2].count`).
    pub path: String,
    pub kind: LeafKind,
    /// The leaf's declared type (for the spelling).
    pub ty: TypeId,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum State {
    Todo,
    Busy,
    Done,
}

/// Computes every record's layout; reports what cannot be laid out (a record containing
/// itself, a member of incomplete type, overlapping members, members beyond `@size`).
pub fn finish(store: &mut TypeStore) -> Vec<CProblem> {
    let mut problems = Vec::new();
    let mut state = vec![State::Todo; store.records.len()];
    for r in 0..store.records.len() {
        layout_record(store, RecordId(r as u32), &mut state, &mut problems, 0);
    }
    problems
}

/// The size of `ty` while the header is being read (for `sizeof`), laying out what it needs.
pub(crate) fn size_now(store: &mut TypeStore, ty: TypeId) -> Option<u64> {
    let mut state = vec![State::Todo; store.records.len()];
    for (r, s) in state.iter_mut().enumerate() {
        if store.records[r].size.is_some() {
            *s = State::Done;
        }
    }
    let mut problems = Vec::new();
    ensure(store, ty, &mut state, &mut problems, 0);
    store.size_align(ty).map(|s| s.0)
}

/// Lays out the records `ty` holds by value.
fn ensure(
    store: &mut TypeStore,
    ty: TypeId,
    state: &mut Vec<State>,
    problems: &mut Vec<CProblem>,
    depth: u32,
) {
    if depth > 64 {
        return;
    }
    match store.get(ty).clone() {
        Type::Record(r) => layout_record(store, r, state, problems, depth + 1),
        Type::Array { of, .. } => ensure(store, of, state, problems, depth + 1),
        Type::Named { to, .. } => ensure(store, to, state, problems, depth + 1),
        _ => {}
    }
}

fn record_loc(record: &super::Record) -> Loc {
    record.defined.unwrap_or(record.first_seen)
}

fn required_member_align(store: &TypeStore, mut ty: TypeId) -> u32 {
    for _ in 0..64 {
        match store.get(ty) {
            Type::Named { to, .. } | Type::Array { of: to, .. } => ty = *to,
            Type::Record(r) => return store.record(*r).required_align,
            _ => break,
        }
    }
    1
}

fn layout_record(
    store: &mut TypeStore,
    id: RecordId,
    state: &mut Vec<State>,
    problems: &mut Vec<CProblem>,
    depth: u32,
) {
    let index = id.0 as usize;
    if index >= state.len() {
        state.resize(index + 1, State::Todo);
    }
    match state[index] {
        State::Done => return,
        State::Busy => {
            let record = store.record(id);
            let loc = record_loc(record);
            problems.push(CProblem {
                level: Level::Error,
                loc,
                message: format!(
                    "struct {} contains itself (a member of its own type by value): point to it instead",
                    display(&record.name)
                ),
            });
            return;
        }
        State::Todo => {}
    }
    state[index] = State::Busy;
    let record = store.record(id).clone();
    if record.defined.is_none() {
        // Declared only (or known from field records): no size.
        state[index] = State::Done;
        return;
    }
    let mut members = record.members.clone();
    // `cursor`: where the previous member ends (the next one without `@` follows it); `end`:
    // the furthest any member reaches.
    let mut cursor = 0u64;
    let mut end = 0u64;
    let mut max_align = 1u32;
    let mut required_align = 1u32;
    let mut ok = true;
    let count = members.len();
    for (k, m) in members.iter_mut().enumerate() {
        ensure(store, m.ty, state, problems, depth + 1);
        let loc = match m.origin {
            Origin::Header(loc) => loc,
            Origin::Field(line) => Loc { line, column: 0 },
        };
        let flexible = k + 1 == count
            && matches!(store.get(store.strip(m.ty)), Type::Array { count: None, .. })
            && !record.is_union;
        let (size, align) = match store.size_align(m.ty) {
            Some(sa) => sa,
            None if flexible => {
                let elem = match store.get(store.strip(m.ty)) {
                    Type::Array { of, .. } => store.size_align(*of).map_or(1, |s| s.1),
                    _ => 1,
                };
                (0, elem)
            }
            None => {
                problems.push(CProblem {
                    level: Level::Error,
                    loc,
                    message: format!(
                        "the member `{}` has type `{}`, whose size is not known (only declared, or containing itself): give it a body, or point to it",
                        m.name.as_deref().unwrap_or("(anonymous)"),
                        store.spell(m.ty)
                    ),
                });
                ok = false;
                break;
            }
        };
        let align = if record.packed {
            1
        } else if let Some(pack) = record.pack {
            let required = required_member_align(store, m.ty);
            required_align = required_align.max(required);
            align.min(pack).max(required)
        } else {
            align
        };
        max_align = max_align.max(align);
        let offset = match m.explicit {
            Some(at) => at,
            None if record.is_union => 0,
            None => cursor.next_multiple_of(u64::from(align)),
        };
        m.offset = offset;
        let Some(stop) = offset.checked_add(size).filter(|&s| s <= super::parse::MAX_EXTENT as u64) else {
            problems.push(CProblem {
                level: Level::Error,
                loc,
                message: "the record is larger than 4 GiB".to_string(),
            });
            ok = false;
            break;
        };
        end = end.max(stop);
        if !record.is_union {
            cursor = stop;
        }
    }
    if let Some(a) = record.aligned {
        max_align = max_align.max(a);
        // In the Microsoft ABI an explicitly aligned record carries its full final alignment
        // into enclosing records, even if its own members already needed more than `a`.
        if record.pack.is_some() {
            required_align = max_align;
        }
    }
    // Members of a structure must not overlap (in a union they all do).
    if ok && !record.is_union {
        let mut spans: Vec<(u64, u64, usize)> = members
            .iter()
            .enumerate()
            .filter_map(|(k, m)| store.size_align(m.ty).map(|(size, _)| (m.offset, m.offset + size, k)))
            .filter(|s| s.1 > s.0)
            .collect();
        spans.sort_unstable();
        for w in spans.windows(2) {
            if w[1].0 < w[0].1 {
                let (a, b) = (&members[w[0].2], &members[w[1].2]);
                let loc = match b.origin {
                    Origin::Header(loc) => loc,
                    Origin::Field(line) => Loc { line, column: 0 },
                };
                problems.push(CProblem {
                    level: Level::Error,
                    loc,
                    message: format!(
                        "in struct {}: `{}` at {:#x} overlaps `{}` ({:#x}..{:#x}); use a union for members that share bytes",
                        display(&record.name),
                        b.name.as_deref().unwrap_or("(anonymous)"),
                        w[1].0,
                        a.name.as_deref().unwrap_or("(anonymous)"),
                        w[0].0,
                        w[0].1
                    ),
                });
                ok = false;
            }
        }
    }
    let size = match record.declared_size {
        Some(declared) => {
            if end > declared {
                problems.push(CProblem {
                    level: Level::Error,
                    loc: record_loc(&record),
                    message: format!(
                        "struct {}: the members end at {end:#x}, beyond @size({declared:#x})",
                        display(&record.name)
                    ),
                });
                ok = false;
            }
            declared
        }
        None => end.next_multiple_of(u64::from(max_align)),
    };
    let r = store.record_mut(id);
    r.members = members;
    r.align = max_align;
    r.required_align = required_align;
    r.size = ok.then_some(size);
    state[index] = State::Done;
}

fn display(name: &str) -> &str {
    if name.is_empty() { "(anonymous)" } else { name }
}

/// What adding a field record did.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum FieldEffect {
    Added,
    /// It replaced the member at the same place (its name and where it was written).
    Replaced {
        previous: String,
        origin: Origin,
    },
}

/// Adds a field record's member to record `id` at `offset` (after [`finish`]). A member of
/// `types.h` at the same offset and size is replaced (the record is newer knowledge); any other
/// overlap, a type of unknown size, or an offset beyond the record's known size is refused.
pub fn add_field(
    store: &mut TypeStore,
    id: RecordId,
    offset: u64,
    name: &str,
    ty: TypeId,
    line: u32,
    comment: Option<String>,
) -> Result<FieldEffect, String> {
    let Some((size, _)) = store.size_align(ty) else {
        return Err(format!("the type `{}` has no known size", store.spell(ty)));
    };
    let end = offset
        .checked_add(size)
        .filter(|&e| e <= super::parse::MAX_EXTENT as u64)
        .ok_or("the field ends beyond 4 GiB")?;
    let record = store.record(id).clone();
    if record.is_union {
        return Err(format!("{} is a union: field records name structure members", record.name));
    }
    // Only `@size(N)` fixes a structure's size; without it the members may go beyond C's
    // layout of the ones declared.
    if let Some(known) = record.declared_size
        && end > known
    {
        return Err(format!(
            "the field ends at {end:#x}, beyond @size({known:#x}) of struct {}",
            record.name
        ));
    }
    let mut replaced = None;
    for (k, m) in record.members.iter().enumerate() {
        let Some((msize, _)) = store.size_align(m.ty) else { continue };
        let (start, stop) = (m.offset, m.offset + msize);
        if stop <= offset || end <= start {
            continue;
        }
        if start == offset && stop == end && replaced.is_none() {
            replaced = Some(k);
            continue;
        }
        return Err(format!(
            "it overlaps `{}` ({start:#x}..{stop:#x}, {})",
            m.name.as_deref().unwrap_or("(anonymous)"),
            m.origin.describe()
        ));
    }
    if let Some(m) = record.members.iter().find(|m| {
        m.name.as_deref() == Some(name) && replaced.is_none_or(|k| record.members[k].name != m.name)
    }) {
        return Err(format!(
            "struct {} already has a member named `{name}` ({})",
            record.name,
            m.origin.describe()
        ));
    }
    let member = Member {
        name: Some(name.to_string()),
        ty,
        offset,
        explicit: Some(offset),
        origin: Origin::Field(line),
        comment,
    };
    let r = store.record_mut(id);
    let effect = match replaced {
        Some(k) => {
            let old = std::mem::replace(&mut r.members[k], member);
            FieldEffect::Replaced { previous: old.name.unwrap_or_default(), origin: old.origin }
        }
        None => {
            let at = r.members.partition_point(|m| m.offset <= offset);
            r.members.insert(at, member);
            FieldEffect::Added
        }
    };
    if r.defined.is_none() {
        // Known from field records alone: the members' extent, alignment one (packed).
        r.align = 1;
    } else if r.declared_size.is_none()
        && let Some(size) = r.size
        && end > size
    {
        r.size = Some(end);
    }
    Ok(effect)
}

/// The leaves of every record (computed once; the store must not change afterwards).
pub fn leaves(store: &TypeStore, id: RecordId) -> &[Leaf] {
    let all = store.leaf_cache.get_or_init(|| {
        (0..store.records.len())
            .map(|r| {
                let mut out = Vec::new();
                let mut path = String::new();
                record_leaves(store, RecordId(r as u32), 0, &mut path, &mut out, 0);
                out.sort_by_key(|l| (l.offset, l.bits));
                out
            })
            .collect()
    });
    all.get(id.0 as usize).map_or(&[], Vec::as_slice)
}

fn record_leaves(
    store: &TypeStore,
    id: RecordId,
    base: u64,
    path: &mut String,
    out: &mut Vec<Leaf>,
    depth: u32,
) {
    if depth > 32 || out.len() >= MAX_LEAVES {
        return;
    }
    let record = store.record(id);
    for m in &record.members {
        let len = path.len();
        if let Some(name) = &m.name {
            if !path.is_empty() {
                path.push('.');
            }
            path.push_str(name);
        }
        type_leaves(store, m.ty, base + m.offset, path, out, depth + 1);
        path.truncate(len);
    }
}

fn type_leaves(
    store: &TypeStore,
    ty: TypeId,
    offset: u64,
    path: &mut String,
    out: &mut Vec<Leaf>,
    depth: u32,
) {
    if depth > 32 || out.len() >= MAX_LEAVES {
        return;
    }
    let stripped = store.strip(ty);
    match store.get(stripped) {
        Type::Record(r) => record_leaves(store, *r, offset, path, out, depth + 1),
        Type::Array { of, count: Some(n) } if *n <= ARRAY_LEAVES => {
            let Some((size, _)) = store.size_align(*of) else { return };
            for i in 0..*n {
                let len = path.len();
                path.push_str(&format!("[{i}]"));
                type_leaves(store, *of, offset + i * size, path, out, depth + 1);
                path.truncate(len);
                if out.len() >= MAX_LEAVES {
                    return;
                }
            }
        }
        _ => {
            let Some(scalar) = store.scalar(stripped) else { return };
            let Some((size, _)) = store.size_align(stripped) else { return };
            if !matches!(size, 1 | 2 | 4 | 8 | 16) || path.is_empty() {
                return;
            }
            let kind = match scalar {
                Scalar::Int { signed, .. } => LeafKind::Int { signed },
                Scalar::Float { .. } => LeafKind::Float,
                Scalar::Bool => LeafKind::Bool,
                Scalar::Pointer => LeafKind::Pointer,
                Scalar::Enum(e) => LeafKind::Enum(e),
            };
            out.push(Leaf { offset, bits: (size * 8) as u16, path: path.clone(), kind, ty });
        }
    }
}

/// The flexible array member a structure ends with (`T items[];`): (its offset, its element
/// type, the element's size, its name).
pub fn flexible_tail(store: &TypeStore, id: RecordId) -> Option<(u64, TypeId, u64, &str)> {
    let record = store.record(id);
    if record.is_union {
        return None;
    }
    let last = record.members.iter().max_by_key(|m| m.offset)?;
    match store.get(store.strip(last.ty)) {
        Type::Array { of, count: None } => {
            let (size, _) = store.size_align(*of)?;
            (size > 0).then(|| (last.offset, *of, size, last.name.as_deref().unwrap_or("")))
        }
        _ => None,
    }
}

/// The leaves at `offset` of `bits` bits in record `id`: its own, else an element of the
/// flexible array it ends with (`items[7].count`, any index).
pub fn leaves_at(store: &TypeStore, id: RecordId, offset: u64, bits: u16) -> Vec<Leaf> {
    let own: Vec<Leaf> =
        leaves(store, id).iter().filter(|l| l.offset == offset && l.bits == bits).cloned().collect();
    if !own.is_empty() {
        return own;
    }
    let Some((start, elem, size, name)) = flexible_tail(store, id) else { return own };
    if offset < start || name.is_empty() {
        return own;
    }
    let index = (offset - start) / size;
    let inner = (offset - start) % size;
    let mut path = format!("{name}[{index}]");
    let mut out = Vec::new();
    let base = path.len();
    let mut found = Vec::new();
    type_leaves(store, elem, 0, &mut path, &mut found, 0);
    for mut leaf in found.into_iter().filter(|l| l.offset == inner && l.bits == bits) {
        leaf.offset = offset;
        if leaf.path.len() < base {
            leaf.path = format!("{name}[{index}]");
        }
        out.push(leaf);
    }
    out
}

/// The extent of a record: its size, or for a record known from field records alone the end of
/// its last member.
pub fn extent(store: &TypeStore, id: RecordId) -> u64 {
    let record = store.record(id);
    record.size.unwrap_or_else(|| {
        record
            .members
            .iter()
            .filter_map(|m| store.size_align(m.ty).map(|(s, _)| m.offset + s))
            .max()
            .unwrap_or(0)
    })
}

#[cfg(test)]
mod tests {
    use super::super::parse::parse_header;
    use super::super::{Abi, TypeStore};
    use super::*;

    fn laid_out(text: &str, abi: Abi) -> (TypeStore, Vec<CProblem>) {
        let mut store = TypeStore::new(abi);
        let mut problems = parse_header(text, &mut store);
        problems.extend(finish(&mut store));
        (store, problems)
    }

    fn offsets(s: &TypeStore, name: &str) -> Vec<(String, u64)> {
        s.record(s.record_by_name(name).unwrap())
            .members
            .iter()
            .map(|m| (m.name.clone().unwrap_or_default(), m.offset))
            .collect()
    }

    #[test]
    fn ia32_record_layout_uses_ilp32_and_platform_alignment() {
        let source = "struct L { char c; int *p; long l; size_t z; char d; double x; long double y; };";
        let (sysv, problems) = laid_out(source, Abi::SysV32);
        assert!(problems.is_empty(), "{problems:?}");
        let (win, problems) = laid_out(source, Abi::Win32);
        assert!(problems.is_empty(), "{problems:?}");
        let members = |store| offsets(store, "L").into_iter().map(|(_, off)| off).collect::<Vec<_>>();
        assert_eq!(members(&sysv), [0, 4, 8, 12, 16, 20, 28]);
        assert_eq!(members(&win), [0, 4, 8, 12, 16, 24, 32]);
        for abi in [&sysv, &win] {
            for ty in ["long", "size_t", "ssize_t", "ptrdiff_t", "intptr_t", "uintptr_t", "SIZE_T"] {
                assert_eq!(abi.size_align(abi.named(ty).unwrap()), Some((4, 4)), "{ty}");
            }
        }
        assert_eq!(sysv.size_align(sysv.named("long double").unwrap()), Some((12, 4)));
        assert_eq!(win.size_align(win.named("long double").unwrap()), Some((8, 8)));
    }

    #[test]
    fn win32_pack_snapshots_definitions_and_preserves_nested_layout() {
        let source = "\
            struct Default { char tag; __int128 wide; };\n\
            #pragma pack(push,1)\n\
            struct Later;\n\
            struct Pair { char tag; uint32_t value; };\n\
            # pragma /* explicit push */ pack (push, 2) // save 1\n\
            typedef struct Pair PairT;\n\
            struct Mix { char lead; struct Default ordinary[2]; PairT items[2];\n\
                union { char bytes[5]; uint32_t value; }; uint64_t tail; };\n\
            struct Flex { char tag; struct Default tail[]; };\n\
            struct Fixed @size(11) { char tag; int value @ 3; short tail; };\n\
            enum Sizes { MIX_SIZE = sizeof(struct Mix) };\n\
            #pragma pack(push)\n\
            #pragma pack(16)\n\
            struct Wide { char tag; __int128 wide; };\n\
            #pragma pack(4)\n\
            struct Four { char tag; double wide; };\n\
            #pragma pack()\n\
            struct Reset { char tag; __int128 wide; };\n\
            #pragma pack(pop)\n\
            struct AgainTwo { char tag; double wide; };\n\
            #pragma pack(pop)\n\
            struct AgainOne { char tag; double wide; };\n\
            #pragma pack(pop)\n\
            struct Later { char tag; double wide; };\n";
        let (s, p) = laid_out(source, Abi::Win32);
        assert!(p.is_empty(), "{p:?}");
        for (name, members, size, align) in [
            ("Default", &[0, 8][..], 24, 8),
            ("Pair", &[0, 1][..], 5, 1),
            ("Mix", &[0, 2, 50, 60, 66][..], 74, 2),
            ("Flex", &[0, 2][..], 2, 2),
            ("Fixed", &[0, 3, 8][..], 11, 2),
            ("Wide", &[0, 16][..], 32, 16),
            ("Four", &[0, 4][..], 12, 4),
            ("Reset", &[0, 8][..], 24, 8),
            ("AgainTwo", &[0, 2][..], 10, 2),
            ("AgainOne", &[0, 1][..], 9, 1),
            ("Later", &[0, 8][..], 16, 8),
        ] {
            let r = s.record(s.record_by_name(name).unwrap());
            assert_eq!(
                offsets(&s, name).into_iter().map(|(_, off)| off).collect::<Vec<_>>(),
                members,
                "{name}"
            );
            assert_eq!((r.size, r.align), (Some(size), align), "{name}");
        }
        assert_eq!(s.constant("MIX_SIZE").map(|(_, size)| size), Some(74));
        let mix = s.record_by_name("Mix").unwrap();
        let members = leaves(&s, mix);
        for (path, offset) in [("ordinary[1].wide", 34), ("items[1].value", 56), ("value", 60)] {
            assert!(members.iter().any(|m| m.path == path && m.offset == offset), "{path}: {members:?}");
        }
    }

    #[test]
    fn win32_pack_respects_required_aggregate_alignment() {
        // Sizes and alignment agree with Clang's x86 Microsoft ABI; `packed` retains the dialect rule.
        let source = "\
            struct __declspec(align(16)) Wide { char tag; };\n\
            struct __declspec(align(2)) LowDefault { char tag; double value; };\n\
            #pragma pack(push,1)\n\
            struct __declspec(align(16)) Explicit { char tag; double value; };\n\
            struct Array { char tag; struct Wide values[2]; char end; };\n\
            struct Nested { char tag; struct Array value; char end; };\n\
            union Choice { char tag; struct Explicit value; };\n\
            struct Low { char tag; struct LowDefault value; char end; };\n\
            struct GNU { char tag; struct Wide value; char end; } __attribute__((packed));\n\
            #pragma pack(pop)\n\
            struct Default { char tag; struct Wide value; char end; };\n";
        let (s, p) = laid_out(source, Abi::Win32);
        assert!(p.is_empty(), "{p:?}");
        for (name, offset, size, align) in [
            ("Explicit", 1, 16, 16),
            ("Array", 16, 64, 16),
            ("Nested", 16, 96, 16),
            ("Choice", 0, 16, 16),
            ("Low", 8, 32, 8),
            ("GNU", 1, 18, 1),
            ("Default", 16, 48, 16),
        ] {
            let r = s.record(s.record_by_name(name).unwrap());
            assert_eq!((r.members[1].offset, r.size, r.align), (offset, Some(size), align), "{name}");
        }
    }

    #[test]
    fn c_layout() {
        let (s, p) = laid_out(
            "struct A { char c; int i; short s; double d; char e; };\n\
             struct B { char c; struct A a; long l; };\n\
             struct P { char c; int i; } __attribute__((packed));\n\
             union U { char c[5]; int i; };\n\
             struct F { int n; char data[]; };\n",
            Abi::SysV,
        );
        assert!(p.is_empty(), "{p:?}");
        assert_eq!(
            offsets(&s, "A"),
            [("c".into(), 0), ("i".into(), 4), ("s".into(), 8), ("d".into(), 16), ("e".into(), 24)]
        );
        let size = |n: &str| s.record(s.record_by_name(n).unwrap()).size;
        assert_eq!(size("A"), Some(32));
        assert_eq!(offsets(&s, "B")[2], ("l".into(), 40));
        assert_eq!(size("B"), Some(48));
        assert_eq!(size("P"), Some(5));
        assert_eq!(size("U"), Some(8));
        assert_eq!(size("F"), Some(4));
        let (w, _) = laid_out("struct L { char c; long l; };", Abi::Win64);
        assert_eq!(w.record(w.record_by_name("L").unwrap()).size, Some(8));
    }

    #[test]
    fn explicit_offsets_and_size() {
        let (s, p) = laid_out(
            "struct Player @size(0x240) { int32_t id; int32_t health @ 0x10; float speed; struct Player *next @ 0x100; };",
            Abi::SysV,
        );
        assert!(p.is_empty(), "{p:?}");
        assert_eq!(
            offsets(&s, "Player"),
            [("id".into(), 0), ("health".into(), 0x10), ("speed".into(), 0x14), ("next".into(), 0x100)]
        );
        assert_eq!(s.record(s.record_by_name("Player").unwrap()).size, Some(0x240));
        let (_, p) = laid_out("struct Q @size(8) { int64_t a; int32_t b; };", Abi::SysV);
        assert!(p[0].message.contains("beyond @size"), "{p:?}");
        let (_, p) = laid_out("struct O { int64_t a; int32_t b @ 4; };", Abi::SysV);
        assert!(p[0].message.contains("overlaps"), "{p:?}");
    }

    #[test]
    fn self_containing_and_incomplete() {
        let (_, p) = laid_out("struct A { struct B b; }; struct B { struct A a; };", Abi::SysV);
        assert!(p.iter().any(|p| p.message.contains("contains itself")), "{p:?}");
        let (_, p) = laid_out("struct C; struct D { struct C c; };", Abi::SysV);
        assert!(p[0].message.contains("not known"), "{p:?}");
        let (s, p) = laid_out("struct N { struct N *next; int v; };", Abi::SysV);
        assert!(p.is_empty());
        assert_eq!(s.record(s.record_by_name("N").unwrap()).size, Some(16));
    }

    #[test]
    fn leaves_name_nested_members() {
        let (s, p) = laid_out(
            "struct V { float x, y, z; };\nstruct E { int32_t id; struct V pos; struct V pts[2]; union { uint32_t bits; float f; } u; char name[300]; uint8_t tag[4]; };",
            Abi::SysV,
        );
        assert!(p.is_empty(), "{p:?}");
        let e = s.record_by_name("E").unwrap();
        let paths: Vec<String> =
            leaves(&s, e).iter().map(|l| format!("{}@{}:{}", l.path, l.offset, l.bits)).collect();
        assert_eq!(
            paths,
            [
                "id@0:32",
                "pos.x@4:32",
                "pos.y@8:32",
                "pos.z@12:32",
                "pts[0].x@16:32",
                "pts[0].y@20:32",
                "pts[0].z@24:32",
                "pts[1].x@28:32",
                "pts[1].y@32:32",
                "pts[1].z@36:32",
                "u.bits@40:32",
                "u.f@40:32",
                "tag[0]@344:8",
                "tag[1]@345:8",
                "tag[2]@346:8",
                "tag[3]@347:8"
            ]
        );
    }

    #[test]
    fn field_records_merge() {
        let (mut s, _) = laid_out("struct Player { int32_t id; int32_t hp; char pad[8]; };", Abi::SysV);
        let p = s.record_by_name("Player").unwrap();
        let int = s.named("int32_t").unwrap();
        assert!(matches!(add_field(&mut s, p, 4, "health", int, 7, None), Ok(FieldEffect::Replaced { .. })));
        assert!(add_field(&mut s, p, 6, "x", int, 8, None).unwrap_err().contains("overlaps"));
        assert_eq!(add_field(&mut s, p, 16, "y", int, 9, None), Ok(FieldEffect::Added));
        assert_eq!(extent(&s, p), 20);
        let (mut t, _) = laid_out("struct Q @size(8) { int32_t a; };", Abi::SysV);
        let q = t.record_by_name("Q").unwrap();
        let int = t.named("int32_t").unwrap();
        assert!(add_field(&mut t, q, 8, "b", int, 9, None).unwrap_err().contains("beyond @size"));
        assert!(add_field(&mut s, p, 0, "health", int, 10, None).unwrap_err().contains("already has"));
        let q = super::super::parse::record_for_field(&mut s, "Enemy", 11).unwrap();
        assert_eq!(add_field(&mut s, q, 0x30, "armor", int, 11, None), Ok(FieldEffect::Added));
        assert_eq!(add_field(&mut s, q, 0x10, "hp", int, 12, None), Ok(FieldEffect::Added));
        assert_eq!(extent(&s, q), 0x34);
        let names: Vec<_> = leaves(&s, q).iter().map(|l| l.path.clone()).collect();
        assert_eq!(names, ["hp", "armor"]);
    }
}
