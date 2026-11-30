//! What the binary's own type metadata says about classes: Itanium `type_info` objects and MSVC
//! RTTI descriptors, read from the image without trusting a byte of them.
//!
//! **Itanium** (gcc, clang, mingw): a vtable's word before its address point points to the
//! class's `type_info`: `[vptr][name]` for `__class_type_info` (no base), `+ [base type_info]`
//! for `__si_class_type_info` (one public non-virtual base at offset 0), `+ [u32 flags][u32
//! count] + count × {[base type_info][i64 offset_flags]}` for `__vmi_class_type_info`
//! (`offset_flags`: bit 0 virtual, bit 1 public, the offset in the bits from 8 on; a virtual
//! base's "offset" is where its offset lies in the vtable, a negative number). Which of the
//! three an object is follows from its vptr: the `__cxxabiv1` vtable it points into, by the
//! symbol or import there; in a stripped image whose C++ runtime is linked in (mingw), the
//! objects are grouped by vptr value and each group's kind is the layout every member reads
//! as (a vote: see [`classify_clusters`]).
//!
//! **MSVC** (x64, image-relative offsets): a vftable's word before its address point points to
//! a complete object locator `{1, offset, cd_offset, td, chd, self}`; the type descriptor `td`
//! is `[vptr][spare][".?AV…@@"]`, the class hierarchy descriptor `chd` `{0, attributes, n,
//! bca}`, the base class array `bca` `n` offsets of base class descriptors `{td, contained,
//! mdisp, pdisp, vdisp, attributes, chd}`. The array lists the class itself, then its bases
//! depth first; each entry's `contained` counts the entries of its own bases after it, so the
//! direct bases are entries 1, then each next one past the previous one's subtree.
//!
//! Every count, offset and pointer is checked; a record that does not read is `Unknown`, never
//! guessed. Work is bounded by the number of records (each type is read once).

use fd_data::{View, Word};
use rustc_hash::FxHashMap;
pub mod pe32;

/// Bases a type may list; more is taken for garbage.
pub const MAX_BASES: u32 = 4096;
/// Type records read at most (a guard for adversarial images; real programs have < 100,000).
pub const MAX_TYPES: usize = 1 << 20;

/// Which ABI's metadata.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Abi {
    Itanium,
    Msvc,
}

/// What a type record says about its bases.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Layout {
    /// No base (`__class_type_info`, or an MSVC array with only the class).
    NoBase,
    /// Bases are listed (`__si_…`, `__vmi_…`, an MSVC array).
    Bases,
    /// The record could not be read: nothing is known about its bases.
    Unknown,
}

/// One base of a type record.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct BaseRec {
    /// The base's own type record (its address).
    pub ty: u64,
    /// Offset of the base subobject in the derived object; for a virtual base: Itanium, where
    /// the vtable holds its offset (negative); MSVC, `None`.
    pub offset: Option<i64>,
    pub is_virtual: bool,
    pub public: bool,
}

/// One type: an Itanium `type_info` or an MSVC type descriptor.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct TypeRec {
    pub va: u64,
    /// The mangled name: `N5Godot4NodeE`, `.?AVWindow@@`.
    pub name_va: u64,
    pub name_len: u32,
    pub layout: Layout,
    /// `[first, first + len)` in [`Rtti::bases`].
    pub first_base: u32,
    pub num_bases: u32,
    /// MSVC hierarchy attributes (1 multiple, 2 virtual inheritance), Itanium vmi flags.
    pub flags: u32,
}

/// Every type record reachable from the vtables, and their bases.
#[derive(Clone, Debug, Default)]
pub struct Rtti {
    /// Sorted by address.
    pub types: Vec<TypeRec>,
    pub bases: Vec<BaseRec>,
    /// Records that did not read (a root that is not a type, a broken base list).
    pub rejected: u32,
}

impl Rtti {
    pub fn get(&self, va: u64) -> Option<&TypeRec> {
        self.types.binary_search_by_key(&va, |t| t.va).ok().map(|i| &self.types[i])
    }

    pub fn bases_of(&self, ty: &TypeRec) -> &[BaseRec] {
        let start = ty.first_base as usize;
        self.bases.get(start..start + ty.num_bases as usize).unwrap_or(&[])
    }

    pub fn name<'a>(&self, view: &View<'a>, ty: &TypeRec) -> &'a [u8] {
        view.bytes_from(ty.name_va).get(..ty.name_len as usize).unwrap_or(&[])
    }

    fn finish(&mut self) {
        self.types.sort_unstable_by_key(|t| t.va);
    }
}

// ---- Itanium -----------------------------------------------------------------------------------

/// The kind of an Itanium `type_info` object, by the class of its vtable.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
enum TiKind {
    Class,
    Si,
    Vmi,
    /// Another `type_info` class (pointer, fundamental, …) or unknown.
    Other,
}

fn kind_by_name(name: &str) -> TiKind {
    // `_ZTVN10__cxxabiv117__class_type_infoE`, `…120__si_class_type_infoE`,
    // `…121__vmi_class_type_infoE`.
    if name.contains("__vmi_class_type_info") {
        TiKind::Vmi
    } else if name.contains("__si_class_type_info") {
        TiKind::Si
    } else if name.contains("__class_type_info") {
        TiKind::Class
    } else {
        TiKind::Other
    }
}

/// What the vptr of a `type_info` object says: a kind by name, or only the value (a stripped
/// runtime linked into the image).
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
enum Vptr {
    Named(TiKind),
    Value(u64),
}

fn pointer(view: &View<'_>, va: u64) -> Option<u64> {
    match view.word(va)? {
        Word::Slot(target) => Some(target),
        Word::Raw(value) if !view.relocatable() && value != 0 => Some(value),
        _ => None,
    }
}

fn raw(view: &View<'_>, va: u64) -> Option<u64> {
    match view.word(va)? {
        Word::Raw(value) => Some(value),
        _ => None,
    }
}

fn read_only(view: &View<'_>, va: u64) -> bool {
    view.region_at(va).is_some_and(|r| r.perm.readable() && !r.perm.writable())
}

fn vptr_of(view: &View<'_>, ti: u64) -> Option<Vptr> {
    match view.word(ti)? {
        Word::Runtime(name) => Some(Vptr::Named(kind_by_name(name))),
        Word::Slot(target) | Word::Raw(target) => {
            if !view.relocatable() && matches!(view.word(ti)?, Word::Raw(0)) {
                return None;
            }
            let back = target.wrapping_sub(16);
            let symbol = view
                .symbols_at(back)
                .iter()
                .find(|s| s.name.starts_with("_ZTV"))
                .or_else(|| view.symbol_containing(back).filter(|s| s.name.starts_with("_ZTV")));
            match symbol {
                Some(s) => Some(Vptr::Named(kind_by_name(s.name))),
                None => read_only(view, target).then_some(Vptr::Value(target)),
            }
        }
    }
}

/// The mangled name of the `type_info` at `ti`: its second word points at it.
fn ti_name(view: &View<'_>, ti: u64) -> Option<(u64, u32)> {
    let mut name = pointer(view, ti.checked_add(8)?)?;
    // A type with internal linkage: `*` and the name (gcc).
    if view.bytes_from(name).first() == Some(&b'*') {
        name += 1;
    }
    let len = fd_data::vtables::type_name_len(view.bytes_from(name))?;
    Some((name, len))
}

/// A `type_info` object of a class kind at `ti`: its vptr is one of `vptrs` (or named), its name
/// reads.
fn looks_like_ti(view: &View<'_>, ti: u64, vptrs: &[u64]) -> bool {
    let vptr_ok = match vptr_of(view, ti) {
        Some(Vptr::Named(kind)) => kind != TiKind::Other,
        Some(Vptr::Value(v)) => vptrs.binary_search(&v).is_ok(),
        None => false,
    };
    vptr_ok && ti_name(view, ti).is_some()
}

/// Reads the base list of an `__si_class_type_info` at `ti`.
fn si_bases(view: &View<'_>, ti: u64, vptrs: &[u64]) -> Option<BaseRec> {
    let base = pointer(view, ti.checked_add(16)?)?;
    looks_like_ti(view, base, vptrs).then_some(BaseRec {
        ty: base,
        offset: Some(0),
        is_virtual: false,
        public: true,
    })
}

/// Reads the flags and base list of a `__vmi_class_type_info` at `ti` into `out`.
fn vmi_bases(view: &View<'_>, ti: u64, vptrs: &[u64], out: &mut Vec<BaseRec>) -> Option<u32> {
    let word = raw(view, ti.checked_add(16)?)?;
    let (flags, count) = (word as u32, (word >> 32) as u32);
    if flags > 0x13 || count == 0 || count > MAX_BASES {
        return None;
    }
    let start = out.len();
    for i in 0..u64::from(count) {
        let at = ti.checked_add(24 + 16 * i)?;
        let base = pointer(view, at);
        let offset_flags = raw(view, at.checked_add(8)?).map(|v| v as i64);
        match (base, offset_flags) {
            (Some(base), Some(of)) if of & 0xfc == 0 && looks_like_ti(view, base, vptrs) => {
                let is_virtual = of & 1 != 0;
                out.push(BaseRec { ty: base, offset: Some(of >> 8), is_virtual, public: of & 2 != 0 });
            }
            _ => {
                out.truncate(start);
                return None;
            }
        }
    }
    Some(flags)
}

/// The kind of each group of `type_info` objects that share an unnamed vptr: the layout that
/// more than half of its members read as and that more members read as than any other (`Si`
/// before `Vmi` before `Class` when they tie, which cannot happen with real data: a member of
/// one kind does not read as another). `members` are (vptr value, type_info), sorted.
fn classify_clusters(view: &View<'_>, members: &[(u64, u64)], vptrs: &[u64]) -> Vec<(u64, TiKind)> {
    let mut out = Vec::new();
    let mut scratch = Vec::new();
    for group in members.chunk_by(|a, b| a.0 == b.0) {
        let (mut si, mut vmi) = (0usize, 0usize);
        for &(_, ti) in group {
            if si_bases(view, ti, vptrs).is_some() {
                si += 1;
            }
            scratch.clear();
            if vmi_bases(view, ti, vptrs, &mut scratch).is_some() {
                vmi += 1;
            }
        }
        let n = group.len();
        let kind = if 2 * si > n && si >= vmi {
            TiKind::Si
        } else if 2 * vmi > n {
            TiKind::Vmi
        } else if si == 0 && vmi == 0 {
            TiKind::Class
        } else {
            TiKind::Other
        };
        out.push((group[0].0, kind));
    }
    out
}

/// Reads every Itanium `type_info` reachable from `roots` (the vtables' typeinfo words) through
/// base lists.
pub fn read_itanium(view: &View<'_>, roots: &[u64]) -> Rtti {
    let mut rtti = Rtti::default();
    // The vptr values of the roots that have a name and are not named: the class type_info
    // vtables of a stripped runtime.
    let mut seen: FxHashMap<u64, ()> = FxHashMap::default();
    let mut pending: Vec<u64> = roots.to_vec();
    pending.sort_unstable();
    pending.dedup();
    let mut vptrs: Vec<u64> = pending
        .iter()
        .filter(|&&ti| ti_name(view, ti).is_some())
        .filter_map(|&ti| match vptr_of(view, ti) {
            Some(Vptr::Value(v)) => Some(v),
            _ => None,
        })
        .collect();
    vptrs.sort_unstable();
    vptrs.dedup();
    // Every type reachable, first without kinds (a base list is read only once its kind is
    // known, but the clusters need members): read optimistically as `si`/`vmi` to find the
    // bases, then classify, then read for real.
    let mut all: Vec<u64> = Vec::new();
    let mut scratch = Vec::new();
    while let Some(ti) = pending.pop() {
        if seen.insert(ti, ()).is_some() || all.len() >= MAX_TYPES {
            continue;
        }
        all.push(ti);
        if let Some(base) = si_bases(view, ti, &vptrs) {
            pending.push(base.ty);
        }
        scratch.clear();
        if vmi_bases(view, ti, &vptrs, &mut scratch).is_some() {
            pending.extend(scratch.iter().map(|b| b.ty));
        }
    }
    all.sort_unstable();
    let mut members: Vec<(u64, u64)> = all
        .iter()
        .filter_map(|&ti| match vptr_of(view, ti) {
            Some(Vptr::Value(v)) => Some((v, ti)),
            _ => None,
        })
        .collect();
    members.sort_unstable();
    let clusters = classify_clusters(view, &members, &vptrs);
    let kind_of = |ti: u64| -> TiKind {
        match vptr_of(view, ti) {
            Some(Vptr::Named(kind)) => kind,
            Some(Vptr::Value(v)) => {
                clusters.binary_search_by_key(&v, |c| c.0).map_or(TiKind::Other, |i| clusters[i].1)
            }
            None => TiKind::Other,
        }
    };
    for &ti in &all {
        let Some((name_va, name_len)) = ti_name(view, ti) else {
            rtti.rejected += 1;
            continue;
        };
        let first = rtti.bases.len() as u32;
        let (layout, flags) = match kind_of(ti) {
            TiKind::Class => (Layout::NoBase, 0),
            TiKind::Si => match si_bases(view, ti, &vptrs) {
                Some(base) => {
                    rtti.bases.push(base);
                    (Layout::Bases, 0)
                }
                None => (Layout::Unknown, 0),
            },
            TiKind::Vmi => match vmi_bases(view, ti, &vptrs, &mut rtti.bases) {
                Some(flags) => (Layout::Bases, flags),
                None => (Layout::Unknown, 0),
            },
            TiKind::Other => (Layout::Unknown, 0),
        };
        if layout == Layout::Unknown {
            rtti.rejected += 1;
        }
        let num_bases = rtti.bases.len() as u32 - first;
        rtti.types.push(TypeRec { va: ti, name_va, name_len, layout, first_base: first, num_bases, flags });
    }
    rtti.finish();
    rtti
}

// ---- MSVC --------------------------------------------------------------------------------------

/// A complete object locator: the subobject offset of its vftable and its class's type
/// descriptor.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct Locator {
    pub va: u64,
    pub offset: u32,
    pub td: u64,
    pub chd: u64,
}

fn rva(view: &View<'_>, at: u64) -> Option<u64> {
    let r = view.read_u32(at)?;
    (r != 0).then(|| view.image_base().checked_add(u64::from(r))).flatten()
}

/// The complete object locator at `col` (signature 1, its own offset matching).
pub fn locator(view: &View<'_>, col: u64) -> Option<Locator> {
    if view.read_u32(col)? != 1 || rva(view, col.checked_add(20)?)? != col {
        return None;
    }
    let offset = view.read_u32(col + 4)?;
    let td = rva(view, col + 12)?;
    let chd = rva(view, col + 16)?;
    td_name(view, td)?;
    Some(Locator { va: col, offset, td, chd })
}

/// The decorated name of the type descriptor at `td`: `.?AV…`/`.?AU…`, NUL-terminated.
fn td_name(view: &View<'_>, td: u64) -> Option<(u64, u32)> {
    let name = td.checked_add(16)?;
    let bytes = view.bytes_from(name);
    let len = bytes.iter().take(4096).position(|&b| b == 0)?;
    let text = &bytes[..len];
    let ok = (text.starts_with(b".?AV") || text.starts_with(b".?AU"))
        && text.iter().all(|&b| b.is_ascii_graphic());
    ok.then_some((name, len as u32))
}

/// One base class descriptor.
#[derive(Clone, Copy)]
struct Bcd {
    td: u64,
    contained: u32,
    mdisp: i32,
    pdisp: i32,
    attributes: u32,
    chd: Option<u64>,
}

fn bcd(view: &View<'_>, at: u64) -> Option<Bcd> {
    let td = rva(view, at)?;
    td_name(view, td)?;
    let attributes = view.read_u32(at + 20)?;
    Some(Bcd {
        td,
        contained: view.read_u32(at + 4)?,
        mdisp: view.read_u32(at + 8)? as i32,
        pdisp: view.read_u32(at + 12)? as i32,
        attributes,
        // `BCD_HASPCHD`: the descriptor names the base's own hierarchy.
        chd: if attributes & 0x40 != 0 { rva(view, at + 24) } else { None },
    })
}

/// The class hierarchy descriptor at `chd` of type `td`: its attributes and its direct bases;
/// the hierarchy descriptors of the bases (to read their own bases) go to `more`.
fn hierarchy(view: &View<'_>, chd: u64, td: u64, more: &mut Vec<(u64, u64)>) -> Option<(u32, Vec<BaseRec>)> {
    if view.read_u32(chd)? != 0 {
        return None;
    }
    let attributes = view.read_u32(chd + 4)?;
    let n = view.read_u32(chd + 8)?;
    if n == 0 || n > MAX_BASES {
        return None;
    }
    let bca = rva(view, chd + 12)?;
    let mut entries = Vec::with_capacity(n as usize);
    for i in 0..u64::from(n) {
        entries.push(bcd(view, rva(view, bca.checked_add(4 * i)?)?)?);
    }
    // The first entry is the class itself, containing every other one.
    let own = entries[0];
    if own.td != td || own.contained != n - 1 {
        return None;
    }
    let mut bases = Vec::new();
    let mut i = 1usize;
    while i < entries.len() {
        let e = entries[i];
        let is_virtual = e.pdisp >= 0;
        bases.push(BaseRec {
            ty: e.td,
            offset: (!is_virtual).then_some(i64::from(e.mdisp)),
            is_virtual,
            // `BCD_PRIVORPROTBASE`.
            public: e.attributes & 4 == 0,
        });
        if let Some(chd) = e.chd {
            more.push((e.td, chd));
        }
        // Past this base's own subtree.
        i = i.checked_add(1 + e.contained as usize)?;
    }
    (i == entries.len()).then_some((attributes, bases))
}

/// Reads the type descriptors and hierarchies of the locators `cols` and of every base they
/// reach. A base whose descriptor names no hierarchy of its own (and that no other descriptor
/// or locator gives one) is a type with an unknown layout.
pub fn read_msvc(view: &View<'_>, cols: &[u64]) -> Rtti {
    let mut rtti = Rtti::default();
    // Type descriptor → its hierarchy descriptor (the first one found).
    let mut chd_of: FxHashMap<u64, u64> = FxHashMap::default();
    let mut found: Vec<(u64, u64)> =
        cols.iter().filter_map(|&c| locator(view, c)).map(|l| (l.td, l.chd)).collect();
    found.sort_unstable();
    let mut work: Vec<u64> = Vec::new();
    let mut done: FxHashMap<u64, ()> = FxHashMap::default();
    let mut deferred: Vec<u64> = Vec::new();
    let mut is_deferred: FxHashMap<u64, ()> = FxHashMap::default();
    loop {
        for (td, chd) in found.drain(..) {
            if chd != 0 {
                chd_of.entry(td).or_insert(chd);
            }
            work.push(td);
        }
        let Some(td) = work.pop() else {
            // Bases first seen without a hierarchy: read them if one turned up since.
            let ready: Vec<u64> = deferred.iter().copied().filter(|td| chd_of.contains_key(td)).collect();
            if ready.is_empty() {
                break;
            }
            deferred.retain(|td| !chd_of.contains_key(td));
            for td in &ready {
                is_deferred.remove(td);
            }
            work.extend(ready);
            continue;
        };
        if done.contains_key(&td) || rtti.types.len() >= MAX_TYPES {
            continue;
        }
        let Some(&chd) = chd_of.get(&td) else {
            if deferred.len() < MAX_TYPES && is_deferred.insert(td, ()).is_none() {
                deferred.push(td);
            }
            continue;
        };
        let Some((name_va, name_len)) = td_name(view, td) else { continue };
        done.insert(td, ());
        let first = rtti.bases.len() as u32;
        let mut more = Vec::new();
        let (layout, flags) = match hierarchy(view, chd, td, &mut more) {
            Some((attributes, bases)) => {
                let layout = if bases.is_empty() { Layout::NoBase } else { Layout::Bases };
                for b in &bases {
                    found.push((b.ty, 0));
                }
                rtti.bases.extend(bases);
                (layout, attributes)
            }
            None => {
                rtti.rejected += 1;
                (Layout::Unknown, 0)
            }
        };
        found.extend(more);
        let num_bases = rtti.bases.len() as u32 - first;
        rtti.types.push(TypeRec { va: td, name_va, name_len, layout, first_base: first, num_bases, flags });
    }
    // Bases no hierarchy describes.
    deferred.sort_unstable();
    deferred.dedup();
    for td in deferred {
        if done.contains_key(&td) || rtti.types.len() >= MAX_TYPES {
            continue;
        }
        if let Some((name_va, name_len)) = td_name(view, td) {
            let first = rtti.bases.len() as u32;
            rtti.types.push(TypeRec {
                va: td,
                name_va,
                name_len,
                layout: Layout::Unknown,
                first_base: first,
                num_bases: 0,
                flags: 0,
            });
        }
    }
    rtti.finish();
    rtti
}

#[cfg(test)]
mod tests {
    use fd_image::{Perm, SectionKind};

    use super::*;

    /// A read-only data section at 0x2000 holding `words`, with the relocated words listed in
    /// `slots` (index, target) and import slots (index, name).
    fn view<'a>(bytes: &'a [u8], slots: &[(usize, u64)], imports: &[(usize, &'a str)]) -> View<'a> {
        let mut v = View::new(0)
            .with_region(0x1000, 0x100, &[], Perm::R.union(Perm::X))
            .with_section(".text", 0x1000, 0x100, SectionKind::Code)
            .with_function(0x1000)
            .with_region(0x2000, bytes.len() as u64, bytes, Perm::R)
            .with_section(".rodata", 0x2000, bytes.len() as u64, SectionKind::ReadOnlyData);
        for &(i, t) in slots {
            v = v.with_slot(0x2000 + 8 * i as u64, t);
        }
        for &(i, name) in imports {
            v = v.with_import_slot(0x2000 + 8 * i as u64, name);
        }
        v
    }

    fn words(w: &[u64], tail: &[u8]) -> Vec<u8> {
        let mut b: Vec<u8> = w.iter().flat_map(|x| x.to_le_bytes()).collect();
        b.extend_from_slice(tail);
        b
    }

    const CLASS: &str = "_ZTVN10__cxxabiv117__class_type_infoE";
    const SI: &str = "_ZTVN10__cxxabiv120__si_class_type_infoE";
    const VMI: &str = "_ZTVN10__cxxabiv121__vmi_class_type_infoE";

    #[test]
    fn itanium_kinds_by_name_and_bases() {
        // 0x2000 A {class, name}; 0x2010 B {si, name, &A}; 0x2028 C {vmi, name, flags 0 count 2,
        // &A off 0 public, &B (16 << 8) | public}; names at 0x2060.
        let w = [0, 0x2060, 0, 0x2063, 0x2000, 0, 0x2066, 2 << 32, 0x2000, 2, 0x2010, (16 << 8) | 2];
        let bytes = words(&w, b"1A\x001B\x001C\x00");
        let slots = [(1, 0x2060), (3, 0x2063), (4, 0x2000), (6, 0x2066), (8, 0x2000), (10, 0x2010)];
        let v = view(&bytes, &slots, &[(0, CLASS), (2, SI), (5, VMI)]);
        let r = read_itanium(&v, &[0x2028]);
        assert_eq!(r.rejected, 0);
        let c = r.get(0x2028).expect("C");
        let bases: Vec<(u64, Option<i64>)> = r.bases_of(c).iter().map(|b| (b.ty, b.offset)).collect();
        assert_eq!(bases, vec![(0x2000, Some(0)), (0x2010, Some(16))]);
        assert_eq!(r.get(0x2010).map(|t| t.layout), Some(Layout::Bases));
        assert_eq!(r.get(0x2000).map(|t| t.layout), Some(Layout::NoBase));
    }

    #[test]
    fn itanium_adversarial_records_terminate() {
        // An si whose base is itself; a vmi claiming 2^31 bases; a base pointing outside.
        let w = [0, 0x2050, 0x2000, 0, 0x2053, (1u64 << 31) << 32, 0, 0x2056, 0x9_0000, 2];
        let bytes = words(&w, b"1A\x001B\x001C\x00");
        let slots = [(1, 0x2050), (2, 0x2000), (4, 0x2053), (7, 0x2056), (8, 0x9_0000)];
        let v = view(&bytes, &slots, &[(0, SI), (3, VMI), (6, VMI)]);
        let r = read_itanium(&v, &[0x2000, 0x2018, 0x2030, 0x2000]);
        // The self-cycle reads as a base list (the class model breaks the cycle); the others
        // do not read.
        assert_eq!(r.get(0x2000).map(|t| t.layout), Some(Layout::Bases));
        assert_eq!(r.get(0x2018).map(|t| t.layout), Some(Layout::Unknown));
        assert_eq!(r.get(0x2030).map(|t| t.layout), Some(Layout::Unknown));
        assert_eq!(r.types.len(), 3);
    }

    /// MSVC records with image base 0: a COL at 0x2000 for a type descriptor at 0x2100, its
    /// hierarchy at 0x2200 (count `n`, array at 0x2300 of BCDs at 0x2400 + 32 k).
    fn msvc(n: u32, bcds: &[(u32, u32, u32)], array: &[u32]) -> Vec<u8> {
        let mut b = vec![0u8; 0x600];
        let put = |b: &mut Vec<u8>, at: usize, v: u32| b[at..at + 4].copy_from_slice(&v.to_le_bytes());
        for (i, v) in [1u32, 0, 0, 0x2100, 0x2200, 0x2000].iter().enumerate() {
            put(&mut b, 4 * i, *v);
        }
        b[0x110..0x11d].copy_from_slice(b".?AVWidget@@\0");
        b[0x150..0x15b].copy_from_slice(b".?AVBase@@\0");
        for (i, v) in [0u32, 0, n, 0x2300].iter().enumerate() {
            put(&mut b, 0x200 + 4 * i, *v);
        }
        for (k, &rva) in array.iter().enumerate() {
            put(&mut b, 0x300 + 4 * k, rva);
        }
        for (k, &(td, contained, chd)) in bcds.iter().enumerate() {
            let at = 0x400 + 32 * k;
            for (i, v) in [td, contained, 0, u32::MAX, 0, 0x40, chd].iter().enumerate() {
                put(&mut b, at + 4 * i, *v);
            }
        }
        b
    }

    #[test]
    fn msvc_hierarchies_read_and_adversarial_ones_terminate() {
        // Widget : Base, Base's own hierarchy at 0x2200 too (a cycle: Base's array is
        // Widget's): read, the cycle is left to the class model.
        let good = msvc(2, &[(0x2100, 1, 0x2200), (0x2140, 0, 0x2200)], &[0x2400, 0x2420]);
        let v = view(&good, &[], &[]);
        let r = read_msvc(&v, &[0x2000]);
        let widget = r.get(0x2100).expect("Widget");
        assert_eq!(r.bases_of(widget).iter().map(|b| b.ty).collect::<Vec<_>>(), vec![0x2140]);
        // Base read with Widget's hierarchy: its first entry is not Base, so not read.
        assert_eq!(r.get(0x2140).map(|t| t.layout), Some(Layout::Unknown));
        for (n, bcds, array) in [
            (4_000_000u32, vec![(0x2100, 1, 0x2200)], vec![0x2400]),
            (2, vec![(0x2100, 7, 0x2200), (0x2140, 0, 0x2200)], vec![0x2400, 0x2420]),
            (2, vec![(0x2100, 1, 0x2200)], vec![0x2400, 0x9_9999]),
            (1, vec![(0x9_0000, 0, 0x2200)], vec![0x2400]),
        ] {
            let bytes = msvc(n, &bcds, &array);
            let v = view(&bytes, &[], &[]);
            let r = read_msvc(&v, &[0x2000]);
            assert!(r.types.len() <= 2, "{r:?}");
            assert_eq!(r.get(0x2100).map(|t| t.layout), Some(Layout::Unknown), "{n} {bcds:?}");
        }
    }
}
