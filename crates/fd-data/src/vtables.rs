//! Tables of virtual functions.
//!
//! A *run* is a maximal sequence of consecutive pointer-sized words in read-only or RELRO data
//! that each hold the entry of a function: a pointer slot whose target is a function (images with
//! relocations), the raw 8 bytes (images without), or an import slot of a pure-virtual helper
//! (`__cxa_pure_virtual`). The first word of a run is a table's *address point*, the value a
//! constructor stores into the object. What is known about the words in front of it is the
//! table's evidence:
//!
//! | Evidence | Rule |
//! | --- | --- |
//! | `symbol` | a `_ZTV…` symbol contains the address point (class name: the symbol without `_ZTV`) |
//! | `rtti` | Itanium: the word before is a pointer to a `type_info` object (its first word points into a `__cxxabiv1` class-type-info vtable, its second at a NUL-terminated name), the one before that an offset-to-top (0 or a small negative number, not relocated); class name: the type name (`6Object`) |
//! | `msvc` | the word before points to an `RTTICompleteObjectLocator` (signature 1, its self RVA matches), whose type descriptor's name is `.?AV…`/`.?AU…` |
//! | `layout` | Itanium without RTTI: the two words before are an offset-to-top and a 0 typeinfo (`-fno-rtti`) |
//! | `code` | the machine code stores the address point into the first word of an object before the function phase (found by `fd-classes`, given to [`Vtables::add_code_evidence`]) |
//! | `stored` | some function stores the address point into memory (set by the data index from the functions' IR) |
//!
//! A run without evidence is kept as a candidate (a table of callbacks, a C "interface" whose
//! address is never stored); the index lists only tables with evidence. Code evidence also
//! splits a run without header evidence at every address the code refers to (MSVC `/GR-`
//! vftables follow each other without a header). This is an index, not type recovery: no
//! hierarchy is inferred.

use fd_image::SectionKind;
use rayon::prelude::*;

use crate::view::{View, Word};

/// Import names that may fill a slot of a vtable.
const PURE_VIRTUAL: &[&str] = &["__cxa_pure_virtual", "__cxa_deleted_virtual", "_purecall"];

/// Why a run is taken for a vtable (a set).
#[derive(Clone, Copy, PartialEq, Eq, Hash, Default)]
pub struct Evidence(pub u8);

impl Evidence {
    pub const SYMBOL: Evidence = Evidence(1);
    pub const RTTI: Evidence = Evidence(2);
    pub const MSVC: Evidence = Evidence(4);
    pub const LAYOUT: Evidence = Evidence(8);
    pub const STORED: Evidence = Evidence(16);
    pub const CODE: Evidence = Evidence(32);
    /// What the image's metadata says (the words in front of the table, a symbol).
    pub const METADATA: Evidence = Evidence(1 | 2 | 4 | 8);

    pub const NAMES: [(Evidence, &'static str); 6] = [
        (Evidence::SYMBOL, "symbol"),
        (Evidence::RTTI, "rtti"),
        (Evidence::MSVC, "msvc"),
        (Evidence::LAYOUT, "layout"),
        (Evidence::STORED, "stored"),
        (Evidence::CODE, "code"),
    ];

    pub fn contains(self, other: Evidence) -> bool {
        self.0 & other.0 == other.0
    }

    pub fn is_empty(self) -> bool {
        self.0 == 0
    }

    /// Some evidence of `other` is in the set.
    pub fn intersects(self, other: Evidence) -> bool {
        self.0 & other.0 != 0
    }

    pub fn names(self) -> impl Iterator<Item = &'static str> {
        Self::NAMES.into_iter().filter(move |&(e, _)| self.contains(e)).map(|(_, name)| name)
    }
}

impl core::fmt::Debug for Evidence {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        let names: Vec<_> = self.names().collect();
        f.write_str(&names.join("|"))
    }
}

/// Where a table's class name is.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum ClassName {
    None,
    /// The `_ZTV` symbol at this address.
    Symbol(u64),
    /// `len` bytes of text at `va` (an Itanium type name, an MSVC decorated name).
    Text {
        va: u64,
        len: u32,
    },
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct Vtable {
    /// The address point: the first entry.
    pub va: u64,
    /// Index of the first entry in [`Vtables::entries`], and the number of entries.
    pub first: u32,
    pub len: u32,
    /// Itanium offset-to-top (0 for a primary table).
    pub offset_to_top: i64,
    /// The `type_info` object (Itanium) or complete object locator (MSVC); 0 when there is none.
    pub typeinfo: u64,
    pub class: ClassName,
    pub evidence: Evidence,
    /// A secondary table found from code: the address point of its class's primary table (its
    /// `offset_to_top` is minus the subobject's offset); 0 otherwise.
    pub primary: u64,
}

/// How [`Vtables::find_with`] reads the image.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct FindOptions {
    /// Read the words in front of the runs and the symbols (`symbol`, `rtti`, `msvc`, `layout`
    /// evidence). Off: every run is a bare candidate, as in an image built without RTTI and
    /// stripped (for measuring the code evidence alone).
    pub metadata: bool,
}

impl Default for FindOptions {
    fn default() -> Self {
        FindOptions { metadata: true }
    }
}

/// What the machine code does with an address inside a run (see
/// [`Vtables::add_code_evidence`]).
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct CodeUse {
    pub va: u64,
    /// Stored into the first word of an object (or beside another table stored there).
    pub installed: bool,
    /// For a secondary table: its primary table's address point and its subobject's offset.
    pub secondary: Option<(u64, i64)>,
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct VtableEntry {
    /// The function the slot holds, or 0 for a pure-virtual import.
    pub function: u64,
}

/// Every run of function pointers, by address point.
#[derive(Clone, Debug, Default)]
pub struct Vtables {
    pub tables: Vec<Vtable>,
    pub entries: Vec<VtableEntry>,
    /// (function, table index, slot), sorted.
    by_function: Vec<(u64, u32, u32)>,
}

impl Vtables {
    /// The runs of `view` and the evidence their headers give.
    pub fn find(view: &View<'_>) -> Vtables {
        Vtables::find_with(view, FindOptions::default())
    }

    /// The runs of `view`, with or without the evidence of the image's metadata.
    pub fn find_with(view: &View<'_>, options: FindOptions) -> Vtables {
        let mut out = Vtables::default();
        // The 64-bit class metadata and code evidence do not describe 32-bit tables.
        if view.pointer_size() != 8 {
            return out;
        }
        let mut run_start = None;
        let mut next = 0u64;
        let push_run = |start: u64, end: u64, out: &mut Vtables| {
            let first = out.entries.len() as u32;
            // Null slots in front (an abstract class's destructors, a construction vtable's):
            // they belong to the table.
            let start = if options.metadata { start - 8 * null_prefix(view, start) } else { start };
            let mut at = start;
            while at < end {
                let function = match view.word(at) {
                    Some(Word::Slot(t) | Word::Raw(t)) => t,
                    _ => 0,
                };
                out.entries.push(VtableEntry { function });
                at += 8;
            }
            let mut table = Vtable {
                va: start,
                first,
                len: out.entries.len() as u32 - first,
                offset_to_top: 0,
                typeinfo: 0,
                class: ClassName::None,
                evidence: Evidence::default(),
                primary: 0,
            };
            if options.metadata {
                header(view, &mut table);
            }
            out.tables.push(table);
        };
        // A run ends where a symbol says another object starts: the end of a sized `_ZTV`
        // symbol (V8's `kOpcodeHandlers`, a table of 256 handlers, follows a vtable), any data
        // symbol inside it.
        let push = |start: u64, end: u64, out: &mut Vtables| {
            let mut at = start;
            if options.metadata {
                for cut in symbol_cuts(view, start, end) {
                    push_run(at, cut, out);
                    at = cut;
                }
            }
            push_run(at, end, out);
        };
        for va in code_pointer_words(view) {
            match run_start {
                Some(_) if va == next => {}
                Some(start) => {
                    push(start, next, &mut out);
                    run_start = Some(va);
                }
                None => run_start = Some(va),
            }
            next = va + 8;
        }
        if let Some(start) = run_start {
            push(start, next, &mut out);
        }
        // The layout of a table without RTTI is two words; in an image with no sign of C++ a run
        // of function pointers behind two zero words is a C structure of callbacks.
        // Nor in an image whose C++ is MSVC's: its tables have a complete object locator in
        // front, never an offset-to-top (MSVC images start their initializer arrays, function
        // pointer tables in read-only data, with zero words).
        let msvc = out.tables.iter().any(|t| t.evidence.0 & Evidence::MSVC.0 != 0);
        if msvc || !is_cplusplus(view, &out) {
            for table in &mut out.tables {
                table.evidence.0 &= !Evidence::LAYOUT.0;
            }
        }
        out.index();
        out
    }

    fn index(&mut self) {
        self.by_function.clear();
        for (t, table) in self.tables.iter().enumerate() {
            for slot in 0..table.len {
                let entry = self.entries[(table.first + slot) as usize];
                if entry.function != 0 {
                    self.by_function.push((entry.function, t as u32, slot));
                }
            }
        }
        self.by_function.sort_unstable();
    }

    /// The entries of `table`.
    pub fn entries_of(&self, table: &Vtable) -> &[VtableEntry] {
        &self.entries[table.first as usize..(table.first + table.len) as usize]
    }

    /// The table whose address point is `va`.
    pub fn at(&self, va: u64) -> Option<usize> {
        self.tables.binary_search_by_key(&va, |t| t.va).ok()
    }

    /// The (table, slot) pairs whose entry is `function`, among tables with evidence.
    pub fn slots_of(&self, function: u64) -> impl Iterator<Item = (&Vtable, u32)> + '_ {
        let lo = self.by_function.partition_point(|e| e.0 < function);
        self.by_function[lo..]
            .iter()
            .take_while(move |e| e.0 == function)
            .map(|&(_, t, slot)| (&self.tables[t as usize], slot))
            .filter(|(table, _)| !table.evidence.is_empty())
    }

    /// Adds `stored` evidence to the table at `va`.
    pub fn mark_stored(&mut self, va: u64) {
        if let Some(t) = self.at(va) {
            self.tables[t].evidence.0 |= Evidence::STORED.0;
        }
    }

    /// The addresses where code evidence can find a table (sorted): the words of the runs
    /// without metadata evidence, and up to two zero words right in front of such a run (an
    /// Itanium abstract class's null destructor slots, where its address point is); and the
    /// words after the address point of a table with MSVC's locator, where an array of function
    /// pointers the code refers to may follow the vftable with nothing between them.
    pub fn candidate_words(&self, view: &View<'_>) -> Vec<u64> {
        let mut out = Vec::new();
        for t in self.tables.iter().filter(|t| t.evidence.intersects(Evidence::MSVC)) {
            out.extend((1..u64::from(t.len)).map(|k| t.va + 8 * k));
        }
        for t in self.tables.iter().filter(|t| !t.evidence.intersects(Evidence::METADATA)) {
            let nulls = (1..=2u64)
                .take_while(|&k| {
                    t.va.checked_sub(8 * k).is_some_and(|va| view.word(va) == Some(Word::Raw(0)))
                })
                .count() as u64;
            out.extend((0..nulls).rev().map(|k| t.va - 8 * (k + 1)));
            out.extend((0..u64::from(t.len)).map(|k| t.va + 8 * k));
        }
        out.sort_unstable();
        out
    }

    /// What the machine code says (`uses`, sorted by address, at
    /// [`Vtables::candidate_words`] or at address points): a run without metadata evidence is
    /// split at every address the code uses inside it (the part from there on is another
    /// table: the next class's vftable, without a header in between), a table with MSVC's
    /// locator at every address the code uses after its address point (GZDoom's `FMaterial`
    /// vftable, 2 slots, ran into the 120 function pointers of an array behind it), and starts at an
    /// installed null word in front of it; an installed address point gets `code` evidence,
    /// and a secondary table its primary and offset.
    pub fn add_code_evidence(&mut self, uses: &[CodeUse]) {
        let mut tables: Vec<Vtable> = Vec::with_capacity(self.tables.len());
        let mut entries: Vec<VtableEntry> = Vec::with_capacity(self.entries.len());
        let mut prev_end = 0;
        for t in &self.tables {
            let end = t.va + 8 * u64::from(t.len);
            let metadata = t.evidence.intersects(Evidence::METADATA);
            // Null slots in front (between the previous run and this one) that the code
            // installs as the address point.
            let lo = uses.partition_point(|u| u.va < t.va.saturating_sub(16).max(prev_end));
            prev_end = end;
            let start = match uses[lo..].iter().take_while(|u| u.va < t.va).find(|u| u.installed) {
                Some(u) if !metadata && u.va.is_multiple_of(8) => u.va,
                _ => t.va,
            };
            let first = entries.len() as u32;
            entries.extend((start..t.va).step_by(8).map(|_| VtableEntry { function: 0 }));
            entries.extend_from_slice(self.entries_of(t));
            let lo = uses.partition_point(|u| u.va <= start);
            let mut cuts: Vec<u64> = Vec::new();
            if t.evidence.intersects(Evidence::MSVC) {
                cuts.extend(
                    uses[lo..]
                        .iter()
                        .take_while(|u| u.va < end)
                        .map(|u| u.va)
                        .filter(|&va| va > t.va && va.is_multiple_of(8)),
                );
                cuts.dedup();
            } else if !metadata {
                cuts.extend(
                    uses[lo..]
                        .iter()
                        .take_while(|u| u.va < end)
                        .map(|u| u.va)
                        .filter(|&va| va.is_multiple_of(8)),
                );
                cuts.dedup();
            }
            let mut at = start;
            for &cut in cuts.iter().chain(std::iter::once(&end)) {
                let mut part = Vtable {
                    va: at,
                    first: first + ((at - start) / 8) as u32,
                    len: ((cut - at) / 8) as u32,
                    offset_to_top: 0,
                    typeinfo: 0,
                    class: ClassName::None,
                    evidence: Evidence(t.evidence.0 & Evidence::STORED.0),
                    primary: 0,
                };
                if at == t.va {
                    part = Vtable { first: part.first, len: part.len, ..*t };
                }
                if let Ok(k) = uses.binary_search_by_key(&at, |u| u.va)
                    && uses[k].installed
                {
                    part.evidence.0 |= Evidence::CODE.0;
                    if let Some((primary, offset)) = uses[k].secondary
                        && !part.evidence.intersects(Evidence::METADATA)
                    {
                        part.primary = primary;
                        part.offset_to_top = offset.saturating_neg();
                    }
                }
                tables.push(part);
                at = cut;
            }
        }
        self.tables = tables;
        self.entries = entries;
        self.index();
    }
}

/// Where symbols cut the run `[start, end)`: the end of the sized `_ZTV`/`_ZTC` symbol that
/// contains its start, the start of any other symbol inside it (8-aligned); sorted.
fn symbol_cuts(view: &View<'_>, start: u64, end: u64) -> Vec<u64> {
    let mut cuts = Vec::new();
    if let Some(s) = view.symbol_containing(start)
        && (s.name.starts_with("_ZTV") || s.name.starts_with("_ZTC"))
        && let Some(e) = s.va.checked_add(s.size)
        && start < e
        && e < end
    {
        cuts.push(e);
    }
    let symbols = view.symbols();
    let lo = symbols.partition_point(|s| s.va <= start);
    cuts.extend(
        symbols[lo..].iter().take_while(|s| s.va < end).map(|s| s.va).filter(|va| va.is_multiple_of(8)),
    );
    cuts.sort_unstable();
    cuts.dedup();
    cuts
}

/// How many null slots (at most 2) open the Itanium table whose first function pointer is at
/// `run`: the words just before it are 0, and before them is a header that a `_ZTV` symbol
/// starting there names, whose `type_info` word is a type_info, or that is a secondary table's
/// inside a `_ZTV` symbol. (A run of function pointers
/// starts at the first non-null entry; without this the table's address point would be taken
/// past its null slots, and the two zero words for an RTTI-less header.)
fn null_prefix(view: &View<'_>, run: u64) -> u64 {
    for k in 1..=2u64 {
        let Some(ap) = run.checked_sub(8 * k) else { return 0 };
        if (ap..run).step_by(8).any(|va| view.word(va) != Some(Word::Raw(0))) {
            return 0;
        }
        let Some(top) = ap.checked_sub(16) else { return 0 };
        let offset_ok = raw(view, top).map(|v| v as i64).is_some_and(|v| v <= 0 && v > -(1 << 24));
        if !offset_ok {
            continue;
        }
        let symbol = view.symbols_at(top).iter().any(|s| s.name.starts_with("_ZTV"));
        let rtti = pointer(view, ap - 8).is_some_and(|ti| itanium_type_name(view, ti).is_some());
        // A secondary table inside its class's `_ZTV` symbol: a negative offset-to-top, a zero
        // typeinfo, both destructor slots null. (A primary table of a class with virtual bases
        // reads [vcall offset][offset-to-top 0][typeinfo 0] in front of its first slot: hence
        // two null slots, not one.)
        let secondary = k == 2
            && raw(view, top).is_some_and(|v| (v as i64) < 0)
            && view.word(ap - 8) == Some(Word::Raw(0))
            && zt_symbol(view, top, run).is_some();
        if symbol || rtti || secondary {
            return k;
        }
    }
    0
}

/// Whether the image shows C++: a table with a symbol or RTTI, a mangled symbol or import, or
/// an import of the C++ runtime.
fn is_cplusplus(view: &View<'_>, tables: &Vtables) -> bool {
    let strong = Evidence(Evidence::SYMBOL.0 | Evidence::RTTI.0 | Evidence::MSVC.0);
    tables.tables.iter().any(|t| t.evidence.0 & strong.0 != 0)
        || view.symbols().iter().any(|s| s.name.starts_with("_Z"))
        || view
            .runtime_slots_in(0, u64::MAX)
            .iter()
            .any(|(_, name)| name.starts_with("_Z") || name.starts_with("??") || CXX_RUNTIME.contains(name))
}

/// Imports only C++ code makes (a C program linked against glibc imports `__cxa_finalize`).
const CXX_RUNTIME: &[&str] = &[
    "__cxa_pure_virtual",
    "__cxa_deleted_virtual",
    "__cxa_throw",
    "__cxa_allocate_exception",
    "__cxa_begin_catch",
    "__cxa_end_catch",
    "__cxa_rethrow",
    "__gxx_personality_v0",
    "__gxx_personality_seh0",
    "_purecall",
    "_CxxThrowException",
    "__CxxFrameHandler3",
    "__CxxFrameHandler4",
];

/// The words that hold table entries (see [`is_code_pointer`]), in address order: in data that
/// is not writable. Checked in parallel: an image without relocations has every aligned word of
/// its data to look at (node: 7.5 million).
fn code_pointer_words(view: &View<'_>) -> Vec<u64> {
    let allowed = |va: u64| {
        let region_ok = view.region_at(va).is_some_and(|r| r.perm.readable() && !r.perm.writable());
        let section_ok = view
            .section_at(va)
            .is_none_or(|s| matches!(s.kind, SectionKind::ReadOnlyData | SectionKind::Data));
        region_ok && section_ok
    };
    if view.relocatable() {
        // Pointer slots and import slots of pure-virtual helpers, merged in address order.
        let mut merged: Vec<u64> = view.pointer_slots().iter().map(|s| s.slot).collect();
        merged.extend(
            view.runtime_slots_in(0, u64::MAX)
                .iter()
                .filter(|(_, name)| PURE_VIRTUAL.contains(name))
                .map(|&(slot, _)| slot),
        );
        merged.par_sort_unstable();
        merged.dedup();
        return merged
            .into_par_iter()
            .filter(|&va| va.is_multiple_of(8) && allowed(va) && is_code_pointer(view, va))
            .collect();
    }
    let (Some(&lowest), Some(&highest)) = (view.functions().first(), view.functions().last()) else {
        return Vec::new();
    };
    const WORDS: u64 = 1 << 17;
    let mut pieces: Vec<(u64, u64)> = Vec::new();
    for s in
        view.sections().iter().filter(|s| matches!(s.kind, SectionKind::ReadOnlyData | SectionKind::Data))
    {
        let mut at = s.va.next_multiple_of(8);
        while at.saturating_add(8) <= s.end() {
            let end = at.saturating_add(8 * WORDS).min(s.end());
            pieces.push((at, end));
            at = end;
        }
    }
    pieces
        .par_iter()
        .flat_map_iter(|&(start, end)| {
            let bytes = view.bytes_from(start);
            let len = bytes.len().min((end - start) as usize);
            bytes[..len]
                .as_chunks::<8>()
                .0
                .iter()
                .enumerate()
                .filter_map(move |(i, &word)| {
                    let value = u64::from_le_bytes(word);
                    (lowest <= value && value <= highest).then_some(start + 8 * i as u64)
                })
                .filter(|&va| allowed(va) && is_code_pointer(view, va))
                .collect::<Vec<_>>()
        })
        .collect()
}

fn is_code_pointer(view: &View<'_>, va: u64) -> bool {
    match view.word(va) {
        Some(Word::Slot(target)) => view.is_function(target),
        Some(Word::Raw(value)) => !view.relocatable() && view.is_function(value),
        Some(Word::Runtime(name)) => PURE_VIRTUAL.contains(&name),
        None => false,
    }
}

/// A plain number in front of the table: not relocated.
fn raw(view: &View<'_>, va: u64) -> Option<u64> {
    match view.word(va)? {
        Word::Raw(value) => Some(value),
        _ => None,
    }
}

/// A pointer in front of the table: a slot, or raw bytes in an image without relocations.
fn pointer(view: &View<'_>, va: u64) -> Option<u64> {
    match view.word(va)? {
        Word::Slot(target) => Some(target),
        Word::Raw(value) if !view.relocatable() && value != 0 => Some(value),
        _ => None,
    }
}

fn header(view: &View<'_>, table: &mut Vtable) {
    let p = table.va;
    if let Some(symbol) = p.checked_sub(16).and_then(|top| zt_symbol(view, top, p)) {
        table.evidence.0 |= Evidence::SYMBOL.0;
        table.class = ClassName::Symbol(symbol);
    }
    let Some(top) = p.checked_sub(16) else { return };
    // Offset-to-top: the subobject's offset in the complete object, never positive.
    let offset = raw(view, top).map(|v| v as i64).filter(|&v| v <= 0 && v > -(1 << 24));
    match view.word(p - 8) {
        // Neither header nor table inside an object a symbol names that is no vtable group (a
        // C structure whose function pointers follow two zero fields: OpenSSL's method tables in
        // node; V8's `kOpcodeHandlers`, 256 handlers behind two words of padding).
        Some(Word::Raw(0))
            if offset.is_some() && !in_other_object(view, top) && !in_other_object(view, p) =>
        {
            table.offset_to_top = offset.unwrap_or(0);
            table.evidence.0 |= Evidence::LAYOUT.0;
        }
        _ => {
            if let Some(typeinfo) = pointer(view, p - 8) {
                if let (Some(offset), Some(name)) = (offset, itanium_type_name(view, typeinfo)) {
                    table.offset_to_top = offset;
                    table.typeinfo = typeinfo;
                    table.evidence.0 |= Evidence::RTTI.0;
                    if table.class == ClassName::None {
                        table.class = name;
                    }
                } else if let Some(name) = msvc_class_name(view, typeinfo) {
                    table.typeinfo = typeinfo;
                    table.evidence.0 |= Evidence::MSVC.0;
                    if table.class == ClassName::None {
                        table.class = name;
                    }
                }
            }
        }
    }
}

/// `va` lies inside a sized data symbol that is not a vtable group (`_ZTV`, `_ZTC`).
fn in_other_object(view: &View<'_>, va: u64) -> bool {
    view.symbol_containing(va).is_some_and(|s| !s.name.starts_with("_ZTV") && !s.name.starts_with("_ZTC"))
}

/// A `_ZTV` symbol that covers `[top, p)` (the header of the table at `p`).
fn zt_symbol(view: &View<'_>, top: u64, p: u64) -> Option<u64> {
    let symbol = view.symbols_at(top).iter().find(|s| s.name.starts_with("_ZTV")).or_else(|| {
        view.symbol_containing(top).filter(|s| s.name.starts_with("_ZTV") && p - s.va < s.size)
    })?;
    Some(symbol.va)
}

/// The type name of the Itanium `type_info` object at `typeinfo`: its first word points into the
/// vtable of one of the `__cxxabiv1` type-info classes (an import of the `_ZTV` symbol, a slot
/// whose target the image's own `_ZTVN10__cxxabiv1…` symbol contains, or, without symbols, a
/// pointer into read-only data), its second at the name, which must look like a mangled type
/// name.
fn itanium_type_name(view: &View<'_>, typeinfo: u64) -> Option<ClassName> {
    let vptr_ok = match view.word(typeinfo)? {
        Word::Runtime(name) => name.starts_with("_ZTVN10__cxxabiv1"),
        Word::Slot(target) | Word::Raw(target) => {
            let named = view
                .symbol_containing(target.wrapping_sub(16))
                .or_else(|| view.symbols_at(target.wrapping_sub(16)).first());
            match named {
                Some(s) => s.name.starts_with("_ZTVN10__cxxabiv1"),
                None => read_only(view, target) && (view.relocatable() || target != 0),
            }
        }
    };
    if !vptr_ok {
        return None;
    }
    let mut name = pointer(view, typeinfo + 8)?;
    // gcc marks the name of a type with internal linkage (an anonymous namespace's) with `*`:
    // compared by address, not by text. The class name is what follows.
    if view.bytes_from(name).first() == Some(&b'*') {
        name += 1;
    }
    let len = type_name_len(view.bytes_from(name))?;
    Some(ClassName::Text { va: name, len })
}

fn read_only(view: &View<'_>, va: u64) -> bool {
    view.region_at(va).is_some_and(|r| r.perm.readable() && !r.perm.writable())
}

/// The length of a mangled type name (`6Object`, `N5Godot4NodeE`, `St9exception`) at the start of
/// `bytes`, terminated by NUL: a source name (digits, then that many characters), a nested name
/// (`N…E`) or a standard abbreviation (`St`, `Sa`, …), with only identifier characters.
pub fn type_name_len(bytes: &[u8]) -> Option<u32> {
    let len = bytes.iter().take(4096).position(|&b| b == 0)?;
    let text = &bytes[..len];
    let identifier = text.iter().all(|&b| b.is_ascii_alphanumeric() || b == b'_' || b == b'$' || b == b'.');
    let shape = match text {
        [b'N', .., b'E'] => true,
        [b'S', b'a' | b'b' | b's' | b'i' | b'o' | b'd' | b't', ..] => true,
        [d, ..] if d.is_ascii_digit() && *d != b'0' => {
            let digits = text.iter().take_while(|b| b.is_ascii_digit()).count();
            let n: usize = std::str::from_utf8(&text[..digits]).ok()?.parse().ok()?;
            digits + n <= len
        }
        _ => false,
    };
    (len >= 2 && identifier && shape).then_some(len as u32)
}

/// The class name of an MSVC `RTTICompleteObjectLocator` (x64: signature 1, RVAs).
fn msvc_class_name(view: &View<'_>, col: u64) -> Option<ClassName> {
    let base = view.image_base();
    if view.read_u32(col)? != 1 {
        return None;
    }
    let self_rva = view.read_u32(col + 20)?;
    if base.checked_add(u64::from(self_rva))? != col {
        return None;
    }
    let descriptor = base.checked_add(u64::from(view.read_u32(col + 12)?))?;
    let name = descriptor + 16;
    let bytes = view.bytes_from(name);
    let len = bytes.iter().take(4096).position(|&b| b == 0)?;
    let text = &bytes[..len];
    (text.starts_with(b".?AV") || text.starts_with(b".?AU"))
        .then_some(ClassName::Text { va: name, len: len as u32 })
}

/// The bytes of a class name.
pub fn class_name<'a>(view: &View<'a>, class: ClassName) -> Option<&'a [u8]> {
    match class {
        ClassName::None => None,
        ClassName::Symbol(va) => {
            let symbol = view.symbols_at(va).iter().find(|s| s.name.starts_with("_ZTV"))?;
            symbol.name.as_bytes().get(4..)
        }
        ClassName::Text { va, len } => view.bytes_from(va).get(..len as usize),
    }
}

#[cfg(test)]
mod tests {
    use fd_image::Perm;

    use super::*;

    /// A read-only data section at 0x2000 filled with `words`, functions at 0x1000.. 0x1100,
    /// relocations for the words listed in `slots` (index, target).
    fn image(words: &[u64], slots: &[(usize, u64)], extra: &[u8]) -> (Vec<u8>, Vec<(u64, u64)>) {
        let mut bytes: Vec<u8> = words.iter().flat_map(|w| w.to_le_bytes()).collect();
        bytes.extend_from_slice(extra);
        let slots = slots.iter().map(|&(i, t)| (0x2000 + 8 * i as u64, t)).collect();
        (bytes, slots)
    }

    fn view<'a>(bytes: &'a [u8], slots: &[(u64, u64)]) -> View<'a> {
        let mut view = View::new(0)
            .with_region(0x1000, 0x100, &[], Perm::R.union(Perm::X))
            .with_section(".text", 0x1000, 0x100, SectionKind::Code)
            .with_region(0x2000, bytes.len() as u64, bytes, Perm::R)
            .with_section(".rodata", 0x2000, bytes.len() as u64, SectionKind::ReadOnlyData);
        for f in [0x1000, 0x1010, 0x1020, 0x1030] {
            view = view.with_function(f);
        }
        for &(slot, target) in slots {
            view = view.with_slot(slot, target);
        }
        view
    }

    #[test]
    fn itanium_without_rtti() {
        // [0][0][f0][f1] [0x7fff (no function)] [-16][0][f2]
        let words = [0, 0, 0x1000, 0x1010, 0x7fff, (-16i64) as u64, 0, 0x1020];
        let (bytes, slots) = image(&words, &[(2, 0x1000), (3, 0x1010), (7, 0x1020)], &[]);
        let c_view = view(&bytes, &slots).with_import_slot(0x9008, "__cxa_finalize");
        // In a C image the layout is no evidence (glibc's C programs import `__cxa_finalize`).
        assert!(Vtables::find(&c_view).tables.iter().all(|t| t.evidence.is_empty()));
        let view = c_view.with_import_slot(0x9000, "__cxa_pure_virtual");
        let tables = Vtables::find(&view);
        assert_eq!(tables.tables.len(), 2);
        let (a, b) = (&tables.tables[0], &tables.tables[1]);
        assert_eq!((a.va, a.len, a.evidence), (0x2010, 2, Evidence::LAYOUT));
        assert_eq!((b.va, b.len, b.offset_to_top, b.evidence), (0x2038, 1, -16, Evidence::LAYOUT));
        assert_eq!(
            tables.entries_of(a),
            &[VtableEntry { function: 0x1000 }, VtableEntry { function: 0x1010 }]
        );
        assert_eq!(tables.slots_of(0x1010).map(|(t, s)| (t.va, s)).collect::<Vec<_>>(), vec![(0x2010, 1)]);
    }

    #[test]
    fn itanium_with_rtti() {
        // typeinfo at 0x2030: [vptr -> import slot of __class_type_info's vtable][name -> 0x2040]
        // table: [0][&typeinfo][f0], name "6Object" at 0x2040.
        let words = [0, 0x2030, 0x1000, 0, 0, 0, 0x2b00, 0x2040];
        let (bytes, slots) = image(&words, &[(1, 0x2028), (2, 0x1000)], b"6Object\0");
        let mut view = view(&bytes, &slots);
        // The type_info object at 0x2028: its vptr is an import, its name pointer a slot.
        view =
            view.with_import_slot(0x2028, "_ZTVN10__cxxabiv117__class_type_infoE").with_slot(0x2030, 0x2040);
        let tables = Vtables::find(&view);
        let table = tables.tables.iter().find(|t| t.va == 0x2010).expect("the table");
        assert_eq!(table.evidence, Evidence::RTTI);
        assert_eq!(table.typeinfo, 0x2028);
        assert_eq!(class_name(&view, table.class), Some(&b"6Object"[..]));
    }

    #[test]
    fn itanium_rtti_without_symbols() {
        // A static image: the type_info's vptr is a slot into the image's own (unnamed)
        // `__class_type_info` vtable in read-only data.
        let words = [0, 0x2028, 0x1000, 0, 0, 0x2018, 0x2040, 0];
        let (bytes, slots) =
            image(&words, &[(1, 0x2028), (2, 0x1000), (5, 0x2018), (6, 0x2040)], b"8Somebody\0");
        let view = view(&bytes, &slots);
        let tables = Vtables::find(&view);
        let table = tables.tables.iter().find(|t| t.va == 0x2010).expect("the table");
        assert_eq!(table.evidence, Evidence::RTTI);
        assert_eq!(class_name(&view, table.class), Some(&b"8Somebody"[..]));
    }

    #[test]
    fn a_local_type_name_starts_with_a_star() {
        // typeinfo at 0x2028 {vptr import, name -> 0x2040 "*N12_GLOBAL__N_14SameE"}.
        let words = [0, 0x2028, 0x1000, 0, 0, 0, 0x2b00, 0x2040];
        let (bytes, slots) = image(&words, &[(1, 0x2028), (2, 0x1000)], b"*N12_GLOBAL__N_14SameE\0");
        let view = view(&bytes, &slots)
            .with_import_slot(0x2028, "_ZTVN10__cxxabiv117__class_type_infoE")
            .with_slot(0x2030, 0x2040);
        let tables = Vtables::find(&view);
        let table = tables.tables.iter().find(|t| t.va == 0x2010).expect("the table");
        assert_eq!(table.evidence, Evidence::RTTI);
        assert_eq!(class_name(&view, table.class), Some(&b"N12_GLOBAL__N_14SameE"[..]));
    }

    #[test]
    fn null_slots_open_a_table() {
        // [ott 0][typeinfo 0][0][0][f0][f1] behind a `_ZTV` symbol: an abstract class whose
        // destructor slots are null. The address point is the first null slot.
        let words: [u64; 6] = [0, 0, 0, 0, 0x1000, 0x1010];
        let bytes: Vec<u8> = words.iter().flat_map(|w| w.to_le_bytes()).collect();
        let view = view(&bytes, &[]).with_symbol(0x2000, 48, "_ZTV4Base", true);
        let tables = Vtables::find(&view);
        let table = &tables.tables[0];
        assert_eq!((table.va, table.len), (0x2010, 4));
        assert_eq!(tables.entries_of(table)[0], VtableEntry { function: 0 });
        assert!(table.evidence.contains(Evidence::SYMBOL));
        // Without the symbol (and without RTTI), the zero words are the header.
        let view = super::tests::view(&bytes, &[]).with_symbol(0x9000, 0, "_ZN4Base1fEv", false);
        let tables = Vtables::find(&view);
        assert_eq!((tables.tables[0].va, tables.tables[0].len), (0x2020, 2));
    }

    #[test]
    fn a_secondary_table_opens_with_null_slots() {
        // `_ZTV` of a class with a secondary base: [0][0][f0][f1] [-16][0][0][0][f2].
        let words: [u64; 9] = [0, 0, 0x1000, 0x1010, (-16i64) as u64, 0, 0, 0, 0x1020];
        let bytes: Vec<u8> = words.iter().flat_map(|w| w.to_le_bytes()).collect();
        let view = view(&bytes, &[]).with_symbol(0x2000, 72, "_ZTV5Multi", true);
        let tables = Vtables::find(&view);
        let got: Vec<_> = tables.tables.iter().map(|t| (t.va, t.len, t.offset_to_top)).collect();
        assert_eq!(got, [(0x2010, 2, 0), (0x2030, 3, -16)]);
        // Without the symbol, the two zero words are a header.
        let view = super::tests::view(&bytes, &[]).with_symbol(0x9000, 0, "_ZN5Multi1fEv", false);
        let got: Vec<_> =
            Vtables::find(&view).tables.iter().map(|t| (t.va, t.len, t.offset_to_top)).collect();
        assert_eq!(got, [(0x2010, 2, 0), (0x2040, 1, 0)]);
    }

    #[test]
    fn symbols_end_runs_and_hide_c_structures() {
        // `_ZTV4Base` (header + 2 slots), then a 2-slot handler array named by its own symbol.
        let words = [0, 0, 0x1000, 0x1010, 0x1020, 0x1030];
        let (bytes, slots) = image(&words, &[], &[]);
        let view = view(&bytes, &slots).with_symbol(0x2000, 32, "_ZTV4Base", true).with_symbol(
            0x2020,
            16,
            "_ZZN4Base1fEvE8handlers",
            true,
        );
        let tables = Vtables::find(&view);
        let got: Vec<_> = tables.tables.iter().map(|t| (t.va, t.len, t.evidence)).collect();
        assert_eq!(
            got,
            [
                (0x2010, 2, Evidence(Evidence::SYMBOL.0 | Evidence::LAYOUT.0)),
                (0x2020, 2, Evidence::default())
            ]
        );
        // A C structure {int, 0, fn, fn} in a C++ image: two zero words, no vtable.
        let words = [0, 0, 0x1000, 0x1010];
        let (bytes, slots) = image(&words, &[], &[]);
        let view = super::tests::view(&bytes, &slots)
            .with_symbol(0x2000, 32, "aes_256_ocb", true)
            .with_symbol(0x9000, 0, "_ZN4Base1fEv", false);
        assert!(Vtables::find(&view).tables.iter().all(|t| t.evidence.is_empty()));
        // Two words of padding, then a named array of handlers.
        let view = super::tests::view(&bytes, &slots)
            .with_symbol(0x2010, 16, "_ZZN1D7handlerEhE8handlers", true)
            .with_symbol(0x9000, 0, "_ZN4Base1fEv", false);
        assert!(Vtables::find(&view).tables.iter().all(|t| t.evidence.is_empty()));
    }

    #[test]
    fn type_names() {
        for good in ["6Object", "N5Godot4NodeE", "St9exception", "27CallableCustomMethodPointerI8ViewportJEE"]
        {
            assert!(type_name_len(format!("{good}\0").as_bytes()).is_some(), "{good}");
        }
        for bad in ["9abc", "0x12", "hello", "N5Godot", "6Obj ct", "a"] {
            assert!(type_name_len(format!("{bad}\0").as_bytes()).is_none(), "{bad}");
        }
    }

    #[test]
    fn a_symbol_names_the_class() {
        let words = [0, 0, 0x1000, 0x1030];
        let (bytes, slots) = image(&words, &[(2, 0x1000), (3, 0x1030)], &[]);
        let view = view(&bytes, &slots).with_symbol(0x2000, 32, "_ZTV4Base", true);
        let tables = Vtables::find(&view);
        let table = &tables.tables[0];
        assert!(table.evidence.contains(Evidence::SYMBOL) && table.evidence.contains(Evidence::LAYOUT));
        assert_eq!(class_name(&view, table.class), Some(&b"4Base"[..]));
    }

    #[test]
    fn a_callback_table_has_no_evidence_until_stored() {
        // [1 (a version field)][f0][f1]: a C struct of callbacks.
        let words = [1, 0x1000, 0x1010];
        let (bytes, slots) = image(&words, &[(1, 0x1000), (2, 0x1010)], &[]);
        let view = view(&bytes, &slots);
        let mut tables = Vtables::find(&view);
        assert_eq!(tables.tables.len(), 1);
        assert!(tables.tables[0].evidence.is_empty());
        assert_eq!(tables.slots_of(0x1000).count(), 0, "no evidence, not listed");
        tables.mark_stored(0x2008);
        assert_eq!(tables.tables[0].evidence, Evidence::STORED);
    }

    #[test]
    fn msvc_complete_object_locator() {
        // Image base 0; COL at 0x2020 {1, 0, 0, rva(td)=0x2040, 0, self=0x2020}; td at 0x2040
        // {vptr, spare, ".?AVWidget@@"}; table at 0x2010: [&col][f0].
        let mut bytes = vec![0u8; 0x80];
        bytes[0x08..0x10].copy_from_slice(&0x2020u64.to_le_bytes());
        bytes[0x10..0x18].copy_from_slice(&0x1000u64.to_le_bytes());
        for (i, v) in [1u32, 0, 0, 0x2040, 0, 0x2020].iter().enumerate() {
            bytes[0x20 + 4 * i..0x24 + 4 * i].copy_from_slice(&v.to_le_bytes());
        }
        bytes[0x50..0x5d].copy_from_slice(b".?AVWidget@@\0");
        // At 0x2070, behind two zero words, a pointer to a function: Itanium's layout, which
        // in an MSVC image is no evidence.
        let view = view(&bytes, &[(0x2008, 0x2020), (0x2010, 0x1000), (0x2070, 0x1010)]);
        let tables = Vtables::find(&view);
        let table = &tables.tables[0];
        assert_eq!((table.va, table.evidence), (0x2010, Evidence::MSVC));
        assert_eq!(class_name(&view, table.class), Some(&b".?AVWidget@@"[..]));
        assert!(tables.tables[1..].iter().all(|t| t.evidence.is_empty()), "{:?}", tables.tables);
    }

    /// An MSVC vftable (2 slots, behind its locator) directly followed by an array of function
    /// pointers the code refers to: the array's first word is a candidate, and a use of it ends
    /// the vftable there (GZDoom's `FMaterial`: 122 slots for 2).
    #[test]
    fn code_evidence_ends_an_msvc_table_at_a_referenced_word() {
        // COL at 0x2040 {1, 0, 0, rva(td)=0x2060, 0, self=0x2040}; td at 0x2060; table at 0x2010:
        // [&col][f0][f1][g0][g1], g the array.
        let mut bytes = vec![0u8; 0x90];
        bytes[0x08..0x10].copy_from_slice(&0x2040u64.to_le_bytes());
        for (i, v) in [1u32, 0, 0, 0x2060, 0, 0x2040].iter().enumerate() {
            bytes[0x40 + 4 * i..0x44 + 4 * i].copy_from_slice(&v.to_le_bytes());
        }
        bytes[0x70..0x7d].copy_from_slice(b".?AVWidget@@\0");
        let slots =
            [(0x2008, 0x2040), (0x2010, 0x1000), (0x2018, 0x1010), (0x2020, 0x1020), (0x2028, 0x1030)];
        let view = view(&bytes, &slots);
        let mut tables = Vtables::find(&view);
        assert_eq!((tables.tables[0].va, tables.tables[0].len), (0x2010, 4));
        assert!(tables.candidate_words(&view).contains(&0x2020));
        tables.add_code_evidence(&[CodeUse { va: 0x2020, installed: false, secondary: None }]);
        let got: Vec<_> =
            tables.tables.iter().map(|t| (t.va, t.len, t.evidence.contains(Evidence::MSVC))).collect();
        assert_eq!(got, [(0x2010, 2, true), (0x2020, 2, false)]);
    }

    #[test]
    fn without_relocations_raw_words_are_pointers() {
        let words = [0u64, 0, 0x1000, 0x1020];
        let bytes: Vec<u8> = words.iter().flat_map(|w| w.to_le_bytes()).collect();
        let view = view(&bytes, &[]).with_symbol(0x9000, 0, "_ZN4Base1fEv", false);
        let tables = Vtables::find(&view);
        assert_eq!(tables.tables.len(), 1);
        assert_eq!(
            (tables.tables[0].va, tables.tables[0].len, tables.tables[0].evidence),
            (0x2010, 2, Evidence::LAYOUT)
        );
    }

    #[test]
    fn writable_data_holds_no_vtable() {
        let words = [0u64, 0, 0x1000];
        let bytes: Vec<u8> = words.iter().flat_map(|w| w.to_le_bytes()).collect();
        let view = View::new(0)
            .with_region(0x1000, 0x100, &[], Perm::R.union(Perm::X))
            .with_region(0x2000, 24, &bytes, Perm::R.union(Perm::W))
            .with_section(".data", 0x2000, 24, SectionKind::Data)
            .with_function(0x1000)
            .with_slot(0x2010, 0x1000);
        assert!(Vtables::find(&view).tables.is_empty());
    }

    #[test]
    fn code_evidence_splits_headerless_runs() {
        // MSVC `/GR-`: two vftables back to back, [f0 f1][f2 f3], then a callback table [f0]
        // after a version word, used by code but not installed.
        let words = [0x1000, 0x1010, 0x1020, 0x1030, 7, 0x1000];
        let (bytes, slots) =
            image(&words, &[(0, 0x1000), (1, 0x1010), (2, 0x1020), (3, 0x1030), (5, 0x1000)], &[]);
        let view = view(&bytes, &slots);
        let mut tables = Vtables::find(&view);
        assert_eq!(
            tables.tables.iter().map(|t| (t.va, t.len)).collect::<Vec<_>>(),
            [(0x2000, 4), (0x2028, 1)]
        );
        assert_eq!(tables.candidate_words(&view), [0x2000, 0x2008, 0x2010, 0x2018, 0x2028]);
        tables.add_code_evidence(&[
            CodeUse { va: 0x2000, installed: true, secondary: None },
            CodeUse { va: 0x2010, installed: true, secondary: Some((0x2000, 16)) },
            CodeUse { va: 0x2028, installed: false, secondary: None },
        ]);
        let got: Vec<_> =
            tables.tables.iter().map(|t| (t.va, t.len, t.evidence, t.primary, t.offset_to_top)).collect();
        assert_eq!(
            got,
            [
                (0x2000, 2, Evidence::CODE, 0, 0),
                (0x2010, 2, Evidence::CODE, 0x2000, -16),
                (0x2028, 1, Evidence::default(), 0, 0)
            ]
        );
        assert_eq!(
            tables.entries_of(&tables.tables[1]),
            &[VtableEntry { function: 0x1020 }, VtableEntry { function: 0x1030 }]
        );
        assert_eq!(tables.slots_of(0x1030).map(|(t, s)| (t.va, s)).collect::<Vec<_>>(), [(0x2010, 1)]);
        assert_eq!(tables.slots_of(0x1000).map(|(t, s)| (t.va, s)).collect::<Vec<_>>(), [(0x2000, 0)]);
    }

    #[test]
    fn code_evidence_does_not_split_a_table_with_a_header() {
        // [-16 or 0][0][f0][f1] behind a `_ZTV` symbol: a use of the second slot's address (some
        // computed pointer) splits nothing; an installed address point adds `code`.
        let words = [0, 0, 0x1000, 0x1010];
        let (bytes, slots) = image(&words, &[(2, 0x1000), (3, 0x1010)], &[]);
        let view = view(&bytes, &slots).with_symbol(0x2000, 32, "_ZTV4Base", true);
        let mut tables = Vtables::find(&view);
        assert!(tables.candidate_words(&view).is_empty());
        tables.add_code_evidence(&[
            CodeUse { va: 0x2010, installed: true, secondary: None },
            CodeUse { va: 0x2018, installed: true, secondary: None },
        ]);
        assert_eq!(tables.tables.len(), 1);
        assert_eq!(tables.tables[0].len, 2);
        assert!(
            tables.tables[0].evidence.contains(Evidence::CODE)
                && tables.tables[0].evidence.contains(Evidence::SYMBOL)
        );
    }

    #[test]
    fn an_installed_null_slot_opens_a_table() {
        // -fno-rtti, stripped: [0 (offset-to-top)][0 (typeinfo)][0][0][f0][f1]: an abstract
        // class whose destructor slots are null; the code stores the first null slot.
        let words = [0, 0, 0, 0, 0x1000, 0x1010];
        let (bytes, slots) = image(&words, &[(4, 0x1000), (5, 0x1010)], &[]);
        let view = view(&bytes, &slots);
        let mut tables = Vtables::find(&view);
        assert_eq!(tables.candidate_words(&view), [0x2010, 0x2018, 0x2020, 0x2028]);
        tables.add_code_evidence(&[CodeUse { va: 0x2010, installed: true, secondary: None }]);
        assert_eq!(
            tables.tables.iter().map(|t| (t.va, t.len, t.evidence)).collect::<Vec<_>>(),
            [(0x2010, 4, Evidence::CODE)]
        );
        let functions: Vec<u64> = tables.entries_of(&tables.tables[0]).iter().map(|e| e.function).collect();
        assert_eq!(functions, [0, 0, 0x1000, 0x1010]);
        // A run two words behind an installed table (an MSVC locator word between them): the
        // table in front is no null slot of the next one.
        let words = [0x1000, 0x7fff, 0x1010];
        let (bytes, slots) = image(&words, &[(0, 0x1000), (2, 0x1010)], &[]);
        let tables_view = super::tests::view(&bytes, &slots);
        let mut two = Vtables::find(&tables_view);
        two.add_code_evidence(&[
            CodeUse { va: 0x2000, installed: true, secondary: None },
            CodeUse { va: 0x2010, installed: true, secondary: None },
        ]);
        assert_eq!(two.tables.iter().map(|t| (t.va, t.len)).collect::<Vec<_>>(), [(0x2000, 1), (0x2010, 1)]);
        // Only referenced, not installed: the run stays as it was.
        let mut tables = Vtables::find(&view);
        tables.add_code_evidence(&[CodeUse { va: 0x2010, installed: false, secondary: None }]);
        assert_eq!(tables.tables.iter().map(|t| (t.va, t.len)).collect::<Vec<_>>(), [(0x2020, 2)]);
    }

    #[test]
    fn metadata_can_be_ignored() {
        let words = [0, 0, 0x1000, 0x1030];
        let (bytes, slots) = image(&words, &[(2, 0x1000), (3, 0x1030)], &[]);
        let view = view(&bytes, &slots).with_symbol(0x2000, 32, "_ZTV4Base", true);
        let tables = Vtables::find_with(&view, FindOptions { metadata: false });
        assert_eq!(tables.tables.len(), 1);
        assert!(tables.tables[0].evidence.is_empty());
        assert_eq!(tables.tables[0].class, ClassName::None);
        assert_eq!(tables.candidate_words(&view), [0x2000, 0x2008, 0x2010, 0x2018]);
    }
}
