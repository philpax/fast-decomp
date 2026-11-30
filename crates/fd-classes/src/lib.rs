//! C++ classes of a program: which vtables belong to which class, the class hierarchy, every
//! virtual slot with its function and the class that owns it, constructor and destructor
//! candidates, object sizes, and names for functions only the class model knows.
//!
//! One [`ClassIndex`] per program, built once before the function phase from what the image
//! says (vtables found by `fd-data`, RTTI) and from a scan of the machine code of the
//! functions that touch vtables (`code`). Facts the binary's own metadata states are
//! [`Status::Rtti`]; everything inferred is [`Status::Likely`] and carries its evidence. See
//! `docs/internals/CLASSES.md` (the model, the algorithms, their measured accuracy and the API contract).
//!
//! ```ignore
//! let index = ClassIndex::build(&Input { view: &view, vtables: &statics.vtables, program, image, options });
//! for role in index.roles(entry) { /* (class, slot, kind, this-adjustment) */ }
//! let (class, sub) = index.table_at(address_point)?;      // vtable address -> class, subobject
//! for (c, f) in index.implementations(class, 0, 12) { }   // slot 12 in the subtree
//! ```

mod build;
pub mod code;
mod infer;
pub mod rtti;
pub mod tables;

pub use build::{BuildOptions, Input};
pub use infer::Evaluation;
pub use tables::{CodeStats, add_code_evidence};

use std::ops::Range;

/// A class: an index into [`ClassIndex::classes`].
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Debug)]
pub struct ClassId(pub u32);

impl ClassId {
    pub fn index(self) -> usize {
        self.0 as usize
    }
}

/// How a fact is known.
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Debug)]
pub enum Status {
    /// Stated by the binary's metadata (Itanium `type_info`, MSVC RTTI descriptors) or by its
    /// symbols.
    Rtti,
    /// Inferred from the vtables' shape or from code: a heuristic, marked as such everywhere.
    Likely,
}

impl Status {
    pub fn name(self) -> &'static str {
        match self {
            Status::Rtti => "rtti",
            Status::Likely => "likely",
        }
    }
}

/// Where a class's name comes from.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum NameSource {
    /// The RTTI type name (`N5Godot4NodeE`, `.?AVWindow@@`).
    Rtti,
    /// A `_ZTV` symbol of its vtable.
    Symbol,
    /// None: `class_<hex of the primary vtable address>`.
    Address,
}

impl NameSource {
    pub fn name(self) -> &'static str {
        match self {
            NameSource::Rtti => "rtti",
            NameSource::Symbol => "symbol",
            NameSource::Address => "address",
        }
    }
}

/// What is known about a class's bases.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Hierarchy {
    /// The RTTI lists its bases (possibly none).
    Rtti,
    /// Inferred: the bases listed are `likely`; a class with none may still have some.
    Likely,
    /// Nothing is known (no RTTI record, no evidence).
    Unknown,
}

impl Hierarchy {
    pub fn name(self) -> &'static str {
        match self {
            Hierarchy::Rtti => "rtti",
            Hierarchy::Likely => "likely",
            Hierarchy::Unknown => "unknown",
        }
    }
}

/// Evidence for an inferred base edge (a set).
#[derive(Clone, Copy, PartialEq, Eq, Default, Debug, PartialOrd, Ord, Hash)]
pub struct EdgeEvidence(pub u8);

impl EdgeEvidence {
    /// A constructor stores the base's vtable before its own into the same object slot, or a
    /// destructor after its own (an inlined base constructor or destructor).
    pub const STORE_ORDER: EdgeEvidence = EdgeEvidence(1);
    /// A constructor or destructor calls the base's constructor or destructor on `this`
    /// (at the base's offset).
    pub const STRUCTOR_CALL: EdgeEvidence = EdgeEvidence(2);
    /// The vtable extends the base's: longer, sharing distinctive inherited functions at the
    /// same slots.
    pub const SHAPE: EdgeEvidence = EdgeEvidence(4);
    /// A secondary vtable's subobject is the base (its slots are the base's or thunks).
    pub const SUBOBJECT: EdgeEvidence = EdgeEvidence(8);
    /// The deleting destructor in the class's table installs the base's table last (a base
    /// destructor's store; the class's own was removed as dead).
    pub const DESTRUCTOR: EdgeEvidence = EdgeEvidence(16);

    pub const NAMES: [(EdgeEvidence, &'static str); 5] = [
        (EdgeEvidence::STORE_ORDER, "store-order"),
        (EdgeEvidence::STRUCTOR_CALL, "structor-call"),
        (EdgeEvidence::SHAPE, "shape"),
        (EdgeEvidence::SUBOBJECT, "subobject"),
        (EdgeEvidence::DESTRUCTOR, "destructor"),
    ];

    pub fn contains(self, other: EdgeEvidence) -> bool {
        self.0 & other.0 == other.0 && other.0 != 0
    }

    pub fn union(self, other: EdgeEvidence) -> EdgeEvidence {
        EdgeEvidence(self.0 | other.0)
    }

    pub fn names(self) -> impl Iterator<Item = &'static str> {
        Self::NAMES.into_iter().filter(move |&(e, _)| self.contains(e)).map(|(_, n)| n)
    }
}

/// One direct base of a class.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct Base {
    pub class: ClassId,
    /// Offset of the base subobject in the derived object; `None` for a virtual base whose
    /// offset the image does not give statically (MSVC).
    pub offset: Option<i64>,
    pub is_virtual: bool,
    pub public: bool,
    pub status: Status,
    /// Empty for RTTI edges.
    pub evidence: EdgeEvidence,
}

/// One vtable of a class: its primary table (subobject offset 0) or the table of a base
/// subobject.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct ClassTable {
    pub class: ClassId,
    /// The address point (what a constructor stores into the object).
    pub address: u64,
    /// Offset of the subobject whose vptr holds this table (Itanium: minus the offset-to-top;
    /// MSVC: the complete object locator's offset).
    pub offset: i64,
    /// Index of the table in `fd_data::Vtables::tables`.
    pub vtable: u32,
    /// `[first, first + len)` in [`ClassIndex::slots`].
    pub first_slot: u32,
    pub len: u32,
}

/// What a vtable slot holds, relative to the class's base.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum MethodKind {
    /// The class's own function in a slot no base has.
    Introduced,
    /// The class's own function in a slot a base has, with another function there.
    Override,
    /// The function of a base, unchanged.
    Inherited,
    /// A pure virtual (`__cxa_pure_virtual`, `_purecall`, or a function only such shows).
    Pure,
    /// A destructor: Itanium's complete-object destructor slot.
    Destructor,
    /// Itanium's deleting destructor slot, MSVC's scalar deleting destructor.
    DeletingDestructor,
    /// A thunk that adjusts `this` and jumps to `target` (a secondary table's entry).
    Thunk,
    /// The slot of a base subobject whose own table is not in the image: whether the function
    /// is the base's or an override cannot be told (an Itanium thunk the compiler merged with a
    /// copy of its target looks like any function).
    Unknown,
}

impl MethodKind {
    pub fn name(self) -> &'static str {
        match self {
            MethodKind::Introduced => "introduced",
            MethodKind::Override => "override",
            MethodKind::Inherited => "inherited",
            MethodKind::Pure => "pure",
            MethodKind::Destructor => "destructor",
            MethodKind::DeletingDestructor => "deleting-destructor",
            MethodKind::Thunk => "thunk",
            MethodKind::Unknown => "unknown",
        }
    }
}

/// One slot of one class table.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct Slot {
    /// The function there (0: a pure-virtual import).
    pub function: u64,
    /// The most-base class of the slot's chain whose table has the same function at the same
    /// slot (the class that introduces or last overrides this implementation); `None` for pure
    /// slots and thunks.
    pub owner: Option<ClassId>,
    pub kind: MethodKind,
    /// How it is known: destructor slots and pure-virtual functions recognised by shape, and
    /// owners over inferred edges, are `Likely`.
    pub status: Status,
    /// For a thunk: the function it jumps to and the adjustment it adds to `this`.
    pub target: u64,
    pub adjust: i64,
    /// The function sits in slots of classes that are not related (identical-code folding of
    /// trivial functions): its owner is ambiguous.
    pub folded: bool,
}

/// What a constructor or destructor candidate is.
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Debug)]
pub enum StructorKind {
    Constructor,
    /// A destructor body (Itanium's complete or base destructor, MSVC's `~C`).
    Destructor,
    /// A deleting destructor (destroys, then frees the object).
    DeletingDestructor,
}

impl StructorKind {
    pub fn name(self) -> &'static str {
        match self {
            StructorKind::Constructor => "constructor",
            StructorKind::Destructor => "destructor",
            StructorKind::DeletingDestructor => "deleting-destructor",
        }
    }
}

/// Evidence for a constructor or destructor candidate (a set).
#[derive(Clone, Copy, PartialEq, Eq, Default, Debug)]
pub struct StructorEvidence(pub u8);

impl StructorEvidence {
    /// Stores one of the class's vtables into `this`.
    pub const INSTALLS: StructorEvidence = StructorEvidence(1);
    /// Sits in a destructor slot of the class's vtable.
    pub const SLOT: StructorEvidence = StructorEvidence(2);
    /// Called on `this` by a destructor slot's function.
    pub const CALLED_BY_DTOR: StructorEvidence = StructorEvidence(4);
    /// Frees `this` (calls a deallocation function with it).
    pub const FREES: StructorEvidence = StructorEvidence(8);
    /// Returns `this`.
    pub const RETURNS_THIS: StructorEvidence = StructorEvidence(16);
    /// Called on the result of an allocation.
    pub const AFTER_ALLOC: StructorEvidence = StructorEvidence(32);
    /// The symbol says so (`C1`/`D0`, `??0`/`??1`/`??_G`).
    pub const SYMBOL: StructorEvidence = StructorEvidence(64);

    pub const NAMES: [(StructorEvidence, &'static str); 7] = [
        (StructorEvidence::INSTALLS, "installs"),
        (StructorEvidence::SLOT, "slot"),
        (StructorEvidence::CALLED_BY_DTOR, "called-by-dtor"),
        (StructorEvidence::FREES, "frees"),
        (StructorEvidence::RETURNS_THIS, "returns-this"),
        (StructorEvidence::AFTER_ALLOC, "after-alloc"),
        (StructorEvidence::SYMBOL, "symbol"),
    ];

    pub fn contains(self, other: StructorEvidence) -> bool {
        self.0 & other.0 == other.0 && other.0 != 0
    }

    pub fn names(self) -> impl Iterator<Item = &'static str> {
        Self::NAMES.into_iter().filter(move |&(e, _)| self.contains(e)).map(|(_, n)| n)
    }
}

/// A constructor or destructor candidate of a class.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct Structor {
    pub function: u64,
    pub class: ClassId,
    pub kind: StructorKind,
    pub evidence: StructorEvidence,
    /// 1 for the first candidate of its (class, kind) by address, then 2, 3, … (the name's
    /// number).
    pub number: u32,
}

/// A role of a function in the class model.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Role {
    /// The function is in slot `slot` of table number `table` of the class (an index into
    /// [`ClassIndex::tables`] of that class: 0 is the primary table when there is one).
    Slot { class: ClassId, table: u32, slot: u32 },
    /// A constructor or destructor candidate: index into [`ClassIndex::structors`].
    Structor(u32),
}

/// The name the class model gives a function (the pipeline spells it).
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum DerivedName {
    /// `Class::vf<slot>` (primary table) or `Class::vf<offset>_<slot>` (a function that only a
    /// secondary table holds).
    Virtual { class: ClassId, offset: i64, slot: u32 },
    /// `Class::~Class`, `Class::~Class (deleting)`, `Class::Class (constructor candidate)`,
    /// numbered from the second on.
    Structor { class: ClassId, kind: StructorKind, number: u32 },
    /// A this-adjusting thunk to `target`.
    Thunk { target: u64, adjust: i64 },
}

/// One class.
#[derive(Clone, Debug)]
pub struct Class {
    /// Demangled (`Godot::Node`, `Box<int>`), else `class_<hex>`.
    pub name: Box<str>,
    /// The C identifier (`Godot__Node`), unique among classes.
    pub ident: Box<str>,
    /// As the image writes it (`N5Godot4NodeE`, `.?AVWindow@@`); empty without one.
    pub raw: Box<str>,
    pub name_source: NameSource,
    /// The `type_info` (Itanium) or type descriptor (MSVC) that identifies the class; 0
    /// without RTTI (the class is then its primary vtable).
    pub type_info: u64,
    pub hierarchy: Hierarchy,
    /// The object's size in bytes, when evidence gives one (always `likely`).
    pub size: Option<u32>,
    /// Some slot of a table is pure: the class is abstract.
    pub is_abstract: bool,
    bases: Range<u32>,
    derived: Range<u32>,
    tables: Range<u32>,
    structors: Range<u32>,
}

/// Counters for reports.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Stats {
    pub classes: u64,
    pub with_rtti: u64,
    /// Classes RTTI names only as a base (no vtable of their own).
    pub rtti_only: u64,
    pub tables: u64,
    pub edges_rtti: u64,
    pub edges_likely: u64,
    /// Methods by kind, in [`MethodKind`] order.
    pub methods: [u64; 8],
    pub folded_slots: u64,
    pub constructors: u64,
    pub destructors: u64,
    pub sizes: u64,
    /// Tables left out: construction vtables, duplicates.
    pub construction_tables: u64,
    pub duplicate_tables: u64,
    /// Functions whose code was walked, and those too large to walk.
    pub walked: u64,
    pub walk_skipped: u64,
    /// RTTI records that did not read, hierarchy edges dropped to break a cycle.
    pub rtti_rejected: u64,
    pub cycles_broken: u64,
}

/// The class model of one program.
#[derive(Clone, Debug, Default)]
pub struct ClassIndex {
    classes: Vec<Class>,
    bases: Vec<Base>,
    derived: Vec<ClassId>,
    tables: Vec<ClassTable>,
    slots: Vec<Slot>,
    structors: Vec<Structor>,
    /// (address point, index into `tables`), sorted.
    by_address: Vec<(u64, u32)>,
    /// (function, role), sorted by function, then role order of insertion.
    roles: Vec<(u64, Role)>,
    /// (function, its derived name), sorted.
    names: Vec<(u64, DerivedName)>,
    /// (index into `tables`, function whose code refers to its address point), sorted.
    references: Vec<(u32, u64)>,
    /// Entries of the allocation functions of the image (known by name or inferred), sorted.
    allocators: Vec<u64>,
    stats: Stats,
}

impl ClassIndex {
    /// Builds the model (see `docs/internals/CLASSES.md`); runs on the current rayon pool.
    pub fn build(input: &Input<'_>) -> ClassIndex {
        if input.image.arch() != fd_image::Arch::X86_64 {
            return ClassIndex::default();
        }
        build::build(input)
    }

    pub fn classes(&self) -> &[Class] {
        &self.classes
    }

    /// The function at `entry` is an allocation function (section 4: by name, or inferred
    /// from the objects built in what it returns): its result is fresh memory.
    pub fn is_allocator(&self, entry: u64) -> bool {
        self.allocators.binary_search(&entry).is_ok()
    }

    pub fn ids(&self) -> impl ExactSizeIterator<Item = ClassId> + use<> {
        (0..self.classes.len() as u32).map(ClassId)
    }

    pub fn class(&self, id: ClassId) -> &Class {
        &self.classes[id.index()]
    }

    pub fn get(&self, id: ClassId) -> Option<&Class> {
        self.classes.get(id.index())
    }

    /// The classes whose name is `name` (demangled, identifier or raw).
    pub fn find(&self, name: &str) -> Vec<ClassId> {
        self.ids()
            .filter(|&id| {
                let c = self.class(id);
                &*c.name == name || &*c.ident == name || (!c.raw.is_empty() && &*c.raw == name)
            })
            .collect()
    }

    /// The direct bases of a class, in declaration order (RTTI) or by offset (inferred).
    pub fn bases(&self, id: ClassId) -> &[Base] {
        let r = &self.class(id).bases;
        &self.bases[r.start as usize..r.end as usize]
    }

    /// The classes that list `id` as a direct base, by id.
    pub fn derived(&self, id: ClassId) -> &[ClassId] {
        let r = &self.class(id).derived;
        &self.derived[r.start as usize..r.end as usize]
    }

    /// The vtables of a class, by subobject offset (the primary one first).
    pub fn tables(&self, id: ClassId) -> &[ClassTable] {
        let r = &self.class(id).tables;
        &self.tables[r.start as usize..r.end as usize]
    }

    /// The table at subobject offset 0.
    pub fn primary(&self, id: ClassId) -> Option<&ClassTable> {
        self.tables(id).first().filter(|t| t.offset == 0)
    }

    /// Every class table, grouped by class.
    pub fn all_tables(&self) -> &[ClassTable] {
        &self.tables
    }

    pub fn slots(&self, table: &ClassTable) -> &[Slot] {
        let start = table.first_slot as usize;
        &self.slots[start..start + table.len as usize]
    }

    /// The table of a class at subobject `offset`.
    pub fn table(&self, id: ClassId, offset: i64) -> Option<&ClassTable> {
        self.tables(id).iter().find(|t| t.offset == offset)
    }

    /// The class and table whose address point is `address` (a constructor's store, a
    /// vtable pointer loaded from an object).
    pub fn table_at(&self, address: u64) -> Option<(ClassId, &ClassTable)> {
        let i = self.by_address.binary_search_by_key(&address, |e| e.0).ok()?;
        let t = &self.tables[self.by_address[i].1 as usize];
        Some((t.class, t))
    }

    /// The constructor and destructor candidates of a class, by kind then address.
    pub fn structors(&self, id: ClassId) -> &[Structor] {
        let r = &self.class(id).structors;
        &self.structors[r.start as usize..r.end as usize]
    }

    pub fn structor(&self, index: u32) -> &Structor {
        &self.structors[index as usize]
    }

    /// Every role of the function at `entry` (several: inherited slots, folded functions,
    /// a destructor that is also a slot).
    pub fn roles(&self, entry: u64) -> impl Iterator<Item = Role> + '_ {
        let lo = self.roles.partition_point(|r| r.0 < entry);
        self.roles[lo..].iter().take_while(move |r| r.0 == entry).map(|r| r.1)
    }

    /// The slot a [`Role::Slot`] names.
    pub fn slot(&self, class: ClassId, table: u32, slot: u32) -> Option<&Slot> {
        let t = self.tables(class).get(table as usize)?;
        self.slots(t).get(slot as usize)
    }

    /// The name the model gives the function at `entry`, if it gives one.
    pub fn derived_name(&self, entry: u64) -> Option<DerivedName> {
        let i = self.names.binary_search_by_key(&entry, |e| e.0).ok()?;
        Some(self.names[i].1)
    }

    /// Every derived name, by function.
    pub fn derived_names(&self) -> &[(u64, DerivedName)] {
        &self.names
    }

    /// The classes of the subtree of `id` (itself first, then the derived classes breadth
    /// first; each once).
    pub fn subtree(&self, id: ClassId) -> Vec<ClassId> {
        let mut out = vec![id];
        let mut seen = vec![false; self.classes.len()];
        seen[id.index()] = true;
        let mut i = 0;
        while i < out.len() {
            for &d in self.derived(out[i]) {
                if !seen[d.index()] {
                    seen[d.index()] = true;
                    out.push(d);
                }
            }
            i += 1;
        }
        out
    }

    /// The functions a virtual call through slot `slot` of the table at subobject `offset` of
    /// an object of static class `id` can reach: for every class of the subtree, the function
    /// in that slot of its table for the same base subobject (the derived classes' tables at
    /// the offset where `id` sits in them; a thunk counts as its target). Each function once,
    /// with the first class of the subtree's order that has it (0: a pure or null slot).
    pub fn implementations(&self, id: ClassId, offset: i64, slot: u32) -> Vec<(ClassId, u64)> {
        let mut out = Vec::new();
        for c in self.subtree(id) {
            let Some(at) = self.base_offset(c, id) else { continue };
            let Some(t) = self.table(c, at.saturating_add(offset)) else { continue };
            if let Some(s) = self.slots(t).get(slot as usize) {
                let f = if s.kind == MethodKind::Thunk { s.target } else { s.function };
                if !out.iter().any(|&(_, g)| g == f) {
                    out.push((c, f));
                }
            }
        }
        out
    }

    /// The offset of base `base` inside class `id` (0 for the class itself), following
    /// non-virtual bases (a virtual base on the way gives its offset when known).
    pub fn base_offset(&self, id: ClassId, base: ClassId) -> Option<i64> {
        if id == base {
            return Some(0);
        }
        // Breadth first over the base graph, bounded by the number of classes.
        let mut work = vec![(id, 0i64)];
        let mut seen = vec![false; self.classes.len()];
        while let Some((c, at)) = work.pop() {
            if seen[c.index()] {
                continue;
            }
            seen[c.index()] = true;
            for b in self.bases(c) {
                let Some(offset) = b.offset else { continue };
                let here = at.checked_add(offset)?;
                if b.class == base {
                    return Some(here);
                }
                work.push((b.class, here));
            }
        }
        None
    }

    /// The functions whose code refers to the address point of `table` (constructors,
    /// destructors, functions that compare an object's vptr), by address.
    pub fn references(&self, table: &ClassTable) -> impl Iterator<Item = u64> + '_ {
        let k = self
            .by_address
            .binary_search_by_key(&table.address, |e| e.0)
            .map_or(u32::MAX, |i| self.by_address[i].1);
        let lo = self.references.partition_point(|r| r.0 < k);
        self.references[lo..].iter().take_while(move |r| r.0 == k).map(|r| r.1)
    }

    pub fn stats(&self) -> &Stats {
        &self.stats
    }
}
