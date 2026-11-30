//! What every exploration reads and none writes: the image, its code, and the facts the driver
//! has established so far. The driver changes it only between parallel phases.

use fd_image::{Abi, Arch, Bytes, Image};

use crate::code::{AddrMap, AddrSet, Bits, CodeSpace};
use crate::isa::{FUNCTION_ALIGN, Isa};

/// Imports by slot address and by callable stub.
pub(crate) struct ImportIndex {
    /// `(slot address, import index)`, sorted by slot.
    slots: Vec<(u64, u32)>,
    /// `(stub RVA, import index)`, sorted: the stubs the image declares (ELF PLT entries).
    pub stubs: Vec<(u32, u32)>,
    /// Per import: the caller's predicate says it never returns.
    pub noreturn: Vec<bool>,
    /// Per import: a system function whose argument decides whether a call of it returns.
    pub by_argument: Vec<ByArgument>,
}

/// Windows functions that do not return for some argument (DISCOVERY.md, "noreturn").
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub(crate) enum ByArgument {
    None,
    /// `RaiseException(code, flags, ..)`: with `EXCEPTION_NONCONTINUABLE` (bit 0 of the second
    /// argument) control never comes back to the call.
    RaiseException,
    /// `TerminateProcess(process, code)`: with the pseudo handle of the current process, -1.
    TerminateProcess,
    /// `GetCurrentProcess()`: returns that pseudo handle.
    GetCurrentProcess,
}

impl ByArgument {
    fn of(name: &str, library: Option<&str>) -> ByArgument {
        let system = library.is_none_or(|l| {
            let l = l.to_ascii_lowercase();
            l.starts_with("kernel32") || l.starts_with("kernelbase") || l.starts_with("api-ms-win-core-")
        });
        match name {
            _ if !system => ByArgument::None,
            "RaiseException" => ByArgument::RaiseException,
            "TerminateProcess" => ByArgument::TerminateProcess,
            "GetCurrentProcess" => ByArgument::GetCurrentProcess,
            _ => ByArgument::None,
        }
    }
}

impl ImportIndex {
    pub fn new(image: &Image, space: &CodeSpace<'_>, noreturn: &dyn Fn(&str, Option<&str>) -> bool) -> Self {
        let mut slots = Vec::with_capacity(image.imports().len());
        let mut flags = Vec::with_capacity(image.imports().len());
        let mut by_argument = Vec::with_capacity(image.imports().len());
        for (index, import) in image.imports().enumerate() {
            // A copied data object is not a pointer to code.
            if !import.data_copy {
                slots.push((import.slot, index as u32));
            }
            let library = (!import.library.is_empty()).then_some(import.library);
            flags.push(!import.name.is_empty() && noreturn(import.name, library));
            by_argument.push(if image.arch() == Arch::X86 {
                ByArgument::None // IA-32 Windows APIs pass these arguments on the stack.
            } else {
                ByArgument::of(import.name, library)
            });
        }
        slots.sort_unstable();
        slots.dedup_by_key(|s| s.0);
        let mut index = ImportIndex { slots, stubs: Vec::new(), noreturn: flags, by_argument };
        let mut stubs: Vec<(u32, u32)> = image
            .import_stubs()
            .filter_map(|(stub, import)| Some((space.code_rva(stub)?, index.by_slot(import.slot)?)))
            .collect();
        stubs.sort_unstable();
        stubs.dedup_by_key(|s| s.0);
        index.stubs = stubs;
        index
    }

    pub fn by_slot(&self, slot: u64) -> Option<u32> {
        let at = self.slots.binary_search_by_key(&slot, |s| s.0).ok()?;
        Some(self.slots[at].1)
    }

    pub fn by_stub(&self, rva: u32) -> Option<u32> {
        let at = self.stubs.binary_search_by_key(&rva, |s| s.0).ok()?;
        Some(self.stubs[at].1)
    }

    pub fn is_noreturn(&self, import: u32) -> bool {
        self.noreturn.get(import as usize).copied().unwrap_or(false)
    }

    pub fn by_argument(&self, import: u32) -> ByArgument {
        self.by_argument.get(import as usize).copied().unwrap_or(ByArgument::None)
    }

    pub fn is_empty(&self) -> bool {
        self.slots.is_empty()
    }
}

pub(crate) struct Ctx<'a> {
    pub image: &'a Image,
    pub space: CodeSpace<'a>,
    /// Function entries.
    pub entries: Bits,
    /// Entries whose evidence says "function start" whatever the jump structure (see
    /// `docs/internals/DISCOVERY.md`); a jump table may not target them.
    pub strong: Bits,
    /// Bytes owned by functions of earlier, more trusted stages. Functions found later stop at
    /// them instead of sharing or splitting them.
    pub frozen: Bits,
    /// Entries of functions (and import stubs) that never return.
    pub noreturn: AddrSet,
    /// Entries that are not entered with only the return address on the stack: the stack depth
    /// there (`depth::UNKNOWN` when not known). Every other entry has depth 0.
    pub entry_depth: AddrMap<i32>,
    /// Entries whose unwind record gives the depth at the end of their prologue: `(offset of
    /// the first instruction after it, depth)`.
    pub prologue_depth: AddrMap<(u32, i32)>,
    /// Starts of fragments merged into another function ("parts"), with the entry they were
    /// merged into (itself possibly a part). Only their owner's code continues into them: for
    /// any other function a part is a boundary, like an entry.
    pub parts: Bits,
    pub part_owner: AddrMap<u32>,
    pub imports: ImportIndex,
    /// Data inside executable ranges, sorted and disjoint: `(start, end)`.
    pub data: Vec<(u32, u32)>,
    pub win64: bool,
    /// The image has no relocations: an absolute address in code or data is its raw bytes.
    pub absolute: bool,
    /// Recover jump tables whose bound the code does not prove (`Options::unproven_tables`).
    pub unproven_tables: bool,
}

impl<'a> Ctx<'a> {
    pub fn new(
        image: &'a Image,
        noreturn: &dyn Fn(&str, Option<&str>) -> bool,
        unproven_tables: bool,
    ) -> Self {
        let space = CodeSpace::new(image);
        let imports = ImportIndex::new(image, &space, noreturn);
        let mut data: Vec<(u32, u32)> = image
            .data_ranges()
            .iter()
            .filter_map(|range| {
                let start = space.rva(range.va)?;
                let end = space.rva(range.va.checked_add(range.size)?)?;
                (end > start).then_some((start, end))
            })
            .collect();
        normalize_ranges(&mut data);
        Ctx {
            entries: Bits::new(&space),
            strong: Bits::new(&space),
            frozen: Bits::new(&space),
            noreturn: AddrSet::default(),
            entry_depth: AddrMap::default(),
            prologue_depth: AddrMap::default(),
            parts: Bits::new(&space),
            part_owner: AddrMap::default(),
            imports,
            data,
            win64: image.abi() == Abi::Win64,
            absolute: image.pointer_slots().is_empty(),
            unproven_tables,
            space,
            image,
        }
    }

    /// Whether `rva` starts a part merged into a function other than the one at `entry`.
    pub fn foreign_part(&self, rva: u32, entry: u32) -> bool {
        if !self.parts.get(rva) {
            return false;
        }
        // Follow parts merged into parts (bounded: a chain is at most as long as the parts).
        let mut owner = rva;
        for _ in 0..64 {
            match self.part_owner.get(&owner) {
                Some(&next) if self.parts.get(next) => owner = next,
                Some(&next) => return next != entry,
                None => return true,
            }
        }
        true
    }

    /// Whether `rva` is where a linker places a function: aligned to `FUNCTION_ALIGN` and
    /// right behind the trap fill linkers put between functions.
    pub fn follows_function_fill<I: Isa>(&self, rva: u32) -> bool {
        self.space.va(rva).is_multiple_of(FUNCTION_ALIGN)
            && rva
                .checked_sub(1)
                .and_then(|before| self.space.bytes_from(before))
                .and_then(|b| b.first())
                .is_some_and(|&b| I::is_function_fill(b))
    }

    /// The first data byte in `[from, to)`.
    pub fn data_boundary(&self, from: u32, to: u32) -> Option<u32> {
        let index = self.data.partition_point(|r| r.1 <= from);
        let &(start, _) = self.data.get(index)?;
        let at = start.max(from);
        (at < to).then_some(at)
    }

    /// Whether `slot` is one of the slots of Control Flow Guard's check and dispatch functions
    /// the load configuration names (`Image::guard_slots`).
    pub fn is_guard_slot(&self, slot: u64) -> bool {
        self.image.guard_slots().contains(&Some(slot))
    }

    /// What a call or jump through `slot` reaches: the constant pointer stored there
    /// ([`Ctx::constant_pointer`]); for a Control Flow Guard slot, the function the file holds
    /// there whether or not the slot is writable (the loader puts in a function of the same
    /// effect: the dispatch jumps to `rax`, the check returns).
    pub fn slot_target(&self, slot: u64) -> Option<u64> {
        if self.is_guard_slot(slot) {
            return self.image.pointer_slot(slot).or_else(|| self.image.read_u64(slot));
        }
        self.constant_pointer(slot)
    }

    /// The code pointer stored at `slot`, when the slot is in non-writable memory and holds a
    /// pointer the loader knows about (or, in an image without relocations, any value).
    pub fn constant_pointer(&self, slot: u64) -> Option<u64> {
        if self.image.arch() == Arch::X86 {
            return constant_pointer32(self.image, slot);
        }
        if self.image.mapping_at(slot)?.perm.writable() {
            return None;
        }
        if self.absolute { self.image.read_u64(slot) } else { self.image.pointer_slot(slot) }
    }
}

/// Reads a file-backed, non-writable IA-32 code pointer without crossing the address-space end.
/// With relocations present the slot needs positive relocation evidence; imports and ifuncs
/// are never a constant, even when their slots are also relocated.
pub(crate) fn constant_pointer32(image: &Image, slot: u64) -> Option<u64> {
    if slot.checked_add(4)? > 1 << 32
        || image.mapping_at(slot)?.perm.writable()
        || !matches!(image.bytes_at(slot, 4), Bytes::Mapped(_))
        || (!image.pointer_slots().is_empty() && !image.is_pointer_slot(slot))
    {
        return None;
    }
    image.read_pointer(slot)
}

/// Sorts ranges and merges the ones that touch or overlap.
pub(crate) fn normalize_ranges(ranges: &mut Vec<(u32, u32)>) {
    ranges.sort_unstable();
    let mut out: Vec<(u32, u32)> = Vec::with_capacity(ranges.len());
    for &(start, end) in ranges.iter() {
        match out.last_mut() {
            Some(last) if start <= last.1 => last.1 = last.1.max(end),
            _ => out.push((start, end)),
        }
    }
    *ranges = out;
}
