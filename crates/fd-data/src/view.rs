//! What the data index reads of an image: mappings with their bytes and permissions, sections,
//! pointer slots, the slots whose value exists only at run time, function entries and symbols.
//!
//! A [`View`] is built once from an [`Image`] (and the function entries discovery found), or
//! by hand in tests. Every query is a binary search; nothing is decoded.

use std::borrow::Cow;

use fd_image::{Arch, Bytes, Image, Perm, PointerSlot, SectionKind, SymbolKind};

/// A mapping: `size` bytes at `va`, the first `bytes.len()` of them from the file, the rest
/// zero-fill.
#[derive(Clone, Copy, Debug)]
pub struct Region<'a> {
    pub va: u64,
    pub size: u64,
    pub bytes: &'a [u8],
    pub perm: Perm,
}

impl Region<'_> {
    pub fn end(&self) -> u64 {
        self.va.saturating_add(self.size)
    }
}

/// A non-empty section.
#[derive(Clone, Copy, Debug)]
pub struct Section<'a> {
    pub va: u64,
    pub size: u64,
    pub kind: SectionKind,
    pub name: &'a str,
}

impl Section<'_> {
    pub fn end(&self) -> u64 {
        self.va.saturating_add(self.size)
    }
}

/// A symbol that is not a function: a data object (or anything else the format names).
#[derive(Clone, Copy, Debug)]
pub struct Symbol<'a> {
    pub va: u64,
    /// 0 when unknown.
    pub size: u64,
    pub name: &'a str,
    /// The format says it is a data object (ELF `OBJECT`, COFF data).
    pub object: bool,
}

/// The image, as the data index sees it.
#[derive(Clone, Debug, Default)]
pub struct View<'a> {
    regions: Vec<Region<'a>>,
    sections: Vec<Section<'a>>,
    slots: Cow<'a, [PointerSlot]>,
    /// Import and ifunc slots, sorted: pointer-sized words whose value only the loader knows; the import's
    /// name (empty for an ifunc).
    runtime: Vec<(u64, &'a str)>,
    functions: Vec<u64>,
    symbols: Vec<Symbol<'a>>,
    image_base: u64,
    arch: Option<Arch>,
}

/// What a pointer-sized word of the image holds once it is loaded at its preferred base.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Word<'a> {
    /// A pointer slot (relocated by the loader): its target.
    Slot(u64),
    /// An import or ifunc slot: the name of the import (empty for an ifunc).
    Runtime(&'a str),
    /// No relocation applies: the raw bytes.
    Raw(u64),
}

impl<'a> View<'a> {
    /// The view of `image`, with the function entries `functions` (any order).
    pub fn of(image: &'a Image, functions: impl IntoIterator<Item = u64>) -> View<'a> {
        let regions = image
            .mappings()
            .iter()
            .map(|m| {
                let bytes = match image.bytes_at(m.va, m.file_size) {
                    Bytes::Mapped(bytes) | Bytes::MappedThenZero(bytes) => bytes,
                    _ => &[],
                };
                Region { va: m.va, size: m.mem_size, bytes, perm: m.perm }
            })
            .collect();
        let sections = image
            .sections()
            .filter(|s| s.size > 0)
            .map(|s| Section { va: s.va, size: s.size, kind: s.kind, name: s.name })
            .collect();
        let mut runtime: Vec<(u64, &str)> = image.imports().map(|i| (i.slot, i.name)).collect();
        runtime.extend(image.ifunc_slots().iter().map(|s| (s.slot, "")));
        let symbols = image
            .symbols()
            .filter(|s| s.kind != SymbolKind::Function)
            .map(|s| Symbol { va: s.va, size: s.size, name: s.name, object: s.kind == SymbolKind::Object })
            .collect();
        let mut view = View {
            regions,
            sections,
            slots: Cow::Borrowed(image.pointer_slots()),
            runtime,
            functions: functions.into_iter().collect(),
            symbols,
            image_base: image.image_base(),
            arch: Some(image.arch()),
        };
        view.finish();
        view
    }

    /// An empty view, to be filled by the `with_*` methods (tests, synthetic images).
    pub fn new(image_base: u64) -> View<'a> {
        View { image_base, ..View::default() }
    }

    pub fn with_region(mut self, va: u64, size: u64, bytes: &'a [u8], perm: Perm) -> Self {
        self.regions.push(Region { va, size, bytes: &bytes[..bytes.len().min(size as usize)], perm });
        self.finish();
        self
    }

    pub fn with_section(mut self, name: &'a str, va: u64, size: u64, kind: SectionKind) -> Self {
        self.sections.push(Section { va, size, kind, name });
        self.finish();
        self
    }

    pub fn with_slot(mut self, slot: u64, target: u64) -> Self {
        self.slots.to_mut().push(PointerSlot { slot, target });
        self.finish();
        self
    }

    pub fn with_import_slot(mut self, slot: u64, name: &'a str) -> Self {
        self.runtime.push((slot, name));
        self.finish();
        self
    }

    pub fn with_function(mut self, va: u64) -> Self {
        self.functions.push(va);
        self.finish();
        self
    }

    pub fn with_symbol(mut self, va: u64, size: u64, name: &'a str, object: bool) -> Self {
        self.symbols.push(Symbol { va, size, name, object });
        self.finish();
        self
    }

    fn finish(&mut self) {
        self.regions.sort_by_key(|r| r.va);
        self.sections.sort_by_key(|s| s.va);
        if !self.slots.is_sorted_by_key(|s| s.slot) {
            self.slots.to_mut().sort_by_key(|s| s.slot);
        }
        self.runtime.sort_unstable();
        self.runtime.dedup_by_key(|r| r.0);
        self.functions.sort_unstable();
        self.functions.dedup();
        // At one address an object comes first, then a named non-object, then by name.
        self.symbols.sort_by(|a, b| (a.va, !a.object, a.name).cmp(&(b.va, !b.object, b.name)));
    }

    pub fn image_base(&self) -> u64 {
        self.image_base
    }

    /// The architecture of the backing image (x86-64 for synthetic views).
    pub fn arch(&self) -> Arch {
        self.arch.unwrap_or(Arch::X86_64)
    }

    pub fn pointer_size(&self) -> u64 {
        self.arch().pointer_size()
    }

    /// The loader rebases pointers (PE base relocations, ELF relative relocations): pointers in
    /// data are the pointer slots. Otherwise every pointer is the raw word.
    pub fn relocatable(&self) -> bool {
        !self.slots.is_empty()
    }

    pub fn regions(&self) -> &[Region<'a>] {
        &self.regions
    }

    pub fn sections(&self) -> &[Section<'a>] {
        &self.sections
    }

    pub fn region_at(&self, va: u64) -> Option<&Region<'a>> {
        let i = self.regions.partition_point(|r| r.va <= va).checked_sub(1)?;
        self.regions.get(i).filter(|r| va < r.end())
    }

    pub fn section_at(&self, va: u64) -> Option<&Section<'a>> {
        let i = self.sections.partition_point(|s| s.va <= va).checked_sub(1)?;
        self.sections.get(i).filter(|s| va < s.end())
    }

    /// The lowest and one past the highest mapped address.
    pub fn span(&self) -> (u64, u64) {
        match (self.regions.first(), self.regions.last()) {
            (Some(first), Some(last)) => (first.va, last.end()),
            _ => (0, 0),
        }
    }

    /// Whether `va` is the entry of a function.
    pub fn is_function(&self, va: u64) -> bool {
        self.functions.binary_search(&va).is_ok()
    }

    pub fn functions(&self) -> &[u64] {
        &self.functions
    }

    /// Non-function symbols, sorted by address (objects first at one address).
    pub fn symbols(&self) -> &[Symbol<'a>] {
        &self.symbols
    }

    /// The symbols that start at `va`.
    pub fn symbols_at(&self, va: u64) -> &[Symbol<'a>] {
        let lo = self.symbols.partition_point(|s| s.va < va);
        let hi = self.symbols.partition_point(|s| s.va <= va);
        &self.symbols[lo..hi]
    }

    /// The sized symbol whose range contains `va`, preferring the one starting latest.
    pub fn symbol_containing(&self, va: u64) -> Option<&Symbol<'a>> {
        let hi = self.symbols.partition_point(|s| s.va <= va);
        // Sized symbols are short compared with the gaps between them: a few steps back suffice.
        self.symbols[..hi].iter().rev().take(16).find(|s| s.size > 0 && va - s.va < s.size)
    }

    pub fn pointer_slots(&self) -> &[PointerSlot] {
        &self.slots
    }

    /// The pointer slots whose address is in `[lo, hi)`.
    pub fn slots_in(&self, lo: u64, hi: u64) -> &[PointerSlot] {
        let a = self.slots.partition_point(|s| s.slot < lo);
        let b = self.slots.partition_point(|s| s.slot < hi).max(a);
        &self.slots[a..b]
    }

    /// The import and ifunc slots whose address is in `[lo, hi)`.
    pub fn runtime_slots_in(&self, lo: u64, hi: u64) -> &[(u64, &'a str)] {
        let a = self.runtime.partition_point(|s| s.0 < lo);
        let b = self.runtime.partition_point(|s| s.0 < hi).max(a);
        &self.runtime[a..b]
    }

    /// `len` bytes at `va` within one mapping, zero-fill included; `None` when a byte is not
    /// mapped (or the range crosses into another mapping).
    pub fn read(&self, va: u64, out: &mut [u8]) -> Option<&Region<'a>> {
        let region = self.region_at(va)?;
        let len = out.len() as u64;
        if va.checked_add(len)? > region.end() {
            return None;
        }
        let offset = (va - region.va) as usize;
        for (i, byte) in out.iter_mut().enumerate() {
            *byte = region.bytes.get(offset + i).copied().unwrap_or(0);
        }
        Some(region)
    }

    pub fn read_u64(&self, va: u64) -> Option<u64> {
        let mut bytes = [0u8; 8];
        self.read(va, &mut bytes)?;
        Some(u64::from_le_bytes(bytes))
    }

    pub fn read_u32(&self, va: u64) -> Option<u32> {
        let mut bytes = [0u8; 4];
        self.read(va, &mut bytes)?;
        Some(u32::from_le_bytes(bytes))
    }

    /// The pointer-sized word at `va` as the loaded image holds it (see [`Word`]); `None` when
    /// unmapped.
    pub fn word(&self, va: u64) -> Option<Word<'a>> {
        if let Some(&(_, name)) = self.runtime_slots_in(va, va.saturating_add(1)).first() {
            return Some(Word::Runtime(name));
        }
        if let Some(slot) = self.slots_in(va, va.saturating_add(1)).first() {
            return Some(Word::Slot(slot.target));
        }
        let value = if self.pointer_size() == 4 { u64::from(self.read_u32(va)?) } else { self.read_u64(va)? };
        Some(Word::Raw(value))
    }

    /// The bytes from `va` to the end of the file-backed part of its mapping.
    pub fn bytes_from(&self, va: u64) -> &'a [u8] {
        match self.region_at(va) {
            Some(region) => region.bytes.get((va - region.va) as usize..).unwrap_or(&[]),
            None => &[],
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ia32_words_and_constant_reads_use_four_byte_slots() {
        let data = [0x34, 0x12, 0, 0, 0xef, 0xbe, 0xad, 0xde, 0, 0, 0, 0];
        let view = View { arch: Some(Arch::X86), ..View::new(0) }.with_region(
            0x1000,
            data.len() as u64,
            &data,
            Perm::R,
        );
        assert_eq!(view.word(0x1000), Some(Word::Raw(0x1234)));
        assert_eq!(view.read_u64(0x1000), Some(0xdead_beef_0000_1234));
        let view = view.with_slot(0x1000, 0x804_8200).with_import_slot(0x1008, "puts");
        assert_eq!(view.word(0x1000), Some(Word::Slot(0x804_8200)));
        assert_eq!(view.word(0x1008), Some(Word::Runtime("puts")));
        let mut word = [0; 4];
        assert!(view.read_constant(0x1000, &mut word));
        assert_eq!(u32::from_le_bytes(word), 0x804_8200);
        assert!(view.read_constant(0x1004, &mut word), "adjacent slots do not overlap");
        assert_eq!(u32::from_le_bytes(word), 0xdead_beef);
        assert!(!view.read_constant(0x1000, &mut [0; 8]));
        assert!(!view.read_constant(0x1007, &mut [0; 2]));
        assert!(!view.read_constant(0x100b, &mut [0; 1]));
        assert!(Vtables::find(&view).tables.is_empty());
    }

    use crate::Vtables;
}
