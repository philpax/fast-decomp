//! Which bytes of an image a running program reads as the image holds them (premise P5).
//!
//! The rule behind `fd_opt::ConstMemory` in the pipeline. A range qualifies when
//!
//! 1. it lies in one mapping that is readable and not writable (zero-fill included: the loader
//!    fills it with zeros and nothing writes it);
//! 2. it is not in a section that holds loader-written or loader-private bytes: kind `Other`
//!    (TLS templates, loader metadata) and PE `.00cfg` (control-flow-guard pointers the loader
//!    patches);
//! 3. no import or ifunc slot overlaps it (their value exists only at run time);
//! 4. a pointer slot overlapping it is exactly the range, one pointer word: the value is the slot's target
//!    at the preferred base (the raw bytes of an ELF `RELA` slot are unspecified); any other
//!    overlap refuses;
//! 5. in a `RELRO` mapping (written by the loader while relocating) only case 4 qualifies: the
//!    loader may write relocations the image does not describe (TLS relocations, for one).

use fd_image::SectionKind;

use crate::view::View;

/// Sections whose bytes the loader changes although their mapping is read-only.
const LOADER_PATCHED: &[&str] = &[".00cfg"];

impl View<'_> {
    /// Fills `out` with the bytes at `va` when every one of them is what the running program
    /// reads (rules above); `false` otherwise. `out` is at most 64 bytes.
    pub fn read_constant(&self, va: u64, out: &mut [u8]) -> bool {
        let len = out.len() as u64;
        let Some(end) = va.checked_add(len) else { return false };
        if len == 0 || len > 64 {
            return false;
        }
        let Some(region) = self.read(va, out) else { return false };
        let perm = region.perm;
        if !perm.readable() || perm.writable() {
            return false;
        }
        if let Some(section) = self.section_at(va)
            && (section.kind == SectionKind::Other || LOADER_PATCHED.contains(&section.name))
        {
            return false;
        }
        // A pointer slot overlaps the range if it starts less than a word before it, or inside it.
        let word = self.pointer_size();
        let lo = va.saturating_sub(word - 1);
        if !self.runtime_slots_in(lo, end).is_empty() {
            return false;
        }
        match self.slots_in(lo, end) {
            [] => !perm.contains(fd_image::Perm::RELRO),
            [slot] if slot.slot == va && len == word => {
                out.copy_from_slice(&slot.target.to_le_bytes()[..word as usize]);
                true
            }
            _ => false,
        }
    }
}

#[cfg(test)]
mod tests {
    use fd_image::Perm;

    use super::*;

    const RO: Perm = Perm::R;
    const RW: Perm = Perm::R.union(Perm::W);
    const RELRO: Perm = Perm::R.union(Perm::RELRO);

    fn bytes() -> Vec<u8> {
        (0..0x100u32).map(|i| i as u8).collect()
    }

    fn read(view: &View<'_>, va: u64, len: usize) -> Option<Vec<u8>> {
        let mut out = vec![0; len];
        view.read_constant(va, &mut out).then_some(out)
    }

    #[test]
    fn read_only_bytes_are_constant() {
        let data = bytes();
        let view = View::new(0).with_region(0x1000, 0x100, &data, RO);
        assert_eq!(read(&view, 0x1004, 4), Some(vec![4, 5, 6, 7]));
        assert_eq!(read(&view, 0x1010, 16), Some((0x10..0x20).collect()), "128 bits");
        // Partly mapped, unmapped.
        assert_eq!(read(&view, 0x10fc, 8), None);
        assert_eq!(read(&view, 0x2000, 1), None);
        assert_eq!(read(&view, u64::MAX - 2, 8), None, "no overflow at the top");
    }

    #[test]
    fn zero_fill_of_a_read_only_mapping_reads_as_zero() {
        let data = bytes();
        let view = View::new(0).with_region(0x1000, 0x200, &data[..0x10], RO);
        assert_eq!(read(&view, 0x100c, 8), Some(vec![12, 13, 14, 15, 0, 0, 0, 0]));
        assert_eq!(read(&view, 0x1100, 8), Some(vec![0; 8]));
    }

    #[test]
    fn writable_data_is_never_constant() {
        let data = bytes();
        let view = View::new(0).with_region(0x1000, 0x100, &data, RW);
        assert_eq!(read(&view, 0x1000, 8), None);
        let exec = View::new(0).with_region(0x1000, 0x100, &data, RO.union(Perm::X));
        assert!(read(&exec, 0x1000, 8).is_some(), "code bytes do not change either (P5)");
        let unreadable = View::new(0).with_region(0x1000, 0x100, &data, Perm::NONE);
        assert_eq!(read(&unreadable, 0x1000, 8), None);
    }

    #[test]
    fn relro_is_constant_only_at_pointer_slots_with_known_targets() {
        let data = bytes();
        let view = View::new(0)
            .with_region(0x1000, 0x100, &data, RELRO)
            .with_slot(0x1010, 0x4242)
            .with_import_slot(0x1020, "puts");
        assert_eq!(read(&view, 0x1010, 8), Some(0x4242u64.to_le_bytes().to_vec()), "a vtable slot");
        assert_eq!(read(&view, 0x1020, 8), None, "an import slot (GOT)");
        assert_eq!(read(&view, 0x1030, 8), None, "plain RELRO bytes: the loader may have written them");
        assert_eq!(read(&view, 0x1010, 4), None, "half a slot");
        assert_eq!(read(&view, 0x100c, 8), None, "a range overlapping a slot");
    }

    #[test]
    fn slots_in_read_only_data() {
        let data = bytes();
        let view = View::new(0)
            .with_region(0x1000, 0x100, &data, RO)
            .with_slot(0x1040, 0x9999)
            .with_import_slot(0x1080, "ExitProcess");
        assert_eq!(read(&view, 0x1040, 8), Some(0x9999u64.to_le_bytes().to_vec()));
        assert_eq!(read(&view, 0x1044, 4), None);
        assert_eq!(read(&view, 0x1038, 16), None, "a 128-bit load over a slot");
        assert_eq!(read(&view, 0x1080, 8), None, "an IAT entry in .rdata");
        assert_eq!(read(&view, 0x1084, 2), None);
        assert_eq!(read(&view, 0x1078, 8), Some((0x78..0x80).collect()), "the bytes before it");
    }

    #[test]
    fn loader_sections_are_excluded() {
        let data = bytes();
        let view = View::new(0)
            .with_region(0x1000, 0x100, &data, RO)
            .with_section(".rdata", 0x1000, 0x80, SectionKind::ReadOnlyData)
            .with_section(".00cfg", 0x1080, 0x40, SectionKind::ReadOnlyData)
            .with_section(".tdata", 0x10c0, 0x40, SectionKind::Other);
        assert!(read(&view, 0x1000, 8).is_some());
        assert_eq!(read(&view, 0x1080, 8), None);
        assert_eq!(read(&view, 0x10c0, 8), None);
    }
}
