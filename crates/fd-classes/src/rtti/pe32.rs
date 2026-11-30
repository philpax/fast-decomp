//! MSVC PE32 RTTI evidence at a vftable address point. This does not seed discovery, infer an
//! object's layout or apply the x64 class model's code heuristics.

use fd_image::{Abi, Format, Image, SectionKind};

use super::MAX_BASES;

const WORD: u64 = 4;
const MAX_NAME: usize = 4096;
const MAX_PREFIX_SLOTS: usize = 4096;
const BCD_HASPCHD: u32 = 0x40;

/// The identity of a class is its TypeDescriptor VA, not the spelling of its name.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct TypeDescriptor<'a> {
    pub va: u64,
    pub name: &'a str,
}

/// The signed MSVC pointer-to-member displacement triple.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Pmd {
    pub mdisp: i32,
    pub pdisp: i32,
    pub vdisp: i32,
}

impl Pmd {
    /// A virtual base needs a vbtable lookup at run time, even if `mdisp` is zero.
    pub fn static_offset(self) -> Option<i64> {
        (self.pdisp == -1).then_some(i64::from(self.mdisp))
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct BaseDescriptor<'a> {
    pub ty: TypeDescriptor<'a>,
    /// The number of subsequent entries belonging to this entry's subtree.
    pub contained: u32,
    pub pmd: Pmd,
    pub attributes: u32,
    /// The base's own CHD when `BCD_HASPCHD` is set. Its header, array span and root identity
    /// are checked, but its base descriptors are not followed recursively.
    pub hierarchy: Option<u64>,
}

/// A signature-0 absolute-pointer Complete Object Locator and its validated hierarchy.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Locator<'a> {
    pub va: u64,
    /// The vftable's subobject offset, not a thunk's `this` adjustment.
    pub offset: u32,
    pub cd_offset: i32,
    pub ty: TypeDescriptor<'a>,
    pub hierarchy: u64,
    pub attributes: u32,
    /// The complete type itself, followed by its bases in depth-first order.
    pub bases: Vec<BaseDescriptor<'a>>,
}

/// A vftable whose preceding word points to a verified signature-0 locator.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Vftable<'a> {
    pub va: u64,
    pub locator: Locator<'a>,
    /// Consecutive four-byte words holding file-backed code addresses. This is a bounded
    /// prefix, not proof of function boundaries or of the exact slot count.
    pub prefix: Vec<u64>,
}

/// Whether the image can use MSVC's signature-0 PE32 records (not proof of their presence).
pub fn applies_to(image: &Image) -> bool {
    image.format() == Format::Pe && image.abi() == Abi::Win32
}

impl<'a> Vftable<'a> {
    /// Find and validate address points in file-backed read-only PE32 data, in address order.
    pub fn find(image: &'a Image) -> impl Iterator<Item = Self> + 'a {
        let supported = applies_to(image);
        image
            .mappings()
            .iter()
            .filter_map(move |mapping| {
                if !supported
                    || !mapping.perm.readable()
                    || mapping.perm.writable()
                    || mapping.perm.executable()
                {
                    return None;
                }
                let start = mapping.va.next_multiple_of(WORD);
                if start >= mapping.va + mapping.file_size {
                    return None;
                }
                let words = data_bytes(image, start, false)?.len() as u64 / WORD;
                Some((start + WORD..start + WORD * words).step_by(WORD as usize))
            })
            .flatten()
            .filter(move |&va| code_pointer(image, va).is_some())
            .filter_map(move |va| Self::read(image, va))
    }

    /// Reads the evidence at `va` (the first slot, not the locator word).
    pub fn read(image: &'a Image, va: u64) -> Option<Self> {
        if !applies_to(image) || !va.is_multiple_of(WORD) {
            return None;
        }
        let header = va.checked_sub(WORD)?;
        let bytes = data_bytes(image, header, false)?;
        let words = bytes.get(WORD as usize..)?.as_chunks::<4>().0;
        let target = |i| code_pointer(image, va + WORD * i as u64);
        // Require an in-image code pointer immediately after the locator word, in its section.
        let first = words.first().and_then(|_| target(0))?;
        let locator = locator(image, pointer(image, header)?)?;
        let prefix =
            std::iter::once(first).chain((1..words.len().min(MAX_PREFIX_SLOTS)).map_while(target)).collect();
        Some(Self { va, locator, prefix })
    }
}

fn locator(image: &Image, va: u64) -> Option<Locator<'_>> {
    let [sig, offset, cd_offset, ..] = record::<5>(image, va)?;
    if sig != 0 {
        return None;
    }
    let ty = type_descriptor(image, pointer(image, va + 12)?)?;
    let hierarchy = pointer(image, va + 16)?;
    let (attributes, count, array) = hierarchy_header(image, hierarchy)?;
    let mut bases = Vec::with_capacity(count as usize);
    let mut ends = Vec::new();
    for i in 0..count {
        let at = pointer(image, array + WORD * u64::from(i))?;
        let e = base_descriptor(image, at)?;
        let end = i.checked_add(e.contained)?.checked_add(1)?;
        if i == 0 {
            if !matches_root(e, ty.va, count, hierarchy) {
                return None;
            }
        } else {
            while ends.last() == Some(&i) {
                ends.pop();
            }
            if end > *ends.last()? {
                return None;
            }
        }
        if let Some(chd) = e.hierarchy
            && i != 0
        {
            if chd == hierarchy {
                return None;
            }
            let (_, n, bca) = hierarchy_header(image, chd)?;
            let root = base_descriptor(image, pointer(image, bca)?)?;
            if !matches_root(root, e.ty.va, n, chd) {
                return None;
            }
        }
        if e.contained != 0 {
            ends.push(end);
        }
        bases.push(e);
    }
    Some(Locator { va, offset, cd_offset: cd_offset as i32, ty, hierarchy, attributes, bases })
}

fn matches_root(base: BaseDescriptor<'_>, td: u64, count: u32, chd: u64) -> bool {
    base.ty.va == td
        && base.contained == count - 1
        && base.pmd == (Pmd { mdisp: 0, pdisp: -1, vdisp: 0 })
        && base.hierarchy.is_none_or(|h| h == chd)
}

fn hierarchy_header(image: &Image, va: u64) -> Option<(u32, u32, u64)> {
    let [sig, attributes, count, _] = record::<4>(image, va)?;
    if sig != 0 || !(1..=MAX_BASES).contains(&count) {
        return None;
    }
    let array = pointer(image, va + 12)?;
    if !array.is_multiple_of(WORD) {
        return None;
    }
    data_bytes(image, array, false)?.get(..4 * count as usize)?;
    Some((attributes, count, array))
}

fn base_descriptor(image: &Image, va: u64) -> Option<BaseDescriptor<'_>> {
    let [_, contained, mdisp, pdisp, vdisp, attributes] = record::<6>(image, va)?;
    let pmd = Pmd { mdisp: mdisp as i32, pdisp: pdisp as i32, vdisp: vdisp as i32 };
    if pmd.pdisp < -1 {
        return None;
    }
    let hierarchy = if attributes & BCD_HASPCHD != 0 {
        record::<7>(image, va)?;
        Some(pointer(image, va + 24)?)
    } else {
        None
    };
    let ty = type_descriptor(image, pointer(image, va)?)?;
    Some(BaseDescriptor { ty, contained, pmd, attributes, hierarchy })
}

fn type_descriptor(image: &Image, va: u64) -> Option<TypeDescriptor<'_>> {
    if !va.is_multiple_of(WORD) {
        return None;
    }
    // The CRT may write the spare word, so the TypeDescriptor need not be read-only.
    let bytes = data_bytes(image, va, true)?.get(8..)?;
    let len = bytes.iter().take(MAX_NAME).position(|&b| b == 0)?;
    let name = &bytes[..len];
    if len <= 6
        || !(name.starts_with(b".?AV") || name.starts_with(b".?AU"))
        || !name.ends_with(b"@@")
        || !name.iter().all(u8::is_ascii_graphic)
    {
        return None;
    }
    Some(TypeDescriptor { va, name: std::str::from_utf8(name).ok()? })
}

fn record<const N: usize>(image: &Image, va: u64) -> Option<[u32; N]> {
    if !va.is_multiple_of(WORD) {
        return None;
    }
    let bytes = data_bytes(image, va, false)?.get(..4 * N)?;
    Some(std::array::from_fn(|i| u32::from_le_bytes(bytes.as_chunks::<4>().0[i])))
}

fn pointer(image: &Image, at: u64) -> Option<u64> {
    let va = image.read_pointer(at)?;
    (0 < va && va <= u64::from(u32::MAX)).then_some(va)
}

fn code_pointer(image: &Image, at: u64) -> Option<u64> {
    let target = pointer(image, at)?;
    (image.is_executable(target) && image.bytes_from(target).is_some()).then_some(target)
}

/// File-backed data in one section and mapping; exclude headers, zero-fill and executable data.
fn data_bytes(image: &Image, va: u64, allow_write: bool) -> Option<&[u8]> {
    let section = image.section_at(va)?;
    if section.kind != SectionKind::ReadOnlyData && !(allow_write && section.kind == SectionKind::Data) {
        return None;
    }
    let perm = image.mapping_at(va)?.perm;
    if !perm.readable() || perm.executable() || (!allow_write && perm.writable()) {
        return None;
    }
    let limit = (1u64 << 32).checked_sub(va)?;
    let left = section.file_size.min(section.size).checked_sub(va - section.va)?.min(limit);
    let bytes = image.bytes_from(va)?;
    Some(&bytes[..bytes.len().min(left as usize)])
}
