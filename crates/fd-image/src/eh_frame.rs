//! Minimal `.eh_frame` reader: FDE address ranges and LSDA pointers.
//!
//! Call-frame instructions are not interpreted; only what bounds functions is read. Handles the
//! 32 and 64-bit record lengths, CIE versions 1, 3 and 4, the `z`, `R`, `P`, `L`, `S`, `B`, `G` and
//! `eh` augmentations, and every pointer encoding except the text- and function-relative bases
//! (not emitted by ordinary x86 compiler output).

use crate::build::Builder;
use crate::read::{self, Cursor};
use crate::types::*;

const DW_EH_PE_OMIT: u8 = 0xff;
const DW_EH_PE_PCREL: u8 = 0x10;
const DW_EH_PE_DATAREL: u8 = 0x30;
const DW_EH_PE_ALIGNED: u8 = 0x50;
const DW_EH_PE_INDIRECT: u8 = 0x80;

/// What an FDE needs from its CIE.
#[derive(Clone, Copy)]
struct Cie {
    fde_encoding: u8,
    lsda_encoding: u8,
    /// The CIE has a `z` augmentation, so its FDEs carry an augmentation length.
    sized_augmentation: bool,
}

struct Encoded {
    /// The stored number before the base is applied: 0 conventionally means "none".
    raw: u64,
    value: u64,
}

/// Reads a `DW_EH_PE_*` encoded pointer at the cursor. `field_va` is the address of the field
/// itself, `datarel` the base of data-relative values.
fn read_encoded(
    b: &Builder<'_>,
    c: &mut Cursor<'_>,
    encoding: u8,
    field_va: u64,
    datarel: u64,
) -> Option<Encoded> {
    if encoding == DW_EH_PE_OMIT {
        return None;
    }
    let width = b.word_size();
    let base = match encoding & 0x70 {
        0 => 0,
        DW_EH_PE_PCREL => field_va,
        DW_EH_PE_DATAREL => datarel,
        DW_EH_PE_ALIGNED => {
            c.skip(field_va.wrapping_neg() & (width - 1))?;
            0
        }
        _ => return None,
    };
    let raw = match encoding & 0x0f {
        0x00 if width == 4 => u64::from(c.u32()?),
        0x00 | 0x04 | 0x0c => c.u64()?,
        0x01 => c.uleb()?,
        0x02 => c.u16()? as u64,
        0x03 => c.u32()? as u64,
        0x08 if width == 4 => c.u32()? as i32 as u64,
        0x08 => c.u64()?,
        0x09 => c.sleb()? as u64,
        0x0a => c.u16()? as i16 as u64,
        0x0b => c.u32()? as i32 as u64,
        _ => return None,
    };
    let mut value = base.wrapping_add(raw);
    if width == 4 {
        value = u64::from(value as u32);
    }
    if encoding & DW_EH_PE_INDIRECT != 0 && raw != 0 {
        value = b.va_pointer(value)?;
    }
    Some(Encoded { raw, value })
}

/// Address of `.eh_frame` as recorded in `.eh_frame_hdr` (the `PT_GNU_EH_FRAME` segment).
pub(crate) fn start_from_hdr(b: &Builder<'_>, hdr_va: u64, hdr_size: u64) -> Option<u64> {
    let hdr = b.va_slice(hdr_va, hdr_size)?;
    let &[version, ptr_encoding, ..] = hdr.get(..4)? else { return None };
    if version != 1 {
        return None;
    }
    let field_va = hdr_va.checked_add(4)?;
    let mut c = Cursor::at(hdr, 4);
    read_encoded(b, &mut c, ptr_encoding, field_va, hdr_va).map(|p| p.value)
}

/// Record header: returns the body range `(id_offset, end)` of the record at `pos`, or `None` at
/// a terminator or when the record leaves the table.
fn record_body(table: &[u8], pos: usize) -> Option<(usize, usize)> {
    let len32 = read::u32(table, pos as u64)?;
    let (body, len) = match len32 {
        0 => return None,
        0xffff_ffff => (pos.checked_add(12)?, usize::try_from(read::u64(table, pos as u64 + 4)?).ok()?),
        n => (pos.checked_add(4)?, n as usize),
    };
    let end = body.checked_add(len)?;
    (end <= table.len() && len >= 4).then_some((body, end))
}

fn parse_cie(b: &Builder<'_>, table: &[u8], table_va: u64, pos: usize, datarel: u64) -> Option<Cie> {
    let (body, end) = record_body(table, pos)?;
    let mut c = Cursor::at(table.get(..end)?, body);
    if c.u32()? != 0 {
        return None; // not a CIE
    }
    let version = c.u8()?;
    if !matches!(version, 1 | 3 | 4) {
        return None;
    }
    let augmentation = c.cstr()?;
    if version == 4 && (u64::from(c.u8()?) != b.word_size() || c.u8()? != 0) {
        return None;
    }
    let mut chars = augmentation;
    if chars.starts_with(b"eh") {
        c.skip(b.word_size())?; // the obsolete EH data word
        chars = chars.get(2..)?;
    }
    c.uleb()?; // code alignment factor
    c.sleb()?; // data alignment factor
    if version == 1 {
        c.u8()?;
    } else {
        c.uleb()?;
    }
    let mut cie = Cie { fde_encoding: 0, lsda_encoding: DW_EH_PE_OMIT, sized_augmentation: false };
    let Some((b'z', rest)) = chars.split_first() else { return Some(cie) };
    cie.sized_augmentation = true;
    let len = usize::try_from(c.uleb()?).ok()?;
    let augmentation_end = c.pos().checked_add(len)?;
    if augmentation_end > end {
        return None;
    }
    let mut c = Cursor::at(table.get(..augmentation_end)?, c.pos());
    for &ch in rest {
        match ch {
            b'R' => cie.fde_encoding = c.u8()?,
            b'L' => cie.lsda_encoding = c.u8()?,
            b'P' => {
                let encoding = c.u8()?;
                // The personality pointer is skipped, not resolved; never dereference it here.
                let field_va = table_va.wrapping_add(c.pos() as u64);
                read_encoded(b, &mut c, encoding & !DW_EH_PE_INDIRECT, field_va, datarel)?;
            }
            b'S' | b'B' | b'G' => {}
            // An unknown letter has data of unknown size; what was read so far still holds
            // because the letters are ordered and `R`/`L` are fixed by the length prefix.
            _ => break,
        }
    }
    Some(cie)
}

/// Walks the CIE/FDE records of `table` (mapped at `table_va`) and pushes one hint per FDE.
///
/// `bounded` tells whether the table length is authoritative (a section header) or just "the rest
/// of the mapping"; only in the first case does parsing continue past a zero terminator.
pub(crate) fn parse(b: &mut Builder<'_>, table: &[u8], table_va: u64, datarel: u64, bounded: bool) {
    let mut cached: Option<(usize, Cie)> = None;
    let mut pos = 0usize;
    let mut skipped = 0u32;
    while pos + 4 <= table.len() {
        let Some((body, end)) = record_body(table, pos) else {
            if read::u32(table, pos as u64) == Some(0) {
                if bounded {
                    pos += 4;
                    continue;
                }
            } else {
                b.warn(Table::Unwind, ".eh_frame record leaves the table", table_va.wrapping_add(pos as u64));
            }
            break;
        };
        let record = pos;
        pos = end;
        let Some(id) = read::u32(table, body as u64) else { break };
        if id == 0 {
            continue; // a CIE; parsed when an FDE refers to it
        }
        // The CIE pointer is the distance back from its own field.
        let Some(cie_pos) = body.checked_sub(id as usize) else {
            skipped += 1;
            continue;
        };
        let cie = match cached {
            Some((at, cie)) if at == cie_pos => Some(cie),
            _ => parse_cie(b, table, table_va, cie_pos, datarel),
        };
        let Some(cie) = cie else {
            skipped += 1;
            continue;
        };
        cached = Some((cie_pos, cie));
        if fde(b, table, table_va, record, body, end, cie, datarel).is_none() {
            skipped += 1;
        }
    }
    if skipped > 0 {
        b.warn(Table::Unwind, "unreadable .eh_frame FDEs skipped", table_va);
    }
}

#[allow(clippy::too_many_arguments)]
fn fde(
    b: &mut Builder<'_>,
    table: &[u8],
    table_va: u64,
    record: usize,
    body: usize,
    end: usize,
    cie: Cie,
    datarel: u64,
) -> Option<()> {
    let mut c = Cursor::at(table.get(..end)?, body + 4);
    let va_of = |c: &Cursor<'_>| table_va.wrapping_add(c.pos() as u64);
    let field_va = va_of(&c);
    let start = read_encoded(b, &mut c, cie.fde_encoding, field_va, datarel)?.value;
    // The range uses the value format of the encoding without its base.
    let size = read_encoded(b, &mut c, cie.fde_encoding & 0x0f, 0, datarel)?.raw;
    let mut lsda = 0;
    let mut instructions = c.pos();
    if cie.sized_augmentation {
        let augmentation_len = usize::try_from(c.uleb()?).ok()?;
        instructions = c.pos().checked_add(augmentation_len)?;
        if instructions > end {
            return None;
        }
        if cie.lsda_encoding != DW_EH_PE_OMIT {
            let mut c = Cursor::at(table.get(..instructions)?, c.pos());
            let field_va = va_of(&c);
            if let Some(p) = read_encoded(b, &mut c, cie.lsda_encoding, field_va, datarel)
                && p.raw != 0
            {
                lsda = p.value;
            }
        }
    }
    // A discarded function leaves an FDE with an empty or unmapped range (linker garbage
    // collection); it describes no code.
    if size == 0 || !b.t.map.is_executable(start) {
        return Some(());
    }
    // A `DW_CFA_def_cfa*` instruction before any location advance: the frame differs from the
    // CIE's initial one already at the first instruction of the range.
    const DEF_CFA: [u8; 6] = [0x0c, 0x0d, 0x0e, 0x0f, 0x12, 0x13];
    let frame_at_start = table.get(instructions).is_some_and(|op| instructions < end && DEF_CFA.contains(op));
    let range_end = start.saturating_add(size);
    if b.word_size() == 4 && range_end > u64::from(u32::MAX) + 1 {
        return None;
    }
    let hint = FuncHint {
        start,
        end: range_end,
        source: HintSource::EhFrame,
        flags: if frame_at_start { HintFlags::FRAME_AT_START } else { HintFlags::NONE },
        unwind: crate::build::NO_INDEX,
    };
    if lsda == 0 {
        b.t.hints.push(hint);
    } else {
        let unwind = UnwindInfo {
            record: table_va.wrapping_add(record as u64),
            handler: 0,
            lsda,
            chain_root: 0,
            prolog_size: 0,
            frame_reg: None,
            frame_offset: 0,
            version: 0,
        };
        b.hint_with_unwind(FuncHint { flags: hint.flags.union(HintFlags::LSDA), ..hint }, unwind);
    }
    Some(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::types::{Abi, Arch, Format, Mapping, Perm};

    const TABLE_VA: u64 = 0x2000;

    /// One mapping: `data` at `TABLE_VA`, plus executable memory at 0x1000..0x2000 behind the
    /// same bytes (FDE targets only need to be executable).
    fn builder(data: &[u8]) -> Builder<'_> {
        let mut b = Builder::new(data, Format::Elf, Arch::X86_64, Abi::SysV);
        let len = data.len() as u64;
        b.set_mappings(vec![
            Mapping {
                va: 0x1000,
                mem_size: 0x1000,
                file_off: 0,
                file_size: len.min(0x1000),
                perm: Perm::R.union(Perm::X),
            },
            Mapping { va: TABLE_VA, mem_size: len, file_off: 0, file_size: len, perm: Perm::R },
        ]);
        b
    }

    fn record(out: &mut Vec<u8>, body: &[u8]) -> usize {
        let at = out.len();
        let padded = (body.len() + 4).next_multiple_of(8) - 4;
        out.extend((padded as u32).to_le_bytes());
        out.extend(body);
        out.resize(at + 4 + padded, 0);
        at
    }

    /// A version-1 CIE with the given augmentation string and augmentation data.
    fn cie(out: &mut Vec<u8>, augmentation: &str, data: &[u8]) -> usize {
        let mut body = vec![0, 0, 0, 0, 1];
        body.extend(augmentation.as_bytes());
        body.extend([0, 1, 0x78, 16]); // NUL, code align 1, data align -8, return column 16
        if augmentation.starts_with('z') {
            body.push(data.len() as u8);
            body.extend(data);
        }
        record(out, &body)
    }

    /// An FDE for `cie` whose fields (after the CIE pointer) are `fields`.
    fn fde(out: &mut Vec<u8>, cie: usize, fields: &[u8]) -> usize {
        let pointer = (out.len() + 4 - cie) as u32;
        let mut body = pointer.to_le_bytes().to_vec();
        body.extend(fields);
        record(out, &body)
    }

    /// A pc-relative 32-bit field at `field_off` of the table that resolves to `target`.
    fn pcrel(field_off: usize, target: u64) -> [u8; 4] {
        (target.wrapping_sub(TABLE_VA + field_off as u64) as u32).to_le_bytes()
    }

    /// `(start, end, flags, LSDA)` per hint.
    type Hint = (u64, u64, HintFlags, u64);

    fn hints(table: &[u8], bounded: bool) -> (Vec<Hint>, Vec<&'static str>) {
        let mut b = builder(table);
        parse(&mut b, table, TABLE_VA, 0x3000, bounded);
        let hints = (b.t.hints.iter())
            .map(|h| (h.start, h.end, h.flags, b.t.unwind.get(h.unwind as usize).map_or(0, |u| u.lsda)))
            .collect();
        (hints, b.t.warnings.iter().map(|w| w.what).collect())
    }

    #[test]
    fn pcrel_sdata4_fdes_with_and_without_lsda() {
        let mut t = Vec::new();
        let plain = cie(&mut t, "zR", &[0x1b]);
        let at = t.len() + 8;
        let mut fields = pcrel(at, 0x1100).to_vec();
        fields.extend([0x40, 0, 0, 0, 0]); // range, empty augmentation
        fde(&mut t, plain, &fields);
        // Personality (indirect pcrel sdata4, never dereferenced), LSDA and FDE encodings.
        let with_lsda = cie(&mut t, "zPLR", &[0x9b, 1, 2, 3, 4, 0x1b, 0x1b]);
        let at = t.len() + 8;
        let mut fields = pcrel(at, 0x1200).to_vec();
        fields.extend([0x10, 0, 0, 0, 4]);
        fields.extend(pcrel(at + 9, 0x2468));
        fde(&mut t, with_lsda, &fields);
        // The same CIE, LSDA field 0: no LSDA.
        let at = t.len() + 8;
        let mut fields = pcrel(at, 0x1300).to_vec();
        fields.extend([0x10, 0, 0, 0, 4, 0, 0, 0, 0]);
        fde(&mut t, with_lsda, &fields);
        t.extend([0; 4]);

        let (hints, warnings) = hints(&t, true);
        assert_eq!(
            hints,
            [
                (0x1100, 0x1140, HintFlags::NONE, 0),
                (0x1200, 0x1210, HintFlags::LSDA, 0x2468),
                (0x1300, 0x1310, HintFlags::NONE, 0),
            ]
        );
        assert_eq!(warnings, [] as [&str; 0]);
    }

    #[test]
    fn frame_at_start_is_read_from_the_first_instruction() {
        let mut t = Vec::new();
        let plain = cie(&mut t, "zR", &[0x1b]);
        // advance_loc 1; def_cfa_offset 16: an ordinary function.
        let at = t.len() + 8;
        let mut fields = pcrel(at, 0x1100).to_vec();
        fields.extend([0x40, 0, 0, 0, 0, 0x41, 0x0e, 0x10]);
        fde(&mut t, plain, &fields);
        // def_cfa_offset 64 before any advance: a part split off a function.
        let at = t.len() + 8;
        let mut fields = pcrel(at, 0x1200).to_vec();
        fields.extend([0x10, 0, 0, 0, 0, 0x0e, 0x40, 0x83, 0x02]);
        fde(&mut t, plain, &fields);
        // The same with an LSDA in front of the instructions.
        let with_lsda = cie(&mut t, "zPLR", &[0x9b, 1, 2, 3, 4, 0x1b, 0x1b]);
        let at = t.len() + 8;
        let mut fields = pcrel(at, 0x1300).to_vec();
        fields.extend([0x10, 0, 0, 0, 4]);
        fields.extend(pcrel(at + 9, 0x2468));
        fields.extend([0x0c, 0x07, 0x20]);
        fde(&mut t, with_lsda, &fields);
        t.extend([0; 4]);

        let (hints, warnings) = hints(&t, true);
        assert_eq!(
            hints,
            [
                (0x1100, 0x1140, HintFlags::NONE, 0),
                (0x1200, 0x1210, HintFlags::FRAME_AT_START, 0),
                (0x1300, 0x1310, HintFlags::LSDA.union(HintFlags::FRAME_AT_START), 0x2468),
            ]
        );
        assert!(warnings.is_empty());
    }

    #[test]
    fn other_encodings_and_cie_layouts() {
        let mut t = Vec::new();
        // No augmentation: absolute 8-byte pointers.
        let absolute = cie(&mut t, "", &[]);
        let mut fields = 0x1400u64.to_le_bytes().to_vec();
        fields.extend(0x20u64.to_le_bytes());
        fde(&mut t, absolute, &fields);
        // ULEB128 start and range.
        let leb = cie(&mut t, "zR", &[0x01]);
        fde(&mut t, leb, &[0x80, 0x2a, 0x30, 0]); // 0x1500, 0x30
        // Data-relative sdata4 (base 0x3000 here), pointing back into the code.
        let datarel = cie(&mut t, "zR", &[0x3b]);
        let mut fields = (0x1600u32.wrapping_sub(0x3000)).to_le_bytes().to_vec();
        fields.extend([0x08, 0, 0, 0, 0]);
        fde(&mut t, datarel, &fields);
        // The obsolete "eh" augmentation carries an extra pointer-sized word.
        let mut body = vec![0, 0, 0, 0, 1, b'e', b'h', 0];
        body.extend([0xee; 8]);
        body.extend([1, 0x78, 16]);
        let eh = record(&mut t, &body);
        let mut fields = 0x1700u64.to_le_bytes().to_vec();
        fields.extend(0x10u64.to_le_bytes());
        fde(&mut t, eh, &fields);
        // Version 3: the return column is a ULEB128. Signal frame flag.
        let v3 = record(&mut t, &[0, 0, 0, 0, 3, b'z', b'R', b'S', 0, 1, 0x78, 0x90, 0x01, 1, 0x1b]);
        let at = t.len() + 8;
        let mut fields = pcrel(at, 0x1800).to_vec();
        fields.extend([0x10, 0, 0, 0, 0]);
        fde(&mut t, v3, &fields);
        // Version 4: address and segment sizes follow the augmentation string.
        let v4 = record(&mut t, &[0, 0, 0, 0, 4, b'z', b'R', 0, 8, 0, 1, 0x78, 16, 1, 0x1b]);
        let at = t.len() + 8;
        let mut fields = pcrel(at, 0x1900).to_vec();
        fields.extend([0x10, 0, 0, 0, 0]);
        fde(&mut t, v4, &fields);
        // 64-bit record length.
        let at = t.len();
        t.extend([0xff; 4]);
        t.extend(20u64.to_le_bytes());
        t.extend(((at + 12 - absolute) as u32).to_le_bytes());
        t.extend(0x1a00u64.to_le_bytes());
        t.extend(0x10u64.to_le_bytes());

        let (hints, warnings) = hints(&t, true);
        let starts: Vec<_> = hints.iter().map(|h| (h.0, h.1 - h.0)).collect();
        assert_eq!(
            starts,
            [
                (0x1400, 0x20),
                (0x1500, 0x30),
                (0x1600, 8),
                (0x1700, 0x10),
                (0x1800, 0x10),
                (0x1900, 0x10),
                (0x1a00, 0x10)
            ]
        );
        assert_eq!(warnings, [] as [&str; 0]);
    }

    #[test]
    fn terminators_empty_ranges_and_damage() {
        let mut t = Vec::new();
        let plain = cie(&mut t, "", &[]);
        let one = |t: &mut Vec<u8>, start: u64, size: u64| {
            let mut fields = start.to_le_bytes().to_vec();
            fields.extend(size.to_le_bytes());
            fde(t, plain, &fields);
        };
        one(&mut t, 0x1100, 0x10);
        one(&mut t, 0x1200, 0); // discarded function: empty range
        one(&mut t, 0x9000, 0x10); // not executable
        let terminator = t.len();
        t.extend([0; 4]);
        one(&mut t, 0x1300, 0x10);

        // A section-bounded table continues after a zero terminator; an unbounded one stops.
        let ranges = |table: &[u8], bounded| hints(table, bounded).0.iter().map(|h| h.0).collect::<Vec<_>>();
        assert_eq!(ranges(&t, true), [0x1100, 0x1300]);
        assert_eq!(ranges(&t, false), [0x1100]);
        assert_eq!(hints(&t, true).1, [] as [&str; 0]);

        // A record longer than the table.
        let mut cut = t[..terminator].to_vec();
        cut.extend(0x1000u32.to_le_bytes());
        cut.extend([0; 8]);
        let (found, warnings) = hints(&cut, true);
        assert_eq!(found.len(), 1);
        assert_eq!(warnings, [".eh_frame record leaves the table"]);

        // An FDE whose CIE pointer leads nowhere, and one that names another FDE as its CIE.
        let mut bad = t[..terminator].to_vec();
        record(&mut bad, &[0xff, 0xff, 0xff, 0x7f, 0, 0, 0, 0, 0, 0, 0, 0]);
        let first_fde = cie(&mut Vec::new(), "", &[]) + 24;
        fde(&mut bad, first_fde, &[0; 16]);
        let (found, warnings) = hints(&bad, true);
        assert_eq!(found.len(), 1);
        assert_eq!(warnings, ["unreadable .eh_frame FDEs skipped"]);
        // A table cut in the middle of a record header.
        assert_eq!(hints(&t[..terminator + 2], true).0.len(), 1);
        assert_eq!(hints(&[], true).0.len(), 0);
    }

    #[test]
    fn eh_frame_hdr_locates_the_table() {
        // version 1, eh_frame_ptr pcrel sdata4, then the pointer: .eh_frame at 0x2100.
        let mut hdr = vec![1, 0x1b, 0x03, 0x3b];
        hdr.extend((0x2100u32 - 0x2004).to_le_bytes());
        hdr.resize(16, 0);
        let b = builder(&hdr);
        assert_eq!(start_from_hdr(&b, TABLE_VA, hdr.len() as u64), Some(0x2100));
        assert_eq!(start_from_hdr(&b, TABLE_VA, 6), None, "pointer extends past the declared header");
        let mut v2 = hdr.clone();
        v2[0] = 2;
        assert_eq!(start_from_hdr(&builder(&v2), TABLE_VA, v2.len() as u64), None);
        assert_eq!(start_from_hdr(&builder(&hdr[..6]), TABLE_VA, hdr.len() as u64), None);
        assert_eq!(start_from_hdr(&b, 0x5000, hdr.len() as u64), None);
    }
}
