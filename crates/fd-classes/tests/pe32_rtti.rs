#[allow(dead_code)]
#[path = "../../fd-image/tests/support/synth.rs"]
mod synth;

use fd_classes::rtti::pe32::{Pmd, Vftable};
use fd_image::{Abi, Arch, Image};
use synth::{PE32_BASE, Pe, PeSection, SCN_CODE, SCN_DATA, SCN_RDATA};

const TEXT: u32 = PE32_BASE + 0x1000;
const RDATA: u32 = PE32_BASE + 0x2000;
const DATA: u32 = PE32_BASE + 0x3000;
const TABLE: u32 = RDATA + 4;
const COL: u32 = RDATA + 0x20;
const PRIMARY_COL: u32 = RDATA + 0x150;
const CHD: u32 = RDATA + 0x50;
const BCA: u32 = RDATA + 0x70;
const ROOT: u32 = RDATA + 0x90;
const BASE: u32 = RDATA + 0xb0;
const CHILD: u32 = RDATA + 0xd0;
const OTHER: u32 = RDATA + 0xf0;
const BASE_CHD: u32 = RDATA + 0x110;
const BASE_BCA: u32 = RDATA + 0x120;
const BASE_ROOT: u32 = RDATA + 0x130;
const ROOT_TD: u32 = DATA;
const BASE_TD: u32 = DATA + 0x20;
const CHILD_TD: u32 = DATA + 0x40;
const OTHER_TD: u32 = DATA + 0x60;

fn put(bytes: &mut [u8], offset: usize, words: &[u32]) {
    for (field, word) in bytes[offset..offset + words.len() * 4].as_chunks_mut::<4>().0.iter_mut().zip(words)
    {
        *field = word.to_le_bytes();
    }
}

fn fixture() -> Pe {
    let mut r = vec![0; 0x200];
    for (va, record) in [
        (TABLE - 4, &[COL, TEXT, TEXT + 1][..]),
        (COL, &[0, 0x24, (-8i32) as u32, ROOT_TD, CHD]),
        // A primary table has its own COL but shares the TypeDescriptor and CHD.
        (RDATA + 0x3c, &[PRIMARY_COL, TEXT + 2]),
        (PRIMARY_COL, &[0, 0, 0, ROOT_TD, CHD]),
        (CHD, &[0, 3, 4, BCA]),
        (BCA, &[ROOT, BASE, CHILD, OTHER]),
        (ROOT, &[ROOT_TD, 3, 0, u32::MAX, 0, 0x40, CHD]),
        (BASE, &[BASE_TD, 1, 0, 4, 8, 0x50, BASE_CHD]),
        (CHILD, &[CHILD_TD, 0, 0, 4, 8, 0x10]),
        (OTHER, &[OTHER_TD, 0, (-4i32) as u32, u32::MAX, 0, 4]),
        (BASE_CHD, &[0, 0, 2, BASE_BCA]),
        (BASE_BCA, &[BASE_ROOT, CHILD]),
        (BASE_ROOT, &[BASE_TD, 1, 0, u32::MAX, 0, 0]),
    ] {
        put(&mut r, (va - RDATA) as usize, record);
    }
    let mut d = vec![0; 0x80];
    for (va, name) in [
        (ROOT_TD, &b".?AVDerived@@\0"[..]),
        (BASE_TD, b".?AUBase@@\0"),
        (CHILD_TD, b".?AVChild@@\0"),
        // Equal spellings are not equal descriptor identities.
        (OTHER_TD, b".?AUBase@@\0"),
    ] {
        let off = (va - DATA) as usize + 8;
        d[off..off + name.len()].copy_from_slice(name);
    }
    Pe::new32(vec![
        PeSection::new(".text", TEXT - PE32_BASE, SCN_CODE, vec![0xc3; 3]),
        PeSection::new(".rdata", RDATA - PE32_BASE, SCN_RDATA, r),
        PeSection::new(".data", DATA - PE32_BASE, SCN_DATA, d),
    ])
}

#[test]
fn pe32_rtti_vftable_reads_absolute_words_and_preserves_dynamic_pmd() {
    let pe = fixture();
    let image = Image::parse(pe.build()).unwrap();
    assert_eq!(image.abi(), Abi::Win32);
    let table = Vftable::read(&image, u64::from(TABLE)).expect("signature-0 table");
    assert_eq!(table.prefix, [u64::from(TEXT), u64::from(TEXT + 1)]);
    let col = table.locator;
    assert_eq!((col.va, col.offset, col.cd_offset, col.hierarchy), (COL.into(), 0x24, -8, CHD.into()));
    assert_eq!((col.ty.va, col.ty.name, col.attributes), (ROOT_TD.into(), ".?AVDerived@@", 3));
    let [root, base, child, other] = &col.bases[..] else { panic!("{:?}", col.bases) };
    assert_eq!((root.ty, root.contained, root.hierarchy), (col.ty, 3, Some(CHD.into())));
    assert_eq!((base.contained, child.contained, base.hierarchy), (1, 0, Some(BASE_CHD.into())));
    assert_eq!(base.pmd, Pmd { mdisp: 0, pdisp: 4, vdisp: 8 });
    assert_eq!(base.pmd.static_offset(), None);
    assert_eq!(other.pmd.static_offset(), Some(-4));
    assert_eq!(base.ty.name, other.ty.name);
    assert_ne!(base.ty.va, other.ty.va);
    let second = Vftable::read(&image, u64::from(RDATA + 0x40)).expect("second table for the same type");
    assert_eq!((second.locator.va, second.locator.offset), (PRIMARY_COL.into(), 0));
    assert_eq!(second.locator.ty, col.ty);
    assert_eq!(second.prefix, [u64::from(TEXT + 2)]);
}

#[test]
fn pe32_rtti_rejects_malformed_records() {
    for (label, va, word) in [
        ("signature 1", COL, 1),
        ("RVA instead of a VA", COL + 12, ROOT_TD - PE32_BASE),
        ("short COL", TABLE - 4, RDATA + 0x1f0),
        ("unaligned COL", TABLE - 4, COL + 1),
        ("non-code slot", TABLE, DATA),
        ("unbacked code", TABLE, TEXT + 3),
        ("wrong CHD signature", CHD, 1),
        ("too many bases", CHD + 8, 4097),
        ("unaligned BCA", CHD + 12, BCA + 1),
        ("short BCA", CHD + 12, RDATA + 0x1fc),
        ("short BCD", BCA + 4, RDATA + 0x1ec),
        ("root identity", ROOT, BASE_TD),
        ("root extent", ROOT + 4, 1),
        ("root backlink", ROOT + 24, BASE_CHD),
        ("subtree escapes intermediate parent", CHILD + 4, 1),
        ("invalid PMD pdisp", BASE + 12, (-2i32) as u32),
        ("null backlink", BASE + 24, 0),
        ("mismatched backlink", BASE + 24, CHD),
        ("mismatched backlink root", BASE_ROOT, CHILD_TD),
        ("writable backlink", BASE + 24, DATA),
    ] {
        let mut pe = fixture();
        let off = (va - RDATA) as usize;
        put(&mut pe.sections[1].data, off, &[word]);
        if label == "unbacked code" {
            pe.sections[0].virtual_size += 1;
        }
        let image = Image::parse(pe.build()).unwrap();
        assert!(Vftable::read(&image, u64::from(TABLE)).is_none(), "{label}");
    }
}

#[test]
fn pe32_rtti_requires_file_backed_read_only_prefix_and_bounded_names() {
    let mut pe = fixture();
    pe.sections[1].flags = SCN_DATA;
    let image = Image::parse(pe.build()).unwrap();
    assert!(Vftable::read(&image, u64::from(TABLE)).is_none());

    let mut pe = fixture();
    // Trim off the name's NUL but leave a mapped zero-fill tail.
    let section = &mut pe.sections[2];
    section.data.truncate(8 + b".?AVDerived@@".len());
    let image = Image::parse(pe.build()).unwrap();
    assert!(Vftable::read(&image, u64::from(TABLE)).is_none());

    let mut pe = fixture();
    pe.sections[2].data[8..14].copy_from_slice(b".?AV@@");
    pe.sections[2].data[14] = 0;
    let image = Image::parse(pe.build()).unwrap();
    assert!(Vftable::read(&image, u64::from(TABLE)).is_none());

    let mut pe = fixture();
    pe.sections[2].data.resize(8 + 4096 + 1, b'A');
    pe.sections[2].data[8 + 4..8 + 4094].fill(b'A');
    pe.sections[2].data[8 + 4094..].copy_from_slice(b"@@\0");
    pe.sections[2].virtual_size = pe.sections[2].data.len() as u32;
    let image = Image::parse(pe.build()).unwrap();
    assert!(Vftable::read(&image, u64::from(TABLE)).is_none());
}

#[test]
fn pe32_rtti_rejects_a_prefix_crossing_sections() {
    let mut pe = fixture();
    let end = RDATA + 0x200;
    put(&mut pe.sections[1].data, 0x1fc, &[COL]);
    pe.section_alignment = 0x200;
    pe.sections.push(PeSection::new(".rdata2", end - PE32_BASE, SCN_RDATA, TEXT.to_le_bytes().to_vec()));
    let image = Image::parse(pe.build()).unwrap();
    assert_eq!(image.read_u32(u64::from(end - 4)), Some(COL));
    assert_eq!(image.read_u32(u64::from(end)), Some(TEXT));
    assert!(Vftable::read(&image, u64::from(end)).is_none());
}

#[test]
fn pe32_rtti_does_not_read_pe32_plus() {
    let pe = Pe::new(fixture().sections);
    let image = Image::parse(pe.build()).unwrap();
    assert_eq!(image.arch(), Arch::X86_64);
    let address_point = image.image_base() + u64::from(TABLE - PE32_BASE);
    assert!(Vftable::read(&image, address_point).is_none());
}

#[test]
#[ignore = "requires the locally inspected Just Cause 2 image; set JC2_EXE"]
fn jc2_pe32_rtti_anchors() {
    let path = std::env::var_os("JC2_EXE").expect("set JC2_EXE");
    let image = Image::open(path).unwrap();
    assert_eq!(image.image_base(), 0x0040_0000);
    assert!(image.pointer_slots().is_empty());
    for (address, col, offset, name, slot, target) in [
        (0xe59fec, 0x1021960, 4, ".?AVCAreaSetsManager@@", 0, 0xa3efb0),
        (0xe3bccc, 0x1001294, 0x38, ".?AVCCheckpointMarker@@", 0, 0xa3adf0),
        (0xe441ac, 0xff5a44, 0xa0, ".?AVCWeapon@@", 10, 0x4ff240),
        (0xe48658, 0xfff8b8, 0x24, ".?AVCCharacterManager@@", 2, 0x76e0f0),
        (0xe3c538, 0xff0b94, 0x30, ".?AVCTimedMessageObject@@", 0, 0xa28d50),
        (0xeb439c, 0xff5728, 0, ".?AVCHandGrenade@@", 0, 0x50a050),
        (0xf269fc, 0x102f824, 0, ".?AVCPhysicsSystem@@", 0, 0x9bd080),
    ] {
        let table = Vftable::read(&image, address).expect(name);
        assert_eq!((table.locator.va, table.locator.offset, table.locator.ty.name), (col, offset, name));
        assert_eq!(image.read_u32(col), Some(0));
        assert_eq!(table.prefix.get(slot).copied(), Some(target), "{name}");
        println!("{address:#010x}: {name} COL={col:#010x} offset={offset:#x} slot[{slot}]={target:#010x}");
    }
    let primary = Vftable::read(&image, 0xeb88dc).unwrap();
    let secondary = Vftable::read(&image, 0xe48658).unwrap();
    assert_eq!(primary.locator.ty.va, 0x106b370);
    assert_eq!(primary.locator.ty, secondary.locator.ty);
    assert_eq!(primary.locator.offset, 0);
    let avatar = Vftable::read(&image, 0xe32704).unwrap();
    assert_eq!((avatar.locator.ty.name, avatar.locator.cd_offset), (".?AVCAvatar@@", 4));
    let base = avatar.locator.bases[1];
    assert_eq!(base.ty.name, ".?AVCRtti@@");
    assert_eq!(base.pmd, Pmd { mdisp: 0, pdisp: 4, vdisp: 4 });
    assert_eq!(base.pmd.static_offset(), None);
    println!("CAvatar -> CRtti retains dynamic PMD {:?}", base.pmd);
}
