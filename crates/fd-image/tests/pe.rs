//! PE loading: the two committed fixtures (lld-linked and GNU-ld-linked) and synthetic images
//! for what neither linker produces here.

mod support;

use fd_image::{
    Abi, Arch, Binding, Bytes, DataKind, EntryKind, Format, FuncletKind, HandlerKind, HintFlags, HintSource,
    Image, LoadError, Perm, SectionKind, SymbolKind, SymbolSource, Table,
};
use support::synth::{self, PE_BASE, Pe, PeSection, SCN_BSS, SCN_CODE, SCN_DATA, SCN_RDATA};
use support::{binutils, fixtures};

const BASE: u64 = PE_BASE;

fn load_fixture(name: &str) -> Image {
    let path = fixtures().join(name);
    let image = Image::open(&path).unwrap_or_else(|e| panic!("{name}: {e}"));
    assert_eq!(image.warnings(), [], "{name}");
    assert_eq!((image.format(), image.arch(), image.abi()), (Format::Pe, Arch::X86_64, Abi::Win64));
    // objdump only understands PE where binutils was built with that target (Debian's is).
    let targets =
        std::process::Command::new("objdump").arg("-i").output().map(|o| o.stdout).unwrap_or_default();
    if String::from_utf8_lossy(&targets).contains("pei-x86-64") {
        let checked = binutils::check_pe(&path, &image);
        println!("{name}: {checked:?}");
    } else {
        eprintln!("skipped: objdump cannot read PE files here, no cross-check of {name}");
    }
    image
}

fn parse(pe: &Pe) -> Image {
    Image::parse(pe.build()).expect("synthetic PE loads")
}

fn warned(image: &Image, table: Table) -> bool {
    image.warnings().iter().any(|w| w.table == table)
}

#[test]
fn lld_fixture() {
    let image = load_fixture("pe-lld.exe");
    assert_eq!(image.image_base(), BASE);

    // Imports: one IAT slot each, no stubs (thunks are found by discovery).
    let imports: Vec<_> = image.imports().map(|i| (i.library, i.name, i.stub, i.delay)).collect();
    let names: Vec<_> = imports.iter().map(|i| i.1).collect();
    assert_eq!(names, ["ExitProcess", "GetStdHandle", "GetTickCount", "WriteFile"]);
    assert!(
        imports
            .iter()
            .all(|&(library, _, stub, delay)| library == "KERNEL32.dll" && stub.is_none() && !delay)
    );
    assert_eq!(image.libraries().collect::<Vec<_>>(), ["KERNEL32.dll"]);
    let exit = image.imports().next().unwrap();
    assert_eq!(image.import_by_slot(exit.slot).map(|i| i.name), Some("ExitProcess"));
    assert_eq!(image.import_by_slot(exit.slot + 4), None);
    assert_eq!(image.read_pointer(exit.slot), None);
    assert_eq!(image.section_at(exit.slot).map(|s| s.name), Some(".rdata"));

    // Exports: a function and a variable, also visible as symbols.
    let exports: Vec<_> = image.exports().map(|e| (e.name, e.ordinal, e.kind, e.forwarder)).collect();
    assert_eq!(
        exports,
        [
            ("exported_add", Some(1), SymbolKind::Function, None),
            ("exported_value", Some(2), SymbolKind::Object, None)
        ]
    );
    let add = image.exports().next().unwrap().va.unwrap();
    let symbol = image.symbol_at(add).unwrap();
    assert_eq!(
        (symbol.name, symbol.kind, symbol.binding, symbol.source),
        ("exported_add", SymbolKind::Function, Binding::Global, SymbolSource::PeExport)
    );

    // Entry points: the entry and the TLS callback.
    let kinds: Vec<_> = image.entry_points().iter().map(|e| e.kind).collect();
    assert_eq!(kinds, [EntryKind::Main, EntryKind::TlsCallback]);
    let callback = image.entry_points()[1].va;
    let tls = image.tls().expect("TLS directory");
    assert_eq!((tls.template_size, tls.mem_size), (8, 8));
    assert_eq!(image.section_at(tls.template_va).map(|s| s.name), Some(".tls"));
    assert_eq!(image.section_at(tls.index_va.unwrap()).map(|s| s.name), Some(".data"));

    // Unwind hints: every function has a RUNTIME_FUNCTION; none is chained.
    let pdata: Vec<_> = image.function_hints().iter().filter(|h| h.source == HintSource::Pdata).collect();
    assert_eq!(pdata.len(), 6);
    assert!(pdata.iter().all(|h| h.is_function_start() && h.end().is_some()));
    assert!(pdata.iter().any(|h| h.start == image.entry().unwrap()));
    assert!(pdata.iter().any(|h| h.start == callback));
    assert!(pdata.iter().any(|h| h.start == add));
    // clang keeps a frame pointer: rbp (register 5), established by the end of the prolog.
    let unwind: Vec<_> = pdata.iter().map(|h| image.unwind_info(h).expect("unwind info")).collect();
    assert!(
        unwind
            .iter()
            .all(|u| u.version == 1 && u.frame_reg == Some(5) && u.handler == 0 && u.chain_root == 0)
    );
    assert!(unwind.iter().all(|u| image.section_at(u.record).is_some_and(|s| s.name == ".rdata")));
    // big_frame allocates 600 bytes: its prolog is longer than `push rbp; mov rbp, rsp`.
    assert!(unwind.iter().any(|u| u.prolog_size > 4));

    // The function-pointer table: three DIR64 relocations into .text, in table order.
    let slots = image.pointer_slots();
    let table: Vec<_> = slots.iter().take(3).collect();
    assert!(table.windows(2).all(|w| w[1].slot == w[0].slot + 8));
    for slot in &table {
        assert!(pdata.iter().any(|h| h.start == slot.target), "{:#x} is a function start", slot.target);
        assert_eq!(image.read_pointer(slot.slot), Some(slot.target));
    }
    assert!(slots.iter().any(|p| p.target == callback), "the TLS callback array is relocated");

    // Sections, mappings, headers.
    let kinds: Vec<_> = image.sections().map(|s| (s.name, s.kind)).collect();
    assert_eq!(
        kinds,
        [
            (".text", SectionKind::Code),
            (".rdata", SectionKind::ReadOnlyData),
            (".buildid", SectionKind::ReadOnlyData),
            (".data", SectionKind::Data),
            (".pdata", SectionKind::ReadOnlyData),
            (".tls", SectionKind::Data),
            (".reloc", SectionKind::Other),
        ]
    );
    assert_eq!(image.bytes_at(BASE, 2), Bytes::Mapped(b"MZ"), "the headers are mapped at the image base");
    assert_eq!(image.mapping_at(BASE).unwrap().perm, Perm::R);
    assert_eq!(image.va_to_file_offset(BASE + 0x1000), Some(0x400));
    assert_eq!(image.file_offset_to_va(0x400), Some(BASE + 0x1000));
    let exec: Vec<_> = image.executable_ranges().collect();
    assert_eq!(exec.len(), 1);
    assert_eq!(exec[0].va, BASE + 0x1000);
    assert!(image.data_ranges().is_empty(), "no directory lives in .text");

    let debug = image.debug_info();
    let codeview = debug.codeview.expect("RSDS record");
    assert_eq!((codeview.pdb_path, codeview.age), ("pe-lld.pdb", 1));
    assert!(codeview.guid.iter().any(|&b| b != 0));
    assert!(!debug.has_dwarf);
    assert_eq!(image.security_cookie(), None);
}

#[test]
fn gnu_ld_fixture_keeps_coff_symbols() {
    let image = load_fixture("pe-gnu.exe");
    let symbol = |name: &str| {
        image
            .symbols()
            .find(|s| s.name == name && s.source == SymbolSource::PeCoff)
            .unwrap_or_else(|| panic!("{name}"))
    };
    let (entry, helper, frame) = (symbol("entry"), symbol("local_helper"), symbol("with_frame"));
    assert_eq!((entry.kind, entry.binding), (SymbolKind::Function, Binding::Global));
    assert_eq!((helper.kind, helper.binding), (SymbolKind::Function, Binding::Local));
    assert_eq!(image.entry(), Some(entry.va));
    assert_eq!(
        (symbol("global_counter").kind, symbol("global_counter").binding),
        (SymbolKind::Object, Binding::Global)
    );
    assert_eq!(
        (symbol("local_data").kind, symbol("local_data").binding),
        (SymbolKind::Object, Binding::Local)
    );
    // Section symbols, the file symbol and absolute linker symbols are not addresses.
    for absent in [".text", ".data", "pe-gnu.c", "__size_of_stack_reserve__", "@feat.00"] {
        assert!(image.symbols().all(|s| s.name != absent), "{absent}");
    }
    // The export is both a COFF symbol and an export-table symbol; the COFF one is preferred.
    let mul = image.exports().next().unwrap();
    assert_eq!((mul.name, mul.va), ("exported_mul", Some(symbol("exported_mul").va)));
    let at: Vec<_> = image.symbols_at(mul.va.unwrap()).map(|s| s.source).collect();
    assert_eq!(at, [SymbolSource::PeCoff, SymbolSource::PeExport]);
    // Function symbols and .pdata agree on the function starts.
    for function in [&entry, &helper, &frame] {
        let sources: Vec<_> =
            image.function_hints_in(function.va..function.va + 1).iter().map(|h| h.source).collect();
        assert_eq!(sources, [HintSource::Pdata, HintSource::Symbol], "{}", function.name);
    }
    // `handlers` is a relocated table of two function pointers.
    let handlers = symbol("handlers").va;
    let targets: Vec<_> = image.pointer_slots_in(handlers..handlers + 16).iter().map(|p| p.target).collect();
    assert_eq!(targets, [helper.va, frame.va]);
    assert_eq!(image.section_by_name(".xdata").map(|s| s.kind), Some(SectionKind::ReadOnlyData));
}

/// `.text` with some code bytes at RVA 0x1000, for images that only need something executable.
fn text() -> PeSection {
    PeSection::new(".text", 0x1000, SCN_CODE, vec![0xc3; 0x100])
}

#[test]
fn imports_by_ordinal_without_lookup_table_and_delay_loaded() {
    let mut r = synth::Bytes::new();
    // Import descriptors: KERNEL32 with a lookup table, WS2_32 with only its address table.
    r.u32(0x2100).u32(0).u32(0).u32(0x2200).u32(0x2140);
    r.u32(0).u32(0).u32(0).u32(0x2210).u32(0x2180);
    r.pad_to(0x80);
    // Delay-import descriptor: attributes, name, module handle, address table, name table.
    r.u32(1).u32(0x2220).u32(0).u32(0x21c0).u32(0x21e0).pad_to(0x100);
    r.u64(0x2230).u64(0x8000_0000_0000_0010).u64(0).pad_to(0x140);
    r.u64(0x2230).u64(0x8000_0000_0000_0010).u64(0).pad_to(0x180);
    r.u64(0x2240).u64(0).pad_to(0x1c0);
    // The delay address table starts out pointing at the load thunk in .text.
    r.u64(BASE + 0x1010).u64(0).pad_to(0x1e0);
    r.u64(0x2250).u64(0).pad_to(0x200);
    r.cstr("KERNEL32.dll").pad_to(0x210).cstr("WS2_32.dll").pad_to(0x220).cstr("USER32.dll").pad_to(0x230);
    r.u16(7).cstr("CreateFileW").pad_to(0x240).u16(0).cstr("recv").pad_to(0x250).u16(0).cstr("MessageBoxA");
    let mut reloc = synth::Bytes::new();
    reloc.u32(0x2000).u32(12).u16(10 << 12 | 0x1c0).u16(0);

    let mut pe = Pe { entry_rva: 0x1000, ..Pe::default() };
    pe.sections = vec![
        text(),
        PeSection::new(".rdata", 0x2000, SCN_RDATA, r.0),
        PeSection::new(".reloc", 0x3000, SCN_RDATA, reloc.0),
    ];
    pe.dirs[1] = (0x2000, 60);
    pe.dirs[13] = (0x2080, 64);
    pe.dirs[5] = (0x3000, 12);
    let image = parse(&pe);
    assert_eq!(image.warnings(), []);

    let imports: Vec<_> =
        image.imports().map(|i| (i.library, i.name, i.ordinal, i.slot - BASE, i.delay)).collect();
    assert_eq!(
        imports,
        [
            ("KERNEL32.dll", "CreateFileW", None, 0x2140, false),
            ("KERNEL32.dll", "", Some(16), 0x2148, false),
            ("WS2_32.dll", "recv", None, 0x2180, false),
            ("USER32.dll", "MessageBoxA", None, 0x21c0, true),
        ]
    );
    assert_eq!(image.libraries().collect::<Vec<_>>(), ["KERNEL32.dll", "WS2_32.dll", "USER32.dll"]);
    assert_eq!(image.import_by_slot(BASE + 0x2148).and_then(|i| i.ordinal), Some(16));
    // The delay slot is relocated (it points at the thunk until first use) and is an import.
    assert_eq!(image.pointer_slot(BASE + 0x21c0), Some(BASE + 0x1010));
    assert_eq!(image.read_pointer(BASE + 0x21c0), None);
    assert!(image.import_by_slot(BASE + 0x21c0).unwrap().delay);
}

#[test]
fn exports_with_forwarder_and_ordinal_only_entry() {
    let mut e = synth::Bytes::new();
    e.pad_to(12).u32(0x3060).u32(5).u32(3).u32(2).u32(0x3028).u32(0x3034).u32(0x303c);
    e.u32(0x1000).u32(0x3070).u32(0x1020); // functions
    e.u32(0x3090).u32(0x3098); // names
    e.u16(0).u16(1).pad_to(0x60); // name ordinals
    e.cstr("test.dll")
        .pad_to(0x70)
        .cstr("NTDLL.RtlAllocateHeap")
        .pad_to(0x90)
        .cstr("alpha")
        .pad_to(0x98)
        .cstr("beta");
    let mut pe = Pe::new(vec![text(), PeSection::new(".edata", 0x3000, SCN_RDATA, e.0)]);
    pe.dirs[0] = (0x3000, 0xa0);
    let image = parse(&pe);
    assert_eq!(image.warnings(), []);
    let exports: Vec<_> = image.exports().map(|e| (e.name, e.va, e.ordinal, e.forwarder, e.kind)).collect();
    assert_eq!(
        exports,
        [
            ("alpha", Some(BASE + 0x1000), Some(5), None, SymbolKind::Function),
            ("beta", None, Some(6), Some("NTDLL.RtlAllocateHeap"), SymbolKind::Other),
            ("", Some(BASE + 0x1020), Some(7), None, SymbolKind::Function),
        ]
    );
    // Only the named export with an address is a symbol.
    let symbols: Vec<_> = image.symbols().map(|s| (s.name, s.va)).collect();
    assert_eq!(symbols, [("alpha", BASE + 0x1000)]);
    assert_eq!(image.entry(), None, "AddressOfEntryPoint is 0: a DLL without an entry point");
}

#[test]
fn unwind_info_handlers_and_chains() {
    let mut pdata = synth::Bytes::new();
    pdata.u32(0x1000).u32(0x1040).u32(0x5000); // primary, with a handler
    pdata.u32(0x1040).u32(0x1060).u32(0x5020); // chained to the first
    pdata.u32(0x1060).u32(0x1080).u32(0x5040); // chained to the second
    pdata.u32(0x1080).u32(0x1090).u32(0x4001); // shares the unwind data of entry 0
    pdata.u32(0x9000_0000).u32(0x9000_0010).u32(0x5000); // stale: not in the image
    pdata.u32(0x10a0).u32(0x10a0).u32(0x5000); // empty range
    pdata.u32(0).u32(0).u32(0); // padding
    let mut xdata = synth::Bytes::new();
    // Version 1, UNW_FLAG_EHANDLER; prolog 8 bytes; 3 unwind codes; frame register rbp, offset 2*16.
    xdata.u8(1 | 1 << 3).u8(8).u8(3).u8(5 | 2 << 4).pad_to(4 + 8).u32(0x1090).u32(0xdead_beef).pad_to(0x20);
    // Version 1, UNW_FLAG_CHAININFO, no codes, then the parent RUNTIME_FUNCTION.
    xdata.u8(1 | 4 << 3).u8(0).u8(0).u8(0).u32(0x1000).u32(0x1040).u32(0x5000).pad_to(0x40);
    xdata.u8(1 | 4 << 3).u8(0).u8(0).u8(0).u32(0x1040).u32(0x1060).u32(0x5020);
    let mut pe = Pe::default();
    let pdata_size = pdata.len() as u32;
    pe.sections = vec![
        text(),
        PeSection::new(".pdata", 0x4000, SCN_RDATA, pdata.0),
        PeSection::new(".xdata", 0x5000, SCN_RDATA, xdata.0),
    ];
    pe.dirs[3] = (0x4000, pdata_size);
    let image = parse(&pe);

    let hints: Vec<_> = image.function_hints().iter().filter(|h| h.source == HintSource::Pdata).collect();
    let ranges: Vec<_> = hints.iter().map(|h| (h.start - BASE, h.end - BASE)).collect();
    assert_eq!(ranges, [(0x1000, 0x1040), (0x1040, 0x1060), (0x1060, 0x1080), (0x1080, 0x1090)]);
    let unwind: Vec<_> = hints.iter().map(|h| *image.unwind_info(h).unwrap()).collect();

    assert_eq!(hints[0].flags, HintFlags::HANDLER);
    assert!(hints[0].is_function_start());
    let primary = unwind[0];
    assert_eq!(
        (primary.record, primary.handler, primary.lsda),
        (BASE + 0x5000, BASE + 0x1090, BASE + 0x5010)
    );
    assert_eq!(
        (primary.version, primary.prolog_size, primary.frame_reg, primary.frame_offset),
        (1, 8, Some(5), 32)
    );
    assert_eq!(image.read_u32(primary.lsda), Some(0xdead_beef), "the handler data follows the handler RVA");

    for chained in [1, 2] {
        assert_eq!(hints[chained].flags, HintFlags::CHAINED);
        assert!(!hints[chained].is_function_start());
        assert_eq!(unwind[chained].chain_root, BASE + 0x1000, "chains resolve to the primary entry");
        assert_eq!((unwind[chained].handler, unwind[chained].frame_reg), (0, None));
    }
    // An odd unwind RVA names another RUNTIME_FUNCTION whose unwind data is shared.
    assert_eq!(
        (hints[3].flags, unwind[3].record, unwind[3].handler),
        (HintFlags::HANDLER, BASE + 0x5000, BASE + 0x1090)
    );

    let warnings: Vec<_> = image.warnings().iter().map(|w| (w.table, w.count)).collect();
    assert_eq!(
        warnings,
        [(Table::Unwind, 1)],
        "the two bad entries are reported once: {:?}",
        image.warnings()
    );
}

#[test]
fn unwind_chain_loops_end() {
    // Two chained entries that name each other as parent.
    let mut pdata = synth::Bytes::new();
    pdata.u32(0x1000).u32(0x1010).u32(0x5000).u32(0x1010).u32(0x1020).u32(0x5020);
    let mut xdata = synth::Bytes::new();
    xdata.u8(1 | 4 << 3).u8(0).u8(0).u8(0).u32(0x1010).u32(0x1020).u32(0x5020).pad_to(0x20);
    xdata.u8(1 | 4 << 3).u8(0).u8(0).u8(0).u32(0x1000).u32(0x1010).u32(0x5000);
    let mut pe = Pe::new(vec![
        text(),
        PeSection::new(".pdata", 0x4000, SCN_RDATA, pdata.0),
        PeSection::new(".xdata", 0x5000, SCN_RDATA, xdata.0),
    ]);
    pe.dirs[3] = (0x4000, 24);
    let image = parse(&pe);
    let hints = image.function_hints();
    assert_eq!(hints.len(), 2);
    assert!(
        hints.iter().all(|h| h.flags == HintFlags::CHAINED && image.unwind_info(h).unwrap().chain_root == 0)
    );
    assert!(warned(&image, Table::Unwind));
}

#[test]
fn pe32_load_config_security_cookie_requires_both_sizes_and_file_backing() {
    let cookie = synth::PE32_BASE + 0x3000;
    for (directory_size, config_size, backed_size, pointer, expected) in [
        (0x40, 0x48, 0x40, cookie, Some(u64::from(cookie))),
        (0x3f, 0x48, 0x40, cookie, None),
        (0x40, 0x3f, 0x40, cookie, None),
        (0x40, 0x48, 0x3f, cookie, None),
        (0x40, 0x48, 0x40, 0, None),
        (0x40, 0x48, 0x40, synth::PE32_BASE + 0x1000, None),
        (0x40, 0x48, 0x40, synth::PE32_BASE + 0x4000, None),
    ] {
        let mut config = synth::Bytes::new();
        config.u32(config_size).pad_to(0x3c).u32(pointer);
        let mut config = PeSection::new(".rdata", 0x2000, SCN_RDATA, config.0);
        config.raw_size = Some(backed_size);
        let mut pe = Pe::new32(vec![text(), config, PeSection::new(".data", 0x3000, SCN_DATA, vec![0; 4])]);
        pe.dirs[10] = (0x2000, directory_size);
        let image = parse(&pe);
        assert_eq!(image.security_cookie(), expected);
        assert_eq!(image.guard_slots(), [None, None]);
        assert!(image.function_hints().is_empty());
    }
}

#[test]
fn control_flow_guard_table_and_security_cookie() {
    let mut r = synth::Bytes::new();
    r.u32(0x100).pad_to(0x58).u64(BASE + 0x6000);
    // Control Flow Guard's check and dispatch function slots.
    r.pad_to(0x70).u64(BASE + 0x6008).u64(BASE + 0x6010);
    r.pad_to(0x80).u64(BASE + 0x2200).u64(4);
    // Guard flags: function table present, one extra metadata byte per entry.
    r.u32(0x0000_0400 | 1 << 28).pad_to(0x200);
    for (rva, metadata) in [(0x1000u32, 0u8), (0x1020, 1), (0x1040, 2), (0x8000, 0)] {
        r.u32(rva).u8(metadata);
    }
    let mut pe = Pe::new(vec![
        text(),
        PeSection::new(".rdata", 0x2000, SCN_RDATA, r.0),
        PeSection::new(".data", 0x6000, SCN_DATA, vec![0; 16]),
    ]);
    pe.dirs[10] = (0x2000, 0x100);
    let image = parse(&pe);
    assert_eq!(image.warnings(), []);
    assert_eq!(image.security_cookie(), Some(BASE + 0x6000));
    assert_eq!(image.guard_slots(), [Some(BASE + 0x6008), Some(BASE + 0x6010)]);
    let guard: Vec<_> = image.function_hints().iter().map(|h| (h.start - BASE, h.end(), h.source)).collect();
    // The entry outside executable memory is dropped.
    assert_eq!(
        guard,
        [
            (0x1000, None, HintSource::CfGuard),
            (0x1020, None, HintSource::CfGuard),
            (0x1040, None, HintSource::CfGuard)
        ]
    );

    // An old, short load configuration has neither field.
    let mut short = pe.clone();
    short.sections[1].data[..4].copy_from_slice(&0x50u32.to_le_bytes());
    let image = parse(&short);
    assert_eq!((image.security_cookie(), image.function_hints().len()), (None, 0));
    assert_eq!(image.guard_slots(), [None, None]);
}

#[test]
fn directories_inside_code_sections_are_data_ranges() {
    // An old-style image: the import tables live in .text, after the code.
    let mut t = synth::Bytes::new();
    t.bytes(&[0xc3; 0x40]).pad_to(0x100);
    t.u32(0x1140).u32(0).u32(0).u32(0x1180).u32(0x1160).pad_to(0x140);
    t.u64(0x1190).u64(0).pad_to(0x160).u64(0x1190).u64(0).pad_to(0x180);
    t.cstr("msvcrt.dll").pad_to(0x190).u16(0).cstr("exit").pad_to(0x200);
    let mut pe = Pe { entry_rva: 0x1000, ..Pe::default() };
    pe.sections = vec![PeSection::new(".text", 0x1000, SCN_CODE | 0x8000_0000, t.0)];
    pe.dirs[1] = (0x1100, 40);
    pe.dirs[12] = (0x1160, 16);
    let image = parse(&pe);
    assert_eq!(image.warnings(), []);
    assert_eq!(image.imports().map(|i| (i.library, i.name)).collect::<Vec<_>>(), [("msvcrt.dll", "exit")]);
    let ranges: Vec<_> = image.data_ranges().iter().map(|r| (r.va - BASE, r.size, r.kind)).collect();
    let d = DataKind::PeDirectory;
    assert_eq!(
        ranges,
        [(0x1100, 40, d), (0x1140, 16, d), (0x1160, 16, d), (0x1180, 11, d), (0x1190, 7, d)],
        "descriptors, lookup table, address table, DLL name, hint and name"
    );
    assert!(ranges.iter().all(|&(rva, ..)| rva >= 0x1040), "the code itself is not covered");
}

#[test]
fn coff_symbols_and_long_section_names() {
    let mut strings = synth::Bytes::new();
    strings.cstr(".debug_info"); // at offset 4: the first 4 bytes of the table are its size
    let long_name = strings.len() as u32 + 4;
    strings.cstr("a_rather_long_function_name");
    let mut symbols = Vec::new();
    symbols.extend(synth::coff_symbol(Ok(".text"), 0, 1, 0, 3, 1)); // section symbol
    symbols.extend([0u8; 18]); // its auxiliary record
    symbols.extend(synth::coff_symbol(Ok("main"), 0x10, 1, 0x20, 2, 0));
    symbols.extend(synth::coff_symbol(Err(long_name), 0x20, 1, 0x20, 3, 0));
    symbols.extend(synth::coff_symbol(Ok("counter"), 4, 2, 0, 2, 0));
    symbols.extend(synth::coff_symbol(Ok("label"), 0x30, 1, 0, 6, 0));
    symbols.extend(synth::coff_symbol(Ok("imported"), 0, 0, 0x20, 2, 0)); // undefined
    symbols.extend(synth::coff_symbol(Ok("absolute"), 0x1234, -1, 0, 2, 0));
    symbols.extend(synth::coff_symbol(Ok(".file"), 0, -2, 0, 103, 1));
    symbols.extend(*b"source.c\0\0\0\0\0\0\0\0\0\0");
    symbols.extend(synth::coff_symbol(Ok("eightchr"), 0x40, 1, 0x20, 2, 0)); // fills the name field
    symbols.extend(synth::coff_symbol(Err(0x7fff_0000), 0x50, 1, 0x20, 2, 0)); // name outside the table
    let mut pe = Pe { coff_symbols: symbols, coff_strings: strings.0, ..Pe::default() };
    pe.sections = vec![
        text(),
        PeSection::new(".data", 0x2000, SCN_DATA, vec![0; 16]),
        PeSection::new("/4", 0x3000, SCN_RDATA | 0x0200_0000, vec![1; 16]),
    ];
    let image = parse(&pe);

    let symbols: Vec<_> =
        image.symbols().map(|s| (s.name, s.va - BASE, s.kind, s.binding, s.source)).collect();
    let coff = SymbolSource::PeCoff;
    assert_eq!(
        symbols,
        [
            ("main", 0x1010, SymbolKind::Function, Binding::Global, coff),
            ("a_rather_long_function_name", 0x1020, SymbolKind::Function, Binding::Local, coff),
            ("label", 0x1030, SymbolKind::Other, Binding::Local, coff),
            ("eightchr", 0x1040, SymbolKind::Function, Binding::Global, coff),
            ("counter", 0x2004, SymbolKind::Object, Binding::Global, coff),
        ]
    );
    assert!(warned(&image, Table::Symbols), "the symbol with an unreadable name is reported");
    let hints: Vec<_> = image.function_hints().iter().map(|h| (h.start - BASE, h.source)).collect();
    assert_eq!(
        hints,
        [(0x1010, HintSource::Symbol), (0x1020, HintSource::Symbol), (0x1040, HintSource::Symbol)]
    );
    assert_eq!(image.sections().map(|s| s.name).collect::<Vec<_>>(), [".text", ".data", ".debug_info"]);
    assert_eq!(image.section_by_name(".debug_info").unwrap().kind, SectionKind::Other, "discardable");
    assert!(image.debug_info().has_dwarf);
}

#[test]
fn odd_section_layouts_load() {
    // Overlapping: the second section lies inside the first.
    let pe = Pe::new(vec![
        PeSection { virtual_size: 0x2000, ..PeSection::new(".a", 0x1000, SCN_CODE, vec![0x90; 0x200]) },
        PeSection::new(".b", 0x2000, SCN_DATA, vec![0x11; 0x200]),
        PeSection::new(".c", 0x2800, SCN_DATA, vec![0x22; 0x1000]),
    ]);
    let image = parse(&pe);
    assert!(warned(&image, Table::Mappings));
    assert_eq!(image.sections().len(), 3, "sections are reported as the file has them");
    let maps: Vec<_> = image.mappings().iter().map(|m| (m.va - BASE, m.mem_size)).collect();
    assert_eq!(maps, [(0, 0x400), (0x1000, 0x2000), (0x3000, 0x800)], "disjoint, lowest address first");
    assert_eq!(image.read_u8(BASE + 0x2000), Some(0), "the zero-fill of .a, not .b");
    assert_eq!(image.read_u8(BASE + 0x3000), Some(0x22), "the part of .c that .a does not cover");
    assert_eq!(image.va_to_file_offset(BASE + 0x3000), Some(0x800 + 0x800));

    // Out of order in the section table.
    let pe = Pe::new(vec![
        PeSection::new(".late", 0x3000, SCN_DATA, vec![3; 0x10]),
        PeSection::new(".early", 0x1000, SCN_CODE, vec![1; 0x10]),
    ]);
    let image = parse(&pe);
    assert_eq!(image.warnings(), []);
    assert_eq!(image.mappings().iter().map(|m| m.va - BASE).collect::<Vec<_>>(), [0, 0x1000, 0x3000]);
    assert_eq!(image.sections().map(|s| s.name).collect::<Vec<_>>(), [".late", ".early"]);
    assert_eq!((image.read_u8(BASE + 0x1000), image.read_u8(BASE + 0x3000)), (Some(1), Some(3)));
    assert_eq!(image.section_at(BASE + 0x3008).map(|s| s.name), Some(".late"));

    // Raw data past the end of the file: mapped, but its bytes do not exist.
    let pe = Pe::new(vec![
        text(),
        PeSection { raw_ptr: Some(0x10_0000), ..PeSection::new(".gone", 0x2000, SCN_DATA, vec![0; 0x200]) },
    ]);
    let image = parse(&pe);
    assert_eq!(image.bytes_at(BASE + 0x2000, 4), Bytes::Truncated);
    assert_eq!(image.read_u32(BASE + 0x2000), None);
    assert_eq!(image.bytes_from(BASE + 0x2000), None);
    assert_eq!(image.bytes_at(BASE + 0x1000, 1), Bytes::Mapped(&[0xc3]));

    // SizeOfRawData larger than VirtualSize: only VirtualSize bytes are mapped.
    let pe = Pe::new(vec![PeSection {
        virtual_size: 0x10,
        ..PeSection::new(".text", 0x1000, SCN_CODE, vec![0xcc; 0x200])
    }]);
    let image = parse(&pe);
    assert_eq!(image.bytes_at(BASE + 0x1000, 0x10), Bytes::Mapped(&[0xcc; 0x10]));
    assert_eq!(image.bytes_at(BASE + 0x1000, 0x11), Bytes::Unmapped);
    assert_eq!(image.executable_ranges().map(|r| r.bytes.len()).collect::<Vec<_>>(), [0x10]);

    // VirtualSize larger than SizeOfRawData: the rest is zero-fill.
    let pe = Pe::new(vec![PeSection {
        virtual_size: 0x3000,
        ..PeSection::new(".data", 0x1000, SCN_DATA, vec![0xab; 0x200])
    }]);
    let image = parse(&pe);
    assert_eq!(image.bytes_at(BASE + 0x11fe, 4), Bytes::MappedThenZero(&[0xab, 0xab]));
    assert_eq!(image.read_u32(BASE + 0x11fe), Some(0xabab));
    assert_eq!(image.bytes_at(BASE + 0x1200, 0x2e00), Bytes::ZeroFill);
    assert_eq!(image.bytes_at(BASE + 0x3fff, 2), Bytes::Unmapped);
    assert_eq!(image.bytes_from(BASE + 0x11f0).map(<[u8]>::len), Some(0x10));
    assert_eq!(image.bytes_from(BASE + 0x1200), None);

    // VirtualSize 0: the loader uses the raw size.
    let pe = Pe::new(vec![PeSection {
        virtual_size: 0,
        ..PeSection::new(".text", 0x1000, SCN_CODE, vec![0x90; 0x200])
    }]);
    let image = parse(&pe);
    assert_eq!(image.mapping_at(BASE + 0x1000).map(|m| m.mem_size), Some(0x200));

    // A raw pointer that is not sector-aligned is rounded down, as the loader does.
    let pe = Pe::new(vec![PeSection {
        raw_ptr: Some(0x400 + 0x1f0),
        ..PeSection::new(".text", 0x1000, SCN_CODE, vec![0x90; 0x200])
    }]);
    let image = parse(&pe);
    assert_eq!(image.va_to_file_offset(BASE + 0x1000), Some(0x400));

    // A bss section: no file bytes at all.
    let pe = Pe::new(vec![
        text(),
        PeSection { virtual_size: 0x500, ..PeSection::new(".bss", 0x2000, SCN_BSS, Vec::new()) },
    ]);
    let image = parse(&pe);
    assert_eq!(image.section_by_name(".bss").map(|s| (s.kind, s.file_size)), Some((SectionKind::Bss, 0)));
    assert_eq!(image.bytes_at(BASE + 0x2000, 0x500), Bytes::ZeroFill);
    assert_eq!(image.va_to_file_offset(BASE + 0x2000), None);
}

#[test]
fn packed_layout_with_empty_text_and_code_in_an_unnamed_section() {
    // What a packer leaves: `.text` reserved but empty, the real code in a nameless
    // writable+executable section that also holds the entry point.
    let mut pe = Pe { entry_rva: 0x5010, ..Pe::default() };
    pe.sections = vec![
        PeSection { virtual_size: 0, ..PeSection::new(".text", 0x1000, SCN_CODE, Vec::new()) },
        PeSection {
            virtual_size: 0x4000,
            ..PeSection::new("UPX0", 0x1000, SCN_BSS | 0x2000_0000, Vec::new())
        },
        PeSection::new("", 0x5000, 0xe000_0040, vec![0x90; 0x300]),
    ];
    let image = parse(&pe);
    assert_eq!(image.warnings(), []);
    assert_eq!(image.entry(), Some(BASE + 0x5010));
    assert_eq!(
        image.sections().map(|s| (s.name, s.size)).collect::<Vec<_>>(),
        [(".text", 0), ("UPX0", 0x4000), ("", 0x300)]
    );
    let unnamed = image.section_at(BASE + 0x5010).unwrap();
    assert_eq!(
        (unnamed.name, unnamed.kind, unnamed.perm),
        ("", SectionKind::Code, Perm::R.union(Perm::W).union(Perm::X))
    );
    // Executable zero-fill (where the packer will unpack to) has no bytes to decode.
    let exec: Vec<_> = image.executable_ranges().map(|r| (r.va - BASE, r.bytes.len())).collect();
    assert_eq!(exec, [(0x5000, 0x300)]);
    assert!(image.is_executable(BASE + 0x1000));
    assert_eq!(image.bytes_at(BASE + 0x1000, 16), Bytes::ZeroFill);
    assert_eq!(
        image.section_at(BASE + 0x1000).map(|s| s.name),
        Some("UPX0"),
        "the empty .text claims no address"
    );
}

#[test]
fn entry_point_outside_executable_memory_is_kept_with_a_warning() {
    let mut pe = Pe { entry_rva: 0x2000, ..Pe::default() };
    pe.sections = vec![text(), PeSection::new(".data", 0x2000, SCN_DATA, vec![0xc3; 16])];
    let image = parse(&pe);
    assert_eq!(image.entry(), Some(BASE + 0x2000));
    assert!(warned(&image, Table::Entries));

    let image = parse(&Pe { entry_rva: 0x9000, sections: vec![text()], ..Pe::default() });
    assert_eq!(image.entry(), None, "an unmapped entry point is not an address");
    assert!(warned(&image, Table::Entries));
}

#[test]
fn unsupported_and_malformed_files_are_named() {
    let unsupported = |bytes: Vec<u8>| match Image::parse(bytes) {
        Err(LoadError::Unsupported { found }) => found,
        other => panic!("expected Unsupported, got {other:?}"),
    };
    let pe32_amd64 = Pe { machine: 0x8664, ..Pe::new32(vec![text()]) };
    assert_eq!(unsupported(pe32_amd64.build()), "PE32 (32-bit) image for x86-64");
    let pe64_i386 = Pe { machine: 0x14c, ..Pe::new(vec![text()]) };
    assert_eq!(unsupported(pe64_i386.build()), "PE32+ image for x86");
    let arm = Pe { machine: 0xaa64, sections: vec![text()], ..Pe::default() };
    assert_eq!(unsupported(arm.build()), "PE32+ image for ARM64");
    let mut dos = vec![0u8; 0x80];
    dos[..2].copy_from_slice(b"MZ");
    assert!(unsupported(dos).contains("without a PE header"));
    assert!(unsupported(b"MZ".to_vec()).contains("without a PE header"));

    let good = Pe { sections: vec![text()], ..Pe::default() }.build();
    let malformed = |bytes: &[u8]| match Image::parse(bytes.to_vec()) {
        Err(LoadError::Malformed { what, .. }) => what,
        other => panic!("expected Malformed, got {other:?}"),
    };
    assert_eq!(malformed(&good[..0x50]), "COFF header truncated");
    assert_eq!(malformed(&good[..0x60]), "optional header truncated");
    let mut bad_magic = good.clone();
    bad_magic[0x58..0x5a].copy_from_slice(&[0x07, 0x01]);
    assert_eq!(malformed(&bad_magic), "unknown optional header magic");
    // The error message says what is supported.
    let message = Image::parse(arm.build()).unwrap_err().to_string();
    assert!(message.contains("ARM64") && message.contains("PE and ELF x86/x86-64"), "{message}");
}

#[test]
fn broken_optional_tables_cost_a_warning_not_the_image() {
    let good = support::fixture("pe-lld.exe");
    let reference = Image::parse(good.clone()).unwrap();
    // The data directories start 112 bytes into the optional header; entry i is at +8 * i.
    let pe_off = u32::from_le_bytes(good[0x3c..0x40].try_into().unwrap()) as usize;
    let dir = |index: usize| pe_off + 24 + 112 + 8 * index;
    let patch = |index: usize, rva: u32, size: u32| {
        let mut bytes = good.clone();
        bytes[dir(index)..dir(index) + 4].copy_from_slice(&rva.to_le_bytes());
        bytes[dir(index) + 4..dir(index) + 8].copy_from_slice(&size.to_le_bytes());
        Image::parse(bytes).expect("still loads")
    };
    let intact = |image: &Image| {
        assert_eq!(image.mappings(), reference.mappings());
        assert_eq!(image.sections().len(), reference.sections().len());
        assert_eq!(image.entry(), reference.entry());
    };

    let image = patch(1, 0x7fff_0000, 0x100); // imports nowhere
    intact(&image);
    assert!(warned(&image, Table::Imports));
    assert_eq!(image.imports().len(), 0);
    assert_eq!(image.exports().len(), 2, "the other tables are unaffected");
    assert_eq!(image.function_hints().len(), reference.function_hints().len());

    let image = patch(0, 0x7fff_0000, 0x100); // exports nowhere
    intact(&image);
    assert!(warned(&image, Table::Exports));
    assert_eq!((image.exports().len(), image.imports().len()), (0, 4));

    let image = patch(3, 0x1000, 0x146); // .pdata directory pointing at code
    intact(&image);
    assert_eq!(image.imports().len(), 4);

    let image = patch(5, 0x2000, 0x1d8); // base relocations pointing at .rdata
    intact(&image);

    let image = patch(9, 0x7fff_0000, 0x28); // TLS directory nowhere
    intact(&image);
    assert!(warned(&image, Table::Tls));
    assert_eq!(image.tls(), None);
    assert_eq!(image.entry_points().len(), 1);

    let image = patch(6, 0x1000, 0x1c * 3); // debug directory pointing at code
    intact(&image);
    assert_eq!(image.imports().len(), 4);

    // Export directory with absurd counts: nothing is allocated for them.
    let export_rva = u32::from_le_bytes(good[dir(0)..dir(0) + 4].try_into().unwrap());
    let export_off = reference.va_to_file_offset(BASE + export_rva as u64).unwrap() as usize;
    let mut bytes = good.clone();
    bytes[export_off + 20..export_off + 28].fill(0xff);
    let image = Image::parse(bytes).unwrap();
    intact(&image);
    assert!(warned(&image, Table::Exports));
    assert_eq!(image.exports().len(), 0);
}

/// The MSVC exception-handling data a handler is given names the funclets: FH4 (compressed),
/// FH3 (with its magic) and SEH scope tables; `__GSHandlerCheck`'s cookie offset is none of
/// them. A handler whose records do not all parse is not classified.
#[test]
fn msvc_exception_handler_data_names_the_funclets() {
    let build = |broken: bool| {
        let mut pdata = synth::Bytes::new();
        for (start, unwind) in [(0x1000, 0x5000), (0x1100, 0x5010), (0x1200, 0x5020), (0x1300, 0x5060)] {
            pdata.u32(start).u32(start + 0x40).u32(unwind);
        }
        if broken {
            pdata.u32(0x1400).u32(0x1440).u32(0x5070);
        }
        let mut x = synth::Bytes::new();
        let ehandler = 1 | 1 << 3;
        x.u8(ehandler).u8(0).u8(0).u8(0).u32(0x1f00).u32(0x5100); // FH4
        x.pad_to(0x10).u8(ehandler).u8(0).u8(0).u8(0).u32(0x1f10).u32(0x5200); // FH3
        x.pad_to(0x20).u8(ehandler).u8(0).u8(0).u8(0).u32(0x1f20).u32(2); // SEH, two scopes
        x.u32(0x1200).u32(0x1210).u32(0x1850).u32(0x1210); // filter, __except body
        x.u32(0x1200).u32(0x1220).u32(0x1860).u32(0); // __finally
        x.pad_to(0x60).u8(ehandler).u8(0).u8(0).u8(0).u32(0x1f30).u32(0x48); // GS cookie offset
        x.pad_to(0x70).u8(ehandler).u8(0).u8(0).u8(0).u32(0x1f00).u32(0x1000); // FH4 data in code
        // FuncInfo4: unwind map and try-block map present.
        x.pad_to(0x100).u8(0x18).u32(0x5140).u32(0x5160).u32(0x5180);
        // Unwind map: 2 entries, a destructor with its frame offset 0x20, then a funclet.
        x.pad_to(0x140).u8(2 << 1).u8(1 << 1).u32(0x1820).u8(0x20 << 1).u8(3 << 1).u32(0x1810);
        // Try-block map: 1 entry (0, 0, 1), handlers at 0x5170: one, the catch funclet.
        x.pad_to(0x160).u8(1 << 1).u8(0).u8(0).u8(1 << 1).u32(0x5170);
        x.pad_to(0x170).u8(1 << 1).u8(0).u32(0x1800);
        // IP-to-state map: 2 entries.
        x.pad_to(0x180).u8(2 << 1).u8(0x10 << 1).u8(1 << 1).u8(0x10 << 1).u8(0);
        // FuncInfo (FH3) with one unwind entry and one try block of one catch.
        x.pad_to(0x200).u32(0x1993_0522).u32(1).u32(0x5240).u32(1).u32(0x5250);
        x.u32(0).u32(0).u32(0).u32(0).u32(0);
        x.pad_to(0x240).u32(u32::MAX).u32(0x1840);
        x.pad_to(0x250).u32(0).u32(0).u32(1).u32(1).u32(0x5270);
        x.pad_to(0x270).u32(0).u32(0).u32(0).u32(0x1830).u32(0x38);
        let mut pe = Pe::default();
        let pdata_size = pdata.len() as u32;
        pe.sections = vec![
            PeSection::new(".text", 0x1000, SCN_CODE, vec![0xcc; 0x1000]),
            PeSection::new(".pdata", 0x4000, SCN_RDATA, pdata.0),
            PeSection::new(".rdata", 0x5000, SCN_RDATA, x.0),
        ];
        pe.dirs[3] = (0x4000, pdata_size);
        parse(&pe)
    };
    let image = build(false);
    let handlers: Vec<_> =
        image.exception_handlers().iter().map(|h| (h.va - BASE, h.kind, h.functions)).collect();
    assert_eq!(
        handlers,
        [(0x1f00, HandlerKind::CxxFh4, 1), (0x1f10, HandlerKind::CxxFh3, 1), (0x1f20, HandlerKind::Seh, 1)]
    );
    let funclets: Vec<_> =
        image.funclets().iter().map(|f| (f.start - BASE, f.kind, f.parent - BASE)).collect();
    assert_eq!(
        funclets,
        [
            (0x1800, FuncletKind::Catch, 0x1000),
            (0x1810, FuncletKind::Unwind, 0x1000),
            (0x1830, FuncletKind::Catch, 0x1100),
            (0x1840, FuncletKind::Unwind, 0x1100),
            (0x1850, FuncletKind::SehFilter, 0x1200),
            (0x1860, FuncletKind::SehFinally, 0x1200),
        ]
    );
    assert_eq!(image.funclet_at(BASE + 0x1810).map(|f| f.parent), Some(BASE + 0x1000));
    assert_eq!(image.funclet_at(BASE + 0x1820), None, "a destructor named with its object is no funclet");
    // A second FH4 record whose data does not parse: the handler is not classified.
    let image = build(true);
    assert!(image.exception_handlers().iter().all(|h| h.va != BASE + 0x1f00));
    assert!(image.funclets().iter().all(|f| f.parent != BASE + 0x1000));
}

#[test]
fn pe32_thunks_highlow_tls_and_raw_pointer_width() {
    let pe = synth::pe32_imports_tls_relocs();
    let image = parse(&pe);
    let base = u64::from(synth::PE32_BASE);
    let va = |rva| base + rva;
    assert_eq!(image.warnings(), []);
    assert_eq!((image.format(), image.arch(), image.abi()), (Format::Pe, Arch::X86, Abi::Win32));
    assert_eq!((image.arch().x86_bitness(), image.pointer_size()), (Some(32), 4));
    assert_eq!(image.image_base(), base);
    let imports: Vec<_> = image.imports().map(|i| (i.library, i.name, i.ordinal, i.slot, i.delay)).collect();
    assert_eq!(
        imports,
        [
            ("KERNEL32.dll", "CreateFileW", None, va(0x2090), false),
            ("KERNEL32.dll", "", Some(16), va(0x2094), false),
            ("USER32.dll", "MessageBoxA", None, va(0x20b0), true),
            ("USER32.dll", "", Some(32), va(0x20b4), true),
        ]
    );
    for (_, _, _, slot, _) in imports {
        assert_eq!(image.read_pointer(slot), None);
    }
    assert_eq!(image.pointer_slot(va(0x20b0)), Some(va(0x1010)), "import takes precedence over HIGHLOW");
    assert_eq!(image.pointer_slot(va(0x20e0)), Some(va(0x1030)));
    assert_eq!(image.pointer_slot(va(0x20e4)), Some(va(0x1040)));
    assert_eq!(image.read_pointer(va(0x2100)), Some(0x1122_3344));
    assert_eq!(image.read_u64(va(0x2100)), Some(0x5566_7788_1122_3344));
    let tls = image.tls().unwrap();
    assert_eq!(
        (tls.template_va, tls.template_size, tls.mem_size, tls.align, tls.index_va),
        (va(0x2100), 4, 16, 4, Some(va(0x2108)))
    );
    assert_eq!(
        image.entry_points().iter().map(|e| (e.va, e.kind)).collect::<Vec<_>>(),
        [
            (va(0x1000), EntryKind::Main),
            (va(0x1030), EntryKind::TlsCallback),
            (va(0x1040), EntryKind::TlsCallback),
        ]
    );

    // The older delay-load directory encodes descriptor pointers and name thunks as VAs.
    let mut old = pe.clone();
    let mut rdata = synth::Bytes(std::mem::take(&mut old.sections[1].data));
    rdata.put_u32(0x40, 0);
    for (offset, rva) in [(0x44, 0x2210), (0x4c, 0x20b0), (0x50, 0x20a0), (0xa0, 0x2230)] {
        rdata.put_u32(offset, va(rva) as u32);
    }
    old.sections[1].data = rdata.0;
    let image = parse(&old);
    assert_eq!(image.warnings(), []);
    assert_eq!(image.import_by_slot(va(0x20b0)).map(|i| i.name), Some("MessageBoxA"));
    assert_eq!(image.import_by_slot(va(0x20b4)).and_then(|i| i.ordinal), Some(32));
}

#[test]
fn pe32_optional_headers_and_directories_are_bounded() {
    let pe = synth::pe32_imports_tls_relocs();
    let mut bytes = pe.build();
    const OPTIONAL: usize = 0x58;
    assert!(matches!(Image::parse(bytes[..OPTIONAL + 95].to_vec()), Err(LoadError::Malformed { .. })));
    // Claim only the 96-byte fixed header. Old directory-looking bytes are not directory entries.
    bytes[0x54..0x56].copy_from_slice(&96u16.to_le_bytes());
    let image = Image::parse(bytes).unwrap();
    assert!(warned(&image, Table::Headers));
    assert_eq!((image.imports().len(), image.pointer_slots().len(), image.tls()), (0, 0, None));

    let mut bad = pe.clone();
    bad.dirs[1].1 = 19; // a readable descriptor lies beyond the directory's declared bounds
    bad.dirs[3] = (0x1000, 12); // never interpret IA-32 as AMD64 .pdata
    bad.dirs[5].1 = 12; // relocation block claims 16 bytes
    bad.dirs[9].1 = 23; // would otherwise read into the padding that follows the directory
    bad.dirs[10] = (0x20c0, 3); // the declared directory cannot even hold the structure size
    bad.dirs[13].0 = 0x9000;
    let image = parse(&bad);
    for table in [Table::Imports, Table::Relocations, Table::Tls, Table::Unwind, Table::FunctionStarts] {
        assert!(warned(&image, table), "missing {table:?} warning: {:?}", image.warnings());
    }
    assert_eq!(image.entry(), Some(u64::from(synth::PE32_BASE) + 0x1000));
    assert!(image.function_hints().is_empty());
    assert_eq!(image.imports().len(), 0);
    assert!(image.pointer_slots().is_empty());
    assert_eq!(image.tls(), None);

    let mut bad_iat = pe;
    bad_iat.sections[1].data[16..20].copy_from_slice(&0x9000u32.to_le_bytes());
    let image = parse(&bad_iat);
    assert!(warned(&image, Table::Imports));
    assert!(image.imports().all(|i| i.delay));
}
