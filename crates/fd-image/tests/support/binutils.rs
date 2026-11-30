//! Cross-checks of an `Image` against `readelf`, `nm` and `objdump` output for the same file.
//!
//! Each check parses the tool's text output into plain tuples and compares them with the
//! corresponding table of the image as sets or multisets, so a difference names the records that
//! are missing or extra instead of only a count.

use std::collections::{BTreeMap, BTreeSet};
use std::fmt::Debug;
use std::path::Path;

use fd_image::{Binding, HintSource, Image, SymbolKind, SymbolSource};

use super::{hex, tool};

/// Numbers gathered by a cross-check, for the test log.
#[derive(Default, Debug)]
pub struct Checked {
    pub sections: usize,
    pub symbols: usize,
    pub nm_symbols: usize,
    pub relative_relocs: usize,
    pub import_relocs: usize,
    pub plt_stubs: usize,
    pub plt_calls: usize,
    pub fdes: usize,
    pub pe_imports: usize,
    pub pe_exports: usize,
    pub pe_runtime_functions: usize,
    pub pe_relocs: usize,
}

fn parse_hex(text: &str) -> Option<u64> {
    u64::from_str_radix(text.trim_start_matches("0x"), 16).ok()
}

/// A decimal number, or hexadecimal with a `0x` prefix (readelf switches for large sizes).
fn parse_number(text: &str) -> Option<u64> {
    match text.strip_prefix("0x") {
        Some(hex) => u64::from_str_radix(hex, 16).ok(),
        None => text.parse().ok(),
    }
}

/// Fails with the first few differences between two multisets.
fn assert_same<T: Ord + Debug + Clone>(what: &str, file: &Path, expected: &[T], actual: &[T]) {
    let count = |items: &[T]| {
        let mut map: BTreeMap<T, i64> = BTreeMap::new();
        for item in items {
            *map.entry(item.clone()).or_default() += 1;
        }
        map
    };
    let (want, have) = (count(expected), count(actual));
    let missing: Vec<_> =
        want.iter().filter(|(k, n)| have.get(*k).copied().unwrap_or(0) < **n).take(8).collect();
    let extra: Vec<_> =
        have.iter().filter(|(k, n)| want.get(*k).copied().unwrap_or(0) < **n).take(8).collect();
    assert!(
        missing.is_empty() && extra.is_empty(),
        "{}: {what} differ from the reference tool ({} expected, {} loaded)\n  missing: {missing:#x?}\n  extra: {extra:#x?}",
        file.display(),
        expected.len(),
        actual.len(),
    );
}

// ---- ELF ---------------------------------------------------------------------------------------

/// Runs every ELF check. `full_disassembly` also disassembles all code to check every call to a
/// PLT stub that objdump names; without it only the PLT sections are disassembled.
pub fn check_elf(file: &Path, image: &Image, full_disassembly: bool) -> Checked {
    let mut checked = Checked::default();
    elf_header_and_segments(file, image);
    checked.sections = elf_sections(file, image);
    checked.symbols = elf_symbols(file, image);
    checked.nm_symbols = elf_nm(file, image);
    (checked.relative_relocs, checked.import_relocs) = elf_relocations(file, image);
    checked.plt_stubs = elf_plt_stubs(file, image);
    if full_disassembly {
        checked.plt_calls = elf_plt_calls(file, image);
    }
    checked.fdes = elf_fdes(file, image);
    checked
}

fn elf_header_and_segments(file: &Path, image: &Image) {
    let header = tool("readelf", &["-hW"], file);
    let entry = header
        .lines()
        .find_map(|l| l.trim().strip_prefix("Entry point address:"))
        .and_then(|v| parse_hex(v.trim()))
        .expect("readelf prints the entry point");
    if image.is_executable(entry) {
        assert_eq!(image.entry(), Some(entry), "{}: entry point", file.display());
    }

    let segments = tool("readelf", &["-lW"], file);
    let mut loaded = 0u64;
    for line in segments.lines().filter(|l| l.trim_start().starts_with("LOAD ")) {
        let fields: Vec<_> = line.split_whitespace().collect();
        let (offset, vaddr, filesz, memsz) = (
            parse_hex(fields[1]).unwrap(),
            parse_hex(fields[2]).unwrap(),
            parse_hex(fields[4]).unwrap(),
            parse_hex(fields[5]).unwrap(),
        );
        if memsz == 0 {
            continue;
        }
        loaded += memsz;
        assert_eq!(
            image.va_to_file_offset(vaddr),
            (filesz > 0).then_some(offset),
            "{}: LOAD at {vaddr:#x}",
            file.display()
        );
        let last = vaddr + memsz - 1;
        let mapping =
            image.mapping_at(last).unwrap_or_else(|| panic!("{}: {last:#x} is not mapped", file.display()));
        // The flags follow the sizes: "R E", "RW ", ...
        let flags = line.split_at(line.find(fields[5]).unwrap() + fields[5].len()).1;
        let flags = flags.trim().rsplit_once(' ').map_or("", |(f, _)| f);
        assert_eq!(
            mapping.perm.executable(),
            flags.contains('E'),
            "{}: LOAD at {vaddr:#x} execute bit",
            file.display()
        );
        if filesz < memsz {
            assert!(
                image.read_u8(last) == Some(0),
                "{}: zero-fill tail of LOAD at {vaddr:#x}",
                file.display()
            );
        }
    }
    let mapped: u64 = image.mappings().iter().map(|m| m.mem_size).sum();
    assert_eq!(mapped, loaded, "{}: total mapped size", file.display());

    let notes = tool("readelf", &["-nW"], file);
    let build_id =
        notes.lines().find_map(|l| l.split_once("Build ID: ")).map(|(_, id)| id.trim().to_string());
    assert_eq!(image.debug_info().build_id.map(hex), build_id, "{}: build id", file.display());

    let dynamic = tool("readelf", &["-dW"], file);
    let needed: Vec<&str> = dynamic
        .lines()
        .filter(|l| l.contains("(NEEDED)"))
        .filter_map(|l| Some(l.split_once('[')?.1.trim_end().trim_end_matches(']')))
        .collect();
    assert_eq!(image.libraries().collect::<Vec<_>>(), needed, "{}: needed libraries", file.display());
}

fn elf_sections(file: &Path, image: &Image) -> usize {
    let text = tool("readelf", &["-SW"], file);
    let mut expected = Vec::new();
    for line in text.lines() {
        // "  [12] .plt  PROGBITS  000000000000a020 00a020 0002a0 10  AX  0   0 16"
        let Some((_, rest)) = line.split_once(']') else { continue };
        let fields: Vec<_> = rest.split_whitespace().collect();
        // Without flags there is one field fewer.
        let (name, addr, size, flags) = match fields.as_slice() {
            [name, _type, addr, _off, size, _es, flags, _lk, _inf, _al] => (*name, addr, size, *flags),
            [name, _type, addr, _off, size, _es, _lk, _inf, _al] => (*name, addr, size, ""),
            _ => continue,
        };
        if flags.contains('A') {
            expected.push((
                name.to_string(),
                parse_hex(addr).unwrap(),
                parse_hex(size).unwrap(),
                flags.contains('X'),
            ));
        }
    }
    let actual: Vec<_> =
        image.sections().map(|s| (s.name.to_string(), s.va, s.size, s.perm.executable())).collect();
    assert_eq!(actual, expected, "{}: allocated sections", file.display());
    expected.len()
}

type SymbolTuple = (u64, u64, String, SymbolKind, Binding);

/// The defined, address-bearing symbols of each table as `readelf -s` prints them.
fn readelf_symbols(file: &Path) -> (Vec<SymbolTuple>, Vec<SymbolTuple>, usize) {
    let text = tool("readelf", &["-sW"], file);
    let (mut symtab, mut dynsym, mut tls) = (Vec::new(), Vec::new(), 0usize);
    let mut in_dynsym = false;
    for line in text.lines() {
        if let Some(rest) = line.strip_prefix("Symbol table '") {
            in_dynsym = rest.starts_with(".dynsym");
            continue;
        }
        let fields: Vec<_> = line.split_whitespace().collect();
        let [num, value, size, kind, bind, _vis, ndx, name, ..] = fields.as_slice() else { continue };
        if !num.ends_with(':') || num.trim_end_matches(':').parse::<u64>().is_err() {
            continue;
        }
        if matches!(*ndx, "UND" | "ABS" | "COM") || matches!(*kind, "SECTION" | "FILE") {
            continue;
        }
        if *kind == "TLS" {
            tls += 1;
            continue;
        }
        let kind = match *kind {
            "FUNC" | "IFUNC" => SymbolKind::Function,
            "OBJECT" | "COMMON" => SymbolKind::Object,
            _ => SymbolKind::Other,
        };
        let binding = match *bind {
            "GLOBAL" | "UNIQUE" => Binding::Global,
            "WEAK" => Binding::Weak,
            _ => Binding::Local,
        };
        // readelf appends "@VERSION" or "@@VERSION" to dynamic symbols; the raw name has none.
        // In `.symtab` the linker itself wrote such suffixes into the names: they are raw.
        let name = if in_dynsym { name.split('@').next().unwrap_or(name) } else { name }.to_string();
        let tuple = (parse_hex(value).unwrap(), parse_number(size).unwrap(), name, kind, binding);
        if in_dynsym { dynsym.push(tuple) } else { symtab.push(tuple) }
    }
    (symtab, dynsym, tls)
}

fn elf_symbols(file: &Path, image: &Image) -> usize {
    let (symtab, dynsym, tls) = readelf_symbols(file);
    let loaded = |source: SymbolSource| -> Vec<SymbolTuple> {
        image
            .symbols()
            .filter(|s| s.source == source)
            .map(|s| (s.va, s.size, s.name.to_string(), s.kind, s.binding))
            .collect()
    };
    assert_same("symbols of .symtab", file, &symtab, &loaded(SymbolSource::ElfSymtab));
    assert_same("symbols of .dynsym", file, &dynsym, &loaded(SymbolSource::ElfDynsym));
    assert_eq!(image.tls_symbols().len(), tls, "{}: thread-local symbols", file.display());
    // The table is sorted by address and the lookups agree with it.
    let all: Vec<_> = image.symbols().collect();
    assert!(all.windows(2).all(|w| w[0].va <= w[1].va), "{}: symbols are sorted by address", file.display());
    for symbol in all.iter().step_by((all.len() / 500).max(1)) {
        assert!(
            image.symbols_at(symbol.va).any(|s| s == *symbol),
            "{}: symbols_at({:#x})",
            file.display(),
            symbol.va
        );
        assert_eq!(image.symbol_at(symbol.va).map(|s| s.va), Some(symbol.va));
        assert!(image.symbols_in(symbol.va..symbol.va + 1).any(|s| s == *symbol));
    }
    symtab.len() + dynsym.len()
}

/// `nm` as a second opinion on names and addresses: every defined symbol it prints must be found
/// at its address.
fn elf_nm(file: &Path, image: &Image) -> usize {
    let mut checked = 0;
    for args in [&["--defined-only"][..], &["-D", "--defined-only"][..]] {
        let text = tool("nm", args, file);
        for line in text.lines() {
            let mut fields = line.splitn(3, ' ');
            let (Some(value), Some(kind), Some(name)) = (fields.next(), fields.next(), fields.next()) else {
                continue;
            };
            let Some(value) = parse_hex(value) else { continue };
            if matches!(kind, "A" | "a" | "N" | "n" | "?") {
                continue;
            }
            // `nm -D` appends the version; `.symtab` names may contain one themselves.
            let short = name.split('@').next().unwrap_or(name);
            let found = image.symbols_at(value).any(|s| s.name == name || s.name == short)
                || image.tls_symbols().any(|s| s.va == value && (s.name == name || s.name == short));
            assert!(found, "{}: nm symbol {name} at {value:#x} not found", file.display());
            checked += 1;
        }
    }
    checked
}

fn raw_word(image: &Image, slot: u64) -> Option<u64> {
    if image.pointer_size() == 4 { image.read_u32(slot).map(u64::from) } else { image.read_u64(slot) }
}

fn elf_relocations(file: &Path, image: &Image) -> (usize, usize) {
    let text = tool("readelf", &["-rW"], file);
    let digits = image.pointer_size() as usize * 2;
    let (mut relative, mut imports) = (0, 0);
    let mut in_relr = false;
    for line in text.lines() {
        if line.starts_with("Relocation section") {
            in_relr = line.contains(".relr.dyn");
            continue;
        }
        let fields: Vec<_> = line.split_whitespace().collect();
        if in_relr {
            // "0000:  0000000000003df0 0000000000003df0  __frame_dummy_init_array_entry" or a
            // continuation line with only an address (and maybe a symbol).
            let address = match fields.as_slice() {
                [index, _entry, address, ..] if index.ends_with(':') => parse_hex(address),
                [address, ..] if address.len() == digits => parse_hex(address),
                _ => None,
            };
            if let Some(slot) = address {
                let raw = raw_word(image, slot).expect("RELR slot is readable");
                assert_eq!(image.pointer_slot(slot), Some(raw), "{}: RELR slot {slot:#x}", file.display());
                assert_eq!(image.read_pointer(slot), Some(raw));
                relative += 1;
            }
            continue;
        }
        let [offset, _info, kind, rest @ ..] = fields.as_slice() else { continue };
        let Some(slot) = parse_hex(offset).filter(|_| offset.len() == digits) else { continue };
        match *kind {
            "R_X86_64_RELATIVE" | "R_386_RELATIVE" => {
                let target = if *kind == "R_386_RELATIVE" {
                    raw_word(image, slot).expect("REL implicit addend is readable")
                } else {
                    parse_hex(rest[0]).unwrap()
                };
                assert_eq!(
                    image.pointer_slot(slot),
                    Some(target),
                    "{}: relative relocation at {slot:#x}",
                    file.display()
                );
                assert!(image.is_pointer_slot(slot));
                assert_eq!(image.read_pointer(slot), Some(target));
                relative += 1;
            }
            "R_X86_64_JUMP_SLOT" | "R_X86_64_GLOB_DAT" | "R_X86_64_COPY" | "R_386_JUMP_SLOT"
            | "R_386_GLOB_DAT" | "R_386_COPY" => {
                // "<symbol value> name@VERSION + 0"
                let name = rest.get(1).map_or("", |n| n.split('@').next().unwrap_or(n));
                let import = image
                    .import_by_slot(slot)
                    .unwrap_or_else(|| panic!("{}: no import at slot {slot:#x} ({name})", file.display()));
                assert_eq!(import.name, name, "{}: import at slot {slot:#x}", file.display());
                assert_eq!(import.data_copy, matches!(*kind, "R_X86_64_COPY" | "R_386_COPY"));
                assert_eq!(
                    image.read_pointer(slot),
                    None,
                    "{}: an import slot has no static value",
                    file.display()
                );
                imports += 1;
            }
            _ => {}
        }
    }
    assert_eq!(
        image.pointer_slots().len(),
        image.pointer_slots().iter().map(|p| p.slot).collect::<BTreeSet<_>>().len()
    );
    assert!(image.pointer_slots().windows(2).all(|w| w[0].slot < w[1].slot), "pointer slots are sorted");
    (relative, imports)
}

/// The `name@plt` labels objdump synthesises for the PLT sections.
fn objdump_plt_labels(file: &Path) -> Vec<(u64, String)> {
    let text = tool(
        "objdump",
        &["-d", "--no-show-raw-insn", "-j", ".plt", "-j", ".plt.sec", "-j", ".plt.got"],
        file,
    );
    let mut labels = Vec::new();
    for line in text.lines() {
        // "000000000000a030 <getenv@plt>:"
        let Some((address, label)) = line.split_once(" <") else { continue };
        let Some(name) = label.strip_suffix("@plt>:") else { continue };
        if name.starts_with("*ABS*") {
            continue; // an IRELATIVE entry: no symbol
        }
        labels.push((parse_hex(address).unwrap(), name.to_string()));
    }
    labels
}

fn elf_plt_stubs(file: &Path, image: &Image) -> usize {
    let expected = objdump_plt_labels(file);
    let actual: Vec<_> = image.import_stubs().map(|(stub, import)| (stub, import.name.to_string())).collect();
    assert_same("PLT stubs", file, &expected, &actual);
    for (stub, name) in &expected {
        let import = image.import_by_stub(*stub).expect("stub lookup");
        assert_eq!(import.name, name);
        assert_eq!(image.import_by_slot(import.slot).map(|i| i.name), Some(import.name));
    }
    expected.len()
}

/// Every `call`/`jmp` whose target objdump names `<symbol@plt>` must resolve to that import.
fn elf_plt_calls(file: &Path, image: &Image) -> usize {
    let text = tool("objdump", &["-d", "--no-show-raw-insn"], file);
    let mut checked = 0;
    for line in text.lines() {
        let Some((before, label)) = line.rsplit_once(" <") else { continue };
        let Some(name) = label.strip_suffix("@plt>") else { continue };
        if name.starts_with("*ABS*") {
            continue;
        }
        let Some(target) = before.rsplit(' ').next().and_then(parse_hex) else { continue };
        let import = image.import_by_stub(target).unwrap_or_else(|| {
            panic!("{}: call to {name}@plt at {target:#x} has no stub\n{line}", file.display())
        });
        assert_eq!(import.name, name, "{}: {line}", file.display());
        checked += 1;
    }
    checked
}

fn elf_fdes(file: &Path, image: &Image) -> usize {
    let text = tool("readelf", &["--debug-dump=frames"], file);
    let mut expected = Vec::new();
    let mut in_eh_frame = false;
    for line in text.lines() {
        if line.starts_with("Contents of the ") {
            in_eh_frame = line.contains(".eh_frame section");
            continue;
        }
        // "00000018 0000000000000014 0000001c FDE cie=00000000 pc=000000000000a570..000000000000a596"
        let Some((_, range)) = line.split_once(" FDE ").and_then(|(_, rest)| rest.split_once("pc=")) else {
            continue;
        };
        let Some((start, end)) = range.split_once("..") else { continue };
        let (start, end) = (parse_hex(start).unwrap(), parse_hex(end.trim()).unwrap());
        // The loader drops FDEs of discarded code: empty or not in executable memory.
        if in_eh_frame && start != end && image.is_executable(start) {
            expected.push((start, end));
        }
    }
    let actual: Vec<_> = image
        .function_hints()
        .iter()
        .filter(|h| h.source == HintSource::EhFrame)
        .map(|h| (h.start, h.end))
        .collect();
    expected.sort_unstable();
    expected.dedup();
    assert_same(".eh_frame FDE ranges", file, &expected, &actual);
    expected.len()
}

// ---- PE ----------------------------------------------------------------------------------------

/// Compares imports, exports, the exception directory and base relocations with `objdump -p`, and
/// the section table with `objdump -h`.
pub fn check_pe(file: &Path, image: &Image) -> Checked {
    let mut checked = Checked::default();
    let base = image.image_base();
    let base_reloc = if image.pointer_size() == 4 { "HIGHLOW" } else { "DIR64" };
    let text = tool("objdump", &["-p"], file);

    let field =
        |name: &str| text.lines().find_map(|l| l.strip_prefix(name)).and_then(|v| parse_hex(v.trim()));
    assert_eq!(Some(base), field("ImageBase"), "{}: image base", file.display());
    let entry = field("AddressOfEntryPoint").unwrap();
    assert_eq!(image.entry(), (entry != 0).then_some(base + entry), "{}: entry point", file.display());

    // Imports: "DLL Name: X", a header line, then "<vma> <ordinal> <hint> <name>" lines.
    let mut imports = Vec::new();
    let mut dll = String::new();
    // Exports: "[   0] +base[   1] 00001020 Export RVA" and "[   0] +base[   1]  0000 name".
    let (mut export_rvas, mut export_names) = (BTreeMap::new(), Vec::new());
    let mut runtime_functions = Vec::new();
    let mut relocs = Vec::new();
    #[derive(PartialEq)]
    enum Part {
        Other,
        Imports,
        ExportAddresses,
        ExportNames,
        Pdata,
    }
    let mut part = Part::Other;
    for line in text.lines() {
        let fields: Vec<_> = line.split_whitespace().collect();
        if let Some(name) = line.trim().strip_prefix("DLL Name: ") {
            dll = name.to_string();
            part = Part::Imports;
        } else if line.starts_with("Export Address Table") {
            part = Part::ExportAddresses;
        } else if line.starts_with("[Ordinal/Name Pointer] Table") {
            part = Part::ExportNames;
        } else if line.starts_with("The Function Table") {
            part = Part::Pdata;
        } else if line.starts_with("PE File Base Relocations") {
            part = Part::Other;
        } else if part == Part::Imports {
            match fields.as_slice() {
                [vma, ordinal, _hint, name] if vma.len() == 8 && parse_hex(vma).is_some() => {
                    let by_ordinal = ordinal.parse::<u32>().ok();
                    let name = if by_ordinal.is_some() { "" } else { name };
                    imports.push((dll.clone(), base + parse_hex(vma).unwrap(), name.to_string(), by_ordinal));
                }
                [] => part = Part::Other,
                _ => {}
            }
        } else if part == Part::ExportAddresses || part == Part::ExportNames {
            // Both tables print "[ index] +base[ ordinal]" first; brackets may split the fields.
            let Some((_, rest)) = line.split_once("+base[") else { continue };
            let Some((ordinal, rest)) = rest.split_once(']') else { continue };
            let ordinal: u32 = ordinal.trim().parse().unwrap();
            let rest: Vec<_> = rest.split_whitespace().collect();
            match (&part, rest.as_slice()) {
                (Part::ExportAddresses, [rva, kind, "RVA"]) => {
                    export_rvas.insert(ordinal, (parse_hex(rva).unwrap(), *kind == "Forwarder"));
                }
                (Part::ExportNames, [_hint, name]) => export_names.push((ordinal, name.to_string())),
                _ => {}
            }
        } else if part == Part::Pdata {
            // " 000000014014c000:\t0000000140001000\t000000014000101d\t0000000140137e24"
            if let [vma, begin, end, _unwind] = fields.as_slice()
                && vma.ends_with(':')
                && let (Some(begin), Some(end)) = (parse_hex(begin), parse_hex(end))
            {
                runtime_functions.push((begin, end));
            }
        }
        // "\treloc    0 offset    0 [120000] DIR64"
        if let ["reloc", _, "offset", _, rva, kind] = fields.as_slice()
            && *kind == base_reloc
        {
            relocs.push(base + parse_hex(rva.trim_matches(['[', ']'])).unwrap());
        }
    }

    let actual: Vec<_> = image
        .imports()
        .filter(|i| !i.delay)
        .map(|i| (i.library.to_string(), i.slot, i.name.to_string(), i.ordinal))
        .collect();
    assert_same("imports", file, &imports, &actual);
    for (_, slot, name, _) in &imports {
        assert_eq!(image.import_by_slot(*slot).map(|i| i.name.to_string()).as_ref(), Some(name));
    }
    checked.pe_imports = imports.len();

    let mut expected_exports = Vec::new();
    for (ordinal, name) in &export_names {
        let (rva, forwarder) = export_rvas[ordinal];
        expected_exports.push((name.clone(), (!forwarder).then_some(base + rva), Some(*ordinal)));
    }
    let actual: Vec<_> = image
        .exports()
        .filter(|e| !e.name.is_empty())
        .map(|e| (e.name.to_string(), e.va, e.ordinal))
        .collect();
    assert_same("named exports", file, &expected_exports, &actual);
    checked.pe_exports = expected_exports.len();

    runtime_functions.retain(|&(begin, end)| begin < end && image.is_executable(begin));
    let actual: Vec<_> = image
        .function_hints()
        .iter()
        .filter(|h| h.source == HintSource::Pdata)
        .map(|h| (h.start, h.end))
        .collect();
    runtime_functions.sort_unstable();
    runtime_functions.dedup();
    assert_same(".pdata runtime functions", file, &runtime_functions, &actual);
    checked.pe_runtime_functions = runtime_functions.len();

    let actual: Vec<_> = image.pointer_slots().iter().map(|p| p.slot).collect();
    relocs.sort_unstable();
    assert_same(base_reloc, file, &relocs, &actual);
    for slot in relocs.iter().step_by((relocs.len() / 2000).max(1)) {
        // An import slot (a delay-load IAT entry is also relocated) has no static value.
        let expected = if image.import_by_slot(*slot).is_some() { None } else { raw_word(image, *slot) };
        assert_eq!(image.read_pointer(*slot), expected);
        assert_eq!(image.pointer_slot(*slot), raw_word(image, *slot));
    }
    checked.pe_relocs = relocs.len();

    // "  0 .text  0011e816  0000000140001000  0000000140001000  00000400  2**4"
    let headers = tool("objdump", &["-h"], file);
    let mut sections = Vec::new();
    for line in headers.lines() {
        if let [index, name, size, vma, _lma, _off, align] =
            line.split_whitespace().collect::<Vec<_>>().as_slice()
            && index.parse::<u32>().is_ok()
            && align.starts_with("2**")
        {
            sections.push((name.to_string(), parse_hex(vma).unwrap(), parse_hex(size).unwrap()));
        }
    }
    let actual: Vec<_> = image.sections().map(|s| (s.name.to_string(), s.va)).collect();
    let expected: Vec<_> = sections.iter().map(|(name, va, _)| (name.clone(), *va)).collect();
    assert_eq!(actual, expected, "{}: sections", file.display());
    checked.sections = sections.len();
    checked
}
