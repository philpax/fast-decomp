//! No input may panic, hang or allocate without bound.
//!
//! Every fixture is put through a few hundred deterministic mutations (truncations, byte flips
//! in headers and in every table, zeroed tables, 32-bit fields set to 0xffffffff). Each mutant
//! must be loaded or refused within a time bound, with peak heap use bounded by the file size,
//! and every accessor of a loaded mutant must work.

// The counting allocator below is the only unsafe code: it forwards to the system allocator.
#![allow(unsafe_code)]

mod support;

use std::alloc::{GlobalAlloc, Layout, System};
use std::cell::Cell;
use std::panic::{AssertUnwindSafe, catch_unwind};
use std::time::{Duration, Instant};

use fd_image::{Bytes, Image};
use support::synth::{self, CPU_ARM64, CPU_X86_64, Macho, MachoSection, Pe, PeSection, SCN_CODE, SCN_RDATA};

/// Longest a single load may take. Fixtures are a few KB to a few hundred KB and load in well
/// under a millisecond; the bound only has to catch quadratic or unbounded loops.
const TIME_LIMIT: Duration = Duration::from_secs(2);

thread_local! {
    static LIVE: Cell<usize> = const { Cell::new(0) };
    static PEAK: Cell<usize> = const { Cell::new(0) };
}

/// Tracks the live and peak heap bytes of the current thread.
struct Counting;

// SAFETY: every method forwards to `System` with the caller's arguments unchanged; the counters
// are plain thread-local cells that never allocate.
unsafe impl GlobalAlloc for Counting {
    unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
        let _ = LIVE.try_with(|live| {
            live.set(live.get() + layout.size());
            let _ = PEAK.try_with(|peak| peak.set(peak.get().max(live.get())));
        });
        // SAFETY: same contract as the caller's.
        unsafe { System.alloc(layout) }
    }

    unsafe fn dealloc(&self, ptr: *mut u8, layout: Layout) {
        let _ = LIVE.try_with(|live| live.set(live.get().saturating_sub(layout.size())));
        // SAFETY: same contract as the caller's.
        unsafe { System.dealloc(ptr, layout) }
    }
}

#[global_allocator]
static ALLOCATOR: Counting = Counting;

/// Peak heap growth of the current thread while `f` runs.
fn peak_heap<T>(f: impl FnOnce() -> T) -> (T, usize) {
    let before = LIVE.with(Cell::get);
    PEAK.with(|peak| peak.set(before));
    let value = f();
    (value, PEAK.with(Cell::get) - before)
}

/// xorshift64*: a fixed, portable pseudo-random sequence.
struct Rng(u64);

impl Rng {
    fn next(&mut self) -> u64 {
        self.0 ^= self.0 >> 12;
        self.0 ^= self.0 << 25;
        self.0 ^= self.0 >> 27;
        self.0.wrapping_mul(0x2545_f491_4f6c_dd1d)
    }

    fn below(&mut self, n: usize) -> usize {
        (self.next() % n.max(1) as u64) as usize
    }
}

/// Touches every table and accessor of a loaded image.
fn exercise(image: &Image) -> usize {
    let mut seen = 0usize;
    seen +=
        image.entry_points().len() + image.warnings().len() + image.libraries().map(str::len).sum::<usize>();
    for m in image.mappings() {
        for va in [m.va, m.va + m.mem_size / 2, m.end() - 1, m.end()] {
            seen += match image.bytes_at(va, 16) {
                Bytes::Mapped(bytes) | Bytes::MappedThenZero(bytes) => bytes.len(),
                Bytes::ZeroFill | Bytes::Unmapped | Bytes::Truncated => 0,
            };
            seen += image.bytes_from(va).map_or(0, <[u8]>::len).min(1);
            seen += image.read_u64(va).is_some() as usize + image.read_pointer(va).is_some() as usize;
            seen += image.section_at(va).map_or(0, |s| s.name.len());
            seen +=
                image.va_to_file_offset(va).and_then(|off| image.file_offset_to_va(off)).is_some() as usize;
        }
    }
    seen += image.executable_ranges().map(|r| r.bytes.len()).sum::<usize>();
    seen += image.sections().map(|s| s.name.len() + s.segment.len()).sum::<usize>();
    for symbol in image.symbols().chain(image.tls_symbols()) {
        seen += symbol.name.len() + image.symbols_at(symbol.va).len();
    }
    seen += image.symbols_in(0..u64::MAX).len();
    for import in image.imports() {
        seen += import.name.len() + import.library.len() + import.version.len();
        seen += image.import_by_slot(import.slot).is_some() as usize;
        seen += import.stub.and_then(|stub| image.import_by_stub(stub)).is_some() as usize;
    }
    seen += image.import_stubs().count();
    seen += image.exports().map(|e| e.name.len() + e.forwarder.map_or(0, str::len)).sum::<usize>();
    for slot in image.pointer_slots().iter().chain(image.ifunc_slots()).take(4096) {
        seen +=
            image.read_pointer(slot.slot).is_some() as usize + image.is_pointer_slot(slot.target) as usize;
    }
    seen += image.pointer_slots_in(0..u64::MAX).len();
    for hint in image.function_hints() {
        seen += image.unwind_info(hint).is_some() as usize + hint.is_function_start() as usize;
    }
    seen += image.function_hints_in(0..u64::MAX).len() + image.data_ranges().len();
    let debug = image.debug_info();
    seen += debug.codeview.map_or(0, |cv| cv.pdb_path.len()) + debug.build_id.map_or(0, <[u8]>::len);
    seen += debug.debuglink.map_or(0, |link| link.file.len());
    seen += image.tls().is_some() as usize + image.security_cookie().is_some() as usize;
    seen + format!("{image:?}").len()
}

#[derive(Default)]
struct Tally {
    mutants: usize,
    loaded: usize,
    with_warnings: usize,
    slowest: Duration,
    largest_heap: usize,
}

/// Loads one mutant and checks the three bounds. A failing mutant is saved for inspection.
fn check(name: &str, what: &str, bytes: Vec<u8>, tally: &mut Tally) {
    let len = bytes.len();
    let saved = bytes.clone();
    let fail = |problem: String| -> ! {
        let path = std::path::Path::new(env!("CARGO_TARGET_TMPDIR")).join("failing-mutant.bin");
        let _ = std::fs::write(&path, &saved);
        panic!("{name}: {what}: {problem} (mutant saved to {})", path.display());
    };
    let start = Instant::now();
    let outcome = catch_unwind(AssertUnwindSafe(|| {
        peak_heap(|| {
            // The input buffer itself is not the loader's allocation.
            let result = Image::parse(bytes);
            if let Ok(image) = &result {
                exercise(image);
            }
            result
        })
    }));
    let elapsed = start.elapsed();
    let Ok((result, heap)) = outcome else { fail("panic".to_string()) };
    if elapsed >= TIME_LIMIT {
        fail(format!("took {elapsed:?}"));
    }
    // Tables hold a few dozen bytes per record, and records are bounded by the file size.
    if heap > 64 * len + (1 << 20) {
        fail(format!("allocated {heap} bytes for a {len}-byte file"));
    }
    tally.mutants += 1;
    tally.slowest = tally.slowest.max(elapsed);
    tally.largest_heap = tally.largest_heap.max(heap);
    if let Ok(image) = result {
        tally.loaded += 1;
        tally.with_warnings += !image.warnings().is_empty() as usize;
        let mappings = image.mappings();
        if !mappings.windows(2).all(|w| w[0].end() <= w[1].va) {
            fail("mappings overlap".to_string());
        }
        if !image.function_hints().iter().all(|h| image.is_executable(h.start)) {
            fail("a function hint is not executable".to_string());
        }
    }
}

/// The file ranges worth damaging: the header area and every table the pristine image knows.
fn regions(original: &[u8], image: &Image) -> Vec<(usize, usize)> {
    let len = original.len();
    let mut regions = vec![(0, len.min(0x1000)), (len.saturating_sub(0x1000), len)];
    for (off, size) in image
        .sections()
        .map(|s| (s.file_off, s.file_size))
        .chain(image.mappings().iter().map(|m| (m.file_off, m.file_size)))
    {
        let (start, end) = ((off as usize).min(len), (off.saturating_add(size) as usize).min(len));
        if start < end {
            regions.push((start, end));
        }
    }
    regions.sort_unstable();
    regions.dedup();
    regions
}

fn mutate(name: &str, original: &[u8]) -> Tally {
    let pristine = Image::parse(original.to_vec()).unwrap_or_else(|e| panic!("{name}: pristine file: {e}"));
    assert_eq!(pristine.warnings(), [], "{name}: pristine file");
    exercise(&pristine);
    let regions = regions(original, &pristine);
    let len = original.len();
    let mut rng = Rng(0x9e37_79b9_7f4a_7c15 ^ len as u64);
    let mut tally = Tally::default();

    // Truncations: every length through the headers, then lengths spread over the file.
    let mut cuts: Vec<usize> = (0..len.min(256)).collect();
    cuts.extend((1..=96).map(|i| i * len / 97));
    cuts.extend(regions.iter().flat_map(|&(start, end)| [start, start + 1, end.saturating_sub(1)]));
    cuts.sort_unstable();
    cuts.dedup();
    for cut in cuts.into_iter().filter(|&cut| cut < len) {
        check(name, &format!("truncated at {cut:#x}"), original[..cut].to_vec(), &mut tally);
    }

    for &(start, end) in &regions {
        let size = end - start;
        // Byte flips: all of a small table, a sample of a large one.
        let flips = if size <= 96 { size } else { 48 };
        for i in 0..flips {
            let at = if size <= 96 { start + i } else { start + rng.below(size) };
            let value = match rng.below(4) {
                0 => 0x00,
                1 => 0xff,
                2 => original[at] ^ 0x80,
                _ => original[at].wrapping_add(1),
            };
            let mut bytes = original.to_vec();
            bytes[at] = value;
            check(name, &format!("byte {at:#x} set to {value:#04x}"), bytes, &mut tally);
        }
        // Counts and offsets blown up: 0xffffffff in aligned 32-bit fields.
        let words = if size <= 256 { size / 4 } else { 32 };
        for i in 0..words {
            let at = if size <= 256 { start + i * 4 } else { start + (rng.below(size / 4)) * 4 };
            if at + 4 > len {
                continue;
            }
            let mut bytes = original.to_vec();
            bytes[at..at + 4].fill(0xff);
            check(name, &format!("0xffffffff at {at:#x}"), bytes, &mut tally);
        }
        // The whole table zeroed, then filled with 0xff.
        for fill in [0x00, 0xff] {
            let mut bytes = original.to_vec();
            bytes[start..end].fill(fill);
            check(name, &format!("{start:#x}..{end:#x} filled with {fill:#04x}"), bytes, &mut tally);
        }
    }

    // Several simultaneous errors: random bytes, and 32-bit fields pushed to extremes.
    // `FD_IMAGE_MUTATION_ROUNDS` raises the round count for a longer campaign.
    let rounds = std::env::var("FD_IMAGE_MUTATION_ROUNDS").ok().and_then(|n| n.parse().ok()).unwrap_or(64);
    for round in 0..rounds {
        let mut bytes = original.to_vec();
        for _ in 0..1 + round % 8 {
            let &(start, end) = &regions[rng.below(regions.len())];
            let at = start + rng.below(end - start);
            match rng.below(4) {
                0 if at + 4 <= len => {
                    let extreme = [0u32, 1, 0x7fff_ffff, 0x8000_0000, 0xffff_fff0, 0xffff_ffff][rng.below(6)];
                    bytes[at & !3..(at & !3) + 4].copy_from_slice(&extreme.to_le_bytes());
                }
                _ => bytes[at] = rng.next() as u8,
            }
        }
        check(name, &format!("random damage round {round}"), bytes, &mut tally);
    }
    println!(
        "{name}: {} mutants, {} loaded ({} with warnings), slowest {:?}, largest heap {} bytes",
        tally.mutants, tally.loaded, tally.with_warnings, tally.slowest, tally.largest_heap
    );
    assert!(tally.mutants >= 300, "{name}: only {} mutants", tally.mutants);
    tally
}

#[test]
fn pe_fixtures_survive_mutation() {
    for name in ["pe-lld.exe", "pe-gnu.exe"] {
        let tally = mutate(name, &support::fixture(name));
        assert!(tally.with_warnings > 0, "{name}: some damage must degrade to warnings");
    }
}

#[test]
fn macho_fixture_survives_mutation() {
    let thin = support::fixture("macho-arm64");
    let tally = mutate("macho-arm64", &thin);
    assert!(tally.with_warnings > 0);
    let other = Macho { cpu: CPU_X86_64, ..Macho::new(0x100) }.build();
    mutate("fat macho-arm64", &synth::fat(&[(CPU_X86_64, &other), (CPU_ARM64, &thin)], false));
}

#[test]
fn elf_fixtures_survive_mutation() {
    if !support::host_is_linux_x86_64() {
        return;
    }
    let variants: [(&str, &[&str]); 3] = [
        ("mut-pie", &["-pie", "-fPIE", "-fcf-protection=full", "-Wl,-z,ibtplt"]),
        ("mut-relr.so", &["-shared", "-fPIC", "-Wl,-z,pack-relative-relocs"]),
        ("mut-nopie", &["-no-pie", "-fno-pie"]),
    ];
    for (name, flags) in variants {
        let path = support::build_elf(name, flags);
        let bytes = std::fs::read(&path).unwrap();
        let tally = mutate(name, &bytes);
        assert!(tally.with_warnings > 0, "{name}: some damage must degrade to warnings");
        // The same file without section headers exercises the dynamic-segment paths alone.
        let mut bare = bytes.clone();
        bare[40..48].fill(0);
        bare[60..64].fill(0);
        mutate(&format!("{name} without section headers"), &bare);
    }
}

/// A PE with every optional directory this crate parses, so each one gets damaged.
fn pe_with_all_directories() -> Vec<u8> {
    let mut t = synth::Bytes::new();
    t.bytes(&[0xc3; 0x40]);
    let mut r = synth::Bytes::new();
    // 0x000 imports, 0x080 delay imports, 0x100.. thunks and names (see tests/pe.rs).
    r.u32(0x2100).u32(0).u32(0).u32(0x2200).u32(0x2140).pad_to(0x80);
    r.u32(1).u32(0x2220).u32(0).u32(0x21c0).u32(0x21e0).pad_to(0x100);
    r.u64(0x2230).u64(0x8000_0000_0000_0010).u64(0).pad_to(0x140);
    r.u64(0x2230).u64(0x8000_0000_0000_0010).u64(0).pad_to(0x1c0);
    r.u64(synth::PE_BASE + 0x1010).u64(0).pad_to(0x1e0).u64(0x2250).u64(0).pad_to(0x200);
    r.cstr("KERNEL32.dll").pad_to(0x220).cstr("USER32.dll").pad_to(0x230);
    r.u16(7).cstr("CreateFileW").pad_to(0x250).u16(0).cstr("MessageBoxA").pad_to(0x300);
    // 0x300 exports: one function, one forwarder.
    r.pad_to(0x30c).u32(0x2360).u32(1).u32(2).u32(2).u32(0x2328).u32(0x2330).u32(0x2338).pad_to(0x328);
    r.u32(0x1000).u32(0x2370).u32(0x2390).u32(0x2398).u16(0).u16(1).pad_to(0x360);
    r.cstr("t.dll")
        .pad_to(0x370)
        .cstr("NTDLL.RtlAllocateHeap")
        .pad_to(0x390)
        .cstr("alpha")
        .pad_to(0x398)
        .cstr("beta")
        .pad_to(0x400);
    // 0x400 pdata (3 entries), 0x440.. unwind info: handler, chained.
    r.u32(0x1000)
        .u32(0x1010)
        .u32(0x2440)
        .u32(0x1010)
        .u32(0x1020)
        .u32(0x2460)
        .u32(0x1020)
        .u32(0x1030)
        .u32(0x2401)
        .pad_to(0x440);
    r.u8(1 | 1 << 3).u8(4).u8(1).u8(5).u16(0).u16(0).u32(0x1030).u32(7).pad_to(0x460);
    r.u8(1 | 4 << 3).u8(0).u8(0).u8(0).u32(0x1000).u32(0x1010).u32(0x2440).pad_to(0x480);
    // 0x480 TLS directory with a callback array at 0x4c0; 0x500 load config; 0x700 guard table.
    let base = synth::PE_BASE;
    r.u64(base + 0x2600).u64(base + 0x2608).u64(base + 0x2610).u64(base + 0x24c0).u32(8).u32(0).pad_to(0x4c0);
    r.u64(base + 0x1020).u64(0).pad_to(0x500);
    r.u32(0x100)
        .pad_to(0x558)
        .u64(base + 0x2618)
        .pad_to(0x580)
        .u64(base + 0x2700)
        .u64(2)
        .u32(0x400)
        .pad_to(0x700);
    r.u32(0x1000).u32(0x1020).pad_to(0x780);
    // 0x780 debug directory with a CodeView record at 0x7a0.
    r.pad_to(0x78c).u32(2).u32(0x30).u32(0x27a0).u32(0x600 + 0x7a0).pad_to(0x7a0);
    r.bytes(b"RSDS").bytes(&[9; 16]).u32(3).cstr("game.pdb").pad_to(0x800);
    let mut reloc = synth::Bytes::new();
    reloc.u32(0x2000).u32(16).u16(10 << 12 | 0x1c0).u16(10 << 12 | 0x4c0).u16(10 << 12 | 0x480).u16(0);
    let symbols = [
        synth::coff_symbol(Ok("main"), 0, 1, 0x20, 2, 0),
        synth::coff_symbol(Err(4), 0x10, 1, 0x20, 3, 0),
        synth::coff_symbol(Ok(".text"), 0, 1, 0, 3, 1),
        vec![0; 18],
    ]
    .concat();
    let mut strings = synth::Bytes::new();
    strings.cstr("a_long_symbol_name");
    let mut pe = Pe { entry_rva: 0x1000, coff_symbols: symbols, coff_strings: strings.0, ..Pe::default() };
    pe.sections = vec![
        PeSection::new(".text", 0x1000, SCN_CODE, t.0),
        PeSection::new(".rdata", 0x2000, SCN_RDATA, r.0),
        PeSection::new(".reloc", 0x3000, SCN_RDATA, reloc.0),
    ];
    for (index, dir) in
        [(0, (0x2300, 0x100)), (1, (0x2000, 40)), (3, (0x2400, 36)), (5, (0x3000, 16)), (6, (0x2780, 28))]
    {
        pe.dirs[index] = dir;
    }
    for (index, dir) in [(9, (0x2480, 40)), (10, (0x2500, 0x100)), (13, (0x2080, 64))] {
        pe.dirs[index] = dir;
    }
    pe.build()
}

#[test]
fn synthetic_pe_with_every_directory_survives_mutation() {
    let bytes = pe_with_all_directories();
    let image = Image::parse(bytes.clone()).unwrap();
    // The pristine file really has every table, so the mutations reach every parser.
    assert_eq!(image.imports().len(), 3);
    assert_eq!(image.exports().len(), 2);
    assert_eq!(image.function_hints().len(), 3 + 2 + 2);
    assert_eq!(image.pointer_slots().len(), 3);
    assert_eq!(image.entry_points().len(), 2);
    assert!(
        image.tls().is_some() && image.security_cookie().is_some() && image.debug_info().codeview.is_some()
    );
    assert_eq!(image.symbols().len(), 3);
    let tally = mutate("synthetic PE", &bytes);
    assert!(tally.with_warnings > 100);
}

#[test]
fn synthetic_macho_with_chained_fixups_survives_mutation() {
    let base = synth::MACHO_BASE;
    let mut m = Macho::new(0xd000);
    m.segment("__PAGEZERO", 0, base, 0, 0, 0, 0, &[]);
    let text = [
        MachoSection {
            name: "__text",
            addr: base + 0x1000,
            size: 0x100,
            offset: 0x1000,
            flags: 0x8000_0400,
            reserved1: 0,
            reserved2: 0,
        },
        MachoSection {
            name: "__stubs",
            addr: base + 0x1100,
            size: 12,
            offset: 0x1100,
            flags: 0x8000_0408,
            reserved1: 0,
            reserved2: 12,
        },
    ];
    m.segment("__TEXT", base, 0x4000, 0, 0x4000, 5, 0, &text);
    let data = [
        MachoSection {
            name: "__got",
            addr: base + 0x4000,
            size: 8,
            offset: 0x4000,
            flags: 6,
            reserved1: 1,
            reserved2: 0,
        },
        MachoSection {
            name: "__mod_init_func",
            addr: base + 0x4008,
            size: 8,
            offset: 0x4008,
            flags: 9,
            reserved1: 0,
            reserved2: 0,
        },
    ];
    m.segment("__DATA", base + 0x4000, 0x4000, 0x4000, 0x4000, 3, 0, &data);
    m.segment("__LINKEDIT", base + 0x8000, 0x8000, 0x8000, 0x5000, 1, 0, &[]);
    m.dylib("/usr/lib/libSystem.B.dylib");
    let mut stub = synth::Bytes::new();
    stub.u32(0x9000_0010 | 3 << 29).u32(0xf940_0210).u32(0xd61f_0200);
    m.content(0x1100, stub.0);
    let mut fixups = synth::Bytes::new();
    fixups.u32(0).u32(0x20).u32(0x60).u32(0x70).u32(1).u32(1).u32(0).pad_to(0x20);
    fixups
        .u32(3)
        .u32(0)
        .u32(0)
        .u32(0x10)
        .u32(24)
        .u16(0x4000)
        .u16(6)
        .u64(0x4000)
        .u32(0)
        .u16(1)
        .u16(0)
        .pad_to(0x60);
    fixups.u32(1 | 1 << 9).pad_to(0x70).u8(0).cstr("_puts");
    m.linkedit(0x8000_0034, 0x8000, fixups.0);
    let mut got = synth::Bytes::new();
    got.u64(1 << 63 | 2 << 51).u64(0x1020);
    m.content(0x4000, got.0);
    let mut trie = synth::Bytes::new();
    trie.u8(0).u8(1).cstr("_main").u8(9).u8(3).u8(0).bytes(&synth::uleb(0x1000)).u8(0);
    m.linkedit(0x8000_0033, 0x8100, trie.0);
    let mut starts = synth::uleb(0x1000);
    starts.extend([0x20, 0x10, 0]);
    m.linkedit(0x26, 0x8200, starts);
    let mut dice = synth::Bytes::new();
    dice.u32(0x1080).u16(8).u16(1);
    m.linkedit(0x29, 0x8300, dice.0);
    let mut symbols = synth::Bytes::new();
    symbols.u32(1).u8(0x0f).u8(1).u16(0).u64(base + 0x1000).u32(7).u8(0x01).u8(0).u16(1 << 8).u64(0);
    let mut symtab = synth::Bytes::new();
    symtab.u32(0x8400).u32(2).u32(0x8500).u32(13);
    m.command(0x2, &symtab.0).content(0x8400, symbols.0).content(0x8500, b"\0_main\0_puts\0".to_vec());
    let mut dysymtab = synth::Bytes::new();
    dysymtab.pad_to(48).u32(0x8600).u32(2).pad_to(72);
    let mut indirect = synth::Bytes::new();
    indirect.u32(1).u32(1);
    m.command(0xb, &dysymtab.0).content(0x8600, indirect.0);
    let mut main = synth::Bytes::new();
    main.u64(0x1000).u64(0);
    m.command(0x8000_0028, &main.0);
    let bytes = m.build();

    let image = Image::parse(bytes.clone()).unwrap();
    assert_eq!(image.imports().map(|i| (i.name, i.stub.is_some())).collect::<Vec<_>>(), [("_puts", true)]);
    assert_eq!(image.pointer_slots().len(), 1);
    assert_eq!(image.exports().len(), 1);
    assert_eq!(image.entry_points().len(), 2);
    assert_eq!(image.data_ranges().len(), 1);
    let tally = mutate("synthetic Mach-O", &bytes);
    assert!(tally.with_warnings > 50);
}

#[test]
fn hostile_tables_are_cut_off_by_their_budgets() {
    // A PE whose import descriptors all share one unterminated lookup table: without a budget
    // each of the ~3000 descriptors would walk the same 60 KB of thunks.
    let mut r = synth::Bytes::new();
    for _ in 0..3000 {
        r.u32(0x2000 + 0x1_0000).u32(0).u32(0).u32(0x2000 + 0x2_0000).u32(0x2000 + 0x1_0000);
    }
    r.pad_to(0x1_0000);
    for _ in 0..0x1_0000 / 8 {
        r.u64(0x8000_0000_0000_0001); // import by ordinal 1, never a terminator
    }
    r.cstr("X.dll");
    let mut pe = Pe::new(vec![
        PeSection::new(".text", 0x1000, SCN_CODE, vec![0xc3; 16]),
        PeSection::new(".rdata", 0x2000, SCN_RDATA, r.0),
    ]);
    pe.dirs[1] = (0x2000, 60_000);
    let bytes = pe.build();
    let len = bytes.len();
    let start = Instant::now();
    let (image, heap) = peak_heap(|| Image::parse(bytes).unwrap());
    assert!(start.elapsed() < TIME_LIMIT, "took {:?}", start.elapsed());
    assert!(
        image.imports().len() <= len / 8 + 16,
        "{} imports from a {len}-byte file",
        image.imports().len()
    );
    assert!(heap <= 64 * len, "{heap} bytes of heap");
    assert!(!image.warnings().is_empty());

    // A COFF string table without terminators, named by every symbol, is not rescanned per symbol.
    let mut tally = Tally::default();
    let mut damaged = support::fixture("pe-gnu.exe");
    let pe_off = u32::from_le_bytes(damaged[0x3c..0x40].try_into().unwrap()) as usize;
    let symbols_at = u32::from_le_bytes(damaged[pe_off + 12..pe_off + 16].try_into().unwrap()) as usize;
    assert!(symbols_at > 0 && symbols_at < damaged.len());
    damaged[symbols_at..].fill(0x41);
    check("pe-gnu.exe", "symbol and string tables filled with 'A'", damaged, &mut tally);
}

/// Found by a long mutation campaign: a segment with an enormous zero-fill tail makes every
/// address after its file bytes readable (as zero), so a table length taken from a header is
/// the only thing that bounds a loop over the table.
#[test]
fn pointer_arrays_in_huge_zero_fill_are_bounded() {
    if !support::host_is_linux_x86_64() {
        return;
    }
    let path = support::build_elf("hostile-array", &["-pie", "-fPIE"]);
    let mut bytes = std::fs::read(&path).unwrap();
    let u64_at = |bytes: &[u8], at: usize| u64::from_le_bytes(bytes[at..at + 8].try_into().unwrap());
    // Program headers: find the writable PT_LOAD and the PT_DYNAMIC.
    let (phoff, phnum) = (u64_at(&bytes, 32) as usize, u16::from_le_bytes([bytes[56], bytes[57]]) as usize);
    let mut dynamic = 0;
    for ph in (0..phnum).map(|i| phoff + i * 56) {
        let (kind, flags) = (u32::from_le_bytes(bytes[ph..ph + 4].try_into().unwrap()), bytes[ph + 4]);
        if kind == 1 && flags & 2 != 0 {
            bytes[ph + 40..ph + 48].copy_from_slice(&0x7b00_0000_0000_0000u64.to_le_bytes()); // p_memsz
        }
        if kind == 2 {
            dynamic = u64_at(&bytes, ph + 8) as usize;
        }
    }
    // DT_INIT_ARRAYSZ (27) and DT_FINI_ARRAYSZ (28) claim arrays of 2^60 pointers.
    let mut patched = 0;
    for entry in (0..64).map(|i| dynamic + i * 16) {
        if matches!(u64_at(&bytes, entry), 27 | 28) {
            bytes[entry + 8..entry + 16].copy_from_slice(&(1u64 << 63).to_le_bytes());
            patched += 1;
        }
    }
    assert_eq!(patched, 2);
    let mut tally = Tally::default();
    check("hostile-array", "huge zero-fill and initialiser array sizes", bytes, &mut tally);
    assert_eq!(tally.loaded, 1);
}

/// Addresses at the very top of the address space: every `base + offset` in the loaders has to
/// wrap or be checked, never overflow.
#[test]
fn images_based_at_the_top_of_the_address_space() {
    let mut tally = Tally::default();
    // PE: ImageBase is 24 bytes into the optional header.
    let pe = pe_with_all_directories();
    let pe_off = u32::from_le_bytes(pe[0x3c..0x40].try_into().unwrap()) as usize;
    let bases =
        [0u64, 1 << 63, u64::MAX - 0x1fff, u64::MAX - 0x2fff, u64::MAX - 0x27ff, u64::MAX - 7, u64::MAX];
    for base in bases {
        let mut bytes = pe.clone();
        bytes[pe_off + 24 + 24..pe_off + 24 + 32].copy_from_slice(&base.to_le_bytes());
        check("synthetic PE", &format!("image base {base:#x}"), bytes, &mut tally);
    }
    // With `.rdata` wrapped to address 0, an import whose hint/name entry starts 1 byte before
    // the section has its name at address 1 and its hint "at" address -1.
    let mut bytes = pe.clone();
    bytes[pe_off + 24 + 24..pe_off + 24 + 32].copy_from_slice(&(u64::MAX - 0x1fff).to_le_bytes());
    bytes[0x700..0x708].copy_from_slice(&0x1fffu64.to_le_bytes());
    check("synthetic PE", "import name at the wrapped address 1", bytes.clone(), &mut tally);
    let image = Image::parse(bytes).unwrap();
    assert_eq!(image.imports().next().map(|i| (i.name, i.slot)), Some(("!", 0x140)));
    // Mach-O: move each segment in turn, then all of them, to the top.
    let macho = support::fixture("macho-arm64");
    let ncmds = u32::from_le_bytes(macho[16..20].try_into().unwrap()) as usize;
    let mut segments = Vec::new();
    let mut off = 32;
    for _ in 0..ncmds {
        let word = |at: usize| u32::from_le_bytes(macho[at..at + 4].try_into().unwrap());
        if word(off) == 0x19 {
            segments.push(off + 24); // vmaddr
        }
        off += word(off + 4) as usize;
    }
    assert!(segments.len() >= 4);
    for top in [u64::MAX - 0x3fff, u64::MAX - 0x7fff, u64::MAX - 0xffff_ffff] {
        for &segment in &segments {
            let mut bytes = macho.clone();
            bytes[segment..segment + 8].copy_from_slice(&top.to_le_bytes());
            check("macho-arm64", &format!("segment at {segment:#x} moved to {top:#x}"), bytes, &mut tally);
        }
        let mut bytes = macho.clone();
        for (i, &segment) in segments.iter().enumerate() {
            let vmaddr = u64::from_le_bytes(bytes[segment..segment + 8].try_into().unwrap());
            bytes[segment..segment + 8]
                .copy_from_slice(&vmaddr.wrapping_add(top).wrapping_sub(i as u64).to_le_bytes());
        }
        check("macho-arm64", &format!("all segments shifted by {top:#x}"), bytes, &mut tally);
    }
    // ELF: shift every program header address, and the entry point, by the same amount.
    if support::host_is_linux_x86_64() {
        let elf = std::fs::read(support::build_elf("top", &["-pie", "-fPIE"])).unwrap();
        let u64_at = |at: usize| u64::from_le_bytes(elf[at..at + 8].try_into().unwrap());
        let (phoff, phnum) = (u64_at(32) as usize, u16::from_le_bytes([elf[56], elf[57]]) as usize);
        for shift in [u64::MAX - 0x4fff, u64::MAX - 0x3fff, u64::MAX - 0xffff, 1 << 63] {
            let mut bytes = elf.clone();
            for at in (0..phnum).map(|i| phoff + i * 56 + 16).chain([24]) {
                bytes[at..at + 8].copy_from_slice(&u64_at(at).wrapping_add(shift).to_le_bytes());
            }
            check("elf", &format!("addresses shifted by {shift:#x}"), bytes, &mut tally);
        }
    }
    assert!(tally.mutants > 20 && tally.loaded > 0);
}

#[test]
fn ia32_fixtures_survive_mutation() {
    for (name, bytes) in [
        ("synthetic PE32", synth::pe32_imports_tls_relocs().build()),
        ("synthetic ELF32", synth::elf32_dynamic().0),
    ] {
        assert!(mutate(name, &bytes).with_warnings > 0);
    }
}
