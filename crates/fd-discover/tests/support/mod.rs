//! Shared helpers of the integration tests.
#![allow(dead_code)]

use std::collections::BTreeSet;

use fd_core::{BlockEnd, FuncGraph, FuncGraphBuilder, Va};
use fd_discover::{Options, Program, discover};
use fd_image::Image;
use iced_x86::code_asm::{CodeAssembler, CodeLabel};
use iced_x86::{
    BlockEncoderOptions, Code, Decoder, DecoderOptions, IcedError, Instruction, MemoryOperand, Register,
};

/// The noreturn predicates the pipeline passes: `fd-libdata`'s catalogue for the image's ABI.
fn library(image: &Image) -> Option<&'static fd_libdata::Library> {
    Some(fd_libdata::Library::for_abi(match image.abi() {
        fd_image::Abi::Win64 => fd_libdata::Abi::Win64,
        fd_image::Abi::SysV => fd_libdata::Abi::SysV,
        fd_image::Abi::Darwin => fd_libdata::Abi::DarwinArm64,
        fd_image::Abi::Win32 | fd_image::Abi::SysV32 => return None,
    }))
}

/// What a test changes about the default options.
#[derive(Clone, Copy)]
pub struct Setup<'e> {
    pub entries: &'e [u64],
    /// `Options::debug_entries`.
    pub debug: &'e [u64],
    pub hints: bool,
    pub pointers: bool,
    pub gaps: bool,
    pub unproven_tables: bool,
}

impl Default for Setup<'_> {
    fn default() -> Self {
        Setup { entries: &[], debug: &[], hints: true, pointers: true, gaps: true, unproven_tables: true }
    }
}

/// Discovery with the library's noreturn knowledge, as the pipeline runs it.
pub fn run_setup(image: &Image, setup: Setup<'_>) -> Program {
    let lib = library(image);
    let noreturn_import = |name: &str, library: Option<&str>| {
        lib.map_or_else(
            || fd_discover::default_noreturn_import(name, library),
            |lib| lib.is_noreturn(name, library),
        )
    };
    let noreturn_symbol = |name: &str| lib.is_some_and(|lib| lib.is_noreturn_symbol(name));
    let options = Options {
        noreturn_import: &noreturn_import,
        noreturn_symbol: Some(&noreturn_symbol),
        extra_entries: setup.entries,
        debug_entries: setup.debug,
        use_hints: setup.hints,
        unproven_tables: setup.unproven_tables,
        pointer_scan: setup.pointers,
        gap_scan: setup.gaps,
        ..Options::default()
    };
    discover(image, &options).expect("x86 image")
}

pub fn run(image: &Image) -> Program {
    run_setup(image, Setup::default())
}

/// Discovery from the given entries only: no pointer candidates, no gap scan.
pub fn run_entries(image: &Image, entries: &[u64]) -> Program {
    run_setup(image, Setup { entries, pointers: false, gaps: false, ..Setup::default() })
}

/// Where [`mini_elf`] maps its three segments.
pub const TEXT: u64 = 0x40_1000;
pub const RODATA: u64 = 0x50_0000;
pub const DATA: u64 = 0x60_0000;

/// A minimal static ELF64 x86-64 executable: `text` mapped read+execute at `TEXT`, `rodata`
/// read-only at `RODATA`, `data` read+write at `DATA`. No sections, symbols or relocations; the
/// entry point is `entry`.
pub fn mini_elf(text: &[u8], rodata: &[u8], data: &[u8], entry: u64) -> Image {
    let segments: [(&[u8], u64, u32); 3] = [(text, TEXT, 5), (rodata, RODATA, 4), (data, DATA, 6)];
    let present: Vec<_> = segments.iter().filter(|s| !s.0.is_empty()).collect();
    let header_size = 64 + 56 * present.len();
    let mut file = vec![0u8; header_size.next_multiple_of(0x1000)];
    let mut phdrs = Vec::new();
    for (bytes, va, flags) in present {
        let offset = file.len() as u64;
        file.extend_from_slice(bytes);
        file.resize(file.len().next_multiple_of(0x1000), 0);
        let mut ph = Vec::new();
        ph.extend_from_slice(&1u32.to_le_bytes()); // PT_LOAD
        ph.extend_from_slice(&flags.to_le_bytes());
        for value in [offset, *va, *va, bytes.len() as u64, bytes.len() as u64, 0x1000] {
            ph.extend_from_slice(&value.to_le_bytes());
        }
        phdrs.push(ph);
    }
    let mut eh = Vec::new();
    eh.extend_from_slice(b"\x7FELF\x02\x01\x01\x00\0\0\0\0\0\0\0\0");
    eh.extend_from_slice(&2u16.to_le_bytes()); // ET_EXEC
    eh.extend_from_slice(&62u16.to_le_bytes()); // EM_X86_64
    eh.extend_from_slice(&1u32.to_le_bytes());
    eh.extend_from_slice(&entry.to_le_bytes());
    eh.extend_from_slice(&64u64.to_le_bytes()); // e_phoff
    eh.extend_from_slice(&0u64.to_le_bytes()); // e_shoff
    eh.extend_from_slice(&0u32.to_le_bytes());
    for value in [64u16, 56, phdrs.len() as u16, 64, 0, 0] {
        eh.extend_from_slice(&value.to_le_bytes());
    }
    file[..64].copy_from_slice(&eh);
    for (i, ph) in phdrs.iter().enumerate() {
        file[64 + 56 * i..64 + 56 * (i + 1)].copy_from_slice(ph);
    }
    Image::parse(file).expect("mini ELF loads")
}

/// The same mappings as [`mini_elf`], in a static ELF32 i386 executable with no section table.
pub fn mini_elf32(text: &[u8], rodata: &[u8], data: &[u8], entry: u64) -> Image {
    let segments = [(text, TEXT, 5), (rodata, RODATA, 4), (data, DATA, 6)];
    let mut file = vec![0; 0x1000];
    let mut phdrs = Vec::new();
    for (bytes, va, flags) in segments.into_iter().filter(|(bytes, _, _)| !bytes.is_empty()) {
        let offset = file.len() as u32;
        file.extend_from_slice(bytes);
        file.resize(file.len().next_multiple_of(0x1000), 0);
        phdrs.extend(
            [1u32, offset, va as u32, va as u32, bytes.len() as u32, bytes.len() as u32, flags, 0x1000]
                .into_iter()
                .flat_map(u32::to_le_bytes),
        );
    }
    let mut header = b"\x7fELF\x01\x01\x01\0\0\0\0\0\0\0\0\0".to_vec();
    header.extend([2u16, 3].into_iter().flat_map(u16::to_le_bytes)); // ET_EXEC, EM_386
    header.extend([1u32, entry as u32, 52, 0, 0].into_iter().flat_map(u32::to_le_bytes));
    header.extend([52u16, 32, (phdrs.len() / 32) as u16, 40, 0, 0].into_iter().flat_map(u16::to_le_bytes));
    file[..52].copy_from_slice(&header);
    file[52..52 + phdrs.len()].copy_from_slice(&phdrs);
    Image::parse(file).expect("mini ELF32 loads")
}

/// Where [`mini_pe`] maps its code: the image base plus 0x1000.
pub const PE_TEXT: u64 = 0x1_4000_1000;

/// One `.pdata` record of [`mini_pe`]: `[start, end)` and the `UNWIND_INFO` codes (2-byte
/// slots, in the file's order) with the prologue size.
pub struct Unwind<'c> {
    pub start: u64,
    pub end: u64,
    pub prolog: u8,
    pub codes: &'c [u16],
}

/// A minimal PE32+ x86-64 image: `text` at [`PE_TEXT`] (read+execute), the unwind records in
/// `.rdata` and their `RUNTIME_FUNCTION`s in `.pdata`. No imports, relocations or symbols; the
/// entry point is `entry`.
pub fn mini_pe(text: &[u8], unwind: &[Unwind<'_>], entry: u64) -> Image {
    mini_pe_chained(text, unwind, &[], entry)
}

/// [`mini_pe`] plus chained records (`UNW_FLAG_CHAININFO`, as MSVC writes for the parts of a
/// function it splits): `(start, end, parent)`, `parent` an index into `unwind`.
pub fn mini_pe_chained(
    text: &[u8],
    unwind: &[Unwind<'_>],
    chained: &[(u64, u64, usize)],
    entry: u64,
) -> Image {
    mini_pe_eh(text, unwind, chained, &[], &[], entry)
}

/// Where [`mini_pe_eh`] puts its `.rdata` (the `tables` bytes first) for code of `text_len`.
pub fn pe_rdata(text_len: usize) -> u64 {
    PE_TEXT + (text_len as u64).next_multiple_of(0x1000)
}

/// [`mini_pe_chained`] plus exception handlers: `tables` is placed at [`pe_rdata`], and
/// `(record, handler, data)` gives record `record` of `unwind` the handler at `handler` with
/// one word of handler data (an FH3/FH4 `FuncInfo` RVA).
pub fn mini_pe_eh(
    text: &[u8],
    unwind: &[Unwind<'_>],
    chained: &[(u64, u64, usize)],
    tables: &[u8],
    handlers: &[(usize, u64, u32)],
    entry: u64,
) -> Image {
    const BASE: u64 = PE_TEXT - 0x1000;
    let rdata_rva = 0x1000 + (text.len() as u32).next_multiple_of(0x1000);
    let mut rdata = tables.to_vec();
    rdata.resize(rdata.len().next_multiple_of(4), 0);
    let mut pdata = Vec::new();
    let mut primary = Vec::new();
    for (index, record) in unwind.iter().enumerate() {
        let at = rdata_rva + rdata.len() as u32;
        let handler = handlers.iter().find(|h| h.0 == index);
        let flags = if handler.is_some() { 1 | 1 << 3 } else { 1 };
        rdata.extend_from_slice(&[flags, record.prolog, record.codes.len() as u8, 0]);
        record.codes.iter().for_each(|c| rdata.extend_from_slice(&c.to_le_bytes()));
        rdata.resize(rdata.len().next_multiple_of(4), 0);
        if let Some(&(_, handler, data)) = handler {
            rdata.extend_from_slice(&((handler - BASE) as u32).to_le_bytes());
            rdata.extend_from_slice(&data.to_le_bytes());
        }
        let entry = [(record.start - BASE) as u32, (record.end - BASE) as u32, at];
        entry.iter().for_each(|value| pdata.extend_from_slice(&value.to_le_bytes()));
        primary.push(entry);
    }
    for &(start, end, parent) in chained {
        let at = rdata_rva + rdata.len() as u32;
        // Version 1, UNW_FLAG_CHAININFO, no codes; then the parent's RUNTIME_FUNCTION.
        rdata.extend_from_slice(&[1 | 4 << 3, 0, 0, 0]);
        primary[parent].iter().for_each(|value| rdata.extend_from_slice(&value.to_le_bytes()));
        for value in [(start - BASE) as u32, (end - BASE) as u32, at] {
            pdata.extend_from_slice(&value.to_le_bytes());
        }
    }
    let pdata_rva = rdata_rva + (rdata.len() as u32).max(1).next_multiple_of(0x1000);
    let sections: [(&[u8; 8], u32, &[u8], u32); 3] = [
        (b".text\0\0\0", 0x1000, text, 0x6000_0020),
        (b".rdata\0\0", rdata_rva, &rdata, 0x4000_0040),
        (b".pdata\0\0", pdata_rva, &pdata, 0x4000_0040),
    ];
    let mut file = vec![0u8; 0x400];
    file[..2].copy_from_slice(b"MZ");
    file[0x3c..0x40].copy_from_slice(&0x40u32.to_le_bytes());
    let mut header = Vec::new();
    header.extend_from_slice(b"PE\0\0");
    for value in [0x8664u16, 3] {
        header.extend_from_slice(&value.to_le_bytes());
    }
    header.extend_from_slice(&[0; 12]);
    for value in [240u16, 0x22, 0x20b] {
        header.extend_from_slice(&value.to_le_bytes());
    }
    header.extend_from_slice(&[0; 14]);
    for value in [(entry - BASE) as u32, 0x1000] {
        header.extend_from_slice(&value.to_le_bytes());
    }
    header.extend_from_slice(&BASE.to_le_bytes());
    for value in [0x1000u32, 0x200] {
        header.extend_from_slice(&value.to_le_bytes());
    }
    header.extend_from_slice(&[0; 16]);
    let image_size = (pdata_rva + pdata.len() as u32).next_multiple_of(0x1000);
    for value in [image_size, 0x400] {
        header.extend_from_slice(&value.to_le_bytes());
    }
    header.resize(4 + 20 + 108, 0);
    header.extend_from_slice(&16u32.to_le_bytes());
    for dir in 0..16u32 {
        let (rva, size) = if dir == 3 { (pdata_rva, pdata.len() as u32) } else { (0, 0) };
        header.extend_from_slice(&rva.to_le_bytes());
        header.extend_from_slice(&size.to_le_bytes());
    }
    let mut data_at = 0x400u32;
    let mut bodies = Vec::new();
    for (name, rva, data, flags) in sections {
        header.extend_from_slice(name);
        for value in [data.len() as u32, rva, data.len() as u32, data_at] {
            header.extend_from_slice(&value.to_le_bytes());
        }
        header.extend_from_slice(&[0; 12]);
        header.extend_from_slice(&flags.to_le_bytes());
        bodies.push((data_at, data));
        data_at = (data_at + data.len() as u32).next_multiple_of(0x200);
    }
    file[0x40..0x40 + header.len()].copy_from_slice(&header);
    for (at, data) in bodies {
        file.resize(at as usize, 0);
        file.extend_from_slice(data);
    }
    Image::parse(file).expect("mini PE loads")
}

/// Assembles code at [`TEXT`]. `build` emits the instructions and returns the labels whose
/// addresses the test needs; they come back in the same order.
pub fn asm(
    build: impl FnOnce(&mut CodeAssembler) -> Result<Vec<CodeLabel>, IcedError>,
) -> (Vec<u8>, Vec<u64>) {
    asm_at(TEXT, build)
}

/// [`asm`] at another address.
pub fn asm_at(
    base: u64,
    build: impl FnOnce(&mut CodeAssembler) -> Result<Vec<CodeLabel>, IcedError>,
) -> (Vec<u8>, Vec<u64>) {
    asm_mode(64, base, build)
}

pub fn asm32(
    build: impl FnOnce(&mut CodeAssembler) -> Result<Vec<CodeLabel>, IcedError>,
) -> (Vec<u8>, Vec<u64>) {
    asm_mode(32, TEXT, build)
}

fn asm_mode(
    bits: u32,
    base: u64,
    build: impl FnOnce(&mut CodeAssembler) -> Result<Vec<CodeLabel>, IcedError>,
) -> (Vec<u8>, Vec<u64>) {
    let mut a = CodeAssembler::new(bits).expect("assembler");
    let labels = build(&mut a).expect("instructions encode");
    let result =
        a.assemble_options(base, BlockEncoderOptions::RETURN_NEW_INSTRUCTION_OFFSETS).expect("assembles");
    let addresses = labels.iter().map(|label| result.label_ip(label).expect("label is set")).collect();
    (result.inner.code_buffer, addresses)
}

/// `lea reg, [rip + target]` for an absolute `target` (the assembler only takes labels there).
pub fn lea_rip(a: &mut CodeAssembler, reg: Register, target: u64) -> Result<(), IcedError> {
    let memory = MemoryOperand::with_base_displ(Register::RIP, target as i64);
    a.add_instruction(Instruction::with2(Code::Lea_r64_m, reg, memory)?)
}

/// The graph of the function that starts at `entry`.
pub fn graph_at(program: &Program, entry: u64) -> FuncGraph {
    let id = program.function_at(Va(entry)).unwrap_or_else(|| panic!("no function at {entry:#x}"));
    let mut graph = FuncGraph::new();
    program.function(id).graph(&mut FuncGraphBuilder::new(), &mut graph).expect("valid graph");
    graph
}

/// `(start, end kind)` of every block of a graph.
pub fn ends(graph: &FuncGraph) -> Vec<(u64, BlockEnd)> {
    graph.blocks().iter().map(|b| (b.start.0, b.end_kind)).collect()
}

/// Builds the `FuncGraph` of every function and checks, against the image bytes, what a graph
/// claims: every block decodes instruction by instruction exactly to its end, an `Invalid` block
/// is followed by bytes that do not decode, and blocks of one function do not overlap (the
/// builder validates that). Returns every instruction start.
pub fn check_graphs(image: &Image, program: &Program) -> BTreeSet<u64> {
    let bits = image.arch().x86_bitness().expect("x86 image");
    let mut starts = BTreeSet::new();
    let mut builder = FuncGraphBuilder::new();
    let mut graph = FuncGraph::new();
    for function in program.functions() {
        if let Err(error) = function.graph(&mut builder, &mut graph) {
            panic!("function {:#x}: {error}", function.entry().0);
        }
        assert_eq!(graph.entry(), function.entry());
        if graph.num_blocks() == 0 {
            continue;
        }
        assert!(graph.entry_block().is_some(), "{:#x}: no entry block", function.entry().0);
        for block in graph.blocks().iter() {
            let len = (block.end.0 - block.start.0) as usize;
            let bytes =
                image.bytes_from(block.start.0).unwrap_or_else(|| panic!("{:#x} unmapped", block.start.0));
            assert!(bytes.len() >= len, "block {:#x} runs past its mapping", block.start.0);
            let mut decoder = Decoder::with_ip(bits, &bytes[..len], block.start.0, DecoderOptions::NONE);
            while decoder.can_decode() {
                let at = decoder.ip();
                let instruction = decoder.decode();
                assert!(!instruction.is_invalid(), "{at:#x}: invalid instruction inside a block");
                starts.insert(at);
            }
            assert_eq!(decoder.ip(), block.end.0, "block {:#x} does not end on a boundary", block.start.0);
            if block.end_kind == BlockEnd::Invalid {
                let rest = &bytes[len..];
                let next = Decoder::with_ip(bits, rest, block.end.0, DecoderOptions::NONE).decode();
                assert!(next.is_invalid(), "{:#x}: Invalid block followed by valid code", block.end.0);
            }
        }
    }
    starts
}
