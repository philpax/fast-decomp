//! Synthetic images for cases no available toolchain produces: delay imports, forwarders, chained
//! unwind info, Control Flow Guard tables, COFF symbols with long names, Mach-O chained fixups,
//! and deliberately odd layouts.

/// A growable little-endian byte buffer.
#[derive(Default, Clone)]
pub struct Bytes(pub Vec<u8>);

impl Bytes {
    pub fn new() -> Bytes {
        Bytes(Vec::new())
    }

    pub fn len(&self) -> usize {
        self.0.len()
    }

    pub fn u8(&mut self, v: u8) -> &mut Bytes {
        self.0.push(v);
        self
    }

    pub fn u16(&mut self, v: u16) -> &mut Bytes {
        self.0.extend_from_slice(&v.to_le_bytes());
        self
    }

    pub fn u32(&mut self, v: u32) -> &mut Bytes {
        self.0.extend_from_slice(&v.to_le_bytes());
        self
    }

    pub fn u64(&mut self, v: u64) -> &mut Bytes {
        self.0.extend_from_slice(&v.to_le_bytes());
        self
    }

    pub fn bytes(&mut self, v: &[u8]) -> &mut Bytes {
        self.0.extend_from_slice(v);
        self
    }

    /// A NUL-terminated string.
    pub fn cstr(&mut self, s: &str) -> &mut Bytes {
        self.0.extend_from_slice(s.as_bytes());
        self.0.push(0);
        self
    }

    /// A name in a fixed-width, NUL-padded field.
    pub fn fixed(&mut self, s: &str, width: usize) -> &mut Bytes {
        assert!(s.len() <= width);
        self.0.extend_from_slice(s.as_bytes());
        self.0.resize(self.0.len() + width - s.len(), 0);
        self
    }

    pub fn pad_to(&mut self, len: usize) -> &mut Bytes {
        assert!(self.0.len() <= len, "content of {} bytes does not fit in {len}", self.0.len());
        self.0.resize(len, 0);
        self
    }

    pub fn align(&mut self, to: usize) -> &mut Bytes {
        let len = self.0.len().next_multiple_of(to);
        self.pad_to(len)
    }

    /// Overwrites bytes at `at`, growing the buffer if needed.
    pub fn put(&mut self, at: usize, v: &[u8]) -> &mut Bytes {
        if self.0.len() < at + v.len() {
            self.0.resize(at + v.len(), 0);
        }
        self.0[at..at + v.len()].copy_from_slice(v);
        self
    }

    pub fn put_u32(&mut self, at: usize, v: u32) -> &mut Bytes {
        self.put(at, &v.to_le_bytes())
    }

    pub fn put_u64(&mut self, at: usize, v: u64) -> &mut Bytes {
        self.put(at, &v.to_le_bytes())
    }
}

pub fn uleb(mut value: u64) -> Vec<u8> {
    let mut out = Vec::new();
    loop {
        let byte = (value & 0x7f) as u8;
        value >>= 7;
        if value == 0 {
            out.push(byte);
            return out;
        }
        out.push(byte | 0x80);
    }
}

// ---- PE ----------------------------------------------------------------------------------------

pub const PE_BASE: u64 = 0x1_4000_0000;
pub const PE32_BASE: u32 = 0x0040_0000;
pub const SCN_CODE: u32 = 0x6000_0020; // CNT_CODE | MEM_EXECUTE | MEM_READ
pub const SCN_RDATA: u32 = 0x4000_0040; // CNT_INITIALIZED_DATA | MEM_READ
pub const SCN_DATA: u32 = 0xc000_0040; // ... | MEM_WRITE
pub const SCN_BSS: u32 = 0xc000_0080; // CNT_UNINITIALIZED_DATA | MEM_READ | MEM_WRITE

#[derive(Clone)]
pub struct PeSection {
    pub name: String,
    pub rva: u32,
    pub virtual_size: u32,
    pub flags: u32,
    pub data: Vec<u8>,
    /// `SizeOfRawData` when it should differ from the data length.
    pub raw_size: Option<u32>,
    /// `PointerToRawData` when it should differ from where the data is written.
    pub raw_ptr: Option<u32>,
}

impl PeSection {
    pub fn new(name: &str, rva: u32, flags: u32, data: Vec<u8>) -> PeSection {
        PeSection {
            name: name.to_string(),
            rva,
            virtual_size: data.len() as u32,
            flags,
            data,
            raw_size: None,
            raw_ptr: None,
        }
    }
}

/// A PE32 or PE32+ file assembled from explicit parts. Section data is laid out in the file in the order
/// given, each at the next multiple of 0x200 after the headers.
#[derive(Clone)]
pub struct Pe {
    pub machine: u16,
    pub optional_magic: u16,
    pub entry_rva: u32,
    pub section_alignment: u32,
    pub size_of_headers: u32,
    pub sections: Vec<PeSection>,
    pub dirs: [(u32, u32); 16],
    /// Raw COFF symbol records (18 bytes each) and the string table that follows them.
    pub coff_symbols: Vec<u8>,
    pub coff_strings: Vec<u8>,
}

impl Default for Pe {
    fn default() -> Pe {
        Pe {
            machine: 0x8664,
            optional_magic: 0x20b,
            entry_rva: 0,
            section_alignment: 0x1000,
            size_of_headers: 0x400,
            sections: Vec::new(),
            dirs: [(0, 0); 16],
            coff_symbols: Vec::new(),
            coff_strings: Vec::new(),
        }
    }
}

impl Pe {
    pub fn new(sections: Vec<PeSection>) -> Pe {
        Pe { sections, ..Pe::default() }
    }

    pub fn new32(sections: Vec<PeSection>) -> Pe {
        Pe { machine: 0x14c, optional_magic: 0x10b, sections, ..Pe::default() }
    }

    pub fn build(&self) -> Vec<u8> {
        let pe32 = self.optional_magic == 0x10b;
        let fixed = if pe32 { 96 } else { 112 };
        let optional_size = fixed + 16 * 8;
        let mut out = Bytes::new();
        out.bytes(b"MZ").pad_to(0x3c).u32(0x40);
        out.bytes(b"PE\0\0");
        // File offsets of the section data, and of the COFF symbols after it.
        let mut offsets = Vec::new();
        let mut cursor = 0x400usize;
        for section in &self.sections {
            offsets.push(cursor);
            cursor = (cursor + section.data.len()).next_multiple_of(0x200);
        }
        let symbols_at = if self.coff_symbols.is_empty() { 0 } else { cursor };
        // COFF header.
        out.u16(self.machine).u16(self.sections.len() as u16).u32(0);
        out.u32(symbols_at as u32).u32((self.coff_symbols.len() / 18) as u32);
        out.u16(optional_size as u16).u16(if pe32 { 0x102 } else { 0x22 });
        // Optional header: 96 (PE32) or 112 (PE32+) bytes, then 16 data directories.
        let optional = out.len();
        out.u16(self.optional_magic).pad_to(optional + 16);
        out.u32(self.entry_rva).u32(0x1000);
        if pe32 {
            out.u32(0x2000).u32(PE32_BASE); // BaseOfData, ImageBase
        } else {
            out.u64(PE_BASE);
        }
        out.u32(self.section_alignment).u32(0x200);
        out.pad_to(optional + 56);
        let image_size = self.sections.iter().map(|s| s.rva + s.virtual_size).max().unwrap_or(0x1000);
        out.u32(image_size.next_multiple_of(0x1000)).u32(self.size_of_headers);
        out.pad_to(optional + fixed - 4).u32(16);
        for (rva, size) in self.dirs {
            out.u32(rva).u32(size);
        }
        assert_eq!(out.len(), optional + optional_size);
        for (section, &offset) in self.sections.iter().zip(&offsets) {
            out.fixed(&section.name, 8);
            out.u32(section.virtual_size).u32(section.rva);
            out.u32(section.raw_size.unwrap_or(section.data.len() as u32));
            let pointer =
                if section.data.is_empty() && section.raw_ptr.is_none() { 0 } else { offset as u32 };
            out.u32(section.raw_ptr.unwrap_or(pointer));
            out.pad_to(out.len() + 12).u32(section.flags);
        }
        assert!(out.len() <= 0x400, "too many sections for the header area");
        for (section, &offset) in self.sections.iter().zip(&offsets) {
            out.pad_to(offset).bytes(&section.data);
        }
        if !self.coff_symbols.is_empty() {
            out.pad_to(symbols_at).bytes(&self.coff_symbols);
            out.u32(self.coff_strings.len() as u32 + 4).bytes(&self.coff_strings);
        }
        out.0
    }
}

/// One COFF symbol record. A `name` longer than 8 bytes must be given as a string-table offset.
pub fn coff_symbol(
    name: Result<&str, u32>,
    value: u32,
    section: i16,
    kind: u16,
    class: u8,
    aux: u8,
) -> Vec<u8> {
    let mut rec = Bytes::new();
    match name {
        Ok(short) => rec.fixed(short, 8),
        Err(offset) => rec.u32(0).u32(offset),
    };
    rec.u32(value).u16(section as u16).u16(kind).u8(class).u8(aux);
    rec.0
}

// ---- Mach-O ------------------------------------------------------------------------------------

pub const MACHO_BASE: u64 = 0x1_0000_0000;
pub const CPU_ARM64: u32 = 0x0100_000c;
pub const CPU_X86_64: u32 = 0x0100_0007;

pub struct MachoSection {
    pub name: &'static str,
    pub addr: u64,
    pub size: u64,
    pub offset: u32,
    pub flags: u32,
    pub reserved1: u32,
    pub reserved2: u32,
}

/// A Mach-O 64 file assembled from load commands and file contents placed at explicit offsets.
pub struct Macho {
    pub cpu: u32,
    pub filetype: u32,
    pub commands: Vec<Vec<u8>>,
    pub contents: Vec<(usize, Vec<u8>)>,
    pub size: usize,
}

impl Macho {
    pub fn new(size: usize) -> Macho {
        Macho { cpu: CPU_ARM64, filetype: 2, commands: Vec::new(), contents: Vec::new(), size }
    }

    pub fn command(&mut self, cmd: u32, body: &[u8]) -> &mut Macho {
        let mut c = Bytes::new();
        c.u32(cmd).u32(0).bytes(body).align(8);
        let size = c.len() as u32;
        c.put_u32(4, size);
        self.commands.push(c.0);
        self
    }

    #[allow(clippy::too_many_arguments)]
    pub fn segment(
        &mut self,
        name: &str,
        vmaddr: u64,
        vmsize: u64,
        fileoff: u64,
        filesize: u64,
        prot: u32,
        flags: u32,
        sections: &[MachoSection],
    ) -> &mut Macho {
        let mut body = Bytes::new();
        body.fixed(name, 16).u64(vmaddr).u64(vmsize).u64(fileoff).u64(filesize);
        body.u32(prot).u32(prot).u32(sections.len() as u32).u32(flags);
        for s in sections {
            body.fixed(s.name, 16).fixed(name, 16).u64(s.addr).u64(s.size).u32(s.offset);
            body.u32(0).u32(0).u32(0).u32(s.flags).u32(s.reserved1).u32(s.reserved2).u32(0);
        }
        self.command(0x19, &body.0)
    }

    /// A `linkedit_data_command` (function starts, data in code, chained fixups, exports trie).
    pub fn linkedit(&mut self, cmd: u32, offset: usize, data: Vec<u8>) -> &mut Macho {
        let mut body = Bytes::new();
        body.u32(offset as u32).u32(data.len() as u32);
        self.contents.push((offset, data));
        self.command(cmd, &body.0)
    }

    pub fn dylib(&mut self, name: &str) -> &mut Macho {
        let mut body = Bytes::new();
        body.u32(24).u32(0).u32(0).u32(0).cstr(name);
        self.command(0xc, &body.0)
    }

    pub fn content(&mut self, offset: usize, data: Vec<u8>) -> &mut Macho {
        self.contents.push((offset, data));
        self
    }

    pub fn build(&self) -> Vec<u8> {
        let mut out = Bytes::new();
        let commands_size: usize = self.commands.iter().map(Vec::len).sum();
        out.u32(0xfeed_facf).u32(self.cpu).u32(0).u32(self.filetype);
        out.u32(self.commands.len() as u32).u32(commands_size as u32).u32(0).u32(0);
        for command in &self.commands {
            out.bytes(command);
        }
        out.pad_to(self.size);
        for (offset, data) in &self.contents {
            assert!(offset + data.len() <= self.size, "content at {offset:#x} leaves the file");
            out.put(*offset, data);
        }
        out.0
    }
}

/// Wraps Mach-O slices in a fat header: `(cpu type, bytes)` per slice, each aligned to 0x4000.
pub fn fat(slices: &[(u32, &[u8])], wide: bool) -> Vec<u8> {
    let mut out = Vec::new();
    out.extend_from_slice(&(if wide { 0xcafe_babfu32 } else { 0xcafe_babe }).to_be_bytes());
    out.extend_from_slice(&(slices.len() as u32).to_be_bytes());
    let mut offset = 0x4000usize;
    let mut placed = Vec::new();
    for (cpu, bytes) in slices {
        out.extend_from_slice(&cpu.to_be_bytes());
        out.extend_from_slice(&0u32.to_be_bytes());
        if wide {
            out.extend_from_slice(&(offset as u64).to_be_bytes());
            out.extend_from_slice(&(bytes.len() as u64).to_be_bytes());
            out.extend_from_slice(&14u32.to_be_bytes());
            out.extend_from_slice(&0u32.to_be_bytes());
        } else {
            out.extend_from_slice(&(offset as u32).to_be_bytes());
            out.extend_from_slice(&(bytes.len() as u32).to_be_bytes());
            out.extend_from_slice(&14u32.to_be_bytes());
        }
        placed.push((offset, *bytes));
        offset = (offset + bytes.len()).next_multiple_of(0x4000);
    }
    for (offset, bytes) in placed {
        out.resize(offset, 0);
        out.extend_from_slice(bytes);
    }
    out
}

// ---- i386 linked image fixtures -----------------------------------------------------------------

/// The byte-for-byte PE32 fixture is generated by the tests, without a Windows toolchain.
pub fn pe32_imports_tls_relocs() -> Pe {
    let va = |rva| PE32_BASE + rva;
    let mut r = Bytes::new();
    r.u32(0x2080).u32(0).u32(0).u32(0x2200).u32(0x2090).pad_to(0x40);
    // Delay descriptor in RVA form; IAT starts out pointing at the binding thunks.
    r.u32(1).u32(0x2210).u32(0).u32(0x20b0).u32(0x20a0).pad_to(0x80);
    r.u32(0x2220).u32(0x8000_0010).u32(0).pad_to(0x90);
    r.u32(0x2220).u32(0x8000_0010).u32(0).pad_to(0xa0);
    r.u32(0x2230).u32(0x8000_0020).u32(0).pad_to(0xb0);
    r.u32(va(0x1010)).u32(va(0x1020)).u32(0).pad_to(0xc0);
    // TLS directory, followed by adjacent callbacks and a template and index.
    r.u32(va(0x2100)).u32(va(0x2104)).u32(va(0x2108)).u32(va(0x20e0)).u32(12).u32(3 << 20);
    r.pad_to(0xe0).u32(va(0x1030)).u32(va(0x1040)).u32(0).pad_to(0x100);
    r.u32(0x1122_3344).u32(0x5566_7788).u32(0).pad_to(0x200);
    r.cstr("KERNEL32.dll").pad_to(0x210).cstr("USER32.dll").pad_to(0x220);
    r.u16(1).cstr("CreateFileW").pad_to(0x230).u16(2).cstr("MessageBoxA");
    let mut reloc = Bytes::new();
    reloc.u32(0x2000).u32(16).u16(0x30b0).u16(0x30e0).u16(0x30e4).u16(0);
    let mut pe = Pe::new32(vec![
        PeSection::new(".text", 0x1000, SCN_CODE, vec![0xc3; 0x100]),
        PeSection::new(".rdata", 0x2000, SCN_RDATA, r.0),
        PeSection::new(".reloc", 0x3000, SCN_RDATA, reloc.0),
    ]);
    pe.entry_rva = 0x1000;
    pe.dirs[1] = (0x2000, 40);
    pe.dirs[5] = (0x3000, 16);
    pe.dirs[9] = (0x20c0, 24);
    pe.dirs[13] = (0x2040, 64);
    pe
}

pub const ELF32_BASE: u32 = 0x0804_8000;
pub const ELF32_DYNAMIC: usize = 0x100;
pub const ELF32_LOAD_FILE_SIZE: usize = 0x600;
pub const ELF32_SECTION_TABLE: usize = 0x620;
pub const ELF32_EH_FRAME: usize = 0x380;

/// Generates an ELF32 ET_DYN linked at a nonzero preferred base; no assembler or linker is needed.
/// The sectionless variant is made by clearing `e_shoff`, `e_shnum`, and `e_shstrndx` in the tests.
pub fn elf32_dynamic() -> Bytes {
    let va = |off: usize| ELF32_BASE + off as u32;
    let mut names = Bytes::new();
    names.u8(0);
    let mut sections = Bytes::new();
    sections.pad_to(40); // section zero
    let mut sh = |name, kind, flags, off, size, link, align, entsize| {
        let name_at = names.len();
        names.cstr(name);
        sections.u32(name_at as u32).u32(kind).u32(flags).u32(if flags & 2 != 0 { va(off) } else { 0 });
        sections.u32(off as u32).u32(size as u32).u32(link).u32(0).u32(align).u32(entsize);
        names.len()
    };
    let mut strings = Bytes::new();
    let mut symbols = Bytes::new();
    strings.u8(0).cstr("libtest.so");
    symbols.pad_to(16);
    for (name, value, info, section) in [
        ("callee", 0, 0x12, 0),
        ("weak_fn", 0, 0x22, 0),
        ("defined", va(0x340), 0x12, 1),
        ("resolver", va(0x350), 0x1a, 1),
    ] {
        symbols.u32(strings.len() as u32).u32(value).u32(8).u8(info).u8(0).u16(section);
        strings.cstr(name);
    }
    let version_name = strings.len() as u32;
    strings.cstr("TEST_1.0");
    let tags = [
        (1, 1),                     // DT_NEEDED
        (5, va(0x200)),             // DT_STRTAB
        (10, strings.len() as u32), // DT_STRSZ
        (6, va(0x240)),             // DT_SYMTAB
        (11, 16),                   // DT_SYMENT
        (0x6fff_fef5, va(0x2a0)),   // DT_GNU_HASH
        (17, va(0x2d0)),
        (18, 56),
        (19, 8), // DT_REL, DT_RELSZ, DT_RELENT
        (23, va(0x310)),
        (2, 16),
        (20, 17),       // DT_JMPREL, DT_PLTRELSZ, DT_PLTREL
        (3, va(0x4c0)), // DT_PLTGOT
        (25, va(0x480)),
        (27, 8),                  // DT_INIT_ARRAY, DT_INIT_ARRAYSZ
        (0x6fff_fff0, va(0x3d0)), // DT_VERSYM
        (0x6fff_fffe, va(0x3e0)),
        (0x6fff_ffff, 1), // DT_VERNEED, DT_VERNEEDNUM
        (0, 0),
    ];
    let mut dynamic = Bytes::new();
    for (tag, value) in tags {
        dynamic.u32(tag).u32(value);
    }
    let mut out = Bytes::new();
    out.bytes(b"\x7fELF\x01\x01\x01").pad_to(16).u16(3).u16(3).u32(1);
    out.u32(va(0x340)).u32(52).u32(ELF32_SECTION_TABLE as u32).u32(0);
    out.u16(52).u16(32).u16(3).u16(40).u16(11).u16(10);
    for (kind, off, filesz, memsz, flags, align) in [
        (1, 0, ELF32_LOAD_FILE_SIZE, 0x640, 5, 0x1000),
        (2, ELF32_DYNAMIC, dynamic.len(), dynamic.len(), 4, 4),
        (0x6474_e550, 0x360, 8, 8, 4, 4),
    ] {
        out.u32(kind).u32(off as u32).u32(va(off)).u32(va(off));
        out.u32(filesz as u32).u32(memsz as u32).u32(flags).u32(align);
    }
    out.pad_to(ELF32_DYNAMIC).bytes(&dynamic.0).pad_to(0x200).bytes(&strings.0);
    out.pad_to(0x240).bytes(&symbols.0).pad_to(0x2a0);
    // GNU hash, including a four-byte bloom word and two chain entries starting at symbol 3.
    out.u32(1).u32(3).u32(1).u32(5).u32(0).u32(3).u32(0x1234).u32(0x3457);
    out.pad_to(0x2d0);
    for (slot, symbol, kind) in [
        (0x480, 0, 8),
        (0x484, 3, 1),
        (0x488, 2, 1),
        (0x4bc, 2, 6),
        (0x490, 0, 42),
        (0x494, 4, 1),
        (0x498, 3, 1),
    ] {
        out.u32(va(slot)).u32(symbol << 8 | kind);
    }
    out.pad_to(0x310).u32(va(0x4cc)).u32(1 << 8 | 7).u32(va(0x4d0)).u32(2 << 8 | 7);
    out.pad_to(0x330).bytes(&[0xc3; 0x28]).pad_to(0x360);
    out.bytes(&[1, 0, 0xff, 0xff]).u32(va(ELF32_EH_FRAME)); // .eh_frame_hdr with an absptr
    out.pad_to(ELF32_EH_FRAME);
    // CIE v4: address size 4, no segment selector, default absptr FDE encoding.
    out.u32(12).u32(0).bytes(&[4, 0, 4, 0, 1, 0x7c, 8, 0]);
    out.u32(12).u32(20).u32(va(0x340)).u32(8).u32(0);
    // Verneed and Vernaux use fixed-width records in both ELF classes.
    out.pad_to(0x3d0).u16(0).u16(2).u16(1).u16(1).u16(1);
    out.pad_to(0x3e0).u16(1).u16(1).u32(1).u32(16).u32(0);
    out.u32(0).u16(0).u16(2).u32(version_name).u32(0);
    // Only entry boundaries are recognized. The jump at +8 inside PLT0 is not a stub.
    out.pad_to(0x408).bytes(&[0xff, 0x25]).u32(va(0x4cc)).pad_to(0x410);
    out.bytes(&[0xff, 0x25]).u32(va(0x4cc)).pad_to(0x420);
    out.bytes(&[0xff, 0xa3]).u32(0x10).pad_to(0x440);
    out.bytes(&[0xf3, 0x0f, 0x1e, 0xfb, 0xff, 0xa3]).u32((-4i32) as u32).pad_to(0x480);
    out.u32(va(0x340)).u32((-4i32) as u32).u32((-4i32) as u32).u32(0x1122_3344);
    out.u32(va(0x350)).u32(0).u32(8u32.wrapping_sub(va(0x340)));
    out.pad_to(0x4bc).u32(0xdead_beef).pad_to(0x4cc).u32(va(0x416)).u32(va(0x426));
    out.pad_to(0x510).u32(1).u32(va(0x33c)).u32(4).u8(2).u8(0).u16(1);
    out.pad_to(0x550).bytes(b"\0local\0");
    sh(".text", 1, 6, 0x330, 0x28, 0, 4, 0);
    sh(".plt", 1, 6, 0x400, 48, 0, 16, 4);
    sh(".plt.got", 1, 6, 0x440, 16, 0, 16, 16);
    sh(".eh_frame", 1, 2, ELF32_EH_FRAME, 36, 0, 4, 0);
    sh(".dynsym", 11, 2, 0x240, symbols.len(), 6, 4, 16);
    sh(".dynstr", 3, 2, 0x200, strings.len(), 0, 1, 0);
    sh(".init_array", 14, 3, 0x480, 8, 0, 4, 4);
    sh(".symtab", 2, 0, 0x500, 32, 9, 4, 16);
    let names_len = sh(".strtab", 3, 0, 0x550, 7, 0, 1, 0);
    let name_size = names_len + ".shstrtab".len() + 1;
    sh(".shstrtab", 3, 0, 0x580, name_size, 0, 1, 0);
    out.pad_to(0x580).bytes(&names.0).pad_to(ELF32_SECTION_TABLE).bytes(&sections.0);
    out
}
