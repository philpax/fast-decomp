# fd-image: loaded images

`fd-image` turns an i386 PE32 or ELF32, x86-64 PE32+ or ELF64, or Mach-O arm64 file into one `Image`: the file bytes
(memory-mapped) plus compact tables built once at load. It decodes no instruction (beyond three fixed
stub byte patterns), executes nothing and applies no relocation: **every address is a virtual address
at the image's preferred base**. This page is the contract for consumers; `crates/fd-image/src` has the
parsers.

```rust
let image = Image::open(path)?;            // mmap; Image::parse(Vec<u8>) for bytes in memory
for w in image.warnings() { eprintln!("{w}"); }
```

- `Err(LoadError::Unsupported { found })`: a recognised file of another kind; `found` names it
  (`PE32+ image for x86`, `ELF32 for ARM`, `Mach-O 64-bit for x86_64`, `ar archive (static library)`…).
- `Err(LoadError::Malformed { what, at })`: the headers that locate the mappings are unusable.
- `Ok(image)` otherwise, with `image.warnings()` listing every optional table that was skipped or cut
  short (`LoadWarning { table, what, at, count }`; repeats of one warning are counted, at most 64
  distinct warnings are kept).

`Image` is `Send + Sync`, immutable, and all accessors are slices or binary searches. Addresses are `u64`
(the crate does not depend on `fd-core`).

## Data model

| Accessor | Content |
| --- | --- |
| `format()`, `arch()`, `abi()` | `Pe`/`Elf`/`MachO`; `X86`/`X86_64`/`Aarch64`; `Win32`/`SysV32`/`Win64`/`SysV`/`Darwin` |
| `toolchain()` | `Toolchain { compiler, evidence }`: the compiler family (`Msvc`, `Gnu`, `Unknown`) and what in the file says so; see *Compiler family* |
| `image_base()` | PE `ImageBase`; lowest `PT_LOAD` page of an ELF (0 for PIE); address of the Mach-O header |
| `entry_points()`, `entry()` | `EntryPoint { va, kind }` in file order, `Main` first; no duplicates |
| `mappings()`, `mapping_at(va)` | sorted, disjoint `Mapping { va, mem_size, file_off, file_size, perm }` |
| `bytes_at(va, len)`, `bytes_from(va)`, `read_u8/16/32/64(va)`, `read_pointer(va)` | byte access, see *Address translation* |
| `executable_ranges()` | the file-backed part of each executable mapping, as `(va, &[u8])` |
| `sections()`, `section_at(va)`, `section_by_name(name)` | `Section { name, segment, va, size, file_off, file_size, kind, perm, flags }` in file order |
| `symbols()`, `symbol_at(va)`, `symbols_at(va)`, `symbols_in(range)`, `tls_symbols()` | `Symbol { va, size, name, kind, binding, source }` sorted by address |
| `libraries()` | needed libraries in file order |
| `imports()`, `import_by_slot(va)`, `import_by_stub(va)`, `import_stubs()` | `Import { library, name, version, ordinal, slot, stub, defined_at, addend, weak, delay, data_copy }` |
| `exports()` | `Export { name, va, ordinal, forwarder, kind }` |
| `pointer_slots()`, `pointer_slot(va)`, `is_pointer_slot(va)`, `pointer_slots_in(range)` | `PointerSlot { slot, target }` sorted by slot, one per slot |
| `ifunc_slots()` | ELF `IRELATIVE`: `slot` gets the result of calling resolver `target` |
| `function_hints()`, `function_hints_in(range)`, `unwind_info(&hint)` | `FuncHint { start, end, source, flags }` sorted by `(start, source)` |
| `data_ranges()` | `DataRange { va, size, kind }`: data known to lie inside executable mappings |
| `debug_info()` | CodeView (PDB path, GUID, age), build id, `.gnu_debuglink`, `has_dwarf`, Mach-O UUID |
| `tls()` | `Tls { template_va, template_size, mem_size, align, index_va }` |
| `security_cookie()` | PE load-config `SecurityCookie` address |
| `exception_handlers()`, `funclets()`, `funclet_at(va)` | PE: language-specific handlers classified by their data (`CxxFh3`, `CxxFh4`, `Seh`) and the funclets their data lists (`Catch`, `Unwind`, `SehFilter`, `SehFinally`, with the parent); see [MSVC.md](MSVC.md) |

Names are `&str` slices of the file, raw (no demangling, Mach-O keeps its leading `_`). A name that is
not UTF-8 is cut at its first invalid byte. ELF `.symtab` names of versioned symbols contain the
`@VERSION` suffix the linker wrote (`stdout@GLIBC_2.2.5`); `.dynsym` names never do.

### What each format contributes

| | PE32 / PE32+ | ELF32 / ELF64 | Mach-O arm64 |
| --- | --- | --- | --- |
| Mappings | headers (read-only, up to the first section) + one per section | one per `PT_LOAD`, split where `PT_GNU_RELRO` applies | one per segment with access rights (`__PAGEZERO` is not mapped) |
| Sections | section table; `/N` long names resolved | `SHF_ALLOC` sections only | every section of every segment; `segment` is set |
| Entry points | `AddressOfEntryPoint` (`Main`), TLS callbacks | `e_entry`, `DT_INIT`, `DT_FINI`, `DT_PREINIT/INIT/FINI_ARRAY` elements (`.init_array`/`.fini_array` sections when there is no dynamic segment) | `LC_MAIN` (or `LC_UNIXTHREAD` pc), `__mod_init_func`/`__mod_term_func` pointers, `S_INIT_FUNC_OFFSETS` |
| Symbols | COFF symbol table when present (mingw/GNU ld); named exports | `.symtab` and `.dynsym` (both: a symbol in both tables appears twice, `.symtab` first) | `LC_SYMTAB` defined symbols |
| Imports | import directory, delay-import directory (`delay`) | `JUMP_SLOT`, `GLOB_DAT`, `COPY` (`data_copy`) and `R_386_32` or `R_X86_64_64` against undefined symbols; library and version from `DT_VERNEED` | bind and lazy-bind opcodes, or chained-fixup binds; else the indirect symbol table |
| Stubs | none (IAT thunks are found by discovery through `import_by_slot`) | entries of `.plt`, `.plt.sec`, `.plt.got`, `.plt.bnd` | entries of `S_SYMBOL_STUBS` sections |
| Exports | export directory, forwarders, ordinal-only entries | defined non-local `.dynsym` symbols with default or protected visibility | export trie (incl. re-exports); without a trie, external defined symbols |
| Pointer slots | `HIGHLOW` (PE32) and `DIR64` (PE32+) base relocations | relative relocations, `DT_RELR`, absolute relocations against defined symbols | rebase opcodes, or chained-fixup rebases |
| Function hints | `.pdata` (`Pdata`) and guard CF function table (`CfGuard`) on PE32+, function symbols on both | `.eh_frame` FDEs (`EhFrame`), function symbols, IRELATIVE resolvers | `LC_FUNCTION_STARTS`, function symbols |
| Data ranges | data directories and the tables they name, when inside executable sections | none | `LC_DATA_IN_CODE` |
| Debug pointers | CodeView RSDS; `has_dwarf` if a `.debug_info` section | `NT_GNU_BUILD_ID`, `.gnu_debuglink`, `has_dwarf` | `LC_UUID`; `has_dwarf` if a `__DWARF` segment |
| TLS | TLS directory | `PT_TLS` | not described |

Fat Mach-O files: the first arm64 slice is loaded. File offsets (`Mapping::file_off`,
`Section::file_off`, `va_to_file_offset`) are always offsets in the whole file.

## Compiler family

`Image::toolchain()` says which compiler family made the image, from what the file still says
(`toolchain.rs`; computed on each call, the pipeline's session keeps it). The ABI fixes the
calling convention; the family tells later stages what the compiler may have done to a
function's interface (INTERFACE.md section 5: gcc and clang remove the result of a local
function nobody reads, Microsoft's compiler without link-time code generation does not). The
first rule that applies:

| | Evidence | Family |
| --- | --- | --- |
| 1 | an ELF or Mach-O file | `Gnu` (gcc or clang; they are not told apart) |
| 2 | a PE with a Rich header (`DanS` ^ key … `Rich` key between the DOS stub and the PE header: only Microsoft's linker writes it) | `Msvc` |
| 3 | a PE importing `libgcc_s_*`, `libstdc++*`, `libwinpthread*` or `libc++.dll` | `Gnu` |
| 4 | a PE whose data holds `Mingw-w64 runtime failure` (the mingw-w64 runtime's pseudo-relocation code, linked into every program built for it) or `GCC: (` (gcc's identification comments); at most 256 MB of data is searched | `Gnu` |
| 5 | a PE whose linker version is 2.x (GNU ld) | `Gnu` |
| 6 | a PE importing `vcruntime*`, `msvcp*` or `msvcr<N>` (not `msvcrt.dll`, which mingw uses) | `Msvc` |
| 7 | a PE whose linker version is 6 or more (Microsoft's linker with the Rich header removed, or lld-link, which writes 14.0), without any of the GNU marks | `Msvc` |
| 8 | anything else (a packed file, a hand-made header) | `Unknown` |

Limits. clang-cl is **not** told from Microsoft's compiler: it uses the same runtime and
linker, and its objects add nothing to the Rich header that the runtime's own objects do not;
such a program is `Msvc`, although clang does remove a local function's unread result. A
program built with zig or clang for mingw-w64 and linked by lld has linker version 14.0 and no
Rich header: rule 4 makes it `Gnu` (`corpus/bin/sqlite-pe-O2.exe`); without the runtime (a
`-nostdlib` DLL, the test fixtures) rule 7 makes it `Msvc`. Rules 2 to 7 can be overridden:
`--compiler msvc|gnu` on every command (`Options::compiler`). `fast-decomp info` prints the
family and the rule (`compiler     msvc (the Rich header of Microsoft's linker)`). Measured: the
three MSVC games and ninja by rule 2; Godot (gcc, mingw-w64), the corpus's three PE builds by
rule 4; the search costs 4 ms of CPU on Godot's 30 MB of data, nothing on a PE with a Rich
header.

## Address translation

A `Mapping` covers `[va, va + mem_size)`. Its first `file_size` bytes are the file bytes at `file_off`;
the rest is zero-fill. `perm` is `R`/`W`/`X` plus `RELRO` ("written by the loader while relocating,
read-only afterwards": ELF `PT_GNU_RELRO` page range, Mach-O `SG_READ_ONLY` segments such as
`__DATA_CONST`); a `RELRO` mapping never has `W`. Sections do not back bytes; only mappings do.

`bytes_at(va, len)` returns exactly one of:

| Result | Meaning |
| --- | --- |
| `Mapped(&[u8])` | all `len` bytes are file-backed |
| `MappedThenZero(&[u8])` | the returned bytes are file-backed, the remaining `len - n` are zero-fill of the same mapping |
| `ZeroFill` | all bytes are zero-fill |
| `Unmapped` | some byte is in no mapping |
| `Truncated` | the range is mapped but the file ends before its bytes |

A range must lie in one mapping, with one exception: it may continue into following mappings that
continue both the addresses and the file offsets without a gap (the pieces a segment is split into by
RELRO). `read_uN` return the value for `Mapped`, 0 for `ZeroFill`, the zero-extended bytes for
`MappedThenZero`, `None` otherwise. `bytes_from(va)` is the file-backed run from `va` to the end of the
file-backed part of its mapping (what a decoder may consume), `None` in zero-fill or unmapped memory.

`read_pointer(va)` is the pointer a loaded image holds at `va`:

1. an import slot or an ifunc slot → `None` (the value exists only at run time);
2. a pointer slot → its `target`;
3. anything else → the raw pointer-sized word.

Use `read_pointer` for values that may be pointers. The raw bytes of an ELF `RELA` slot are
unspecified, and those of a Mach-O chained fixup are chain metadata. A slot can be both a pointer slot and
an import slot (Mach-O lazy pointers, PE delay-load IAT entries, which start out pointing at the binding
helper): it reads as an import, and stays in `pointer_slots()` because the helper code it points to is
reachable only through it.

Exact rules per format:

- **PE.** Memory size is `VirtualSize`, or `SizeOfRawData` when that is 0. File size is
  `min(SizeOfRawData, memory size)`; 0 when `PointerToRawData` is 0. With `SectionAlignment >= 0x1000`
  the raw pointer is rounded down to a multiple of 512, as the Windows loader does. Mappings are not
  extended to page boundaries.
- **ELF.** `[p_vaddr, p_vaddr + p_memsz)` with `min(p_filesz, p_memsz)` file bytes; not extended to
  page boundaries. The RELRO range ends at the last page boundary inside `PT_GNU_RELRO`.
- **Mach-O.** `[vmaddr, vmaddr + vmsize)` with `min(filesize, vmsize)` file bytes. In a fat file a
  segment reaching past its slice is cut at the slice end (warning).
- **Overlaps** (malformed files): mappings are sorted by address; where two overlap, the one that starts
  lower keeps the shared range and the other is clipped to what remains (table order breaks ties). A
  warning is recorded. `sections()` still lists the sections as the file has them.

`section_at(va)` ignores empty sections and ELF `.tbss` (which occupies no address space). `SectionKind`:
`Code` (executable), `ReadOnlyData`, `Data`, `Bss`, `Other` (loader metadata, TLS templates,
discardable or unreadable sections). Non-instruction sections of an executable Mach-O segment
(`__TEXT,__cstring`, `__TEXT,__const`) are `ReadOnlyData`, although their mapping is executable.

## Symbols

Sorted by address; at one address functions come before objects before others, global before weak before
local, then by source. `symbol_at(va)` is the first of them. `size` is 0 where the format has none (PE,
Mach-O). Not in the table: undefined symbols (they are imports), absolute and common symbols, section and
file symbols, Mach-O debug (stab) entries, nameless symbols. ELF `STT_TLS` symbols are in `tls_symbols()`
because their value is an offset in the TLS block, not an address.

`kind` comes from the symbol type on ELF (`FUNC`/`GNU_IFUNC` → `Function`, `OBJECT` → `Object`). COFF
symbols are `Function` when their type says so, otherwise `Object` outside executable sections and
`Other` inside. PE exports and Mach-O symbols carry no type: they are `Function` when their address is
in executable memory (PE) or in a section of instructions (Mach-O), `Object` otherwise.

## Imports, slots and stubs

One `Import` per imported symbol **and slot**. `slot` is the address the loader fills: an IAT entry, a
GOT or `.got.plt` entry, a Mach-O lazy or non-lazy pointer, or any data word relocated against the
symbol. `import_by_slot(va)` resolves `call [rip+slot]`, `jmp [rip+slot]` and GOT loads.

`stub` is the callable code that jumps through the slot, when the format defines one:

- **ELF**: every 8-byte-aligned entry of a PLT section that is
  `[endbr64] [bnd] jmp qword ptr [rip+disp32]` whose target slot is an import slot. PLT0, the
  lazy-binding entries of an IBT `.plt` and IRELATIVE entries are not stubs. The i386 forms use
  `endbr32` and jump through an absolute slot or one relative to EBX as established by `DT_PLTGOT`.
  This needs section headers (the
  section names); a file without them has slots but no stubs.
- **Mach-O**: every entry of an `S_SYMBOL_STUBS` section. The slot is decoded from
  `adrp xN; ldr x16, [xN, #off]` (or `adrp; add; ldr` on arm64e); if that fails the indirect symbol table
  names the symbol.
- **PE**: discovery classifies jumps through IAT entries in `.text`, absolute on i386 and
  RIP-relative on x86-64.

`import_by_stub(va)` matches the first byte of a stub only. An import has at most one `stub` field;
`import_stubs()` lists every `(stub, import)` pair.

Special cases, all visible in the record:

- `defined_at: Some(va)`: the image defines the symbol itself and the slot is bound to it unless another
  module interposes (ELF: a PLT/GOT entry for an exported function of a shared library; Mach-O: a stub
  for a weak definition such as `operator new`). `library` is empty.
- `data_copy`: ELF `R_X86_64_COPY`; `slot` is the address of the object itself (in `.bss`), not of a
  pointer to it.
- `addend != 0`: the slot receives `symbol + addend` (C++ typeinfo pointers to
  `__class_type_info + 16`).
- `ordinal: Some(n)` with an empty `name`: PE import by ordinal.
- `library` is empty for unversioned ELF symbols (ELF does not bind a symbol to a library) and for
  Mach-O flat or weak lookups.

## Pointer slots

`PointerSlot { slot, target }`: `slot` holds a pointer that the loader rebases; `target` is its value at
the preferred base. Sources are listed in the table above. An `R_X86_64_64` relocation against a symbol
the image defines counts (target = symbol + addend); interposition by another module is ignored, as for
`defined_at`. A non-PIE ELF and a PE without `.reloc` have no pointer slots: their data holds plain
absolute pointers, which `read_pointer` returns from the raw bytes. This reads an image-width
word (four bytes in IA-32) and honors relocations, imports, and ifunc slots. `read_u64` always
reads eight raw bytes.

## Function hints

`FuncHint { start, end, source, flags }`; `end` is exclusive, 0 (`end() == None`) when unknown. Every
`start` is in an executable mapping. Hints with the same `(start, source, end)` are merged; hints from
different sources for one function are separate records.

| Source | Range | Notes |
| --- | --- | --- |
| `Pdata` | yes | one per `RUNTIME_FUNCTION`; `unwind_info` always present |
| `EhFrame` | yes | one per FDE with a non-empty range in executable memory; `unwind_info` present when the FDE has an LSDA |
| `FunctionStarts` | no | |
| `CfGuard` | no | valid indirect-call targets |
| `Symbol` | when the symbol has a size | every symbol of kind `Function` in executable memory |
| `IfuncResolver` | no | |

Flags: `CHAINED` (PE `UNW_FLAG_CHAININFO`: the range is a fragment of the function at
`UnwindInfo::chain_root`, not a function start), `HANDLER` (PE exception handler present), `LSDA` (ELF),
`STUBS` (the FDE covers a PLT section: an array of stubs, not a function), `FRAME_AT_START` (the
record describes a frame that exists before the first instruction of the range runs: an FDE whose first
call-frame instruction is a `DW_CFA_def_cfa*`, a PE entry with unwind codes and `SizeOfProlog` 0; such a
range is a part split off another function, like gcc's `.cold` sections, never the target of a call).
`is_function_start()` is false for `CHAINED` and `STUBS`.

`UnwindInfo { record, handler, lsda, chain_root, prolog_size, frame_reg, frame_offset, version }`:

- PE: `record` = address of the `UNWIND_INFO`; `handler` = language-specific handler (0 if none);
  `lsda` = address of the handler data that follows the handler RVA; `chain_root` = start of the primary
  entry at the end of the chain (at most 32 links; 0 if the chain is broken); `prolog_size`;
  `frame_reg` = `Some(register number)` when a frame register is used (5 = rbp); `frame_offset` in bytes.
  An odd unwind RVA (a reference to another `RUNTIME_FUNCTION`) is followed once. Unwind codes are not
  decoded.
- ELF: `record` = address of the FDE, `lsda` = the LSDA; the rest is 0. Call-frame instructions and the
  personality routine are not read. Handled: 32/64-bit lengths, CIE versions 1/3/4, augmentations
  `z R P L S B G` and `eh`, all pointer encodings except text- and function-relative. `.eh_frame` is
  found by section header, else through `PT_GNU_EH_FRAME` (then it is read up to its zero terminator).

## Robustness policy

Loading never panics, never loops without bound and never allocates more than a small multiple of the
file size, whatever the bytes are.

- Every offset, count and size read from the file is bounds- and overflow-checked before use. Tables are
  clamped to the bytes the file really has.
- Only the headers that locate the mappings are mandatory (`MZ`/PE/optional header and section table;
  ELF header and program headers with at least one `PT_LOAD`; Mach-O header and one mapped segment).
  Every other table is optional and parsed independently: a broken table yields a `LoadWarning` and is
  dropped or cut at the first bad record, and nothing else is affected.
- Loops driven by file data have a bound independent of the data: table records by the table's byte
  length; import thunks, fixups and pointer arrays by `file size / 8`; string scanning by a budget of 4 ×
  file size; chains (unwind info, version requirements, export trie) by a visit count.
- Deterministic: no hashing; equal input gives equal tables.

Limits of the policy:

- A warning says a table was incomplete, not which records are missing. A table that was *cut* keeps the
  records before the cut.
- Corrupt but in-bounds data is not detected: a packed PE whose import directory is garbage that happens
  to parse yields garbage imports. Hints are filtered to executable addresses, nothing more.
- `Image::open` maps the file: if another process truncates it while the image is alive, reads fault.
- Zero-fill mappings can be huge (a hostile `p_memsz`); iterating a mapping byte by byte is the
  consumer's risk. `executable_ranges()` and `bytes_from` only expose file-backed bytes.

Tested by `tests/robustness.rs`: about 18,000 deterministic mutants of the fixtures (truncations, byte
flips in headers and every table, zeroed and 0xff-filled tables, 0xffffffff fields), each loaded within a
time bound and with peak heap ≤ 64 × file size + 1 MiB (counting allocator), then every accessor
exercised. `FD_IMAGE_MUTATION_ROUNDS=150000` runs the same with 1.8 million mutants.

## Not parsed

- Other PE and ELF machines, big-endian ELF, x32 ABI, `ET_REL`/`ET_CORE`, Mach-O
  x86-64/32-bit/`MH_OBJECT`/dSYM/kernel collections, and archives.
- Debug information (PDB, DWARF, STABS), demangling, strings, instruction decoding, PE thunk discovery.
- PE: resources, bound imports, CLR metadata, certificates, the rich header, base relocation types other
  than `DIR64` and `HIGHLOW`, and VA-based delay-import descriptors in PE32+. The PE32 load config
  supplies a validated security-cookie address. PE32+ also exposes guard CF metadata. The PE32
  VC8 exception parser seeds validated unwind-only transfers. `pe32_cxx_catches(parent)` lists
  validated catch-all targets and state bounds for an EBP-framed registration; it does not recover
  catch regions or seed discovery. PE32 exception directories are unavailable. The PE32+ MSVC parser
  (`msvc_eh.rs`) names funclets but does not expose try ranges, IP-to-state maps, catch types or
  continuation addresses. GCC's LSDA behind `__gxx_personality_seh0` is not read.
- ELF: Android packed relocations, `SHN_XINDEX`, version definitions,
  TLS relocations (their slots read as raw bytes), `.gnu_debugdata`, compressed sections, PLT stubs of
  files without section headers.
- Mach-O: weak-bind opcodes (coalescing of weak definitions), threaded binds (early arm64e), compressed
  chained-fixup symbol names, compact unwind (`__unwind_info`) and `__eh_frame`, thread-local variable
  descriptors, Objective-C and Swift metadata, code signatures; other slices of a fat file.

## Performance

`cargo run --release --example image_info -- FILE [--repeat N] [--dump TABLE]...` prints the summary,
the load time and any table. Load time is the whole of `Image::open`; tables are built with one
allocation per table and no allocation per record.

Measured on the corpus (release profile, best of 20 runs, file in the page cache, 6-core x86-64 VM):

| File | Format | Size | Load (ms) | Symbols | Imports / stubs | Pointer slots | Hints |
| --- | --- | --- | --- | --- | --- | --- | --- |
| `big/node` | Elf | 126.9 MB | 49.346 | 181314 | 671 / 542 | 0 | 208210 |
| `big/zig` | Elf | 185.5 MB | 7.633 | 0 | 0 / 0 | 0 | 188827 |
| `big/bun` | Elf | 99.3 MB | 0.245 | 1122 | 493 / 408 | 0 | 551 |
| `big/godot-win64.exe` | Pe | 132.9 MB | 17.371 | 2 | 597 / 0 | 291421 | 140998 |
| `bin/sqlite-gcc-O2` | Elf | 1.2 MB | 0.359 | 1857 | 68 / 42 | 1438 | 3270 |
| `bin/sqlite-gcc-O2-stripped` | Elf | 1.1 MB | 0.114 | 0 | 68 / 42 | 1438 | 1633 |
| `bin/sqlite-pe-O2.exe` | Pe | 1.4 MB | 0.144 | 0 | 102 / 0 | 1280 | 2087 |
| `bin/sqlite-macho-arm64-O2` | MachO | 1.3 MB | 0.420 | 1884 | 86 / 63 | 1642 | 1679 |
| `bin/lua-gcc-O2` | Elf | 0.3 MB | 0.154 | 773 | 89 / 82 | 522 | 1402 |
| `small/cpp-macho-arm64-O2` | MachO | 0.3 MB | 0.168 | 956 | 43 / 39 | 1458 | 587 |

On `big/node` the time is roughly: the symbol tables (15 ms: 220,000 records read, their names
measured), the `.eh_frame` walk (5 ms: 103,000 FDEs) and sorting symbols and hints by address (30 ms). A radix sort
was tried for the last part and was not faster on this machine than the standard stable sort.
