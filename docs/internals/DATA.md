# Program data: constants, strings, globals, cross references, vtables

What a modder looks for besides functions: "which function uses the string `player_health`", "who
writes this global", "what are this class's virtual functions". Two parts:

1. **Read-only constant loads** (`fd-opt`, one hook): a load from bytes that cannot change is
   replaced by their value, under premise P5. Float constants then print as literals, calls
   through constant tables become direct.
2. **The data index** (`crates/fd-data`, integrated by `fd-pipeline`): strings, globals, vtables
   and cross references for the whole program, built from the image and from one cheap scan of
   each function's final IR during the function phase. The export writes it as TSV files and
   `globals.h`; `fast-decomp strings | xrefs | vtables` query it ([CLI.md](../reference/CLI.md)).

Code: `crates/fd-opt/src/simplify/memory.rs` (the rule), `crates/fd-data/src/` (`view.rs` what is
read of the image, `constant.rs` the constant-bytes rule, `strings.rs`, `vtables.rs`, `scan.rs`
the per-function scan, `index.rs` the merge), `crates/fd-pipeline/src/data.rs` (the glue: the
simplifier's memory, address evidence, header lines, files and reports).

## 1. Read-only constant loads

**Premise P5** (ARCHITECTURE.md): code is not self-modifying and bytes in read-only mappings do not
change. A load whose address is a constant and whose bytes are such bytes reads the value the
image holds.

**The hook.** `fd_opt::ConstMemory { fn read(&self, va, out: &mut [u8]) -> bool }` (at most 16
bytes asked); `optimize_with(func, scratch, Some(&memory))` / `simplify_with`. `false` means "not
provably constant". `optimize` / `simplify` pass `None` and behave as before. The simplifier stays
ISA- and image-neutral.

**The rules** (`simplify/memory.rs`), run on every visit of an ordered instruction:

| Rule | Side condition |
| --- | --- |
| `load c` → the constant the memory holds at `c` | `c` a constant; the width a multiple of 8 bits, at most 128 (vector constants); `read` answers |
| `call c` / `tailcall c` with no static target → `site.target = c` | `c` a pointer-sized constant; only when a memory is given (IR.md section 4 allows setting a proven target) |

The second rule changes no trace (a static target is not compared); it lets the text name the
callee. The call keeps its ABI-default read, write and clobber sets: the call resolver is asked
at lift time, before the fold.

**What the pipeline answers** (`View::read_constant`, `fd-data/src/constant.rs`). A range of `n`
bytes at `va` is constant when

1. it lies in one mapping that is readable and not writable (zero-fill included; executable
   included: P5);
2. it is not in a section of kind `Other` (TLS templates, loader metadata) or named `.00cfg` (PE
   control-flow-guard pointers the loader patches);
3. no import slot or ifunc slot overlaps it (their value exists only at run time; this covers the
   PE IAT, which lives in read-only `.rdata`);
4. a pointer slot that overlaps it is exactly the range (8 bytes): the value is the slot's target
   at the preferred base (the raw bytes of an ELF `RELA` slot are unspecified); any other overlap
   refuses;
5. in a `RELRO` mapping only case 4 qualifies (the loader writes relocations there that the image
   may not describe, e.g. TLS relocations).

So `.rodata` constants, literal pools, `.data.rel.ro` vtable and `const` pointer tables fold;
writable data never does, however constant it looks; GOT entries of imports never do.

**V3 with constant memory.** Under `--verify` the equivalence check between the lifted and the
optimized function would compare a folded constant with the interpreter's random background
memory. The worker records every `(address, length)` the simplifier read and gives the checker the
*image's* bytes at those addresses (read again, not taken from the fold):
`EquivChecker::fixed_memory()`. The checker installs those bytes as read-only after each memory
reset, so neither a scribbling oracle nor a store made through a randomized pointer can change
them. The interpreter still compares the full store events; it does not simulate memory faults.
A wrong fold is a difference: `fd-opt/tests/memory.rs` (a memory that
answers the bytes of the next address, for a returned value, a stored one, a call target and a
128-bit value) and `fd-pipeline` `a_wrong_fold_fails_verification` (the pipeline's memory
deliberately flips a byte: both folding functions fail `verify(equiv)`) check it.

The header of a function that relied on it says so: `premises: P5 3 loads from read-only memory
folded`. `fd-analysis`'s re-simplifications run without the memory: loads whose address becomes
constant only after stack promotion are not folded.

## 2. The data index

### Data model

- `View<'a>`: what is read of the image: mappings (bytes borrowed, permissions), non-empty
  sections, pointer slots (borrowed), import and ifunc slots, function entries (from discovery),
  non-function symbols, the image base. Built from an `Image` in about a millisecond per 100,000
  functions, or by hand in tests (`View::new().with_region(..)...`). Every query is a binary
  search.
- `Statics` (from the image alone, before the function phase): the string *runs* and the vtable
  *runs* (below), and the C names of the vtables with a class name.
- `Use { va, kinds, widths }`: one address one function uses, `kinds` a set of `read write addr
  arg stored call tail indexed`, `widths` a mask of access sizes (1 to 64 bytes).
- `DataIndex`: `strings: Vec<StringEntry { va, len, encoding, referenced, writable }>`,
  `globals: Vec<Global { va, section, relro, size, widths, kinds }>`, `vtables: Vtables { tables,
  entries }`, `xrefs: Vec<Xref { function, va, kinds, widths }>` sorted by function then address,
  and a permutation sorted by address then function (both directions). All integers; names and
  texts are ranges of the image, resolved when printed. Callers and callees of functions come
  from `Program`, not from the index.

**Determinism.** The per-function lists are collected in write-once cells and merged in function
order; every sort has a total key. The index does not depend on the thread count or on the order
in which functions finished.

### The per-function scan (`scan.rs`)

After the analysis stages, on the IR the text is printed from (no second lift): one walk over the
instructions.

| IR | Recorded |
| --- | --- |
| `load c`, `store c, v` | `c` read / written, with the width |
| `load (c + x)`, `store (c + x), v` | the same for `c`, `indexed`: the constant term of an address computed at run time is a table in the image by that use, like a constant address loaded from |
| `store p, c` | `c` stored (a vtable installed, a pointer kept) |
| `call c`, `tailcall c` | called / tail-called |
| `c` in a call snapshot | passed as an argument |
| `c` as any other operand or block argument | used as a value (`addr`) |

Only constants inside a section of the image count. A constant used as a *value* counts only
with **address evidence**: the machine instruction it comes from (its provenance) has a
RIP-relative operand equal to it (`lea`), or a RIP-relative load of a pointer slot holding it (a
fold), or an immediate or displacement equal to it where absolute addresses are addresses (an
image without relocations, or a relocation inside the instruction). A PIE is mapped from address
0: without this rule every small integer would pass for an address. One decode per candidate
(sqlite-gcc-O2: 6,719 decodes for 558,719 IR instructions). The simplifier folds such an address
into the constants of what the code does with it (`lea r13, [table]` then `[r13 + rax*8 + 8]`
is `rax*8 + (table + 8)`; `cmp rdx, r8` after `lea r8, [rdx + 7]`), and the folded constant's
instruction no longer has it. So a second walk, only when the first met constants in the image
without evidence, also counts a constant `c` when `c - d` is an address the first walk found
(not only a call target), `d` being the memory displacement or the immediate of the instruction
`c` comes from, or when an address the first walk found lies within 64 bytes of `c` (the end of
a string a loop compares its cursor with). On the stripped `sqlite-gcc-O2`, image addresses the
text printed as numbers went from 80 (4 in decimal) to 18; on `lua-gcc-O2` from 14 to 0; on
`sqlite-pe-O2.exe` from 84 to 4. Left: 128-bit constants made of two pointers (the halves of
one `movdqa` constant, whose instruction materialises neither) and loop ends further than 64
bytes from their table.

### Strings (`strings.rs`)

- **Runs**: one linear pass over the file-backed bytes of every section of kind read-only data or
  data (`.rodata`, `.rdata`, `.data`, `.data.rel.ro`; not code, bss, loader metadata such as
  `.dynstr`). UTF-8 (ASCII included): printable ASCII, tab, newline, carriage return, valid UTF-8
  sequences of non-control characters from U+00A0; terminated by a 0 byte; at least 4 bytes, at
  most 64 KiB. UTF-16LE: even addresses, units that are printable ASCII, tab/newline/CR or
  Latin-1 (U+00A0..U+00FF), terminated by a 0 unit, at least 4 units (wider characters are refused:
  most random 16-bit values are valid CJK).
- **Referenced** strings: an address some function uses (any kind) in a data section, outside a
  data object symbol, where the bytes up to a terminator are text of at least 2 characters (UTF-8,
  else UTF-16 at an even address). Suffixes of merged strings count where they are referenced.
- **Scanned** strings (listed with `referenced no`): runs nobody references that are *plausible*:
  an ASCII letter, and at least half the characters letters, digits or spaces.
- The emitter's `string_literal` answers from the runs: a UTF-8 run (or a suffix of one, at a
  character boundary) of 4 to 4,096 bytes in a read-only data section of a non-writable mapping;
  or, for an address the function itself uses with address evidence, the referenced string of at
  least 2 characters there (`"rb"`, `"42"`). Strings in writable data are indexed (marked) but
  never printed as literals: the program may change them.
- **Tables whose first bytes are text.** Bytes that happen to be printable are no string when the
  function uses them as a table (`index::used_as_table`, per function, on its uses): it reads or
  writes them, or a byte up to the terminator, wider than a character (`*(uint32_u *)("rB" + v3)`
  for a table of 32-bit values indexed up to 0x118); it computes an address from their start with an
  index scaled past one byte (`(x << 5) + "-n"` for a table of 32-byte sprite records: the scan
  marks such a base `indexed` without an access); or they are UTF-16 and it indexes them at all. The
  text then names the address as the global it is (`g_141019000 + v3`), the header lists it under
  `globals:`, and `globals.h` declares it (the index adds a global for every function that uses a
  string so; the string stays in `strings.tsv` for the others). A text read as characters
  (`"0123456789abcdef"[i]`, a byte at a time), passed, stored or compared stays a literal. Measured
  against the PDBs (`??_C@` symbols are MSVC's string literals, other data symbols tables), per use
  of a referenced text by a function whose address has a symbol, on exports without the PDB: OpenTTD
  12,921 uses printed as literals that are strings and 118 that are tables (150 before; 99.1 %, was
  98.9 %), 32 table uses and 27 string uses now globals (the 27: `fmt`'s digit pairs `"000102…"`, a
  string literal in the source read two bytes at a time); GZDoom 17,588 / 97 (100 before; 99.4 %), 3
  table and 2 string uses now globals; OpenRCT2 7,205 / 142 (415 before; 98.1 %, was 94.6 %), 273
  table uses and no string use now globals (and 180 uses of addresses without a symbol). The
  evidence of the literals left: an argument (OpenTTD 72 %, GZDoom 80 %, OpenRCT2 75 % of the uses),
  a stored pointer (20 %, 6 %, 8 %), an address used otherwise (8 %, 14 %, 16 %), characters read
  (under 1 %). What is left of the tables printed as text: short runs (2 to 5 characters) passed or
  stored as a pointer, or indexed a byte at a time, which no use tells from a string.

### Globals

Every address in a data section (read-only data, data, bss; not code, not loader data, not an
import slot) that some function reads, writes or uses as an address, and that is not a referenced
string. A sized object symbol stands for every address inside it (`sqlite3Config` collects its
fields' accesses; `size` is the symbol's). Name: the data symbol at the address, else the vtable
name, else `g_<hex>`. Section: `rodata`, `data`, `relro` (data in a RELRO mapping), `bss`. Widths
and kinds are the union over all uses.

In the C text an address the function uses in a data section prints as `&name` / `&g_<hex>`
(`Names::address_kind` and `accessed_address`: `Data`), except inside a named object (the emitter
has no `name + offset` form: such accesses print as numbers; headers say `sqlite3Config+0x154`).
`globals.h` declares every global with the name the text uses and a type from its access width
(`uint32_t` for one width, `uint8_t name[size]` / `[]` for several or address-only), `const` in
read-only data and RELRO. A global some function indexes is an array of bytes whatever its
widths (`uint8_t g_eb920[]; /* ..., accessed 8 bytes at a time */`): a function that indexes it
knows that from its own uses (`Names::byte_array`) and does byte arithmetic on its name
(`*(uint64_u *)(g_eb920 + v3 * 8)`, `g_f03a0 + v1`), which is exact only for such a
declaration.

### Vtables (`vtables.rs`)

A **run** is a maximal sequence of consecutive 8-byte words in non-writable read-only or RELRO
data that each hold a function entry: a pointer slot whose target is a function (images with
relocations), the raw value (images without), or an import slot of `__cxa_pure_virtual`,
`__cxa_deleted_virtual`, `_purecall` (pure virtual, entry 0). Its first word is the table's
*address point*, except that up to two zero words in front of the run belong to the table (null
slots: gcc leaves an abstract class's destructor slots null) when a `_ZTV` symbol starts at the
header before them, the header's `type_info` word reads, or (both slots null) the header is a
secondary table's inside a `_ZTV` symbol (a negative offset-to-top, a zero typeinfo: node had 39
such tables read as primaries of classes of their own). (A table with MSVC's locator also ends at a
word behind its address point that the code refers to: the class model's code evidence,
CLASSES.md section 4, splits it there; GZDoom's `FMaterial` vftable, 2 slots, read the 120
function pointers of an array behind it as its own, OpenTTD's `HouseResolverObject` 8 for 5.)
(Null slots *inside* a table end the
run here; the class model joins the pieces again, CLASSES.md section 2.) A run also ends where a
symbol says another object starts: at the end of the sized `_ZTV` symbol that contains its
start, at any data symbol inside it (V8's `kOpcodeHandlers`, an array of 256 handlers right
behind a 3-slot vtable, made one table of 259 slots). Evidence, from the words in front of it and from the code:

| Evidence | Rule |
| --- | --- |
| `symbol` | a `_ZTV…` symbol covers the header; class name: the symbol without `_ZTV` |
| `rtti` | Itanium: the word before points to a `type_info` (its first word points into a `__cxxabiv1` type-info vtable: an import, a slot into a `_ZTVN10__cxxabiv1` symbol, or without symbols a slot into read-only data; its second word points at a mangled type name: `6Object`, `N5Godot4NodeE`, `St9type_info`, after a `*` for a type with internal linkage); the word before that an offset-to-top (not relocated, 0 or negative, above -16 MiB); class name: the type name |
| `msvc` | the word before points to an `RTTICompleteObjectLocator` (signature 1, self RVA matching) whose type descriptor's name is `.?AV…`/`.?AU…` |
| `layout` | Itanium without RTTI: an offset-to-top and a 0 typeinfo word in front; only in an image that shows C++ (a table with `symbol`/`rtti`, a `_Z` symbol, or a C++-only import such as `__cxa_pure_virtual`, `__gxx_personality_v0`) and has no table with `msvc` evidence (MSVC's C++ has no offset-to-top; its initializer arrays begin with zero words); not when the header or the table lies inside a data symbol that is no vtable group (`_ZTV`, `_ZTC`): node's OpenSSL method structures (`aes_256_ocb`: an id, a zero field, then function pointers; 495 "tables") and `kOpcodeHandlers` behind two words of padding |
| `code` | the machine code installs the address point before the function phase: stores it into the first word of an object, or as a secondary table (CLASSES.md section 4; `fd-classes` finds it, [`Vtables::add_code_evidence`] records it) |
| `stored` | some function stores the address point into memory (the scan's `stored`) |

**Code evidence.** `Vtables::candidate_words(view)` lists where the code can find a table: the
words of runs without metadata evidence and up to two zero words right in front of one.
`fd_classes::add_code_evidence` (CLASSES.md section 4) scans the code for them and calls
`add_code_evidence(&[CodeUse { va, installed, secondary }])`: a run without metadata evidence is
split at every address the code uses inside it (MSVC `/GR-` vftables have no header between
them), starts at an installed null word in front of it, an installed address point gets `code`,
a secondary table its `primary` (the primary table's address point) and `offset_to_top` (minus its
subobject's offset). `Vtables::find_with(view, FindOptions { metadata: false })` ignores the
symbols and the words in front of the runs (every run a bare candidate): the code evidence alone,
for measuring what an image without RTTI and symbols gets (CLI `--no-class-metadata`).

Runs without evidence (C structures of callbacks) are kept but not listed. Entries: slot index →
function. Installers: the functions that store the address point (constructor and destructor
candidates). Tables with a class name are named `vtable_<class>` in the C text and `globals.h`
(`*(uint64_u *)v1 = (uint64_t)&vtable_4Rect;`; a secondary table adds its offset, a duplicate the
address). A function's header lists the tables that hold it (`vtable slots: slot 2 of 0x5d10
_ZTV4Rect [symbol,rtti]`) for the tables whose evidence the image alone gives (all but `stored`,
which is known only after every function ran). Classes, their hierarchy and their methods are the
class model's (CLASSES.md).

## 3. Pipeline integration

- `Session::view()` builds the `View`; `Session::statics(view)` builds `Statics` once (on the
  session's pool). A run builds both before the function phase and hands the worker a `DataCtx`.
- The worker optimizes with `Constants` (the view as `ConstMemory`, recording reads), scans the
  final IR after the analysis (stage `data` in the statistics), writes the header lines
  (`strings:`, `globals:`, at most 16 each, and `vtable slots:`), and gives the emitter names from
  `DataCtx` and its uses.
- A run over every function (no `select`) merges the uses into the `DataIndex`, stores it in the
  session (`Session::data_index()`, which otherwise runs every function summary-only to build
  it: `RunOptions::index_only`), counts it in `RunStats::data`, and calls `Sink::data` before
  `finish`: `DirSink` writes `strings.tsv`, `globals.tsv`, `xrefs.tsv`, `vtables.tsv` and
  `globals.h` (formats in [CLI.md](../reference/CLI.md)).

## 4. Measured

`fast-decomp bench FILE --jobs 2 --json` with and against the change, compared with the commit before it (counters are exact; IR
sizes are the optimized / analyzed instructions):

| Binary | Loads folded | Calls made direct | Strings referenced / scanned | Globals | Vtables (rtti, stored) / entries | Xrefs | Optimized IR | Analyzed IR |
| --- | --- | --- | --- | --- | --- | --- | --- | --- |
| `small/cpp-gcc-O2` | 5 | 0 | 9 / 5 | 5 | 2 (2, 2) / 8 | 126 | -0.13 % | -0.16 % |
| `small/m-gcc-O2` | 11 | 0 | 11 / 1 | 5 | 0 | 56 | -0.67 % | -0.96 % |
| `small/m-pe-O2.exe` | 1,088 | 1 | 11 / 85 | 95 | 0 | 691 | -1.63 % | -2.00 % |
| `bin/lua-gcc-O2` | 242 | 0 | 434 / 128 | 92 | 0 | 3,491 | -0.30 % | -0.36 % |
| `bin/lua-pe-O2.exe` | 1,276 | 1 | 491 / 356 | 206 | 0 | 4,410 | -0.81 % | -1.00 % |
| `bin/minigzip-gcc-O2` | 17 | 0 | 51 / 7 | 28 | 0 | 446 | -0.08 % | -0.09 % |
| `bin/sqlite-gcc-O0` | 112 | 1 | 694 / 657 | 206 | 1 (0, 1) / 23 | 10,537 | -0.02 % | -0.03 % |
| `bin/sqlite-gcc-O2` | 308 | 0 | 807 / 495 | 263 | 0 | 9,257 | -0.09 % | -0.10 % |
| `bin/sqlite-gcc-O2-stripped` | 308 | 0 | 839 / 475 | 350 | 0 | 9,258 | -0.09 % | -0.10 % |
| `bin/sqlite-gcc-O2-distro` | 388 | 0 | 2,286 / 901 | 447 | 0 | 13,882 | -0.10 % | -0.11 % |
| `bin/sqlite-gcc-O3` | 638 | 0 | 803 / 491 | 262 | 0 | 10,945 | -0.16 % | -0.17 % |
| `bin/sqlite-gcc-Os` | 84 | 0 | 815 / 493 | 263 | 0 | 9,444 | -0.03 % | -0.03 % |
| `bin/sqlite-clang-O2` | 591 | 0 | 907 / 489 | 292 | 0 | 10,766 | -0.17 % | -0.18 % |
| `bin/sqlite-pe-O2.exe` | 1,442 | 1 | 949 / 715 | 578 | 0 | 11,545 | -0.31 % | -0.37 % |
| `big/godot-win64.exe` | 331,671 | 6 | 131,186 / 55,772 | 46,105 | 9,663 (8,251, 8,177) / 185,814 | 1,292,861 | -1.5 % | -1.7 % |
| `big/node` | 38,241 | 15 | 30,659 / 305,245 | 20,357 | 4,610 (301, 3,679) / 34,293 | 541,257 | -0.30 % | -0.33 % |

(The sqlite-gcc-O0 table is a C structure whose first function pointer is stored: `stored`
only.) Few calls become direct: discovery already resolves `call [rip+slot]` through a constant,
non-writable pointer slot; the fold then only gives the target operand its value (godot: 6 calls
whose target only the fold made constant). node is not position-independent and has 305,245
scanned strings: its `.rodata` holds V8's and ICU's tables of names that code reaches through
pointer tables.

**Cross-checks.**

- Strings of `sqlite-gcc-O2`'s `.rodata` against `strings -a -n 4` on the same bytes: 1,301
  index strings (807 referenced), 1,224 `strings` strings, 1,191 at the same address. Only in
  `strings`: 24 runs that are not NUL-terminated (bytes of tables), 9 that are digit or
  punctuation runs without a letter (not plausible, not referenced: `9223372036854775807`,
  `'&-)(*`) or split at a newline (`strings` cuts `"+- \n\t0123456789"`). Only in the index: 55
  referenced strings of 2 or 3 characters (`"OID"`, `"{}"`), 55 referenced suffixes of merged
  strings or strings preceded by printable bytes (`"/tmp"`, `"select 1"`).
- Globals of `sqlite-gcc-O2` against its 211 `OBJECT` symbols: 198 are globals of the index; the
  13 others are not used by code through a constant address (linker symbols `_DYNAMIC`,
  `__TMC_END__`, `__abi_tag`, …; `zMagicHeader`, `last_valueName`, the `*IoFinder` objects reached
  through other data). 65 globals have no symbol: one-character strings, jump tables, constants.
- Vtables of `big/node` against its 3,861 sized `_ZTV` symbols: 3,849 contain a listed table;
  the 12 others are `R_X86_64_COPY` objects in `.bss` (`_ZTVN10__cxxabiv117__class_type_infoE`
  and libstdc++ stream classes, filled from the library at load time), correctly no table.
  Evidence of the 4,610 tables: `symbol,layout,stored` 3,366, `layout` 534, `symbol,layout` 366,
  `symbol,rtti,stored` 271, `symbol,stored` 33, `symbol,rtti` 30, `layout,stored` 6, `stored` 3.
  The 534 `layout`-only tables were nearly all C structures inside data symbols (above): before
  the run, with the symbol rules and the code evidence, node has `symbol|layout` 3,659,
  `symbol|rtti` 407, `layout` 1, `symbol` 1, `code` 3 (Godot: `rtti` 8,450, `layout` 1,215,
  `code` 2; OpenTTD: `msvc` 1,158).
- Vtables of `small/cpp-gcc-O2` against `nm -C`: `vtable for Rect` (0x5d00) and `vtable for
  Circle` (0x5d30) are the two tables found, at address points 0x5d10 and 0x5d40, `symbol, rtti,
  stored`, class names `4Rect` / `6Circle`, installed by `main` (the inlined constructors).
- Godot (stripped PE, mingw, RTTI on): 9,663 tables listed, 8,251 with an RTTI class name (8,019
  also installed), 1,254 by layout only, 157 by a store only. The ten largest: `22RenderingServerDefault`
  (568 slots), `18TextServerAdvanced` (450), `19TextServerExtension` and `15TextServerDummy` (253),
  `21DisplayServerHeadless` and `20DisplayServerWindows` (230), `21PhysicsServer3DWrapMT`,
  `20GodotPhysicsServer3D`, `24PhysicsServer3DExtension` (227), `17RendererSceneCull` (214).

**Validity.** `fast-decomp selfcheck` (every checker, V3 with the fixed memory): 0 failures and 0
internal errors on the 6 x86-64 binaries of `small/` and the 11 of `bin/`, and on a 20,000-function
sample of godot (2.75 M machine instructions, 124 s).

**Cost.** godot, 6 jobs, with a 6 GB memory cap, against `main` at 8dab1a8, two alternating
pairs on a machine loaded by other jobs (load average 6 to 9, so wall times move by seconds):
process CPU time of the function phase 68.0–68.8 s → 72.3–72.8 s (+4.4 s, +6 %: the data scan
1.9–2.2 s of thread time, the rest the header lines and name lookups in `emit`, whose text grew
4.6 %, 674 → 705 MB); wall time of the function phase 18.7 → 19.5 s in the quieter pair; the
image scan and the merge (strings and vtable runs before the phase, the index after it) 0.42 s
wall; peak RSS 933–951 → 977–1,018 MB (+26 to +85 MB). node: index 0.37 s, scan 1.09 s of thread
time, peak RSS 680 → 703 MB. Image-only part (`cargo run --release -p fd-data --example
data_bench -- FILE --threads 6`): node 60.5 MB of data, strings 118 ms (387,358 runs), vtable runs
27 ms (7.5 M words: an image without relocations); godot 40 MB, strings 126 ms, vtable runs 74 ms.
sqlite-gcc-O2: scan 18 ms of thread time (1.5 % of the stages), index 3 ms. The IR is 1.5–2 %
smaller on PE images.

## 5. Limits

- Folding happens in `fd-opt`'s first simplification only; loads whose address the stack stage
  makes constant (a pointer spilled and reloaded) are not folded.
- A call made direct by a fold keeps the ABI's default sets (the resolver ran at lift time).
- Relocations the image does not parse (ELF TLS relocations, PE base relocations other than
  `DIR64`) are excluded only where rule 5 or a slot overlap excludes them; a text relocation in
  read-only non-RELRO memory of an ELF (rare, `DT_TEXTREL`) would fold the unrelocated bytes.
- The emitter has no `name + offset` form: accesses inside a named object print as numbers.
- Headers list vtable membership only for tables whose evidence the image and its code give
  before the run; `stored`-only tables are in `vtables.tsv`.
- In an image without metadata, adjacent tables are told apart only by the code referring to
  each (CLASSES.md section 4).
- Address evidence needs the constant to come from one machine instruction: `lea` plus a folded
  `add` (`&g.field`) is not recognised as a use of `g` (only the load or store through it is).
- Strings and functions referenced only from data (a table of `const char *`, a callback
  table) are not referenced by *code*: they are listed as scanned strings, and the table is a
  global of the function that indexes it.
- Jump tables in data sections appear as globals (`addr` uses of the switch code).
- No types beyond access widths; class hierarchies are the class model's (CLASSES.md). Names are demangled and spelled as C identifiers by the session (NAMES.md); `fd-data` itself keeps raw class names.
- Headers of PIE images are not indexed (the scan counts only addresses inside sections).
