# The project: what is known about a binary

A project holds what a reverse engineer learns about one binary — names, signatures, types,
comments — so that it survives re-runs and shows in every output. Its main user is an AI agent
working in a loop for hours (read a function, form a hypothesis, record it, read again), a human
second: every surface is designed for that loop. `crates/fd-project` reads and validates the
directory without the binary (format, records, the C dialect, layouts); `fd-pipeline` binds it to
the binary (`project.rs`) and applies it (names, facts, anchors, declarations, the project's pass);
`fd-cli` has the commands (`project init | check | status | compact`, `annotate`) and picks the
project up in every command that reads a binary ([CLI.md](CLI.md)).

Everything a project says is an **assertion**: a third status beside the analysis's `proven` and
`likely`. It is presentation only: it never changes the IR, a `Summary`, discovery, or what the
text computes. A wrong record makes the output misnamed or mistyped, never wrong about what the
code does (section 9).

## 1. The directory

`fast-decomp project init BIN` creates `BIN.fdproj/` next to the binary (`--dir DIR` elsewhere).
Plain text, meant to be committed: stable ordering where the tool writes, no timestamps, no
absolute paths, no binary files.

| File | Content | Written by |
| --- | --- | --- |
| `project.toml` | `format = 1`, the binary's file name, size, SHA-256, `quick_hash`, `created_by` (tool version) | `init` |
| `annotations.jsonl` | one record per line (section 2) | `annotate`, or appended by hand |
| `types.h` | C declarations in the dialect of section 3 | `annotate BIN types --decl`, or edited by hand |
| `AGENTS.md` | the format and the commands, with examples on this binary (section 11) | `init` |

Every command that reads a binary uses `BIN.fdproj` when it exists (`--project DIR` names another,
`--no-project` ignores it). Opening checks the binary's size and `quick_hash` (a 4-lane
multiply-rotate hash of every byte, 25 ms on Godot's 133 MB; SHA-256 takes 0.73 s there, too much
for every command): another binary is refused unless `--force`, which applies every record by
address and says the project is unverified. `project check` and `init` compute the SHA-256.

## 2. Records (`annotations.jsonl`)

One JSON object per line about one **subject**, identified by a stable key, never by a display
name. **The last record for a key wins**: knowledge is added by appending, never by editing an
earlier line. A record with `"delete": true` retracts the properties it names (the values given are
ignored), or every property of its subject when it names none. Each line stands alone: a line that
does not read is reported with its line and column and skipped, the others apply.

| Subject (key) | Properties | Meaning |
| --- | --- | --- |
| `"func": "0x…"` | `name`, `sig`, `comment` | a function's entry. `name`: a C identifier or a C++-qualified name (`Player::take_damage`, `A::~A`, `V::operator==`). `sig`: a C prototype (section 5). |
| `"line": "0x…"` | `comment` | a machine instruction: the comment prints above the statement that carries its address, else in the header |
| `"global": "0x…"` | `name`, `type`, `comment` | a global (an address the image maps) |
| `"local": {"func": "0x…", "param": N}` | `name`, `type` | parameter N of the function, the `aN` of its text (1-based); a `sig` names parameters itself and shadows these |
| `"local": {"func": "0x…", "frame": "-0x18"}` | `name` | the stack object at that offset from the stack pointer at entry (`local_18`) |
| `"field": {"struct": "S", "offset": "0x10"}` | `name` and `type`, `comment` | one member of structure `S` (created when `types.h` lacks it): the alternative to editing `types.h`; both describe one structure |

Every record may carry `"by"` and `"note"` (who, and the evidence: kept, shown, never
interpreted). `"fp"` and `"size"` are written by the tool on function-keyed records (`func`,
`line`, `local`): the function's fingerprint and size (section 10).

Addresses are hexadecimal strings (a JSON number is refused with the string to write instead).
Reserved and refused with "not supported yet": `noreturn`, `returns`, `function_start`, `start`,
`code`, `not_code`, `data`, `jump_table`, `switch`, `bound` — analysis assertions that would change
discovery or the IR need their own validity rules (not implemented). Unknown keys are refused with
the closest known one (`nmae` → "did you mean `name`?", optimal-string-alignment distance ≤ 2).

`project compact` rewrites the file with one line per subject and metadata (the current value of
each property, in subject order: functions, instructions, globals, parameters, stack objects,
fields, by address and offset), dropping replaced and retracted records; it is byte-stable
(compacting twice changes nothing) and refuses while a line does not read (`--force` drops them).

Bounds: a line of at most 1 MiB, a file of at most 256 MiB, JSON nesting 16, texts 64 KiB.

## 3. Types (`types.h`)

C declarations — structures, unions, enums, typedefs, pointers, arrays, function-pointer types —
read by fast-decomp's own parser (not a C compiler: the file need not be complete or compilable),
with three additions for what a reverse engineer knows:

```c
struct Player @size(0x240) {          /* @size(N): the structure's size */
    int32_t id;                       /* C's layout from the previous member */
    int32_t health @ 0x10;            /* @ offset: exactly there */
    struct Vec3 pos;
    union { uint32_t bits; float f; } @ 0x30;   /* an anonymous member at an offset */
    struct Item items[];              /* a flexible array member */
};
enum Flags @flags { VISIBLE = 1, ACTIVE = 2 };  /* @flags: values combine as VISIBLE | ACTIVE */
typedef struct Player Player;
```

**Grammar** (summary): declarations of `struct`/`union`/`class` (a C++ convenience) tags,
possibly qualified (`struct Godot::Node`), with `@size(expr)` before the body; members with a
declarator and `@ expr`; `enum` tags with `@flags` and `: integer-type`; `typedef`; declarators
with pointers (`*`, `&` read as a pointer), arrays (`[N]`, `[]`), function types and nested
declarators (`void (*cb)(int)`); constant expressions with literals (decimal, `0x`, `0b`, octal,
`u`/`l` suffixes), enumerators, `sizeof(type)`, `+ - * / % << >> & | ^ ~` and parentheses,
checked for overflow; `const`, `volatile`, `restrict`, storage classes, calling conventions and
`__attribute__`/`__declspec` are read and ignored, except `packed`, `aligned(N)` and `flag_enum`.
Refused with a located message saying what to write instead: bit-fields, base-class lists
(`struct D : B`), initializers, `s_<hex>_<n>`/`class_<hex>`/`*_vtbl`/`fd_*` names (the text's
own), a member of a type of unknown size, a structure that contains itself by value. `types.h` is
not preprocessed: apart from Win32 `#pragma pack` below, preprocessor lines are ignored with a
warning (include guards and `#pragma once` are quiet). A function prototype or a variable in
`types.h` is read and reported as unused (`sig` and `global` records do that).

**Built-in names**: C's base types in any word order (`long unsigned int`), `<stdint.h>`'s,
`size_t`, `ssize_t`, `ptrdiff_t`, `intptr_t`, `uintptr_t`, `bool`, `wchar_t`, `char16_t`,
`char32_t`, `__int128`, and `BYTE WORD DWORD QWORD DWORD64 INT UINT LONG ULONG LONGLONG ULONGLONG
BOOL BOOLEAN SIZE_T WCHAR`.

**Layout** on the binary's ABI (System V: `long` 8 bytes, `wchar_t` signed 32, `long double` 16;
Windows x64: 4, unsigned 16, 8): C's rules (alignment, padding, `packed`, `aligned`), a member
with `@ offset` placed exactly there and the next one following it, members of a structure must
not overlap (a union for that), `@size(N)` fixes the size (members beyond it are an error);
without `@size`, C's size. Bounds: offsets, sizes and array lengths below 2^32, nesting 32.

**Windows x86 packing.** Between top-level declarations, `#pragma pack(n)` sets the current maximum
member alignment (`n` is an integer literal of value 1, 2, 4, 8, or 16), and `#pragma pack()`
restores the default of 8. `#pragma pack(push)` saves the current setting;
`#pragma pack(push, n)` saves it and then sets `n`; `#pragma pack(pop)` restores the saved setting.
A definition uses the setting in effect at its body; embedding a previously defined aggregate
can reduce its placement alignment but does not change its size, member offsets, or array stride.
Explicit record alignment still applies, and the dialect's GNU `packed` attribute still gives
members alignment 1. The whole `types.h` is read in order: a push can be popped by a later
`types --decl` append. Named stack entries, `pop` with arguments, `show`, macro arguments, and a
pop without a matching push are errors. Only literal directives in the input are read; use
preprocessed declarations if packing depends on macros or conditional branches. On other ABIs
`#pragma pack` continues to be ignored with a warning.

**Field records** merge into the laid-out structures: a member of `types.h` at the same offset
and size is replaced (a note says which), an overlap with another member is refused
(`field-conflict`), a field beyond `@size` is refused; a structure that `types.h` lacks is created
by its field records (its size unknown: the extent of its members).

**Leaves.** What names an access is a *leaf*: a scalar of 1, 2, 4, 8 or 16 bytes inside the
structure with the member path that reaches it — `health`, `pos.x`, `items[2].count`, `m[1][3]`;
nested structures and unions recursively, arrays up to 256 elements (a longer array is one opaque
member), 65,536 leaves per structure at most, and the elements of a flexible array member at any
index (`a[17].zName`).

## 4. Names

A project's name is the most trusted name source (`user`, before `symbol`): in headers
(`name: Player::take_damage (user); C name Player__take_damage; replaces sub_1400a0 (…)`), in
`functions`, `index.tsv`, `xrefs`, every caller's text, selection by name (`--function
Player::take_damage` or its C name). The C identifier is the name spelled by NAMES.md's rules
(`::` → `__`). Project names are given **before** the names the class model, the reporter calls
and the registration tables derive: those yield (`Control__vf12_2`) when a project's name took
their identifier. A name that is reserved (a keyword, the emitter's `v1`, `a1`, `local_18`,
`sub_<hex>`, `g_<hex>` forms) or already another name's (a symbol, an import, another project
name) is printed with `_`/`_2` and reported (`name-taken`); `annotate` refuses it before it is
written, saying which name has it and a free alternative. Names of parameters and stack objects
must also not be the identifier of any function or global (a local would hide it in the text):
`this` is allowed for a parameter.

## 5. Signatures

A `sig` is a C prototype. Its parameters bind **in order** to the ABI's argument locations:
System V by class (integers and pointers `rdi rsi rdx rcx r8 r9`, floats and doubles `xmm0`–`xmm7`,
then 8-byte stack slots from `entry sp + 8`), Windows x64 by position (`rcx`/`xmm0`, `rdx`/`xmm1`,
… then the stack after the 32-byte shadow space, from `entry sp + 0x28`). A structure passed by
value: System V in one or two registers by the class of its eightbytes when it is at most 16 bytes
and registers remain (parameters `name`, `name_1`), else in memory; Windows x64 in one register
when it is 1, 2, 4 or 8 bytes, else by pointer to a copy. A structure result larger than registers
hold comes back through a hidden pointer passed first. A `long double` has no location the text
can print: it is left out and reported (`sig-unplaced`).

On Windows x86, `--sig` accepts `__cdecl`, `__stdcall`, `__thiscall`, and `__fastcall`. A
`__thiscall` signature takes an explicit first pointer parameter as the receiver in ECX, as in
`void __thiscall update(struct Player *this, int32_t amount)`. For `__fastcall`, the first two
eligible word-sized integer or pointer parameters use ECX and EDX. The first stack parameter
starts at entry ESP + 4 for each convention. Ambiguous or unsupported placements are reported.
These are project assertions about the displayed interface. Stack cleanup and call effects still
come from the code or from independently known callee facts.

The signature replaces the analysis's parameter list and result in the text: the declaration
uses the project's names and types (`int32_t take_damage(struct Player *this, int32_t amount,
const char *source)`), parameters and result are `asserted` (no `// likely:` mark), the header
shows ` * signature (project): …`. Types print as the emitter can declare them: an integer
narrower than its register when the code reads only those bits (else the register's width), a
pointer to a structure as that structure (an anchor, section 6), another pointer as spelled (`const
char *`), a typedef name as itself (`types.h` declares it), a pointer to a function as `fn_t`. A
`double` in a vector register stays `uint128_t` (the emitter declares vector registers whole: a
limit of the emitter, not of the project). Findings in the header (` * project: …`) and in
`project check`: the code reads a parameter the signature leaves out (it prints as an input, the
read stays visible), the signature says `void` where the code proves a value.

A `sig` does not rename the function (`annotate` gives a hint when the names differ).

## 6. Anchors: how a project's structure reaches the code

Recovered structure tags (`s_1870_16`) derive from addresses and may change between versions; a
user never writes one. A project's structure is attached to the program through **anchors**: a
value the project types as `struct Player *`. The unified structure that value belongs to (TYPES.md
section 3) *is* then `struct Player`, in every function that shares it.

**Per function** (`project.rs`, `anchor_views`, run with the type stage, also for the callees
`decompile` processes summary-only): a structure view of the function is the project's `R` when
1. the project types the value it belongs to as `R *`: a `sig` parameter or result, a parameter
   record, a 64-bit load of a global whose `type` is `R *`;
2. its tag is anchored: by a callee (its published anchors; only callees outside the function's
   call-graph component, which are complete before it starts, whatever the threads), by a `sig`
   (`Tag::new(entry, slot)` of a parameter in integer slot `slot`, or of the result), by the
   whole-program merge (the project's pass, below), or it is the class tag of a class of the class
   model whose name `R` has (a structure named like a class extends the class's layout, section 7);
3. its tag is merged with an anchored tag (a value with fields of its own passed to an anchored
   parameter) and its fields *fit* `R`: each one a leaf, inside an integer leaf, or in a gap; none
   beyond `@size` (unless `R` ends with a flexible array);
4. a leaf of an anchored structure that is an `R *` holds it (the view's pointer field), to a
   fixpoint.

Two anchors that disagree on one view anchor neither: the header says so (` * project: two
anchors put struct Select and struct ExprList on one structure: neither is printed there`) — a
block parameter that holds two kinds of objects (SQLite's `yy_destructor`) is the usual reason. The
function publishes the tags it anchored (with its summary) for its callers.

**Whole program** (`run.rs`, after the structure merge): a component of the merge whose tags some
text printed as one project structure (and none as another) is that structure; a function with a
view of such a component that its text did not print as it is processed again with those tags
(`Worker::user_tags`; its second pass's demand and class-flow values reproduced). These texts
replace the earlier ones (`Sink::replace`); their states and diagnostics replace the earlier ones
in the run's statistics (`selfcheck` checks them: `N functions printed again with the project's
structures`). Nothing they compute goes back to the merge (the anchors change no type record). So
`decompile` of one function shows a project structure where its own code or its callees connect
the value to an anchor; `export` shows it wherever the structure is shared. Measured: 205
functions printed again on SQLite with the DWARF project, 54 on Lua (section 12).

**In the text**: the view prints as `struct Player`; an access of a leaf's offset and width prints
through the member path (`p->health`, `p->pos.x`, `L->top.p`, `a3->a[0].zName`); a float leaf
read or written as a float through its float member (`p->speed`, declared `union { uint32_t
speed_bits; float speed; }`), otherwise through the integer lane; an access in a gap keeps its
recovered name (`p->f0x30_32`) and is declared in that gap; an access that overlaps a member
without being a leaf (a byte test of a flags word, two members stored as one word), or lies beyond
`@size`, prints **raw** (`*(uint8_u *)((char *)p + 0x11)`) — counted in the header (` * project:
printed raw (no member of that place and width): 1 bytes at 0x11 of struct sqlite3_value (inside
`flags`)`). A function's own text declares no project structure: a reminder (`struct Item; /* the
project's type (declared in types.h); members used here: count, link */`). `types.h` of an export
declares every project structure byte-exact (section 9) with the recovered fields of its gaps.

## 7. Classes, enums, globals, comments

**Classes.** A structure named like a class of the class model (its demangled name or C
identifier, exactly one class) names that class's fields: in every text that prints the class's
layout (`this->w`), and in `types.h`'s class macros (`union { uint64_t w_bits; double w; };` in
`FD_FIELDS_Rect`). A base class without a structure of its own takes the names its derived
classes' structures agree on (a field the base's macro holds is the derived classes' too).
Limit: a derived class's text names a field the base's macro holds by the derived structure's
leaf; when another derived class names it differently, `types.h` keeps the recovered name there.

**Enums.** A value of an enum's type — a parameter typed with the enum (a `sig` or a parameter
record), a field whose leaf is the enum — prints the enumerators: in a comparison for equality
with a constant (`p->mode == MODE_RUN`), as a `switch`'s case labels, in a store of a constant
into the field (`p->mode = MODE_RUN;`); a `@flags` enum as the names whose values cover the
constant exactly (`mask == (A | C)`). Only enumerators in `0..=INT32_MAX` are used: in C they are
`int` constants and convert to the compared type with the same value; another constant stays a
number. `types.h` declares the enums.

**Globals.** The project's name is used wherever the address prints (`&g_counter`, `globals.h`,
`globals.tsv`, `xrefs`, headers, `decompile --json`); its type and comment are in `globals.h`. A
global typed as a pointer to a structure anchors the loads of it (section 6). Not yet: accesses
inside a global typed as a structure print by address (the emitter has no `name.member` form for
globals).

**Comments.** A function's comment is in its header (` * comment (project): …`, every line); a
`line` comment above the first statement that carries the instruction's address (each once, also
in copied blocks only once), or, when no statement does (an instruction folded away or inlined
into another statement), in the header (` * project: comment at 0x… (no statement carries this
address): …`). Stack objects named by `frame` records print by their name instead of `local_18`.

The header's ` * asserted (project): name, signature, 2 line comments, 12 accesses through a
project's structure` line says what in the function the project asserts; the `// likely:` line no
longer lists what the project asserted.

## 8. Commands

[CLI.md](CLI.md) has every option and the JSON schemas. In short:

| Command | What |
| --- | --- |
| `project init BIN [--dir DIR]` | the directory, its `AGENTS.md` (examples from this binary) |
| `project check BIN [--json]` | every finding, located; exit code 1 on an error |
| `project status BIN [--json]` | records by kind; functions named by the project, by the binary, unnamed; types |
| `project compact BIN` | one line per subject, stable |
| `annotate BIN func ADDR --name … --sig … --comment …` | one record, validated against the binary before it is written |
| `annotate BIN global ADDR --name … --type …`, `line ADDR --comment …`, `field S OFF --name … --type …`, `param FUNC N --name …`, `frame FUNC OFF --name …` | the other subjects |
| `annotate BIN types --decl "struct X {…};"` | appends declarations to `types.h` when they read |
| `annotate BIN --batch FILE` (`-`: standard input) | many records in one process, a result per record |
| `decompile BIN … --json` | the text with its facts (names by source, signature with locations and status, callers, callees, strings, globals, classes, the project's notes) |

`annotate` validates each record before writing it: the JSON reads as a record (one code path with
the file's reading), the address is a function's entry (else which function holds it), an
instruction start, a mapped global; the C reads against `types.h` (unknown types say the closest
declared one); the name is free (else what has it and a free alternative). A batch is validated
together (a record may need another of the batch): the refused records are dropped and the rest
validated again; the valid ones are appended, each input gets its result. `--dry-run` writes
nothing. Records the tool writes carry the function's fingerprint and size.

## 9. Validity

Every effect of a project is in the presentation: names (identifiers that are unique and not the
emitter's), the emitter's facts (parameter and result types and names, structure views and their
field names, frame names, comments, enum constants) and declarations. None reaches the IR, a
`Summary` (the anchors are computed after the type stage, from its results, and go to callers
beside the summary), discovery or the type records the structure merge reads. The emitter keeps
the text exact whatever the facts say (EMIT.md), and the AST-versus-IR check runs on the text
*with* the project's facts: `selfcheck` with a project applies it (and checks the project's pass's
texts). What the project adds that the AST check does not see is printing: field names (declared
by `types.h` at their offsets, byte-exact: packed, scalars as the unsigned integer of their width,
floats as a union with their bits, gaps padded, the size asserted, a compiled test checks every
member's offset against gcc's on the original declaration), enum constants (in `0..=INT32_MAX`
only), spelled pointer types (a type only: arithmetic on a pointer is always byte arithmetic in
the text), comments and names. Tests: every adversarial project of `tests/project.rs` (wrong
signatures of any arity and type, absurd and conflicting layouts, recursive structures, colliding
and reserved names, retractions, junk lines; 400 records × 6 seeds) passes `selfcheck`; the DWARF
projects of SQLite and Lua pass it on every function (section 12).

## 10. Stale and dangling records

`project check` reports, each with its file, line and a code: lines that do not read (`json`,
`schema`, `unknown-key`, `address`, `name`, `not-supported`), declarations that do not read or lay
out (`types`), field records that conflict (`field-conflict`), a function-keyed record whose
address is not a function entry (`not-a-function`, saying which function holds it), a `line` that
is no instruction start (`not-an-instruction`) or in no function (`not-code`), a global no mapping
holds (`unmapped`) or that is code (`not-data`), names an import thunk (`import-thunk`), C in a
record that does not read (`sig`, `type`) or names an undeclared structure (`undeclared-type`, with
the closest declared one), names that are reserved or taken (`name-taken`), parameter records a
`sig` shadows and replaced members (`shadowed`), retractions that remove nothing
(`retracts-nothing`), structures nothing anchors (`no-anchor`), a fingerprint that does not match
(`fingerprint`), and the binary's SHA-256 against the project's (`binary`).

**Fingerprint** (`fd_pipeline::fingerprint`): FNV-1a 64 over the function's instructions in
address order (its blocks), each as iced's `Code` (opcode and operand form), its registers, its
memory operands' base, index and scale, with every address-like value masked: branch targets,
RIP-relative and absolute displacements, and displacements and immediates of 0x10000 or more
(their negation included). Plus the function's size in bytes. Identical across two links of the
same object code in different orders (tested: `fingerprints_survive_relinking`). It is what a
*migration* of a project to a new build would need to find a function again; migration itself
is not done.

## 11. `AGENTS.md`

`init` writes it for the agent that opens the directory with no other context: what a project is
and what an assertion means, the loop (read, record, read again, check), the files, the record
kinds with JSON examples on this binary (a function of it that takes a recovered structure, an
instruction of it that carries a statement, a global it uses), the `types.h` dialect, anchors, the
commands with examples on that function (decompile, `--json`, `annotate` of a name, `types --decl`
with that structure's real offsets, a `sig` using it, a field, a line, a parameter, a batch, a
retraction; check, status, compact, functions, xrefs), the `--json` fields, and what to know
(keys are addresses, identifiers must be free, local versus whole-program anchoring, `likely`
marks as leads). Every command line of its `sh` block runs in order, every line of its `json`
block reads as a record and its `c` block as a `types.h` without a finding (`tests/project.rs`, on
the fixture and, with `FD_CORPUS`, on `small/cpp-gcc-O2` and `bin/sqlite-gcc-O2-stripped`).

## 12. Measured

**A project from the DWARF of a `-g` build, applied to its stripped copy**
(`crates/fd-pipeline/examples/dwarf_project.rs`, test support: every structure, union, enum and
typedef with `@ offset` on every member and `@size`, bit-fields left out; a `func` record per
function with code named by its symbol, with its prototype unless the symbol is a clone `.isra`,
`.constprop`, `.part`; a `global` per fixed-address variable; `scripts/project_truth.py` compares).
SQLite 3.54 amalgamation + shell, `gcc -O2 -g`, stripped:

| | SQLite | Lua 5.4 |
| --- | --- | --- |
| records | 1,928 functions (1,766 with a `sig`), 136 globals | 682 functions (664 with a `sig`), 29 globals |
| `types.h` | 280 structures and unions, 242 typedefs | 65 structures and unions, 7 enums, 76 typedefs |
| `project check` | 0 errors; 1 warning (`local_getline`: a name the text reserves) | 0 errors, 0 warnings |
| printed signature = the `sig` (names, kinds, count) | 1,758 of 1,766 (99.5 %) | |
| accesses of project structures named / raw | 12,133 / 1,156 (91.3 %) | |
| functions printed again by the project's pass | 205 | 54 |
| `selfcheck` with the project | 2,141 functions, 0 failures | 782 functions, 0 failures |

The 8 signatures that differ: a structure passed by value in two registers (`Token t` →
`t, t_1`), functions returning a function pointer (`fn_t`), two `double` parameters (the emitter's
`uint128_t`). The raw accesses, read: `sqlite3_file` (8 bytes in its declaration: SQLite passes a
`unixFile`, of which it is the first member) 207, `sqlite3_vtab_cursor` likewise 93, byte tests
inside 16-bit flags words (`sqlite3_value.flags`, `Expr.flags`, `sqlite3.flags`) about 200, two
adjacent members stored as one word (`Wal.hdr.aSalt`), structures used beyond their declared
size; each is a real disagreement between the declared type and what the optimized code does, and
raw is the exact form. The 44 functions with two anchors on one structure are values that hold
two kinds of objects (`yy_destructor`'s parser union) or views the type stage merged within a
function.

**Loading** (`Project::load`, a 50,000-record synthetic project on Godot: 50,000 names, 5,000
signatures, 2,000 structures with 20,000 members; 3.8 MB of records, 0.57 MB of `types.h`): 67–74
ms (best of 5; `types.h` and the records read side by side, the records on several threads).
Before the loading optimisations (one thread, owned tokens, cloned strings): 121 ms.
Binding it to Godot 43–50 ms; the quick hash 25 ms.

**Scale** (a synthetic project, `crates/fd-pipeline/examples/synthetic_project.rs`: 50,000 names
on functions and globals, 5,000 `sig`s whose parameters point to 2,000 structures with 20,000
members on random functions; Godot `godot-win64.exe` 137,813 functions, node 104,144; 6 threads;
a 6 GB memory cap, every number from two runs on the same machine):

| | Godot | node |
| --- | --- | --- |
| `project init` | 3.5 s | 2.2 s |
| `export`, no project | 26.44, 26.55 s; peak RSS 1,068, 1,122 MB | 19.46, 19.74 s; 1,100, 1,086 MB |
| `export`, the project | 29.75, 29.91 s; 1,134, 1,193 MB | 21.55, 18.81 s; 1,093, 1,212 MB |
| the same, 1 thread | 145.5 s; identical files (137,824) | 90.1 s; identical files (104,155) |
| `index.tsv` rows with source `user` | 50,000 | 50,000 |
| `decompile --address` (one function), no project / project | 2.44–2.62 / 2.67–2.70 s | |
| `annotate func ADDR --comment` (50,000 records already) | 1.53–1.62 s | |

On SQLite (`sqlite-gcc-O2-stripped`) `annotate` takes 58–69 ms.

Where Godot's 3.3 s go (`bench --profile`, with and without `--project`): the project's pass prints
again 5,684 functions (4.1 %) holding 16.8 MB of the 89.2 MB of code (19 %: the functions that
share a structure with an anchored value are the large ones), 3.06 s of wall time on 6 threads;
the first pass costs 4 % more thread time (anchors 0.45 s, the header lines and facts of 50,000
names), the class types 0.1 s. Over the target of +5 %: the pass prints a function from its bytes
again; keeping the analysed IR of the functions it may print again, or seeding anchors top-down
before the run, would cut it (not done). Memory: the loaded project itself holds about 47 MB (its
state, the typed signatures, the structures), the anchors and the second pass's inputs kept for the
project's pass the rest (+60 to +100 MB, over the +50 MB target). `decompile` and `annotate`
spend most of their time in discovery (1.2–1.3 s on Godot); `annotate` needs the function's
bounds for its fingerprint, so discovery cannot be skipped.

## 13. What a project change invalidates

As implemented by the resident session ([SERVE.md](SERVE.md) section 2; `fd-pipeline/src/
invalidate.rs`, `Resident::set_project`). The session keeps every input of a function's exported
text; a change recomputes the parts below and marks the texts that may have changed, which
`changes_since` confirms by printing them again (it answers exactly the texts that changed).

| Change | Recomputed | Texts marked |
| --- | --- | --- |
| a function's `name` | the name table (from a kept copy of the image's own names), the class types (slot names) | the functions whose names changed (the `_2` numbering included), their callers, the users of their address, the virtual calls through their slots and the other functions of those slots, the methods their virtual calls reach, their funclets and parents |
| a global's `name` | the name table | the functions using the global (any address of a sized one) |
| a function `comment`, a `line` comment, a parameter's or frame object's `name` | nothing | that function |
| a `sig`, a parameter's `type`, a global's `type`, a field record, `types.h` (structures, enums, typedefs) | the class types, the anchors of every function and the project pass's tags, solved again from the kept anchor records (Godot: 0.16 s) | the functions whose anchor key changed (the callees' anchors they see; which structure each view prints as, with that structure's fingerprint; the project pass's tags; the project's field names of their views' classes) and those whose own records name a type whose fingerprint changed |

None of them invalidates discovery, a `Summary`, the IR, the class model, the data index or the
second pass's demand and class-flow inputs. Measured on Godot with the session (SERVE.md section
6): a name 171 ms from `annotate` to the function's new text, a comment 42 ms, a `sig` with a
structure 187 ms.

## 14. Limits

- Analysis assertions (`noreturn`, function starts, code/data, jump-table bounds) are refused:
  they need their own validity rules.
- Variables other than parameters and frame objects have no stable identity (SSA values change
  between versions): they are not named.
- Bit-fields, base-class lists, preprocessor lines are not read; a structure's base is declared as
  its first member, or named like the class of the class model.
- Accesses inside a global typed as a structure print by address; a stack object has no type.
- A `double` parameter in a vector register prints `uint128_t`; a structure passed by value in
  registers prints as one integer parameter per register.
- `decompile --local` of one function anchors only through its own code and its callees (outside
  its call-graph cycle); the session, `export` and `decompile --exact` apply the whole program's
  sharing.
- A base class's field named differently by two derived classes' structures keeps its recovered
  name in `types.h` while each derived class's text uses its own name.
- One-shot `annotate` loads the binary and discovers its functions each time (1.5–1.6 s on Godot
  with a 50,000-record project, section 12); through a session (`serve`) it takes tens of
  milliseconds.
- Migration of a project to another build of the binary is not done (the fingerprints are stored
  for it).
