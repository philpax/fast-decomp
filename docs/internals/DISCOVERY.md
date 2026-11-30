# fd-discover: functions, control flow, call graph

`fd-discover` turns an x86 or x86-64 PE or ELF `fd_image::Image` into a `Program`. It holds each
function's block graph, the direct call graph, the call sites that go to imports, per-function
`noreturn`, diagnostics and counters. It is the first stage that touches every byte of the code, so it
is parallel and its result does not depend on the number of threads. Code: `crates/fd-discover/src/`.

```rust
let options = Options { noreturn_import: &|name, lib| library.is_noreturn(name, lib), ..Options::default() };
let program = discover(&image, &options)?;          // Err(UnsupportedArch) for a Mach-O arm64 image
for f in program.functions() {                       // by entry address; ids are dense
    f.graph(&mut builder, &mut graph)?;              // fd_core::FuncGraph, into reused buffers
}
```

`cargo run --release -p fd-discover --example discover_stats -- FILE [--threads N] [--repeat N]
[--no-hints] [--no-pointers] [--no-gaps] [--proven-tables-only] [--functions] [--diagnostics]
[--unresolved] [--indirect] [--check]` prints the counters, the time per phase and a fingerprint of the
`Program`; `--check` rebuilds every graph and decodes every block against the image.

`Options`: `noreturn_import: &dyn Fn(name, library) -> bool` (the pipeline passes
`fd_libdata::Library::is_noreturn`; `default_noreturn_import` is a small built-in list),
`noreturn_symbol` (optional, for functions defined in the image, by name), `extra_entries` (addresses
the caller knows to be functions), `debug_entries` (the function addresses of the image's debug
information: the pipeline passes those of a matching PDB or of DWARF), `use_hints` (false: ignore
symbols, unwind records and debug entries, the path every image without them takes anyway),
`unproven_tables`, `pointer_scan`, `gap_scan`.
`discover_timed` also returns the time per phase.

IA-32 decoding uses the image mode, including for padding and import jumps. PE32 has
absolute four-byte IAT slots, and the entry heuristics recognize `mov edi, edi` behind
function fill. ELF32 PLT identity can come from the loader's import-stub table. IA-32 jump
table recovery requires a proven bound for a table of absolute four-byte entries, or of
signed four-byte offsets from a proved constant on ELF32. Ambiguous targets remain unresolved.

## Data model

`Program` is plain data in a handful of program-wide arrays (no reference to the image, `PartialEq`,
`fingerprint()` for comparing runs).

- **Functions**, sorted by entry, `FuncId` = position. `Function` accessors: `entry()`, `name()` (the raw
  symbol or export name at the entry; `None` → the consumer prints `sub_<hex>`), `source()` (the strongest
  evidence: `EntryPoint`, `User`, `Debug`, `Export`, `Symbol`, `UnwindHint`, `ImportStub`,
  `CallTarget`, `TailTarget`, `SharedTail`, `Pointer`, `CodeRef`, `GapScan`), `stage()` (1: the image's
  own evidence and direct calls; 2: pointer and code-reference candidates and what they call; 3: gap
  scan), `confidence()` (`High` for stage 1, `Medium` for stage 2, shared tails and tail targets, `Low`
  for stage 3 and for call targets whose callers were all cut away), `is_noreturn()`, `thunk_import()` (index into `Image::imports()` when the whole
  function is one jump through an import slot), `is_strong()`, and the flags `has_invalid_code`,
  `has_unknown_flow`, `has_unresolved_jump`, `has_dangling_exit`, `has_unproven_table`, `overlaps_other`.
- **Graphs.** A function is stored as 16-byte block records and 8-byte call records in the program-wide
  arrays (godot: 3.0 M blocks and 2.0 M call sites in 64 MB, against about 350 MB as `FuncGraph`s).
  `Function::graph(&mut FuncGraphBuilder, &mut FuncGraph)` materialises the `fd_core::FuncGraph`
  (docs/internals/CORE.md) into buffers a worker reuses; it costs a sort of already sorted blocks and one binary
  search per edge. `block_ranges()`, `call_sites()`, `code_size()`, `num_blocks()` read the records
  directly.
- **Call graph**, CSR: `program.callees(id)` and `program.callers(id)` give sorted `CallEdge`s
  (`function()`, `is_tail()`). A tail edge is a jump, conditional jump or fall-through into the other
  function. Calls to addresses that are no function, indirect calls and calls through import slots have
  no edge.
- **Imports.** `program.import_at(site)` is the import a call or jump instruction goes to: a
  `call [rip+slot]` / `jmp [rip+slot]` through an import slot (IAT entry, GOT entry), or a direct call of
  an import thunk (ELF PLT entry, PE `jmp [rip+IAT]` thunk). For PE32, a full-width register load
  from an IAT slot can also name a register call. A final-graph pass requires agreement on the
  slot from every predecessor; alternate entries contribute unknown values, and overlapping
  or incomplete graphs do not supply a proof. A call clears the facts unless its import target
  is proven and `Options::win32_import_preserves_nonvolatile` supplies an explicit preservation
  fact. Even then only EBX, EBP, ESI and EDI survive. This neither makes the machine target
  direct nor changes noreturn discovery. A direct *jump* to a thunk is an ordinary tail call of
  the thunk function, whose `thunk_import()` names the import. `import_sites()` lists all.
  `function_at(va)` and `import_at(site)` look the address up in a `KeyIndex` (the sorted keys in a
  dense array, and per 4 KiB page of keys the index of its first one): one table read and a search
  among a page's few keys, instead of a binary search over every function record (the stages ask
  several times per call site; on godot that search was about 2 % of the function phase).
- **Diagnostics** (`fd_core::Diagnostic`, by address) and **`Stats`**: functions by source, blocks,
  instructions in the graphs and decoded in total, call and import sites, jump tables (and how many have
  no proven bound), unresolved indirect jumps (fed by a table load / others), invalid and unknown-flow
  blocks, and where the executable bytes went: `bytes_in_functions`, `bytes_padding`, `bytes_data`,
  `bytes_unreached` (inside the range an unwind record or sized symbol gives a known function, but on none
  of its static paths: landing pads, code after noreturn calls, cases of an unresolved table),
  `bytes_unreachable` (after a noreturn call, outside such ranges), `bytes_linker_stubs` (the lazy-binding
  half of an ELF PLT), `bytes_unexplained`; from the stack depth (*Stack depth* below): `tail_exits`,
  `indirect_tail_calls`, `exits_on_frame` and `exits_depth_unknown` (exits at a known non-zero and at an
  unknown depth), `calls_cut` (calls taken not to return, not counting callees proven noreturn).

What the graph says, beyond docs/internals/CORE.md:

- `TailCall { target: Some(t) }`, `CondTailCall`, `FallOut`, `CondFallOut` name an address that is
  normally a function entry. When the function has `has_dangling_exit`, some such address is not: it
  lies in the middle of an instruction, in undecodable bytes, (for a stage 2/3 function) inside a
  function found earlier, which later functions never split, or at a part merged into another function
  (only while the driver has not made that part a function again). No call-graph edge exists for it.
- `TailCall { target: None }` is a jump through an import slot (`import_at` names the import) or an
  indirect jump classified as a tail call through a code pointer: taken with the stack at its entry depth
  and through a target that has the shape of a pointer only (*Stack depth*). Every other indirect jump
  that is not a proven table is `IndirectJump`.
- A `NoReturnCall` block ends in a call of a function proven noreturn, of a noreturn import, or in a
  call that discovery *takes* not to return because what follows it runs into another function with a
  frame on the stack; the last case is a `heuristic` diagnostic unless the callee is proven noreturn too.
- A jump table with `bound_proven == false` is a heuristic (see *Jump tables*).
- `Trap` covers `ud2`-like traps and `int3`/`hlt`; only the former make a function `noreturn`.

## Algorithm

One function is explored at a time by `Explorer::explore(entry)`, a *pure function* of the entry and a
read-only context (the image, the set of known entries, the set of known noreturn functions). The driver
runs explorations of many functions in parallel (`rayon`), merges their results in address order, and
between such rounds runs passes that change the context. That is the whole concurrency model: no shared
mutable state during a round, except bitmaps written only with `fetch_or`, whose final content is
order-independent. Hence the determinism.

```
seeds ─▶ settle ─▶ pointer candidates ─▶ settle ─▶ gap scan ─▶ settle ─▶ Program
settle:  explore dirty functions (new call targets become functions) until none is left, then
         stale entries → fragments → shared code → noreturn; any pass that changes something
         queues the affected functions and the loop starts over
```

### Seeds and evidence

Every entry carries the strongest *evidence* found for it:

| Evidence | Sources | Meaning |
| --- | --- | --- |
| `Strong` | image entry points, exports, `Options::extra_entries`, the debug information's functions (`Options::debug_entries`), function symbols, import stubs declared by the image, control-flow-guard / function-start tables, ifunc resolvers, **targets of direct calls** | a function start whatever leads to it |
| `Hinted` | a PE `.pdata` entry or ELF FDE whose frame at its first instruction is that of a function entry; code that two functions were found to share; a *tail target* (*Function boundaries*) | a function, unless a proven jump table of exactly one function targets it |
| `Weak` | a `.pdata` entry / FDE flagged `FRAME_AT_START` or `CHAINED` by `fd-image`; a symbol named `*.cold` / `*.cold.N` (and any unwind record at its address); pointer, code-reference and gap candidates | a fragment unless the jump structure says otherwise |

`FRAME_AT_START` is the fact that makes fragments recognisable without symbols: an FDE whose first
call-frame instruction redefines the CFA, or a PE unwind record with codes and a zero-length prologue,
describes code that runs with a frame already set up. Code entered by a call or tail jump starts with
only the return address on the stack, so such a range is a part split off a function (gcc's `.cold`
sections: 32 of 33 in `sqlite-gcc-O2`, 3,862 `.pdata` entries in godot). A cold part of a frameless
function has an ordinary record and is `Hinted`.

Seeding order is entry points, user entries, exports, image stubs, debug entries, symbols, unwind
hints; an entry keeps the best source and the strongest evidence it ever got. A PDB's functions
(procedure records and code publics) are seeds because the code alone misses some of them: with
them, every function of the PDBs of the six MSVC inputs of the corpus is found at its entry
(*Measured results*, MSVC).

### Exploring one function

Recursive descent from the entry. Straight-line *runs* are decoded until a terminator or a boundary;
jump targets are queued; runs are cut into blocks at every jump target at the end. Per instruction the
explorer decodes (iced-x86), compares the end address with a precomputed boundary, sets one bit and
dispatches on the flow kind; nothing is allocated.

- **Boundaries of a run**: an instruction of this function already decoded there (→ `Fallthrough`),
  the entry of another function (→ `FallOut`), the start of a *part* merged into another function
  (→ `FallOut`, dangling; see *Function boundaries* 2), a data range (→ `Unknown`, diagnostic), the end
  of the executable range (→ `Unknown`), and for stage 2/3 functions a byte owned by an earlier function
  (→ `FallOut`, dangling). A part merged into this function is no boundary: decoding continues into
  it. An instruction that would *overlap* a boundary is not part of the function: the block ends before
  it as `Unknown` with a diagnostic. Instructions never overlap inside a function.
- **Direct jump** to the entry of another function → `TailCall` / `CondTailCall`; to anything else in
  executable memory → an edge inside the function; outside executable memory → `Unknown`.
- **Conditional jump** whose next address is another function's entry → `CondFallOut`; if both ways
  leave the function → `Unknown` in the graph (no block end can say it), but internally `CondOut`,
  whose two targets are exits for the boundary rules (MSVC's `ja cold_part` running into a
  shrink-wrapped part: both parts then merge).
- **Jump whose target has no block** (inside one of this function's instructions, or undecodable at its
  first byte) → the jump becomes an exit to that address (`TailCall` / `CondTailCall`, dangling,
  diagnostic).
- **Bytes that do not decode** end the block as `Invalid`; the block's `end` is the address of those
  bytes. The first byte of a function not decoding leaves no block: the function is dropped with an
  `invalid-instruction` diagnostic.
- **Calls** do not end a block, unless the callee is known not to return (`NoReturnCall`).
  `call next-address` is recorded as a call site without target. A call through a constant, non-writable
  pointer slot (`call [rip+x]` where `x` is a relocated pointer in read-only or RELRO memory) is a direct
  call of what the slot holds; the same for jumps.
- `ret` → `Return`; `retf`/`iret`/`sysret` → `Unknown`; `ud2`/`ud0`/`ud1`/`int 0x29` → `Trap`
  (never continues); `int3`/`int1`/`hlt` → `Trap` (a debugger may continue: no noreturn evidence);
  `syscall` and other `int n` continue.
- **Cut-offs** (with a `size-cutoff` diagnostic): 16 M instructions per function; a run longer than 8 MiB
  is split into `Fallthrough` blocks.
- Every instruction that moves the stack pointer or sets the frame register is recorded with its effect
  (*Stack depth*); when the blocks are final, the depth analysis runs and three rules use it.

### Stack depth

`depth.rs` (ISA-neutral) and `x86.rs::stack_op`. The *depth* at an instruction is how many bytes the
stack has grown since the function was entered, the return address not counted; it is known or unknown.
A call or tail call enters a function with depth 0 (only the return address on the stack), and leaves
for another function's entry with depth 0 again (everything pushed popped, the frame released). So an
exit taken at a known non-zero depth cannot enter a function entry, and code that releases stack it did
not allocate (`add rsp, N`, `pop`, `leave` at depth 0) was not entered by a call.

**Facts.** While a run is decoded, each instruction's effect on `rsp` and `rbp` is recorded
(`StackOp`, `(address, op)` per instruction, about one in thirteen instructions): `push`/`pop`/`pushf`/
`popf` (their operand size), `sub`/`add rsp, imm`, `lea rsp, [rsp+d]`, `lea rsp, [rbp+d]`/`mov rsp, rbp`
(the stack pointer from the frame register), `mov rbp, rsp`/`lea rbp, [rsp+d]` (the frame register from
the stack pointer), `leave`, `enter n, 0`, `pop rbp`, and MSVC's epilogue of a frame with saved
vector registers, `lea r11, [rsp+d]` … `mov rsp, r11`: the *scratch* register `r11` is followed
within one block only (unknown at every block start; a write of it or a call after the `lea` in
the block is recorded as a clobber). Any other write of `rsp` (`and rsp, -16`,
`sub rsp, rax` after a stack probe, `pop rsp`, 32-bit forms, `xchg`) makes the depth unknown; any other
write of `rbp` the frame register unknown. A long-mode call leaves the depth unchanged.
For IA-32 the normal stack word is four bytes. A call to the next instruction grows the stack
by four. An ordinary IA-32 call makes the depth unknown until a later instruction establishes it
again, for example by restoring ESP from EBP. Callee summaries can prove cleanup later during
lifting and analysis. Nothing is
decoded again: the analysis reads the recorded effects.

**Analysis.** A forward analysis over the function's final blocks with the state *(depth of rsp, depth of
the address in rbp)*, each known or unknown, the meet keeping a value only where both agree. The state
of a block's start changes at most twice, so the analysis is linear in blocks plus effects. It yields the
depth at the end of every block and whether some instruction leaves a known negative depth
(*underflow*). It runs only in functions where a rule below can use the result; elsewhere every depth
is unknown.

**Depth at the entry** follows the evidence for the entry: 0 for named and called entries, for an entry
of a PE image with `.pdata` that lies outside every unwind range (the Win64 unwinder takes such code to
be a leaf: return address at `[rsp]`; this covers the pointer, gap and shared-code candidates, see
MSVC.md), for funclets of the exception-handling data, and for an
unwind record that describes an entry (an ordinary `.pdata` record, an FDE whose frame at its start is the
CIE's); for a PE record with `FRAME_AT_START` (a part split off a function, its unwind codes describing the
parent's frame), the size of the frame its unwind codes describe (`UWOP_PUSH_NONVOL`, `ALLOC_SMALL`,
`ALLOC_LARGE`, the save codes; gcc writes `SAVE_NONVOL rbx; ALLOC_SMALL 0x28` for a part of a function
with `push rbx; sub rsp, 0x20`); **unknown** for a frame register or a machine frame in those codes,
for chained records, for ELF `.cold` symbols and `FRAME_AT_START` FDEs (the CFA offset is not read), for
shared tails (shared code may run on several frames), for a fragment merged into another function
(a *part*) whose record gives no depth, and for stage 2 and 3 candidates (a stored address
is not always entered by a call: the targets of a label array run on their jumper's frame). A direct call
of an entry makes its depth 0.

**Anchors.** The unwind tables also say what the depth is at two kinds of places inside a function,
whatever the code before them did: at the end of a PE prologue (`SizeOfProlog` bytes after the
start, the frame the record's codes describe: this covers frames allocated through a stack probe,
`mov eax, N; call ___chkstk_ms; sub rsp, rax`, whose `sub` the analysis cannot follow), and at the start
of a part merged into the function (its own record's frame). An anchor sets an unknown depth; a known
depth that disagrees with it becomes unknown.

Where a depth is unknown, nothing below applies and discovery does what it does without depths.

**Rule D1, indirect tail calls.** In long mode, an unresolved indirect jump is `TailCall { target: None }` when (a) the
depth at the jump is known and 0, and (b) the jump prover saw a target that has the shape of a code
pointer and of nothing a switch is made of: the value a register other than `rsp` had at the start of
the chain; eight bytes loaded from a constant address (a writable global, an import slot); eight bytes
loaded from a register plus a displacement (a field of an object, a stack slot) where the displacement
does not hold a code address inside a code or data section (it would be a table of code pointers indexed
by a pre-scaled register; the ELF header of a PIE, whose bytes at small offsets hold the entry address,
is no such section); or entry `i` of an array of eight-byte entries whose first eight entries are null or
entries of functions (not fragments), at least one of them; what a call on the chain returned in `rax`
(`GetProcAddress`, a lookup of a handler); or eight bytes loaded from a register (or a loaded value)
plus an index register scaled by 8 plus a displacement that holds no code address, with nothing on
the chain bounding the index (an array of function pointers in an object: SDL's
`cvt->filters[++cvt->filter_index](cvt, format)`, 70 jumps in OpenRCT2). How a switch whose table is
not recognised is excluded: a switch target is computed from a table entry (`base + extend(entry)`, an absolute entry
of a table whose entries are code inside the function) with an index bounded before the
dispatch, never one of these shapes; a target that is a
sum, an extension, an indexed load of fewer than eight bytes or anything the prover does not model is
not classified. A jump at a non-zero depth stays `IndirectJump` whatever its shape (switches of
functions with a frame, and code that jumps with stack arguments in place).

**Rule D2, fall-ins that cannot happen.** A block that runs into the entry of another function (or into
a part of another function) at a known non-zero depth other than the depth that entry expects (0 for a
function, the frame its unwind codes describe for a fragment) is no path. When nothing but padding
(no-ops, zero bytes; an `int3` would have ended the block as a trap) follows its last call, that call
does not return: the block ends after the call as `NoReturnCall`, with a `heuristic` diagnostic "call
taken not to return" (dropped when the callee is proven noreturn later). A fall-in into a fragment at
exactly the depth it expects is cut only when at least one padding instruction follows the call: gcc's
SEH code ends a function or section part whose last instruction is a call with a `nop` (it keeps the
return address inside the unwind range), and a fragment is never entered by running on from a returning
call (gcc's crossing edges are jumps); without the `nop` (a landing pad after the call, a continuation)
nothing is concluded. An expected depth that is unknown (chained records, frame registers, ELF fragments,
shared tails, parts merged on depth evidence) concludes nothing either. The pattern is gcc's
(`call __throw_*; nop`) and LLVM's (`call panic` directly followed by the next function) for callees
whose noreturn discovery cannot prove (functions under exception handlers, mutually recursive ones,
callees through pointers, imports without a catalogue entry). The decision is per call site: it says
nothing about the callee. The cut calls end paths in the noreturn inference like any noreturn call. Not
covered: a fall-in at a non-zero depth with code after the last call (left as `FallOut`).

**Rule D3, code on its jumper's frame** (used by *Function boundaries* 2): a jump or fall-in into an entry
at a known non-zero depth, or an entry whose code underflows, says that the entry is no function entry.

*Cost:* recording is one bit test per decoded instruction (a table over `Code` of the instructions that
move the stack pointer) and a register compare; the analysis visits each block a bounded number of
times without decoding, and runs only in functions where a rule can use its result (an unresolved
indirect jump, a fall-in, an exit to an entry that is not `Strong`, or an entry that is not `Strong`).
godot: 1.6 M effects recorded; see *Speed and memory* for the total.

### Function boundaries

Applied in this order whenever functions changed, each pass re-exploring only the functions it names:

1. **Stale entries.** A function whose blocks contain the entry of another function (it was explored
   before that entry was known) is explored again; it now stops there. *Cost:* a binary search per
   function against the entries added since the last check, then a bit-range test per block of the few
   candidates.
2. **Fragments.** A `Weak` entry that is never called, whose address is not taken (it is the target of
   no pointer in data and of no `lea`/immediate in explored code), and that exactly one *other* function
   jumps to (jump, conditional jump, fall-in, or a jump table blocked by it) is removed as an entry; the
   jumping function is explored again and absorbs it. A `Hinted` entry is merged through a jump table:
   if a table of function F is sound except that some targets are entries, and each of those fragments is
   referenced by F alone, they are part of F (the default case gcc moved to a frameless `.cold` part).
   All fragments blocking one table merge together or not at all. References from a part whose PE
   record is chained (`UnwindInfo::chain_root`) to a live function count as references of that
   function, and do not revive a part of it as shared code: the unwind data says they are one
   function (MSVC's parts reach each other). A `Hinted` entry is also merged when
   the stack depth says it is no function entry (rule D3: its one jumper enters it with a frame on the
   stack, or its code underflows), under the same conditions as a `Weak` one, unless the driver made it
   a function because two functions reached its code (a shared-code head, a revived part): whatever
   shared it would share it again. A direct call makes any entry `Strong`, permanently.

   A merged fragment stays a **part**: its start is a boundary for every function but its owner (the
   function it was merged into, followed through parts merged into parts). Another function that runs
   straight into a part gets a dangling `FallOut` there, which rule D2 usually cuts (the part is the cold
   code of another function that follows a call that does not return); a jump or fall-in from another
   function that remains makes the part a function again (`SharedTail`, `Hinted`) before any merge of
   that round, and the owner is explored again. Without parts, the owner's code would run on into the
   next fragment and share it, and the shared-code rule would split it out again.
3. **Shared code.** All blocks are marked in a bitmap; a byte marked twice is shared by two functions.
   For each sharer the *heads* are the addresses where its own code enters shared bytes: the target of a
   jump from an instruction that is not shared, or the first shared byte it runs into. Heads become
   functions (`SharedTail`, `Hinted`), the sharers are explored again and now exit to them. So **every
   instruction belongs to one function**: code jumped to from two functions is a function, code jumped to
   from one function is part of it. A head must be an instruction boundary in every function containing
   it; where two functions decode the same bytes at different boundaries nothing is done and both get
   `overlaps_other` and a diagnostic. *Cost:* only functions explored since the last check are marked
   (the bitmap is kept up to date by releasing a function's old blocks); the full rebuild happens only
   when an overlap was found.
4. **noreturn** (below).

**Tail targets.** A jump (unconditional or conditional, inside the function or into an entry that is
not `Strong`) taken at depth 0 to an address aligned to 16 bytes right behind `int3` fill
(`Isa::is_function_fill`; MSVC's linker and LLVM fill the space between functions with it, compilers
align jump targets inside a function with no-ops if at all) enters that code as a call or tail call
enters a function. Its target becomes a function of its own (`TailTarget`, `Hinted`; a `Weak` entry
there, a gap candidate, is raised to `Hinted` so that the fragment rule does not merge it into its one
jumper), unless the target is a part (the jump structure decided it already), a case of a table of
the jumper, or a byte of the fill run is an instruction the jumper decodes (gcc's `jne` whose
displacement is `0xcc` right before an aligned block in godot; V8's `jb ok; int3; int3; ok:` in node).
This is the function only a tail jump reaches: an MSVC leaf without an unwind record that nothing
calls and whose address is not taken (`GroundVehicle::DoUpdateSpeed`, jumped to by
`RoadVehicle::UpdateSpeed` only), and the destructors that unwind funclets jump to (`lea rcx,
[rdx+38h]; jmp ~_Tidy_guard`), which were blocks of their jumper before. A tail call to a function is
modelled like any other (the jumper's summary uses the target's).

Before 2, an entry of weak evidence (not `Strong`) inside the extent of a jump table another function
proves is dropped: it is table bytes (MSVC places tables after the code, and chained records can
start on them).

**Roles.** `Function::funclet()` is the parent and kind of a function that the image's
exception-handling data lists as a funclet (`fd_image::Image::funclets`, MSVC.md); funclet starts are
seeded as strong entries (the runtime calls them). `Function::thunk()` names what a one-block function
of at most 16 bytes ending in a tail call forwards to (`Isa::thunk_shape`): `Jump` (`jmp f`),
`ThisAdjust { delta }` (`add`/`sub rcx, imm` or `lea rcx, [rcx+imm]`, then `jmp f`), `VirtualCall {
offset }` (`mov rax, [rcx]; jmp [rax+offset]`), `JumpRax` (`jmp rax`, the CFG dispatch stub).

Functions of a later stage never change earlier ones: for them the bytes owned by earlier functions are
boundaries (a jump into such bytes is a dangling exit), and a call from them into the middle of an
earlier function creates no function (`Stats::interior_calls`).

The evidence order is implemented as: hints and symbols decide what is `Strong`, `Hinted` or
`Weak`; call targets are `Strong`; the jump structure decides the rest (2 and 3).

### noreturn

Seeds: `Options::noreturn_import(name, library)` for imports (asked once per import), and optionally
`Options::noreturn_symbol(name)` for functions defined in the image. The image's import stubs and every
`jmp [rip+slot]` thunk of a noreturn import (found by one scan of the code for the encoding) are known
before the first exploration, so `call abort@plt` ends its block at once.

**Calls that do not return because of an argument** (`ctx::ByArgument`, Windows system functions
bound by import name and library, `kernel32`, `kernelbase` or an `api-ms-win-core-*` set): a call or
jump through the import slot of

- `RaiseException(code, flags, ..)` with bit 0 of the second argument set (`EXCEPTION_NONCONTINUABLE`:
  the system never resumes after the call; a handler that asks for it gets
  `EXCEPTION_NONCONTINUABLE_EXCEPTION` raised instead);
- `TerminateProcess(process, code)` with the pseudo handle of the current process as first argument:
  the constant -1, or what a call of `GetCurrentProcess` in the same straight-line code returned

ends its block as `NoReturnCall` (a jump: its path ends in the inference). The argument is read by
the decoder's cursor (`Cursor::argument_constant`: `mov r, imm`, `xor r, r`, `or r, -1` and copies
between `rax`, `rcx` and `rdx`, kept across instructions without implicit register operands only,
forgotten at a call and at anything else), and the fact holds only while the instruction the constant
comes from and the call lie in one block of the finished graph (nothing joins between them);
otherwise the call is cut with the `heuristic` diagnostic of rule D2 and is no proof. This is what
proves the statically linked runtime's `_CxxThrowException` (`mov edx, 1; … call [RaiseException];
… ret`) and `_invoke_watson` (`int 0x29`, or `call [GetCurrentProcess]; mov rcx, rax; … jmp
[TerminateProcess]`) from their bodies, and through them, by the inference below, every `throw`
helper and `_invalid_parameter_noinfo_noreturn`. Measured (functions proven noreturn, before →
after; and, of the calls directly followed by `int3`, MSVC's layout after a call of a
`__declspec(noreturn)` function, those whose callee is proven):

| Binary | noreturn functions | `call f; int3` sites with `f` proven |
| --- | --- | --- |
| OpenTTD 14.1 | 19 → 687 | 11,722 of 13,499 (284 of 316 callees) |
| GZDoom 4.7.1 | 13 → 134 | 1,101 of 1,232 (27 of 46 callees) |
| OpenRCT2 0.5.7 | 22 → 76 | 1,576 of 2,160 (48 of 79 callees) |

What stays unproven on OpenTTD (32 callees, 1,777 sites) is rooted in the C runtime's `abort`
(`0x140a60a78`: `… call _exit; int3`): `_exit` jumps to `common_exit(code, 2, 0)`, whose body
returns for other values of its third argument, so its not returning is a fact about one call's
arguments, not about the body; the program's own error functions end in `abort`
(`sub_1407b7460`, reached from 1,300 sites through two wrappers). Recognising `abort` by a
library signature would be a `likely` fact, which may not change the control flow printed.

Inference: a function is noreturn when no path from its entry reaches a `Return`, an `IndirectJump`, an
`Unknown` or `Invalid` end, a breakpoint-like trap, or a tail transfer to something not known noreturn,
where a call of a known noreturn function (or **of the function itself**) ends its path. Proven
functions are added and the functions that call or jump to them are evaluated again, to a fixpoint. The
self-call rule is sound: the first activation to return would need a path that does not pass an inner
activation's return. Mutually recursive noreturn functions are not proven. A call cut by rule D2 ends its
path like the call of a proven function.

A function with code in a range whose unwind record names a handler (PE `HANDLER`, ELF `LSDA`) is never
*inferred* noreturn: the unwinder can enter it at a landing pad that no static edge reaches. If the
unwind tables could not be read, no function that makes calls is inferred noreturn.

**Ordering.** Callers are explored optimistically (calls return). After the fixpoint, exactly the
functions that still continue after a call to a newly proven function are explored again; they shrink.
Code that was only reachable through such a continuation is released; if it lies in a known function's
range it is counted as `bytes_unreached`, otherwise the gap scan sees it and, because it directly follows
a noreturn call, counts it as `bytes_unreachable` instead of making a function of it.

*Complexity:* the first round evaluates every function once (a walk over its block records, no
decoding). A reverse index (callee → callers, one parallel sort) is built only in a settle iteration in
which something was proven; later rounds touch only callers of newly proven functions. Re-exploration is
one decode of each affected caller. godot: 503 noreturn functions, 4 inference runs, 0.08 s in total.

### Jump tables

At an indirect jump the explorer takes the jump's block and the chain of *sole predecessors* above it
(at most 16 blocks / 2 KiB; the function entry ends a chain because the caller precedes it) and replays
it over a small symbolic domain (`x86_tables.rs`): constants, opaque symbols, zero/sign extension, sums,
shifts, and loads that remember the form of their memory operand. Conditional jumps on the chain give
upper bounds to the value they compared (`ja`/`jae`/`jb`/`jbe`, `je`, and the signed forms when the
value is known not to be negative); a low-bit `and` and a zero extension are bounds too. Memory read
twice is the same value while no store could have changed it; a store to a frame slot at a constant
offset from the stack pointer does not change memory addressed without the stack pointer and vice
versa (**premise P6, used without an escape check**); a call clobbers the caller-saved registers
(premise P1) and all memory knowledge. IA-32 does not use P6 in jump proof: every modeled
store forgets all remembered memory, and ordinary calls clobber all register facts, including
otherwise preserved registers (an i386 PC thunk can write one). It recognizes a `call` to the
next instruction followed immediately by a `pop` into a general register in the same block,
without making the pushed value available across other instructions or block entries.

The jump target must then have one of these forms; `T`, `B` are constants and the table bytes must be
file-backed in a mapping that is not writable (read-only or RELRO):

| Shape | Code | `EntryEncoding` |
| --- | --- | --- |
| x86-64 absolute | `jmp [T + i*8]`, or the same through a register | `absolute(8)`. Images with rebased pointers require a resolved pointer slot for each entry. Other images use the raw word. |
| IA-32 absolute | `jmp [T + i*4]`, or the same through a register | `absolute(4)`, only when the table and bound are proven |
| ELF32 PIC offsets | `mov r, [T + i*4]; add r, B; jmp r` | `relative(4, B)`, only when the table and bound are proven and every signed sum fits the IA-32 address space |
| offsets (gcc/clang PIC, mingw) | `lea r,[rip+T]; movsxd x,[r+i*4]; add x,r; jmp x` | `relative(4, T)` |
| image-relative (MSVC) | `lea r,[rip+ImageBase]; mov e,[r+i*4+rva]; add x,r; jmp x` | `{4, unsigned, base: ImageBase}` |
| two-level | index `i = zext(byte_or_word [T2 + j])`, bound on `j`, no check on `i` | of the second table; targets are flattened, one per `j`; `load_va` is the instruction reading `T2` |
| unoptimised | selector in a stack slot, `lea r,[i*4]`, `cdqe` | as the table |

**Proof obligations** for a table with `bound_proven`: (1) the target is exactly one of the forms,
evaluated over the chain; (2) the index has a bound from a guard on the chain, or a bound from a mask or
zero extension for which *every* entry is a plausible target; (3) every entry is file-backed,
non-writable, and decodes to a *plausible target*: executable, not in a data range, not the entry of a
`Strong` function, not inside an instruction this function already decoded, and its first instruction
decodes. One implausible entry under a guard refutes the reading of the code: nothing is claimed.
`load_va` is the instruction that reads the entry; the selector is its index operand.

For IA-32 the entry load and its explicit scaled index must be in the dispatch block so the
lifter can capture the selector. ELF32 PIC offsets must be in a single file-backed, read-only
mapping (not RELRO); images declaring text relocations or with potentially patched executable
mappings are not used for this proof. Entries covered by known loader patches are rejected.
The graph encoding adds the signed offset at 64 bits, so a target that needs IA-32 wraparound
is not represented as a switch. There is no IA-32 heuristic scan past plausible entries.

The Clang i386 Lua `correctgraylist` loop (`jmp ecx` at `0x22def` in the validation build) is
still unresolved. It reloads its PIC base from `[ebp-0x10]` after opaque pointer stores. A
proof would need to establish the identity and non-escape of that frame slot and that the
intervening stores cannot alter it on any incoming path. The guard alone does not prove the
base. GCC i386 Lua's `luaV_execute` computed dispatch (`0x2f658`) is separate: the selector
mask `127` does not establish the extent of the source label table.

**Several ways into the dispatch block.** When the chain starts at a block with 2 to 4 predecessors and
the proof is not a bounded table, the jump is proven once per predecessor, on that predecessor's chain
followed by the jump's; when every proof is a bounded table read by the same instruction from the same
table, each target list a prefix of the longest, the longest is the table (every execution enters
through one of them). A guarded bound stays guarded through extensions, additions and shifts, the low
half of a sign extension is its source, and a bound below the sign bit on the low half of a sign
extension bounds the extension (`movsx r14, byte [rbx]; cmp r14d, 33; ja`).

When the chain does not determine a register the proof needs (a table base loaded once at the function
entry, an index zero-extended in another block), a forward must-analysis over the function's current
blocks gives per-register facts at the chain start: constant, "only the low *n* bits set", or unknown;
calls keep callee-saved registers (P1); a table without a proven bound is proven again with these facts
when a guard on the chain bounded a value that depends on a register the selector depends on (`cmp
edi, 5` for `[base + rdi*4]`), in functions of at most 4,000 blocks. This is how the Lua VM (`lea r13,[rip+disptab]` in the prologue,
`jmp [r13+rax*8]` at five places) and clang's loop-hoisted table bases are resolved. Functions above
200,000 blocks get no such facts.

A proof made while the function is still being explored can rest on a chain that later gets another
predecessor. So after exploration every resolved jump is proven again on the final blocks; if a proof
changed, the function is explored again with the new proofs in place from the start (at most 4 times,
then once without tables, with a diagnostic). Example: zlib's `inflateBack` dispatches the first time
with a constant state (one target, a constant jump); only behind it is the loop edge that makes the
dispatch a 19-entry table.

**Tables the code does not bound** (`Options::unproven_tables`, default on; a heuristic and marked as
one). A switch whose default the compiler knew to be unreachable, a computed goto over a label array,
or a guard that discovery cannot connect to the index leaves obligation (2) open. Then the table is taken
to end before the first entry that is not a *strictly* plausible target: within the function's own
stretch of code (from its entry to the next function entry, at most 4 MiB), on an instruction boundary
of the straight decode from the entry, not a function entry; and at the next table of the same function
that is already known; at most 1,024 entries, at least 3. Such a table has `bound_proven == false`, the
function `has_unproven_table`, and a `heuristic` diagnostic names the jump. What can be wrong: the table
may be cut short (the next real entry looked implausible) or run on into data that happens to hold
plausible entries; a lifter must treat a selector at or beyond the entries as leading to an unknown
place. With the option off these jumps stay `IndirectJump`.

A table whose targets include entries of `Weak`/`Hinted` functions stays unresolved in that exploration
and reports them; the fragment pass decides (see *Function boundaries* 2). A table occupies its target
table up to the highest entry the selector reaches (for a two-level table: the highest index the index
table names) and its index table. Recovered tables that lie in
executable memory become data ranges for the later stages.

### Pointer candidates (stage 2)

Candidates are the executable targets of the image's pointer slots, or, in an image without relocations,
of every aligned 8-byte word in non-executable file-backed memory; and the addresses explored code
materialises (`lea r,[rip+x]`; in an image without relocations also `mov`/`push` immediates). A candidate
must be unclaimed, no entry, outside every range an unwind record or sized symbol gives a known function,
not start with padding, and (image without relocations only) be 16-byte aligned or directly follow
claimed code, `ret`, `int3`, `nop` or a zero byte. It is then followed for up to 2,048 instructions with
earlier functions as boundaries and rejected at the first undecodable byte, unfollowable transfer or
instruction that compiled user-mode code does not contain (port I/O, privileged and far-control
instructions, a zero-byte `add`: `00 xx`, `add [reg], reg8`, except for a candidate behind function
fill (`Ctx::follows_function_fill`), where only `00 00` is, because real code has it too: libpng's
`add [rdx], al` made OpenTTD's `png_do_read_intrapixel` a rejected candidate whose `ret` and
second half became two functions). Accepted candidates become `Weak` entries (`Pointer` / `CodeRef`) and
the function set is settled again; rounds repeat until nothing is accepted (at most 8).

### Gap scan (stage 3)

The executable bytes no function owns, minus data ranges, linker stub sections (`.plt*`, `.iplt`), known
function ranges and bytes rejected before, are walked gap by gap in parallel, each gap front to back:
padding (`int3`, zero bytes, `nop` forms, `ud2`, `lea r,[r+0]`) is skipped; the first other byte is a
candidate, explored in full with earlier functions and the candidates already accepted in this gap as
boundaries. A `66 90` at a 16-byte boundary behind `int3` fill of the gap is no padding but the
first instruction of a function MSVC compiled for hot patching (`Isa::is_hotpatch_nop`; the gap scan
started `Train::GetNextUnit` two bytes late); pointer candidates that start so are accepted too. A clean candidate is accepted (`GapScan`, lowest confidence) unless it directly follows a
call proven not to return (unreachable code: counted, not a function). A rejected candidate skips its
whole first run, because a start at any later instruction of that run reaches the same code. Rounds
repeat until nothing is accepted.

## Complexity

With *n* instructions, *b* blocks, *f* functions: an exploration is linear in the code it decodes plus
`O(blocks log blocks)` for cutting runs into blocks; a jump-table proof decodes at most 2 KiB, a
register-fact analysis decodes the function once per register (cached per exploration). The driver's
passes are `O(f)` or `O(blocks of the functions explored since the last pass)` except the shared-code
rebuild (`O(b)`, only on an overlap), the reverse call index for noreturn (`O(calls log calls)`, only
when something was proven) and building the `Program` (`O(b)`); the fragment pass reads each function's
list of exits, not its blocks. The depth analysis is linear in blocks and recorded effects. Instructions
decoded in total, as a multiple of the instructions in the final graphs: godot 1.15, node 1.27, zig
1.15, sqlite 1.20; bun (almost no hints, so most code is first met as a candidate) 2.66. Explore rounds
of the settle loop: godot 9, node 10, zig 6, bun 146, as without the depth rules (9, 10, 6, 148).

Memory: the explorer's per-function state is a paged bitmap (1 bit per code byte, only touched pages)
and a few vectors, all reused. Program-wide: bitmaps of 1 bit per executable byte (entries, strong
entries, owned bytes, frozen bytes, a few more), the per-function records, and the final arrays.

## Measured results

6-core x86-64 VM shared with other jobs, release profile, `discover_stats`, file in
the page cache. Wall time is the best of 3 runs (20 for sqlite); the machine was loaded while measuring,
so the multi-thread numbers are upper bounds.

### Speed and memory

Best of 3 runs per cell (20 for sqlite), two campaigns; where they differ the range is given. Peak RSS is
of a single run and includes the mapped file. "Decoded" counts every instruction decoded, including
explorations that were redone; the rate per CPU second is decoded instructions over user+system time of
the single-thread run. (Measured before the stack-depth rules; their cost is in the second table.)

| Image | Code | Functions | Wall, 6 threads | 4 | 2 | 1 thread | Decoded | per CPU second | Peak RSS |
| --- | --- | --- | --- | --- | --- | --- | --- | --- | --- |
| `bin/sqlite-gcc-O2` | 0.9 MB | 1,646 | 12–17 ms | 14–15 ms | 20–22 ms | 34 ms | 0.26 M | 6.4 M | 18 MB |
| `big/godot-win64.exe` | 92.4 MB | 138,419 | 1.21–1.54 s | 1.28–1.34 s | 2.10–2.13 s | 3.33–3.71 s | 21.8 M | 6.6 M | 412 MB |
| `big/node` | 43.2 MB | 104,144 | 1.24–1.36 s | 1.31–1.76 s | 1.95 s | 2.87–3.01 s | 13.1 M | 4.3 M | 324 MB |
| `big/zig` | 106.3 MB | 188,851 | 1.68–2.47 s | 1.89–2.55 s | 3.59–4.35 s | 5.84 s | 28.3 M | 4.9 M | 552 MB |
| `big/bun` | 56.8 MB | 89,013 | 5.6 s | 6.1 s | 9.9 s | 17.5 s | 34.1 M | 1.9 M | 305 MB |

Targets: sqlite under 20 ms (met, with little margin on a loaded machine), godot under 5 s and 1.5 GB (1.2
to 1.5 s, 0.41 GB), node under 8 s (1.2 to 1.4 s). From 1 to 6 threads the wall time improves 2.2–2.8×
(godot), 2.1–2.4× (node), 3.5× (zig), 3.1× (bun): exploration scales, the passes between rounds are partly
sequential (seeding from 180,000 symbols in node: 0.34 s; building the `Program`: 0.14–0.18 s), and the
machine was shared. The `Program` is the same for every thread count (equal fingerprints in every row;
`==` on whole programs in the tests).

The cost of the stack-depth rules, measured on one campaign with both builds alternating (load average 8
to 14 on the 6 cores, so only the minima mean anything; peak RSS is the range over the runs):

| Image | Wall, 6 threads, before → after | 1 thread | Peak RSS before → after |
| --- | --- | --- | --- |
| `bin/sqlite-gcc-O2` | 10.6 → 11.7 ms (best of 12 × 20) | 33.5 → 37.4 ms (best of 30) | 14–21 → 15–23 MB |
| `big/godot-win64.exe` | 1.15 → 1.19 s (best of 5 × 3; another campaign 0.97 → 0.99 s) | 3.30–3.43 → 3.77–3.88 s CPU | 549–658 → 521–605 MB |
| `big/node` | 1.07 → 1.03 s (best of 5 × 3) | – | 425–495 → 419–497 MB |

The added work is the recording of stack effects while decoding, the depth analysis, about 2 % more
decoded instructions on godot (re-explorations after merges and cuts) and the fragment pass reading
every non-`Strong` exit.

Where the time goes (godot, 6 threads, one run of 1.35 s, before the depth rules): explore 0.56 s in 9 rounds, build program
0.14 s, shared code 0.12 s, gap scan 0.10 s, fragments 0.08 s, noreturn 0.08 s, freeze 0.05 s, seed
0.05 s, coverage 0.04 s, stale entries 0.03 s, thunk scan 0.02 s. bun spends 1.3 s exploring in 148
rounds (the call graph is discovered breadth-first from 17 entry points), 1.3 s validating 40,000
pointer candidates, 1.0 s on shared code and 0.8 s on fragments over 43 and 74 iterations.

### What was found

With the stack-depth rules (measured with the build of this page; the numbers before them, where they
differ, are in *Stack depth: what changed* below).

| Image | Functions | by source | noreturn | Tables (unproven bound) | Unresolved: table-fed / other | Code in functions | Padding | Unreached in functions | Unexplained |
| --- | --- | --- | --- | --- | --- | --- | --- | --- | --- |
| `godot-win64.exe` | 137,813 | 137,134 unwind, 163 call, 9 shared, 62 pointer, 440 gap, 5 entry | 246 | 2,861 (345) | 4 / 30 | 96.57% | 3.23% | 0.20% | 2,076 B |
| `node` | 104,144 | 71,281 symbol, 31,306 export, 952 entry, 542 stub, 36 shared, 12 call, 9 gap, 6 unwind | 2,447 | 3,400 (712) | 7 / 1,033 | 94.41% | 5.40% | 0.18% | 421 B |
| `zig` | 188,846 | 188,143 unwind, 679 entry, 20 call, 3 gap, 1 code-ref | 1,780 | 22,341 (12,001) | 121 / 300 | 97.08% | 2.18% | 0.74% | 0 |
| `bun` (551 exports, no other hints) | 89,052 | 37,364 call, 27,831 pointer, 9,814 shared, 7,079 gap, 5,988 code-ref, 551 export, 408 stub, 17 entry | 2,598 | 6,736 (2,614) | 3,207 / 1,966 | 98.07% | 1.56% | 0 | 0.36% |
| `sqlite-gcc-O2` | 1,646 | 1,599 symbol, 42 stub, 5 entry | 0 | 48 (0) | 0 / 0 | 94.5% | 5.5% | 0 | 0 |
| `sqlite-pe-O2.exe` | 2,188 | 2,084 unwind, 47 pointer, 37 call, 17 gap, 3 entry | 8 | 100 (0) | 0 / 1 | 97.4% | 2.6% | 0 | 0 |
| `lua-gcc-O2` | 778 | 691 symbol, 82 stub, 5 entry | 28 | 47 (5) | 0 / 0 | 90.8% | 8.3% | 0.45% | 0 |
| `openttd-msvc.exe` (MSVC.md) | 112,712 | 42,781 unwind, 62,376 gap, 3,134 pointer, 2,479 call, 1,913 code-ref, 28 shared, 1 entry | 19 | 534 (78) | 3 / 8 | 92.3% | 7.3% | 0.04% | 553 B |

`discover_stats --check` on all of them: every `FuncGraph` validates, every block decodes instruction by
instruction exactly to its end, and no byte is owned by two functions (godot 3.0 M blocks, node 1.8 M,
zig 4.5 M, bun 2.5 M: 0 failures). For `node`, all 10,045,038 instruction addresses inside functions are
instruction addresses of `objdump -d` (it has symbols, so objdump's sweep restarts at every function).
The same holds in the tests for the eleven unstripped ELF binaries of `bin/` and `small/` and for the
three PE binaries.

`fd-x86` lifts every graph of the 17 ELF and PE binaries of `bin/` and `small/` (20,700 functions)
without once finding the bytes at odds with the graph, and the IR verifies (`tests/corpus.rs`,
`the_lifter_accepts_every_graph`); every recovered table has its selector in the switch block.

bun shows the limits of the code-only path: 1,240 blocks end `Unknown`, 3,205 jumps through tables at
constant addresses stay unresolved (JavaScriptCore's interpreter dispatches through writable tables),
and a third of the functions are heuristics of stages 2 and 3.

### Function boundaries against symbols

For every sized function symbol of the unstripped ELF binaries (`tests/corpus.rs`,
`function_symbols_are_covered`): is there a function at its address, and who owns its bytes.

| Binary | Function symbols | Function at the symbol | `.cold` merged into its function | Missed | Symbol bytes owned by that function | by another function | padding | in no function |
| --- | --- | --- | --- | --- | --- | --- | --- | --- |
| `sqlite-gcc-O2` | 1,631 | 1,598 | 33 | 0 | 849,764 | 474 | 36,890 | 0 |
| `sqlite-gcc-O3` | 1,524 | 1,490 | 34 | 0 | 1,157,838 | 520 | 52,166 | 0 |
| `sqlite-gcc-Os` | 1,905 | 1,905 | 0 | 0 | 526,618 | 0 | 0 | 0 |
| `sqlite-gcc-O0` | 2,631 | 2,631 | 0 | 0 | 973,405 | 0 | 0 | 0 |
| `sqlite-gcc-O2-distro` | 2,126 | 2,042 | 84 | 0 | 1,144,160 | 2,947 | 43,709 | 0 |
| `sqlite-clang-O2` | 1,595 | 1,595 | 0 | 0 | 979,659 | 0 | 13,205 | 0 |
| `lua-gcc-O2` | 697 | 690 | 7 | 0 | 163,807 | 73 | 9,489 | 773 |
| `minigzip-gcc-O2` | 141 | 137 | 4 | 0 | 54,737 | 84 | 2,733 | 0 |
| `cpp-gcc-O2` | 31 | 30 | 1 | 0 | 5,813 | 246 | 231 | 305 |
| `m-gcc-O2` / `m-gcc-O0` / `m-clang-O2` | 22 / 21 / 22 | 21 / 21 / 22 | 1 / 0 / 0 | 0 | all but padding | 5 / 0 / 0 | 244 / 0 / 27 | 0 |

"By another function" is the cold part of a symbol that was merged into its parent (the parent owns the
bytes of the `.cold` symbol) and a few shared tails. "In no function": Lua's 773 bytes are code after
calls of functions proven noreturn (`luaL_error` and friends, which the source does not declare
noreturn, so gcc emitted the code after the call); `cpp-gcc-O2`'s 305 bytes are exception landing pads.
Both are counted by the run itself as `bytes_unreached`.

`sqlite-gcc-O2-stripped` against the 1,637 function symbols of `sqlite-gcc-O2` (same code):

| Run | Functions | Missed | Extra |
| --- | --- | --- | --- |
| with `.eh_frame` | 1,646 | 33: 32 `.cold` parts merged into their function (frame at start); `register_tm_clones`, which has no FDE and is reached by one jump from `frame_dummy`, is part of it | 42 PLT stubs (not in the symbol table); no other |
| code only (`use_hints: false`) | 1,624 | 55: the 33 `.cold` parts; 22 functions that are never called, only jumped to from one function, and whose address is not taken (`sqlite3BlobCompare`, `allocateTempSpace`, `pcache1FetchStage2`, …): merged into their only tail caller | 42 PLT stubs; no other |

The one `.cold` part that stays a function with `.eh_frame` (`sqlite3_vtab_collation.cold`) is frameless.
In code-only mode 989 functions are found as call targets, 497 through pointers, 76 through code
references, 9 as shared tails and 6 by the gap scan; no function of the symbol table has a wrong start,
and no function was found that is not in the symbol table.

PE: the mingw-built images keep no COFF function symbols (0 symbols in `sqlite-pe-O2.exe`, 2 in godot),
so the `.pdata` entries are the reference there: every primary entry that is not a split-off part is a
function (2,084 of 2,087 in `sqlite-pe-O2.exe`; the other 3 are entry points). In godot 3,411 of the
3,862 entries whose unwind record has a frame at its start were merged into the one function that jumps
to them; the rest are jumped to from several functions or not reached.

### MSVC functions against their PDBs

The six executables of `msvc/` ([MSVC-GROUND-TRUTH.md](../MSVC-GROUND-TRUTH.md)) against the
functions of their PDBs (procedure records and code publics, import thunks left out; read with
`scripts/msvcpe.py`), `fast-decomp functions` without the PDB (`--no-debug`) and with it.
*Found*: a function starts at the PDB function's address; *inside*: the address is inside a
function (by its size) that starts elsewhere; *missed*: neither; *false starts*: functions that
start inside a PDB function's range (the starts outside every range are import thunks and code
without debug records: SumatraPDF's dav1d assembly, GZDoom's glslang). Before → after the tail
targets, the hot-patch starts and the debug seeds:

| Input | PDB functions | Found, no PDB | Inside | Missed | False starts | With the PDB: found | false starts |
| --- | ---: | --- | --- | --- | --- | --- | --- |
| OpenTTD | 112,530 | 112,317 → 112,501 | 12 → 10 | 201 → 19 | 45 → 35 | 112,317 → 112,530 | 45 → 25 |
| OpenRCT2 | 31,096 | 30,955 → 31,076 | 15 → 8 | 126 → 12 | 30 → 29 | 30,955 → 31,096 | 30 → 20 |
| GZDoom | 20,905 | 20,782 → 20,882 | 7 → 6 | 116 → 17 | 0 → 0 | 20,782 → 20,905 | 0 → 0 |
| SumatraPDF | 17,039 | 16,992 → 17,005 | 12 → 8 | 35 → 26 | 0 → 0 | 16,992 → 17,039 | 0 → 0 |
| obs64 | 11,463 | 11,382 → 11,460 | 1 → 0 | 80 → 3 | 3 → 3 | 11,382 → 11,463 | 3 → 3 |
| obs-browser-page | 3,492 | 3,470 → 3,490 | 1 → 0 | 21 → 2 | 0 → 0 | 3,470 → 3,492 | 0 → 0 |

What the code alone still misses (classified from the bytes before each start): functions that
are not 16-byte aligned behind `int3` fill (SumatraPDF's `/O1` objects: 16 unaligned behind fill,
7 behind a `ret`; GZDoom's static concurrency runtime: 7), unwind funclets packed behind `nop`
padding in `.text$x` (OpenRCT2 8, SumatraPDF 8, GZDoom 3), and a few leaves reached only from code
that runs on a frame. The false starts that remain (OpenTTD 35 without the PDB: switch cases and
code after calls behind unresolved or heuristic jumps, found by the gap scan) are those of the
build before. On the ELF corpus with symbols, and on the mingw/lld PE builds against their PDBs,
nothing is lost (`sqlite-pe-O2.exe`, `lua-pe-O2.exe`, `m-pe-O2.exe` gain 4, 2, 2 import thunks only
tail-jumped to, now functions named after their import; godot and node: no change; zig gains 1
function with a prologue at an aligned address behind fill and no FDE). `bun`, which has almost no
hints, gains 7,059 tail targets (functions behind Zig's `int3` fill only tail-jumped to; 7,048 of
the 7,132 new starts aligned; the three sampled by hand are prologues behind fill) and loses 479 starts of the
gap scan and shared code that were inside them.

### Indirect jumps

Per binary: tables with a proven bound, tables recovered without one (heuristic, marked), and jumps left
`IndirectJump` (`tests/corpus.rs`, `jump_tables`).

| Binary | Proven | Unproven bound | Unresolved, fed by a table load | Unresolved, other (before) | Tail calls through a pointer | Through an import slot |
| --- | --- | --- | --- | --- | --- | --- |
| `sqlite-gcc-O2` (and `-stripped`) | 48 | 0 | 0 | 0 (55) | 55 | 43 |
| `sqlite-gcc-O0` / `-O3` / `-Os` | 41 / 57 / 40 | 0 / 0 / 1 | 0 | 0 (2 / 118 / 53) | 2 / 118 / 53 | 41 / 43 / 42 |
| `sqlite-gcc-O2-distro` | 76 | 1 | 0 | 0 (110) | 110 | 103 |
| `sqlite-clang-O2` | 68 | 0 | 0 | 0 (84) | 84 | 45 |
| `sqlite-pe-O2.exe` | 100 | 0 | 0 | 1 (84) | 83 | 104 |
| `lua-gcc-O2` | 42 | 5 | 0 | 0 (8) | 8 | 82 |
| `lua-pe-O2.exe` | 80 | 31 | 0 | 4 (11) | 7 | 116 |
| `minigzip-gcc-O2` | 3 | 0 | 0 | 0 (2) | 2 | 29 |
| `m-gcc-O2` / `m-clang-O2` / `m-pe-O2.exe` | 2 / 2 / 36 | 0 | 0 | 0 (2 / 0 / 0) | 2 / 0 / 0 | 7 / 7 / 42 |

The jumps left unresolved before the stack depth (`sqlite-gcc-O2`, `sqlite-clang-O2`, `lua-gcc-O2`,
`sqlite-pe-O2.exe`) had been listed with `discover_stats --indirect` and read against `objdump -d -M intel`:

| Kind | gcc | clang | PE | Lua |
| --- | --- | --- | --- | --- |
| `jmp [rip+x]`: function pointer in writable data (`sqlite3Config` hooks, `__imp`-less globals) | 27 | 60 | 59 | 0 |
| `jmp reg` after loading a pointer from an object or global | 12 | 15 | 14 | 5 |
| `jmp [reg+disp]`: method or callback pointer in an object | 8 | 1 | 1 | 0 |
| `jmp reg`, register loaded further up (same kinds) | 8 | 8 | 10 | 3 |

All are tail calls through function pointers; none is a missed table. Rule D1 classifies every one of
them, except one in `sqlite-pe-O2.exe` (`jmp [rip+x]` after `add rsp, 0x1028` in a function whose frame
is allocated through `___chkstk_ms`: depth unknown) and four in `lua-pe-O2.exe` (the same). With
`--proven-tables-only` Lua additionally loses the VM dispatch (`luaV_execute`: `and eax,0x7f` allows 128
values, `disptab` has 83 labels and is followed by a zero word; five jumps share the table) and the three
SQLite builds lose nothing. Before the last two prover changes the same reading had found
`sqlite3GetToken` unresolved in all three SQLite builds (a guarded index read from the `aiClass` byte
array, mistaken for a two-level table) and `inflateBack` in zlib (first dispatch with a constant state);
both are tests now.

What is still unresolved although a table at a constant address feeds the jump, read against `objdump`:
godot 4 (was 18): three `jmp rax` after an epilogue that load from an array of code pointers whose
entries are stage-2 candidates (unknown entry depth, so no "function" for D1), one switch; node 7 (was
9): `movzx ecx, byte [rcx+T]; and ecx, 7; jmp [rcx*8+T2]` in V8 and ICU switches with a `.cold` part
among the targets that several functions reach (so it can neither be merged nor be a case); zig 121
(was 122), a sample of 5: LLVM switches whose index has no unsigned bound (a signed compare, a byte
load minus a constant) and whose table the unproven-bound heuristic did not accept (fewer than three
strictly plausible entries). None is a tail call.

### Stack depth: what changed

Discovery before and after the depth rules (same machine, same corpus; `discover_stats`, default
options). *Exits on a frame*: jumps, fall-ins and unresolved indirect jumps at a known non-zero depth
after the change; before it, the stack stage's count of functions with a tail call "at another offset".

| Binary | Functions | Merged fragments | noreturn | Tail exits | Unresolved table-fed / other | Tail calls through a pointer | Calls taken not to return | Exits on a frame (depth unknown) | Unreached in functions |
| --- | --- | --- | --- | --- | --- | --- | --- | --- | --- |
| `godot-win64.exe` | 138,419 → 137,813 | 3,411 → 3,859 | 503 → 246 | 51,420 → 46,678 | 18 / 6,036 → 4 / 30 | 6,013 | 2,404 | 2,966 functions → 14 (71) | 179,123 → 189,267 B |
| `node` | 104,144 → 104,144 | 1,766 → 1,766 | 2,433 → 2,447 | 29,887 → 29,693 | 9 / 3,814 → 7 / 1,033 | 2,783 | 30 | 450 (195) | 76,592 → 76,788 B |
| `zig` | 188,851 → 188,846 | 1 → 6 | 571 → 1,780 | 64,040 → 62,401 | 122 / 4,894 → 121 / 300 | 4,594 | 1,336 | 783 (11) | 781,395 → 786,079 B |
| `bun` | 89,013 → 89,052 | 7,012 → 7,379 | 2,590 → 2,598 | 83,191 → 83,123 | 3,205 / 3,384 → 3,207 / 1,966 | 1,419 | 91 | 6,207 (75,421) | 27 → 27 B |
| `sqlite-*`, `lua-*`, `minigzip`, `m-*`, `cpp-gcc-O2` | unchanged | unchanged | unchanged | unchanged | see the table above | see above | 0 (1 in `cpp-gcc-O2`) | 0 (≤ 1) | unchanged |

*Tail exits*: jumps, conditional jumps and fall-ins to other functions (`Stats::tail_exits`; before, the
same block ends counted on the graphs). On godot the 4,742 fewer are the 2,404 cut fall-ins and the
jumps into fragments that are now parts.

What the 2,966 godot functions had: 4,113 exits at a non-zero depth (counted on a build with the depth
but before rules D2 and D3): 2,616 fall-ins, 2,611 of them right after `call X; nop` into the next
function or fragment, with a callee discovery could not prove noreturn (statically linked
`std::__throw_*`, `std::terminate` and `__cxa_*` helpers have landing pads, which keeps the inference
away; some are mutually recursive; `_assert` is not in the import catalogue); 1,346 conditional jumps and
128 jumps into cold fragments that two "functions" reached, the parent and the previous fragment falling
into it (the same fall-ins), or that the shared-code rule had already made `SharedTail` heads for that
reason (and that stayed `Hinted` after the sharing went away); 19 unresolved indirect jumps (switches);
4 conditional fall-outs. The existing rules did not catch them because each of those fragments had two
jumpers (the fragment rule needs exactly one, and a fall-in after an unproven noreturn call counted as
one), or had become `Hinted`, which only a jump table merges; `FRAME_AT_START` itself was right for all
of them.

Where the 14 remaining godot exits on a frame go: cold fragments that two parents jump to (shared cold
code; 2 jumpers, so not merged), and jumps into `SharedTail` heads. The 71 at an unknown depth are in
functions with a frame register and a stack probe, and in shared tails (before the prologue anchors there
were 359, in the 21 functions whose frame is allocated through `___chkstk_ms`).

The extra `bytes_unreached` (godot 10 KB) are code after calls that were found not to return: landing
pads after a call of `__cxxabiv1::__terminate`, which is now proven noreturn (its call of
`std::terminate`, its mutually recursive partner, is followed by gcc's `nop` and the next function).
The godot noreturn count drops because about 400 noreturn cold fragments are now parts of their
functions, while some 150 functions are newly proven. zig gains 1,209 noreturn functions: LLVM writes no code after a call of a
panic function, and those callers end in such calls.

Effect on the stack stage (`stack_corpus --check 4 --reasons`, godot `--check 2`; *fully proven*: every
callee-saved register preserved, every exit balanced):

| Binary | Fully proven before | after | Checker: violations / differences |
| --- | --- | --- | --- |
| `godot-win64.exe` | 128,650 (92.9 %) | 136,779 (99.2 %) | 0 / 0 (273,372 runs) |
| `sqlite-gcc-O2` | 1,596 (97.0 %) | 1,645 (99.9 %) | 0 / 0 |
| `sqlite-clang-O2` | 1,576 (96.1 %) | 1,636 (99.8 %) | 0 / 0 |
| `sqlite-pe-O2.exe` | 2,111 (96.5 %) | 2,171 (99.2 %) | 0 / 0 |
| `sqlite-gcc-O2-distro` | 2,034 (94.6 %) | 2,139 (99.5 %) | 0 / 0 |
| `lua-gcc-O2` | 748 (96.1 %) | 754 (96.9 %) | 0 / 0 |
| `sqlite-gcc-O0`, `m-*` | unchanged | unchanged | 0 / 0 |

godot, the functions not fully proven by first reason, before → after: exit at another offset 2,966 → 2;
unresolved indirect jump 4,923 → 204 (the rest are unproven-bound tables, whose default the lifter
leaves unresolved); no exit at all 1,319 → 263 (functions whose only exits were unresolved jumps, and
noreturn fragments now merged); stack pointer unknown 275 → 268 (stack probes, which the stack stage
does not anchor); callee-saved register not proven 286 → 297. Verifier and checker found nothing on any binary; `fast-decomp selfcheck` passes on the
17 x86-64 binaries of `small/` and `bin/` and on a 20,000-function sample of godot.


## Known misses and limits

- **Indirect jumps rule D1 leaves alone** (godot 30, node 1,033, zig 300, bun 1,966): at a non-zero
  depth (switches whose table base is in a register from another block, interpreter dispatch), at an
  unknown depth (below), or with a target that is not only a pointer (`[base + i*56 + 0x18]`: a method
  pointer in an array of structures; a value through `cmov` or returned by a call; godot 16 at depth 0).
- **Unknown depths.** A frame allocated through a stack probe without a PE unwind record to anchor it
  (ELF; the probe preserves `rax`, which discovery does not assume), `and rsp, -N` without a frame
  pointer, `alloca` without one, and the entries listed under *Depth at the entry*. ELF fragments (`.cold` symbols, `FRAME_AT_START` FDEs) have an unknown depth until they
  are merged: the CFA offset of the FDE's first instruction is not exposed by `fd-image`; with it, rule D2
  could cut the fall-ins of ELF fragments that stay separate.
- **Rule D2 is a heuristic in two places**: an unproven callee is taken not to return from one call site
  because the code after it is impossible; and the fall-in into a fragment at the depth it expects relies
  on gcc's SEH `nop`. Both are marked (`heuristic` diagnostic) unless the callee is proven noreturn.
- **Shared code on a frame**: cold code that two parents jump to stays a function of its own (`Weak` or
  `Hinted` with two jumpers), entered at a non-zero depth (godot: 14 exits, 2 functions the stack stage
  sees "at another offset"). It is shared code, not a function; `FuncGraph` has no way to say so yet.
- **Guards that the chain does not connect to the index** make a table unproven instead of proven: a
  bound checked on a memory cell while the index sits in a register loaded in another block (SQLite's
  `yy_reduce`, 348 cases, in the `-Os` build), an index bounded by a loop counter (V8), a dispatch block
  with several predecessors each of which checked. The unproven-table heuristic recovers them, marked.
- **MSVC** (`big/openttd-msvc.exe`, `msvc/`, MSVC.md): 3 table-fed jumps of OpenTTD stay unresolved
  and 78 tables heuristic, read by hand there; `mov rsp, r11` is followed only when the `lea r11,
  [rsp+n]` is in the same block; an `int3` after a call of an unproven noreturn callee is not used
  as evidence; a tail target must be 16-byte aligned behind `int3` fill (SumatraPDF's `/O1` code
  is not always 16-byte aligned: 30 of the 34 PDB functions it still misses start unaligned).
- **Indirect jumps the shapes do not cover** on `msvc/` (MSVC.md): hand-written assembly dispatch
  (SumatraPDF's dav1d and libjpeg-turbo SIMD code: 168 tables of offsets relative to their own
  address that start before their first valid entry, 92 `jmp r10` returns through a register set
  before an internal `call`), a function pointer moved out of a 16-byte structure loaded with SSE
  (`movups xmm1, [rbx+380h]; psrldq xmm1, 8; movq rax, xmm1; jmp rax`, 2 in OpenRCT2), and
  `longjmp`.
- **Unresolved tables hide code.** Blocks reached only through an unresolved jump are not in the graph.
  Inside a known function range they are counted (`bytes_unreached`) and nothing is made of them;
  without ranges (code-only images) the pointer and gap stages make functions of the case blocks.
- **Exception landing pads** are not blocks of their function: no static edge reaches them (godot 0.20 %
  of the code, zig 0.74 %, `cpp-gcc-O2` 305 bytes are "unreached in functions"). Adding them needs the
  call-site tables (Itanium LSDA in `.gcc_except_table`, which mingw's `__gxx_personality_seh0` also uses
  behind the `.pdata` handler; `__CxxFrameHandler3/4` and `__C_specific_handler` scope tables for MSVC)
  and a way to say in `FuncGraph` that a call may continue at a landing pad: see the proposal in the
  report of the discovery fixes (an exceptional edge from the block holding the call to the
  pad, which the lifter turns into a second continuation of the call).
- **Frameless cold parts without a symbol** (an FDE with an ordinary frame, reached by one conditional
  jump at depth 0) stay separate functions, tail-called by their parent: 1 in stripped SQLite, none
  merged wrongly. (With a frame on the stack at the jump, rule D3 merges them.)
  The reverse error, merging a real function that is only tail-called once and has no symbol or ordinary
  unwind record, happens only without hints (22 of 1,637 SQLite functions in code-only mode).
- **Mutually recursive noreturn functions** are not proven; functions under exception handlers are
  never inferred noreturn. Rule D2 finds the call sites of such callees when the compiler wrote nothing
  after them (godot `std::terminate` / `__cxxabiv1::__terminate`).
- **A conditional jump both of whose ways leave the function** ends its block `Unknown` in the graph
  (godot 0, node 1, OpenTTD 1 after its parts merge: not worth a new block end); its targets are exits.
- **Code-only images** (bun): every result of stages 2 and 3 is a heuristic. Targets of unresolved
  absolute tables are accepted as functions; data inside code that happens to decode cleanly is too.
- **Images whose executable ranges lie beyond 2 GiB from the image base** are ignored with a diagnostic.
- AArch64 is refused (`DiscoverError::UnsupportedArch`). The instruction-set part is the `Isa` trait
  (`isa.rs`: a decoding cursor, padding, the slot-jump scan, the jump prover and block register
  effects); `x86.rs` and `x86_tables.rs` are its only implementation.
