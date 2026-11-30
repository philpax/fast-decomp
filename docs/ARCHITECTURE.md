# Architecture

fast-decomp is a static decompiler for x86 and x86-64 PE and ELF programs, written in Rust. It is built
to decompile **whole programs the size of a game** (tens to hundreds of MB of code, 10^5 to 10^6
functions) in seconds to minutes, so that people and agents can read them and write mods. Two
properties decide every trade-off, in this order:

1. **Valid.** The output never states something the machine code does not do. Anything not
   understood is printed as an explicit unknown, never dropped and never guessed silently.
2. **Fast.** Whole-program throughput is a feature. Recomputing everything in seconds replaces
   caches, work budgets and on-demand machinery.

This page describes the pipeline, the crates and the contracts between them, the premises the
output relies on, how validity is checked, and the performance rules. Each stage documents its
own internals in [internals/](internals/); where this overview and a stage page differ, the
stage page is normative.

## Design choices

fast-decomp continues [open-decomp](https://github.com/DimitriFourny/open-decomp), a
TypeScript decompiler with the same pipeline shape (load, discover functions and their
control-flow graphs, lift to a typed IR, SSA, simplify, analyse the stack, calls and types,
structure the control flow, print C-like text). What it keeps:

- **Explicit unknowns.** An unsupported instruction becomes an `unknown` effect with the
  smallest proven set of registers and memory it may touch (the decoder's access sets bound it),
  never the whole machine state.
- **Refuse rather than guess.** Invalid bytes are not a trap, an unresolved indirect jump gets no
  invented edge, a call gets no invented prototype. Heuristic facts are allowed only when marked
  in the output (`likely`), and never feed a transformation that could change meaning.
- **Three statuses** for what the output says: *proven* from the code (under the premises),
  *likely* (a marked heuristic) and *asserted* (stated by the user's project: names, types,
  comments). Likely and asserted facts are presentation only: they may misname, they never
  change what the text computes ([reference/PROJECT.md](reference/PROJECT.md)).
- **Determinism.** The same input and the same version give byte-identical output for any thread
  count.

What it does differently, because it was where the time went:

| open-decomp | fast-decomp |
| --- | --- |
| Per function, on demand, cached in SQLite; callees recomputed per request | One whole-program pass, bottom-up over the call graph, each function processed once, in parallel |
| Work budgets and partial states | No budgets: algorithms are near-linear; a pathological function can be cut off with an explicit diagnostic |
| Content-hash identities, validated JSON records, an evidence graph | Dense `u32` indices into arenas, plain structs, addresses as provenance |
| IR verifier on every pass in production | Verifier in tests, debug builds, `--verify` and `selfcheck`; a release run trusts tested passes, except the region tree, which is checked on every function before it is printed (about 1 % of the run), with a fallback |
| A run-time guard block around every floating-point instruction and division | Documented *premises* (below) and trap semantics inside the IR operations |
| Six flag writes per arithmetic instruction | Flags written only when a later instruction may read them (liveness from the decoder's flag sets) |
| Mach-O arm64, PE and ELF x86-64 | PE and ELF x86 and x86-64; AArch64 is loaded but not decompiled |

## Workspace

```
crates/
  fd-core       ids, addresses, arenas, bitsets, diagnostics, the decoded function graph (FuncGraph)
  fd-ir         IR data model, builder, text printer/parser, verifier, interpreter, register/ABI descriptors
  fd-image      PE / ELF / Mach-O  ->  Image (zero-copy view: mappings, sections, symbols, imports, hints)
  fd-libdata    library knowledge: import prototypes, record layouts, noreturn set, named constants
  fd-data       program-level data: read-only constants, globals, strings, cross references, vtables
  fd-names      demangling (Itanium, MSVC, Rust), C identifiers, names from PDB and DWARF, and from the
                program's own strings (assert/log reporter calls, registration tables)
  fd-libid      statically linked library functions recognised by their code: signatures, signature
                files, the matcher, the signature data shipped with the tool
  fd-classes    C++ class model: hierarchy (RTTI or inferred), vtables, method ownership, structors
  fd-project    the project directory: user names, types (C with offsets) and comments as assertions
  fd-discover   function discovery, CFG recovery, jump tables, noreturn, call graph  ->  Program
  fd-x86        x86 and x86-64 register models, System V and Windows ABIs, lifter: FuncGraph -> IR
  fd-opt        SSA construction, simplification passes, CFG rewrites before structuring
  fd-analysis   stack frame, calls and summaries, types
  fd-structure  CFG -> region tree (loops, ifs, switches, labels)
  fd-emit       region tree + SSA -> C-like text, fd_prelude.h
  fd-pipeline   whole-program driver: scheduling, parallelism, results, the resident session; the library API
  fd-cli        the `fast-decomp` binary
  fd-testkit    tests only: native execution harness, corpus helpers, differential test drivers
```

Dependencies (no cycles): `fd-ir` on `fd-core`; `fd-x86` on `fd-ir` (it consumes
`fd_core::FuncGraph` and code bytes, not `fd-discover`); `fd-structure` on `fd-ir`; `fd-opt` on
`fd-structure` (its un-threading pass structures a function to decide whether a rewrite pays);
`fd-analysis` on `fd-opt`; `fd-emit` on `fd-structure`; `fd-image` on nothing of the workspace
(plain `u64` addresses); `fd-discover` on `fd-image` and `fd-core`; `fd-data` on `fd-image` and
`fd-ir`; `fd-names` on `fd-data` and `fd-discover`; `fd-libid` on `fd-core`, `fd-image`, `fd-discover`
and `fd-names`; `fd-classes` on `fd-names`; `fd-libdata` and
`fd-project` on nothing (the pipeline hands library facts to discovery and analysis, and binds
the project to the program); `fd-pipeline` on all of them; `fd-cli` only on `fd-pipeline`.

External crates, pinned in the root `Cargo.toml`: `iced-x86` (decoder, instruction information,
formatter), `memmap2` (`fd-image`), `rayon`, `rustc-hash`, `libc` (`fd-pipeline`: returning freed
memory to the system and reading per-thread CPU time; `fd-testkit`: native execution), and for
`fd-names` `msvc-demangler`, `rustc-demangle` and `gimli` (DWARF); `regex-lite` for the patterns
agents send to a session. The Itanium demangler and the PDB reader are fast-decomp's own: the
established crates failed the malformed-input bar. A new dependency must be pure Rust,
permissively licensed, and justified in the commit that adds it.

## Data flow

```
file ──fd-image──▶ Image ──fd-discover──▶ Program { functions: [FuncGraph], call graph, imports, xrefs }
                                             │
         names, data statics, class model (whole program, before the function phase)
                                             │
            for each function, bottom-up over units of the call graph, in parallel (fd-pipeline):
                                             ▼
   FuncGraph ─fd-x86─▶ IR (register form) ─fd-opt─▶ SSA, simplified ─fd-analysis─▶ + frame, calls, types
        ─fd-structure─▶ region tree ─fd-emit─▶ text      and a Summary published for the callers
                                             │
   whole-program passes: return and kind demand, class flow (functions printed again where they
   change the text), structure merge (types.h), data index (strings, globals, xrefs, vtables)
```

## The stages

### fd-core

- `Va(u64)` virtual address, `Rva(u32)`. Dense id newtypes via one macro (`u32`, `Idx`-style, with a
  typed `IdxVec<I, T>`), a fixed and a growable bitset, a bump arena or reusable-buffer helpers,
  `Diagnostic { severity, code, va, message }`.
- `FuncGraph`: one discovered function, the interface between discovery and lifters:
  entry `Va`; basic blocks as contiguous address ranges sorted by address (a function may be
  non-contiguous: `.cold` parts, shared tails); per block its successor edges with kinds
  (`Fallthrough`, `Jump`, `CondTaken`, `CondNotTaken`, `SwitchCase(i)`), and how it ends
  (`Jump`, `CondJump`, `Switch { table }`, `Call`-then-fallthrough is *not* a block end, `Return`,
  `TailCall { target }`, `IndirectJump` unresolved, `Trap`, `NoReturnCall`, `Invalid`/`Unknown`);
  recovered jump tables (target list, selector bound, table address, entry encoding); call sites with
  their direct target when known. It stores no decoded instructions: lifters re-decode the byte ranges
  (decoding is cheap and keeps the graph small).

### fd-ir

One IR, used in two forms. The same data structure serves both; a flag says which form a function is in.

- **Layout.** Function-local and data-oriented: instructions in one `IdxVec`, operands in a shared
  pool, blocks as ordered instruction lists. Every id is a `u32`. No `Rc`, no `Box` per node, no
  `String` in instruction data. A `Function` can be `clear()`ed and reused for the next function so the
  per-thread allocations are recycled.
- **Types.** A type is a bit width (`1, 8, 16, 32, 64, 128, 256`, any width up to 512 is legal).
  No signedness and no float types: operations carry the interpretation (`SDiv` vs `UDiv`,
  `FAdd` on 32 or 64 bits). Vector operations name their lane width.
- **Values.** An SSA value is the result of an instruction. Constants are instructions with an inline
  64-bit immediate (wider constants live in a side pool).
- **Register form** (lifter output): machine registers are accessed with `GetReg` / `SetReg` on
  *root* registers described by the ISA's `RegDesc` table (x86-64: 16 GPRs of 64 bits, each flag as a
  1-bit register, 16 XMM roots of 128 bits and their upper YMM halves as separate 128-bit roots, MXCSR,
  FS/GS base, x87 state as coarse roots). Sub-register semantics (EAX zero-extends, AL preserves) are
  expanded by the lifter into extract/insert on the root. In IA-32 the eight GPR roots and the
  segment bases are 32 bits, and the active XMM and YMM registers are numbered 0 through 7.
  Instruction order inside a block is the effect order.
- **SSA form** (after `fd-opt`): no `GetReg`/`SetReg` remain. Blocks take parameters, branches pass
  arguments (no phi nodes). Function inputs are `EntryReg(reg)` values. A call takes the SSA values of
  the ABI's candidate argument registers and the stack pointer as its *snapshot*, and defines one
  `CallDef(call, reg)` value per register it *writes* (its results); a register it merely *clobbers*
  reads afterwards as the function's single `undef.clobber reg` value (premise P1), which costs no
  instruction per call and no parameter at merges. Analysis later narrows the snapshot to real
  arguments and results. `Return` likewise carries a snapshot (candidate result registers, callee-saved
  registers, stack pointer), which is how preserved registers and stack balance are proven.
- **Operations** (closed enum):
  - pure: constants, integer arithmetic and bitwise ops, shifts and rotates, comparisons (1-bit result),
    `ZExt`/`SExt`/`Trunc`, `Extract`/`Insert`/`Concat`, `Select`, bit counts and byte swap, carry /
    overflow / parity helpers for flags, float arithmetic, comparisons and conversions, lane-wise vector
    ops, `Undef(reason)`;
  - ordered: `Load`, `Store` (little-endian, width from the type), `Call`, `Unknown` (an effect with an
    explicit read set, write set and memory behaviour, plus a reason), `Intrinsic` (a named opaque
    operation with explicit operands and results, e.g. `cpuid`), `TrapIf(cond, kind)`;
  - terminators: `Jump`, `Branch`, `Switch`, `Return`, `TailCall`, `IndirectJump` (unresolved),
    `Trap(kind)`, `Unreachable` (after a call proven not to return).
- **Trap semantics live in the ops.** Integer division traps on a zero divisor and on signed overflow,
  as x86 does; wider-than-result x86 divisions add a `TrapIf` for quotient overflow. An ISA whose
  division does not trap (AArch64) lifts to a `Select`. No guard blocks.
- **Provenance.** Every instruction records the address of the machine instruction it came from (or a
  synthetic marker). That is the whole provenance model.
- **Text form.** A printer and a parser for a readable textual IR. Pass tests are written in it.
- **Verifier.** Types, operand counts, dominance of definitions, terminator placement, form rules.
- **Interpreter.** Concrete evaluation of a function on a given register and memory state, with a
  recorded trace of observable events (stores, calls with their snapshots, the return snapshot, traps).
  It is the reference semantics of the IR, used only by tests and by `--verify`-style self checks, and
  it is the basis of validity checks V1 and V3.
- **`AbiDesc`.** Plain data describing a calling convention over `RegDesc` ids: argument registers by
  class, result registers, callee-saved set, stack pointer, shadow space and red zone, registers
  clobbered by an unknown call. `fd-x86` provides System V and Windows instances for both modes.
  Stack alignment, return-address size, and stack argument granularity are independent properties.

The normative description is [internals/IR.md](internals/IR.md) (and [internals/CORE.md](internals/CORE.md) for `FuncGraph`); where this overview
and those pages differ, they win. Notable refinements made there: site-carrying instructions keep
their snapshot register list in a *site* that the lifter fills (so the SSA builder needs no ABI),
projections (`CallDef`, `EffectDef`, `Result`) directly follow their instruction, vector operations
are a lane-width field on the scalar ops, and `FuncGraph` has `Fallthrough` and `CondTailCall` block
ends.

### fd-image

Parses i386 PE32 and ELF32, x86-64 PE32+ and ELF64, and arm64 Mach-O (including fat files)
into one `Image`. It holds memory-mapped bytes, mappings (VA range → file range, permissions,
zero-fill tail), sections, symbols, imports, exports, and relocations for pointer tables and the GOT.
Imports record their slot and any format-defined callable stub (ELF PLT entry or Mach-O stub).
Discovery identifies PE thunks that jump through an IAT slot. The image also records function-start and
function-range hints (PE `.pdata` + unwind info, ELF `.eh_frame` FDEs and symbols, Mach-O
`LC_FUNCTION_STARTS`), entry points, debug-file pointers (PDB path/GUID, build id), TLS. Address
translation distinguishes mapped bytes, zero-fill and unmapped. Malformed input never panics: loaders
return an error or degrade with a diagnostic (games ship packed and odd PE files).

### fd-discover

Whole-image function discovery and CFG recovery, producing `Program`: functions (`FuncGraph`), the
direct call graph, import stubs classified and named, data/code cross references, strings, and
per-function `noreturn` facts propagated to a fixpoint (a `noreturn` callee ends the caller's block).
Seeds: entry points, exports, symbols, unwind/function-start hints, then call targets found while
exploring, then prologue-free gap scanning only for bytes still unclaimed (marked lower confidence).
Jump tables are recovered when the bound and the table are proven from the code (bounded selector,
table in read-only data). A table the code does not bound (computed `goto`, e.g. an interpreter's
dispatch) is recovered heuristically up to its first implausible entry and marked
(`JumpTable::bound_proven == false`, a `heuristic` diagnostic, an unresolved default); everything else
stays `IndirectJump`. Unwind records whose frame already exists at their start are fragments (cold
parts) of the function that jumps to them, not functions. Discovery tracks the stack depth while
decoding and uses it as evidence: an indirect jump through a code pointer at depth zero is a tail
call, at another depth it stays unresolved; a jump made with a live frame into an "entry" means that
code belongs to the jumping function; and a fall-through into another function at an impossible depth,
with only padding after the last call, is cut at that call (marked heuristic: the callee is assumed not
to return there). ISA specifics sit behind one small
trait so AArch64 can be added; the x86 implementation uses `iced-x86` directly.

### fd-x86

`lift(graph, code bytes, abi, &mut Function)`: re-decodes each block with `iced-x86` and emits
register-form IR. Hand-written semantics per mnemonic, exact for every operand form accepted,
including flags. Requirements carried over from open-decomp's findings:

- an instruction without semantics becomes `Unknown` bounded by iced's `InstructionInfo` (registers
  and flags written, memory read/written), and lifting continues;
- the pipeline may pass a `CallResolver`, asked once per call site, that replaces the ABI's default
  read, write and clobber sets by the callee's known facts (its summary or a library prototype);
- The `Call` abstraction omits its transient return-address push. After an IA-32 call, the
  stack pointer reflects the callee's proven cleanup or a call result when cleanup is unknown.
  `ret` advances the stack pointer by the return-address width and any immediate, then emits
  `Return`. A jump to another function is `TailCall`, including conditional ones;
- flags are only materialised when live (backward flag liveness over the function from iced's
  RFLAGS read/written sets), and compare-and-branch patterns lift to a direct comparison;
- the integer, BMI, string, SSE to SSE4.2, AVX/AVX2 and FMA families are lifted exactly
  ([internals/X86.md](internals/X86.md) has the table). IA-32 also lifts `WAIT` (including
  deferred x87 faults), `FNSTCW m16`, and `FNSTSW AX`. x87 arithmetic, MMX and AVX-512 are
  bounded unknowns.

### fd-opt

- SSA construction in one pass (Braun et al., sealed blocks, trivial-parameter removal) directly from
  register form.
- Simplification to a fixpoint with a worklist: constant folding (through the interpreter's evaluation
  function, one definition of semantics), algebraic identities, extract/insert/extend chains, flag
  expressions back to comparisons, copy propagation, dead code elimination (pure ops and unread
  register definitions; `Load` is removable only if the address is provably valid or under a
  documented premise), branch folding, block merging, `TrapIf` removal when the condition is proven
  false.
- Every rewrite must be an equivalence of the IR semantics. Each rule has a test; the whole pass is
  checked by V3.

### fd-analysis

- **Stack.** Express the stack pointer as `entry_sp + constant`; classify stack accesses into slots;
  promote slots whose address does not escape to SSA values (so callee-saved pushes, spills and
  argument homes disappear); keep escaped ranges as frame objects.
- **Calls.** Direct calls use the callee's `Summary` (computed earlier, bottom-up): parameters really
  read, result registers really written, preserved registers, `noreturn`, stack behaviour. Imports use
  library prototypes. Indirect and unknown calls keep an open argument list; a *prepared-register*
  heuristic may propose arguments, marked `likely`. Sound facts (the `Summary`, what the lifter's
  `CallResolver` is given) and presentation facts (the `Interface`: what to print, proven or `likely`)
  are kept apart; [internals/INTERFACE.md](internals/INTERFACE.md) is normative. *Return demand* and *kind demand* are whole-program
  presentation passes: after the bottom-up pass, a function whose `likely` result no caller uses is
  printed `void`, and a function whose own code decided nothing about its result or parameter kinds
  takes `likely` pointer evidence from how its callers use them.
- **Summary** of the current function for its callers: used argument registers (in ABI order, with
  widths), written result registers and their width, proven-preserved registers, `noreturn`,
  variadic evidence.
- **Types.** Widths and signedness from operations, pointers from address use, struct field accesses
  grouped per base pointer and unified across calls; with the class model, `this` and class layouts,
  and a whole-program *class flow* (per-function evidence records solved after the bottom-up pass;
  two classes meeting give their nearest common ancestor, a value of unknown origin gives no class)
  that types fields, parameters, results and virtual-call receivers. All of it is `likely`
  presentation ([internals/TYPES.md](internals/TYPES.md), [internals/CLASSES.md](internals/CLASSES.md)).

### fd-structure and fd-emit

Structuring turns the SSA CFG into a region tree (sequence, if/else, loops with break/continue,
switch, and labelled gotos as the fallback) by dominator-tree placement followed by lexical resolution
of every edge into a transfer; [internals/STRUCTURE.md](internals/STRUCTURE.md) is normative. Small tails that end the function may
occur more than once as marked copies (`Regions::is_copy`), with labels on the original only. Before
structuring, `fd_opt::unthread_structured` undoes what compiler jump threading did to the CFG where it
can prove it (duplicated tests merged, threaded edges sent back to the test they skipped) and copies
small joins, keeping each rewrite only if the structured tree gets fewer gotos; every rewrite is an
IR equivalence checked like any other pass. Emission builds expression trees from single-use SSA values,
assigns variables to the remaining values (coalescing block parameters), and prints C-like text with
one address comment per statement when asked. Every construct that is not proven (unknown effects,
unresolved jumps, likely arguments) prints visibly.

### fd-libdata, fd-data, fd-names, fd-classes, fd-project

- **fd-libdata**: what the program's imports are: prototypes of the C library, POSIX and the
  Windows API placed on the ABI, `noreturn` functions, record layouts and named constants, as
  plain tables ([internals/LIBDATA.md](internals/LIBDATA.md)). A prototype is a fact about the
  import of that name, not a proof about the library loaded at run time.
- **fd-data**: the program's data: read-only memory folded as constants by the simplifier
  (premise P5), string runs, globals, cross references and vtables, built into one index after
  the function phase ([internals/DATA.md](internals/DATA.md)).
- **fd-names**: every name the text prints: symbols, PDB and DWARF debug information,
  demangling (Itanium, MSVC, Rust), unique C identifiers, and for stripped programs the names
  their own error-reporting calls and registration tables give (`likely`)
  ([internals/NAMES.md](internals/NAMES.md)).
- **fd-libid**: names for the runtime and standard-library functions a program links statically,
  recognised by their code when the program is opened, after discovery. A name from a signature
  is `likely`, ranks below debug information and symbols and above names from strings, may bring
  the library prototype of that name, and never changes what is assumed about the function's
  body ([internals/LIBID.md](internals/LIBID.md)).
- **fd-classes**: the C++ class model from vtables, RTTI (Itanium and MSVC) and constructor
  and destructor code, built once before the function phase: hierarchy, virtual slots and their
  owners, structors, sizes, names of methods only vtables know
  ([internals/CLASSES.md](internals/CLASSES.md)).
- **fd-project**: reading and validating a project directory (records, the `types.h` dialect,
  layouts) without the binary; `fd-pipeline` binds it to the program
  ([reference/PROJECT.md](reference/PROJECT.md)).

### fd-pipeline and fd-cli

`Program` in, results out. The call graph is processed bottom-up over *units* (a call-graph component
cut by its inner tail calls, so that a tail callee is ready before its caller; a cycle of tail calls is
solved as a fixpoint of its members' summaries); independent units run in parallel on a `rayon` pool; each worker owns reusable scratch state (`Function`, analysis buffers, output buffer).
A function's result is its text, its `Summary` and its diagnostics. A resident session
(`Resident`, behind `serve` and `mcp`) keeps a whole run's inputs and prints any function again
from them, identical to the export ([reference/SERVE.md](reference/SERVE.md)). A panic in one function is caught,
recorded as an internal error for that function (a bug to fix, never an accepted state) and does not
stop the run. Output is ordered by address, so it does not depend on scheduling. The CLI writes
either one file per function (bucketed directories, greppable by agents) or one file per image, plus an
index (address, size, name, state).

## Premises

Facts the output relies on without proving them per function. They are few, fixed, listed here and
reported by the CLI; a function whose code visibly violates one (e.g. writes MXCSR) is flagged.

- **P1 ABI conformance.** A callee the summaries cannot describe when it is *called* (an indirect
  callee, an import without a prototype, or a direct callee in the caller's own call-graph component,
  whose summary is computed alongside the caller's) preserves the platform ABI's callee-saved
  registers and follows the ABI's stack rule where one is known. After such a call the registers
  the ABI lets it clobber, other than its result registers, hold no meaningful value (the code does not
  depend on them), and it reads only the ABI's argument candidates (also `al` at AMD64 System V
  variadic calls). The Windows x86 candidates include ECX and EDX to cover register-argument
  conventions. Proven IA-32 stack effects override the default, and unknown cleanup produces an
  unknown ESP. Code reached by a transfer other than a call and without a summary (the
  continuation of an unresolved jump, a tail-call target whose summary is not known or that is not a
  function entry) may read any register its snapshot lists, but likewise preserves the callee-saved
  registers. No code reads a status flag it did not set. A direct callee's summary is the ABI default
  plus proven refinements: registers proven preserved, argument registers proven unread, result
  registers proven never to hold a value; a tail callee in the caller's own cycle of tail calls is
  described by the fixpoint of that cycle's summaries. A direct callee that hands back a value in a
  non-result caller-saved register (a custom convention) therefore shows up as a visible
  `__clobbered_<reg>` read, not as a wrong value. A callee-saved register is *written* by a direct
  callee only where its body shows it (some return holds something else there); a body that reloads
  the register from its save slot, which the analysis could not make a value, preserves it by this
  premise and P8(b), as a callee without a summary does.
- **P2 Default FP environment.** MXCSR (and FPCR on AArch64) hold the ABI default at entry: round to
  nearest, exceptions masked, no DAZ/FTZ.
- **P3 Direction flag clear** at function entry and at calls, as the supported x86 ABIs require. It takes
  effect through `AbiDesc::entry_values` (the flag's entry value is the constant 0, read by SSA
  construction; a function that executes `std` still sees the real value), and the equivalence check
  gives both sides that entry value.
- **P4 Calls return.** A call that is not proven `noreturn` returns to the next instruction with the
  caller's frame intact, subject to the indicated argument cleanup. A regular function body does
  not read or write the return address slot. The lifter models `call` to the next instruction as
  an actual push and models verified IA-32 PC thunks using the call's return address.
- **P5 Static code.** Code is not self-modifying; bytes in read-only mappings do not change. The
  simplifier folds loads from such memory through a `ConstMemory` hook the pipeline supplies (never
  from writable data, import slots or unknown relocated slots), and the equivalence check gives both
  sides the image's bytes at the folded addresses.
- **P6 Stack discipline.** Memory accesses through pointers not derived from the stack pointer do not
  touch the function's non-escaped stack slots.
- **P7 Dead reads.** A memory read whose value is never used may be dropped: the output does not
  preserve the faults of unused loads.
- **P8 Frame ownership.** (a) A callee reads and writes only its own stack arguments (one contiguous
  range starting at the stack pointer of the call, after the shadow space) and, on Win64, the shadow
  space; the caller does not re-read those bytes after the call before writing them; and between
  the stores that prepare a call's stack arguments and the call, nothing the program computes writes
  those argument positions (a store through another pointer in between does not change them). (b) The slots where
  a function saves callee-saved registers, and its stack-protector slot, are accessed only by the
  function's own loads and stores; they lie above the stack pointer of every call the function
  makes (registers are saved before the frame is allocated), and a frame address that a call
  receives in a callee-saved register (the caller's frame pointer) is not used to reach them. (c) A pointer to a frame object that escapes may reach every other
  slot of the frame except those of (b): after an escape nothing else in the frame is treated as
  private. (d) A stack pointer moved by a run-time amount moves down. [internals/STACK.md](internals/STACK.md) has the argument.
- **P9 Stack protector.** The stack-protector check passes; its store, test and failing branch are
  removed and the function is marked as protected.

## Validity checks

- **V1 Lifter against the CPU.** On an x86-64 host, `fd-testkit` executes single instructions
  natively on random states and compares registers, flags (minus architecturally undefined ones)
  and memory with the IR interpreter run on the lifted instruction. The long-mode sweep covers
  every lifted operand form the test host can execute. Host-dependent instructions (`cpuid`, `rdtsc`, ...) are
  tested against expected IR, and intrinsics for their operands and results only. Memory is
  compared as the set of bytes whose value changed; `rep` instructions are compared after
  running to completion with a bounded count. Results the CPU leaves undefined are explicit
  `Undef` in the IR and skipped by the comparison (measured on the
  host: `bsf`/`bsr` with a zero source leave the whole 64-bit destination unchanged, even in the
  32-bit form). The exhaustive sweep runs in long mode. IA-32 reuses the native runner and
  comparison in Linux compatibility mode for a bounded scalar subset and focused stack, address,
  and control-flow cases. [internals/X86.md](internals/X86.md), [internals/TESTKIT.md](internals/TESTKIT.md).
- **V2 Verifier.** Every test runs the IR verifier after every pass; `--verify` and `selfcheck`
  do it in the CLI.
- **V3 Pass equivalence.** The interpreter runs the IR before and after each pass on random
  inputs with a shared memory model; observable traces must match. The same holds for the stack
  stage (with the frame premises) and for the emitted C's syntax tree against the IR.
- **V4 Corpus.** Every corpus binary (SQLite, Lua, zlib at several optimisation levels and
  compilers, ELF and PE; OpenTTD, the Godot editor, node, zig, bun, ninja) is processed with zero
  internal errors; counters (unknown effects, unresolved jumps, gotos, likely facts) are tracked
  in [STATUS.md](STATUS.md). A separate [IA-32 source comparison](IA32-VALIDATION.md) records
  concrete pseudocode findings from SQLite, Lua, and zlib.
- **The region tree** is checked on every function of every run (not only under `--verify`): a
  tree that does not represent the function's control flow is never printed
  ([internals/PIPELINE.md](internals/PIPELINE.md), "The tree check").
- **The routine check.** `scripts/selfcheck_all.sh` runs every checker on *every* function of
  every x86 and x86-64 corpus binary (about 15 minutes on 6 cores); it is run after each merged change.
  Samples are not enough: eight failing functions in 242,000 once went unseen for several changes
  because 20,000-function samples missed them.

Not done: compiling the emitted C of corpus functions and running it against the original on
random inputs (only the integer helpers of `fd_prelude.h` are compiled and run in the tests).

## Performance rules

- No per-instruction heap allocation on hot paths: reuse buffers (`clear()`, not `new`), index-based
  data, inline storage for short operand lists.
- Dense maps (vectors indexed by id) and bitsets before hash maps; `rustc-hash` when hashing is needed.
- No formatting (`format!`, `String`) in analysis code; text is written once, into a reused buffer.
- No locks on the per-function path. Program-wide data is read-only during the parallel phase;
  summaries are published through write-once cells.
- Near-linear algorithms. Anything super-linear in function size needs a cut-off and a diagnostic.
- Measure before optimising: `fast-decomp bench` reports time per stage and functions per second
  (`--profile` ranks about sixty phases inside the stages); numbers go in [STATUS.md](STATUS.md), the
  profile and what each optimisation bought in [internals/PERF.md](internals/PERF.md).
- `unsafe` is denied workspace-wide. Code that needs it (`fd-image` for the memory map,
  `fd-pipeline` for `malloc_trim`, `fd-testkit` for native execution, counting allocators in
  tests) allows it locally with a comment on each block.
- No `unwrap`/indexing panics on data derived from the input file. Internal invariants may assert.

## Requirements learned from open-decomp

Measured on SQLite, Lua and zlib builds while open-decomp was developed; each is a requirement
here (the code refers to them as "lesson N"):

1. Import stubs (PLT, IAT thunks) must be recognised, named and given the import's prototype and
   `noreturn`; otherwise calls print as `sub_…`, fallthrough after `abort` corrupts CFGs, and the next
   function gets absorbed.
2. An unknown instruction must not clobber `rsp` or unrelated state (it produced fake parameters and
   broken frames).
3. Prologue pushes, the return address and the stack canary must not appear as statements.
4. Result register and width come from what the function writes at its exits, joined over all exits;
   integer vs float result is decided by which register is written, never by leftover state.
5. Compilers (gcc IPA-RA) keep values in caller-saved registers across calls to local functions that
   do not write them: the callee's proven written-register set, not the ABI set, defines the clobbers
   of a direct call.
6. Variadic functions must not print 14 parameters: detect the register save area pattern.
7. Division by constants, 128-bit division helpers and switch selectors (rebased cases) need dedicated
   expression rules.
8. Conditional tail calls, `.cold` fragments and noreturn fallthrough need first-class CFG handling.
9. Stripped ELF needs `.eh_frame`, PE needs `.pdata`, for function starts. Some real binaries have
   neither (`bun`: 551 symbol hints for 56 MB of code), so discovery must also work from code alone.
10. The orchestration (store, schemas, hashing, verifier, callee re-preparation) cost more than the
    decompiler proper. Keep the driver thin.
