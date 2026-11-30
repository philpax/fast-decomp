# Limits and troubleshooting

## What fast-decomp does not do

- **AArch64** (Apple Silicon, Android) is not decompiled. Mach-O arm64 files load and `info`
  describes them. Commands that discover functions report an unsupported architecture.
- **IA-32** decompilation covers linked i386 PE32 and ELF32 images. The 32-bit C++ class,
  debug-info and library-signature enrichments are unavailable. Calls with unknown stack
  cleanup can leave stack accesses explicit. See the [IA-32 scope](../internals/X86.md).
- **x87 arithmetic, MMX and AVX-512** are printed as explicit `__unknown(...)` effects bounded
  by the registers they read and write. IA-32 lifts `WAIT` (including deferred x87 faults) and
  the no-wait state reads `FNSTCW m16` and `FNSTSW AX`. IA-32 compilers can use x87 for ordinary
  floating-point code. On x86-64 it appears in `long double` and older runtime code. AVX-512
  appears in hand-optimised libraries such as node's crypto code.
- **C++ exception handling** is shown as it is compiled: catch blocks and cleanup code are separate
  functions (MSVC funclets, gcc landing pads) and the throwing calls are ordinary calls; there is
  no `try`/`catch` in the parent function.
- **Virtual calls** print through the class (`this->vt->vf35(this)`) only when the class of the
  object is known; on the Godot editor that is 13,014 of 53,637 call sites. The others print as
  `VCALL(p, slot)(p, ...)`.
- **`goto`s** remain where the control flow has no structured form, mostly in heavily optimised
  code, and where several exits share code that is printed once behind a label
  ([STATUS.md](../STATUS.md) has the counts per binary).
- **Recompiling** the output is not a goal yet: declarations of callees and globals are missing
  in places, and some helpers are named but not defined in `fd_prelude.h`.
- **Packed, encrypted or self-modifying programs** are decompiled as their bytes are on disk
  (premise P5); the unpacking stub is what you get.
- **Heuristics can be wrong**: names derived from strings, inferred class hierarchies, recovered
  structures, `likely` results. They are always marked.

## Errors (exit code 2)

| Message | Meaning |
| --- | --- |
| `unsupported file: unknown format (magic ..)` | not a PE, ELF or Mach-O file (a zip, a script, a resource file) |
| `unsupported file: ELF32 (ARM) ...`, `unsupported file: PE32 (32-bit) image for ...` | an unsupported file-width and machine combination |
| `unsupported architecture: function discovery handles x86-64 and IA-32, the image is Aarch64` | an arm64 Mach-O: only `info` works |
| `the project in BIN.fdproj describes another binary ...` | the binary changed since `project init` (a new build): see "A stale project" below |
| `no function is named ...`, followed by candidates | use one of the listed names, the C name, or `--address` |
| `N functions are named ...; choose one with --address or its C name` | several functions have that short name (overloads, static functions of two files) |
| a PDB that does not match | `--pdb FILE` names a PDB of another build (GUID and age differ); without `--pdb`, a mismatching PDB next to the binary is reported and ignored |

Exit code 1 means the command ran and found problems: an internal error or a verification
failure (`decompile`, `export`, `bench`, `selfcheck`), a refused record (`annotate`), an error in
the project (`project check`).

## Diagnostics

Every stage reports what it could not do as a diagnostic: in the function's header, in
`diagnostics.tsv` of an export, and in `decompile --json`. The codes form a closed list:

| Code | Severity | Meaning | What to do |
| --- | --- | --- | --- |
| `unlifted-instruction` | warning | an instruction without semantics, printed as `__unknown(...)` | read it with `disasm`; most are x87 in runtime code |
| `unresolved-indirect-jump` | warning | a computed jump whose targets were not proven (not a recognised `switch`); the text ends that path with `__indirect_jump(...)` | `disasm` the function; the targets are often a table the code reaches in an unusual way, or a tail call through a function pointer |
| `heuristic` | note | a heuristic was used where a proof was not available, most often a jump table without a proven bound (taken to end where plausible entries end) | the `likely` facts it produced are marked in the text |
| `unproven-stack` | warning | a stack fact could not be proven (where the stack pointer is at an exit, a frame offset): the text keeps the raw stack accesses | usually `alloca`, or hand-written stack switching |
| `premise-violated` | warning | the code visibly breaks one of the [premises](validity.md#the-premises): today, it writes the SSE control register (`ldmxcsr`), so floating-point results may not use the default rounding | read that part of the function against the machine code |
| `function-boundary` | warning | a function overlaps another or has no consistent boundary (shared code, a tail merged by the linker) | |
| `graph-mismatch` | warning | the control-flow graph contradicts the bytes; the lifter follows the bytes and ends the block with an unresolved jump | |
| `invalid-instruction` | warning | bytes that do not decode where code was expected (data inside code, or a wrong function start) | |
| `truncated`, `malformed`, `unsupported` | varies | the file or one of its structures is cut, contradicts its format or uses an unsupported feature; loading continues without that part | |
| `size-cutoff` | error | the function exceeded a size limit and was not processed (no limit is set by default) | |
| `internal` | error | a bug in fast-decomp: a broken invariant, a caught panic, or a region tree that failed its check (the text then falls back to a simpler, still exact form, and the header says why) | please report it with the binary's name, the function's address and the header |

An internal error never stops the run: the other functions are processed, and the summary line of
`export` counts them (`0 internal errors, 0 verify failures, 0 size cut-offs`). On the test corpus
there are none ([STATUS.md](../STATUS.md)).

## A stale project

A project records the binary's size and hashes. When the binary is rebuilt, commands refuse the
project:

<!-- run: cc -O2 -o demo crates/fd-cli/tests/project_fixture.c && fast-decomp project init demo && fast-decomp annotate demo func 0x12c0 --name sum_keys && fast-decomp annotate demo func 0x1280 --name count_items -->
<!-- run: cc -O1 -o demo crates/fd-cli/tests/project_fixture.c -->
<!-- output: fast-decomp decompile demo --function main 2>&1 || true -->
```
fast-decomp: demo: the project in demo.fdproj describes another binary (demo, 16432 bytes, SHA-256 ...): this one is 16392 bytes; pass --force to apply it anyway (by address, unverified), or --no-project
```

`--force` applies the records by address. Since addresses move between builds, check the result:
`fast-decomp project check BIN --force` reports every record whose address is no longer a
function entry (`not-a-function`) and every function whose code changed (`fingerprint`, from the
fingerprint stored with each record):

<!-- output: fast-decomp project check demo --force || true -->
```
annotations.jsonl:2: error [not-a-function]: 0x1280 is not a function's entry: it is inside the function at 0x1268
annotations.jsonl:2: warning [fingerprint]: the function at 0x1268 is not the one the record was written for (...)
```

Moving a project to a new build automatically is not implemented; for now, keep the project with
the binary it was made for (commit both, or the binary's hash at least).

## Slow or large runs

- A one-shot command on a large binary spends most of its time finding functions (about 1.2 s on
  a 133 MB executable) and, for `decompile` on more than 25,000 functions, prints the function
  with its callees only. Use a session (`serve`, `mcp`) for repeated queries.
- `export` of a large program writes a lot: 0.81 GB of text for the Godot editor. `--name TEXT`
  exports a subset; `--single-file` writes one file.
- Memory: about 1.1 GB peak for the largest programs measured (Godot, node: [STATUS.md](../STATUS.md)).
- `bench FILE --profile` shows where the time goes, per stage and per phase.
