# Validity: how much to trust a function

fast-decomp's first requirement is that the text never states something the machine code does
not do. This page says what that guarantee covers, what it rests on, how it is checked, and
what it does not cover, so that you can decide how far to trust what you read.

## Three statuses

Every fact in the output is one of:

- **proven**: derived from the machine code alone, under the premises below. The control flow,
  the computations, the memory accesses, the calls and their order, the parameters a function
  reads and the results it writes are proven.
- **likely**: a heuristic, always marked in the text (`/* likely */` after a call whose argument
  list is a guess, `// likely: the result; parameter a2 (heuristic)` under the address line,
  `(likely)` in the header). Names from strings and vtables, inferred class hierarchies, pointer
  types, recovered structure layouts, whether a function returns a value at all are likely.
- **asserted**: stated by your [project](projects.md): names, prototypes, types, comments.

Likely and asserted facts are presentation: they decide names, types and the shape of a
declaration, never what the text computes. A likely result that is wrong shows a `return v1`
the source did not have, but `v1` is still the value the function leaves in `rax`; a wrong
structure member name misnames an access, the access itself (offset, width) stays exact, and an
access your type does not describe exactly prints raw. In particular a likely `void` never hides
a computation: a function that computes a value for its result register (a loop summing into
`xmm0`) keeps it as its result even when no caller reads it. What a likely decision may leave out
is a leftover (what a call left in `rax`, a constant, an unused load) or a lone second output of
an instruction whose operands the text shows. Every text is checked for this as it is printed:
when a likely result or a guessed argument list would leave a computation out, that decision is
taken back (the call passes all its argument registers, the result is `rax` and `xmm0`), the
header says so (`warning[likely-withdrawn]`, state `likely-withdrawn`), and the text is noisier
but leaves nothing out.

A parameter list is *proven* only when it is complete: every parameter is read, and the function
reads no other argument register. When it hands registers on to code whose parameters are not
known (an indirect call), the header says `parameters at least these (an indirect call may also
read rcx, ...)`; its callers print its parameters only. When every direct caller sets such a
register for the call, the register becomes a `likely` parameter, which the callers print.

Where the analysis does not understand something, the text says so instead of guessing
([markers](reading-output.md#markers-what-is-not-proven-is-visible)): `__unknown(...)` for an
instruction without semantics, `__indirect_jump(...)` for a jump whose targets are not proven,
`__clobbered_<reg>` for a value a callee may have destroyed, `__undef64()` for an undefined
value. No edge is invented for an unresolved jump and no prototype for an unknown call.

## The premises

A few facts are assumed rather than proven for each function. They hold for code produced by a
compiler that follows its platform's calling convention; a function whose code visibly breaks
one is flagged in its header. They are, with the numbering the headers use:

| | Premise | When it could be false |
| --- | --- | --- |
| P1 | A callee whose summary is not available at the call (an indirect call, an import without a prototype, a direct callee in the caller's own call cycle) follows the platform ABI: it preserves the callee-saved registers, returns with the stack pointer where the ABI says, reads only argument registers, and what it leaves in the other caller-saved registers is not used. No code reads a status flag it did not set. | hand-written assembly, custom conventions between functions (they show as `__clobbered_*` reads, not as wrong values). The same is assumed of a function with a summary for a callee-saved register that it reloads from its own save slot where the analysis could not follow the slot (its header then says `P1/P8(b) a callee-saved register reloaded from its save slot holds its entry value`): its callers read the register after the call as their own value. A body that returns with anything else in the register (a constant, a computation, a load from elsewhere) is proven to change it, and its callers print the register as an output of the call (`/*out rbx*/`) |
| P2 | The floating-point control register holds the ABI default at entry (round to nearest, exceptions masked). | code that changes the rounding mode across calls |
| P3 | The direction flag is clear at entry and at calls. | never in ABI-conforming code |
| P4 | A call not proven `noreturn` returns to the next instruction with the caller's frame intact. "Proven" is from the code: every path of the callee ends in a trap, a fail-fast interrupt, a call of a function proven so, or a system function that does not return (by the library's contract: `ExitProcess`, `abort`; and by its argument: `RaiseException` with the noncontinuable flag, `TerminateProcess` of the current process). Code after such a call is not printed. | `longjmp`-like control flow, exceptions unwinding through the caller (the code after the call is then simply not reached); a system that returned from those functions |
| P5 | Code is not self-modifying; bytes in read-only sections do not change (loads from them are folded to constants). | packed or self-modifying programs, `mprotect` tricks |
| P6 | Memory accesses through pointers not derived from the stack pointer do not touch the function's private (non-escaped) stack slots. | out-of-bounds writes, stack smashing |
| P7 | A load whose value is never used may be dropped: the text does not preserve the faults of unused loads. | code that probes memory on purpose |
| P8 | A callee reads and writes only its own stack arguments (and the Win64 shadow space); the slots where a function saves registers and its stack-protector slot are its own; an escaped pointer to one stack object may reach the others; a stack pointer moved by a run-time amount moves down. | `alloca` misuse, hand-made frames |
| P9 | The stack-protector check passes: its store, test and failure branch are removed and the function is marked as protected. | an actual stack overflow |

The precise statements are in [ARCHITECTURE.md](../ARCHITECTURE.md#premises); the
[stack analysis](../internals/STACK.md) gives the argument for P8.

## How it is checked

Each stage that changes the program is checked against an executable definition of what the
program means: the IR interpreter (`fd-ir`), which runs a function on given registers and memory
and records what it does (stores, calls with their arguments, the return).

| Check | What is compared | Where |
| --- | --- | --- |
| Lifter against the CPU | every instruction form the lifter handles that the test machine can execute (1,560 instruction codes, pinned in `crates/fd-x86/tests/lifted_codes.txt`), executed natively and in the interpreter on random states: registers, flags (except those the manual leaves undefined), memory, faults. Not compared: instructions the harness cannot run (`cpuid`, `rdtsc`, `xgetbv`, `rdrand`, `rdseed`, `hlt`, `int n`; their IR is checked against hand-written expectations), the few the test machine lacks, and the inner function of intrinsics (AES, CRC32, `pshufb` ...: operands and results are checked, the CPU computes the function; [X86.md](../internals/X86.md#coverage)) | test suite only: `cargo test -p fd-x86` (`tests/v1.rs`, instruction sequences in `tests/sequence.rs`); not part of `selfcheck` |
| IR verifier | types, dominance, form rules after every stage | every test; `--verify`; `selfcheck` |
| Simplification | the function before and after `fd-opt`, run on random states with a shared memory model: the observable traces must match | `selfcheck`, `--verify`, the property tests of `fd-opt` |
| Stack analysis | the function before and after the frame is turned into variables, likewise (with the frame premises) | `selfcheck`, `--verify` |
| Summaries | the structural check of the summary a function publishes for its callers | `selfcheck`, `--verify` |
| Un-threading (the control-flow rewrites before structuring) | each rewrite is proven on the graph all of them make together; the function before and after, run like the simplification; and the entry still reaches every block it reached | the proof and the reachability: **every run** (a function that loses a block is printed without the rewrites, an internal error); the runs: `selfcheck`, `--verify` |
| Structuring | the region tree that decides the printed control flow represents exactly the function's control-flow graph | **every run**: a tree that fails is never printed; the function falls back to a simpler form and is reported as an internal error |
| The C text's statements | the statement tree (AST) the text is printed from, run against the IR on random states; every variable it reads is assigned on every path to the read; every access the text prints through a stack variable stays inside it, and a stack parameter is a scalar | `selfcheck`, `--verify` |
| Likely facts | the computations the text prints are those it prints with the likely facts taken back (a likely `void` returning its candidate registers, a guessed argument list showing every argument register), up to leftovers and lone second outputs | **every run**, on the text just printed: a failing decision is taken back and the function printed again (state `likely-withdrawn`); the reference check also under `selfcheck`, `--verify` |
| The printer | generated functions printed as C, compiled with gcc against `fd_prelude.h` and run against the IR on random inputs: integer, float and 128-bit lane operations, memory accesses; not the 256-bit AVX values (their helpers are not defined); and real functions with parameters on the stack (both ABIs), compiled and run against their source | test suite only (`fd-emit`'s `tests/compile.rs`, `fd-pipeline`'s `tests/stack_params.rs`) |

For IA-32, `cargo test --locked -p fd-x86 --test ia32_native` uses the same CPU comparison
in Linux compatibility mode. It covers a bounded scalar subset and focused address, stack, and
control-flow cases. The exhaustive instruction sweep is for x86-64.

`fast-decomp selfcheck BIN` runs the per-function checks (verifier, simplification, stack
analysis, summaries, region tree, statement tree) on every function of a binary (`--sample N`
for a deterministic sample) and prints `PASS` or the failing functions; the lifter-against-CPU
and printer checks are part of the test suite instead. The routine check of the project runs
`selfcheck` on every function of every binary of the [test corpus](../CONTRIBUTING.md#the-corpus);
its last result is in [STATUS.md](../STATUS.md#validity). `decompile --verify` checks one
function the same way and says the result in its header.

## Where a heuristic meets the computation shown

Every place where a `likely` fact could change what the text computes, and what keeps it from
doing so (INTERFACE.md and EMIT.md have the details):

| Heuristic | What it could hide | What prevents it |
| --- | --- | --- |
| Return demand, the leftover rule, a weak result candidate (a `likely` `void`: the function leaves in `rax` only a callee's result or a value it uses elsewhere, and no known caller reads it) | the computation of the result | a `void` that would leave a computation chain out is refused; and the likely-facts check of every text takes back any likely decision that still hides one |
| The `rax`/`xmm0` choice | the other register's computation | the register holding the computation is chosen; both are printed (`__regs_t`) when both hold one |
| A `likely` result width (`uint8_t f()`) | what the rest of the register holds | a width that would leave out a computation in the rest of the register is not taken (found on node) |
| Guessed argument lists (indirect calls, virtual calls, calls in the caller's own call cycle) | arguments computed for the call | the likely-facts check of every text: a list that leaves such a computation out is taken back to the argument registers |
| Calls of a callee whose list is incomplete ("at least these") | arguments computed for the call | the callee's parameters only are printed (printing the registers callers merely set made 23 SQLite call sites exact and 342 wrong); a computation left out is the likely-facts check's to catch, as above |
| Calls of a callee in the caller's own call cycle, printed with that callee's parameters once its summary is known | arguments computed for the call (the call was analysed with every argument register) | the same check: such a call counts as a decision, taken back to every argument register when a register it does not print holds a computation |
| Passed-on parameters; the register positions a stack argument proves (Win64); a tail call passing the function's parameters; the registers set for a virtual call | nothing (they add arguments; a position that holds what a call left prints `__noarg`) | |
| One answer per virtual slot (a slot with an implementation proven `void` is `void` in all; a printed value, or a call site that stores, tests or passes on the result, makes the others print theirs) | the computation of the result | as for return demand: a `void` that would leave a computation chain out is refused |
| Types, structures, class flow, kind demand, names from strings | nothing: names and types only; every conversion prints exactly | the typed and untyped texts are compiled and run against each other (`fd-pipeline/tests/types.rs`) |
| A project's asserted signature | an asserted `void` hides the code's result | not prevented: an asserted fact is your statement (the header notes it when the value is proven) |

What a `likely` `void` or a `likely` result says, exactly: the machine code leaves the value
in the register either way, and a `void` text leaves out no computation. On a program built with
MSVC a function whose exits only leave a callee's result (or a scratch value) in `rax` prints
`void` unless a caller in the program reads the register after calling it; a function the
program only reaches through a pointer (a callback, a virtual method) may therefore print `void`
where its source returns the callee's result; a virtual method takes the answer of its slot
where another implementation shows it. On gcc and clang code (every ELF, and a PE built for
mingw-w64: the header of `fast-decomp info` says which family the image is) such a function
prints the value unless every caller is known and none reads it. Read the header's `result likely` as "decided by
that rule", not as "the source says so".

## What the checks do not cover

- **The premises.** A function that breaks one may be printed wrongly; the checks assume them
  too.
- **Random states are not proofs.** The equivalence checks run each function on a few random
  states (4 by default, `--seeds N`); a difference on an input they did not draw goes unseen.
  Paths that need particular memory contents or call results are seldom drawn at all: in
  SQLite's `sqlite3SubqueryColumnTypes` not one of 200,000 random states gets past the first
  test (a byte read from memory must be 0). A run that ends on one side and not on the other
  counts as a difference; where a rewrite's correctness must not depend on such runs, it is
  proven on the code (un-threading, above) or checked structurally (blocks reached, variables
  assigned).
- **Instructions the host CPU cannot execute** (AVX-512 on a machine without it) are not compared
  against the CPU; they are lifted as bounded unknowns or not at all.
- **Presentation.** Names, types, structure layouts, `likely` results and the class model are
  not checked for being right, only for not changing the computation. A recovered structure can
  merge two unrelated types that the program passes through the same pointer; a name from an
  error message can be the caller's.
- **Discovery.** Where a function starts and which bytes are code come from symbols, unwind
  records and exploration from entry points; a function never called directly and without unwind
  information can be missed or found only by a scan (marked lower confidence in its header).
- **The text is not compiled.** The output is pseudocode in a defined dialect; compiling it
  needs declarations that are missing in places.

## Deciding how far to trust a function

Read the header: `state ok`, the structure line (`0 gotos` means fully structured), the
signature's evidence (`parameters proven; result likely`), the premises it lists, and its
diagnostics. In the body, every `/* likely */`, `__unknown`, `__clobbered_*` and
`__indirect_jump` is a place to check against `disasm`. When in doubt, `decompile --verify`
reruns every check on that function and reports the first difference.
