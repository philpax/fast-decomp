# fd-analysis: function interfaces

`fd_analysis::interface` runs after the stack stage, once per function, and produces two things
with different standards:

- the **`Summary`** (sound): what a caller may assume about the function. The pipeline's call
  resolver lifts every caller with it, so it changes IR and must be true of the machine code. It
  only over-approximates: `reads` contains every register whose entry value may matter, and a
  register outside `writes ∪ clobbers` is proven to hold its entry value at every return.
- the **`Interface`** (presentation): parameters, per-call arguments and results to print. It
  changes no IR and no sound set. Every list says whether it is proven or `likely` (a heuristic,
  printed with a mark).

Code: `crates/fd-analysis/src/interface/` (`mod.rs` types and driver, `exits.rs` exit state,
`reads.rs` the relevance markings, `present.rs` presentation, `narrow.rs` snapshot narrowing,
`format.rs` printf/scanf formats, `check.rs` the structural check); the call resolver and the
library prototypes are in `crates/fd-pipeline/src/resolver.rs`.

```rust
let ctx = Context { stack, interface: InterfaceContext { callees: Some(&resolver), written: Some(w), .. } };
fd_analysis::analyze(&mut func, abi, &ctx, &mut facts, &mut scratch);
// facts.summary: Summary (Copy, ~170 bytes);  facts.interface: Interface (reused buffers)
```

`analyze` = stack stage, re-simplification, interface stage, re-simplification when the stage
narrowed snapshots (`analyze_stack_stage` / `analyze_interface_stage` split it for checkers).

## 1. Inputs

`InterfaceContext`:

| Field | Meaning |
| --- | --- |
| `callees: &dyn CalleeFacts` | per call or tail call (site address, static target, whether it is a tail call): `Callee::Summary(&Summary, evidence)`, `Callee::Proto(Proto, evidence)`, `Callee::Opaque(&Summary)` (code without a summary of its own, below) or `Unknown`. Must say what the lifter used |
| `written: RegSet` | the registers the lifted (register-form) function may write: every `SetReg` target, every call's and unknown effect's write and clobber set (`written_registers`) |
| `unknown_call` | the write/clobber sets the lifter gives an unknown callee (`fd_x86::call_sets`) |
| `own` | the function's own prototype, by its symbol name (global symbols only; name evidence: `likely`) |
| `noreturn` | discovery proved the function does not return |
| `strings: &dyn Strings` | string literals in read-only memory (format strings) |
| `result_demand` | what the callers do with the result (section 5) |
| `verify` | run the structural check (section 6) |

`Proto` is a library prototype placed on the ABI by the pipeline: parameter locations (System V:
integer and vector sequences, then the stack; Win64: positions; `long` is 32 bits on Win64), the
result register and width by return type, the variadic rule (`printf`/`scanf` format, `open`
flags), `noreturn`, and the read/write/clobber sets of a call to it. A parameter or result that is
not one scalar (a record or array by value, `long double`) makes the whole prototype unusable: the
call keeps the ABI's defaults. Variadic prototypes read every further candidate register, and `al`
on System V.

## 2. The summary (sound)

**Exit state.** The exits are the `Return`s, the tail calls whose callee returns, and every
unresolved `IndirectJump` (unknown code that may return to the caller). Per register `r` of
`call_clobbers ∪ callee_saved` (minus the stack pointer and the status flags) and exit, `r` is
`Entry`, `Clobber`, `Value` or `Unknown`:

- in the exit's snapshot: its value walked through block parameters (at most 64 values): all
  leaves `EntryReg r` → `Entry`; leaves `EntryReg r` / `undef.clobber r` only → `Clobber`;
  anything else → `Value`;
- a tail call: what the tail callee writes → `Value`, clobbers → `Clobber`; a register it
  preserves → its value in the tail call's snapshot; for an `Opaque` callee assumed by a fixpoint
  round (below), a register it clobbers takes the higher of `Clobber` and the snapshot's kind
  (order `Entry < Clobber < Value, Unknown`), so that the exit state only grows with the
  assumption;
- not in the snapshot: removed by the stack stage as preserved, or outside `written` → `Entry`;
  otherwise `Unknown`; every register at an unresolved jump → `Unknown`.

The join keeps the ABI's defaults (premise P1) and refines them only by what the exits prove:

| Register | Rule |
| --- | --- |
| any | `Entry` at every exit → **preserved** (ARCHITECTURE.md lesson 5: gcc IPA-RA keeps values in `rcx`, `r9`, `xmm2`… across such a call) |
| callee-saved | a `Value` or `Clobber` at some exit → **written** (the body may leave something else there; not claimed to be the caller's value); `Unknown` only at unresolved jumps → preserved by P1 there, as for any unknown callee; a *reload* from the register's own save slot that the stack stage could not promote (`ExitFrame::restored`, below) → preserved, by premises P1 and P8(b), not by proof |
| a default result register (`rax rdx xmm0 xmm1`, the x87 data registers, `ymm0h ymm1h`) | a `Value` or `Unknown` at some exit → **written**; otherwise → **clobbered** (proven: never a result) |
| any other volatile register | **clobbered**: the code after a call does not depend on a non-result volatile register (P1, unchanged from the default) |
| status flags | clobbered (the lifter always clobbers them) |
| not in `call_clobbers ∪ callee_saved` (`df`, `mxcsr`, segment bases) | preserved (P2, P3) |

**Callee-saved registers: proof, premise, violation.** A caller may read a callee-saved register
after a call as its own value in three cases only: the callee's exits prove it (`Entry`), the
callee has no summary (P1), or the callee reloads it from its save slot at every exit where it
is not proven. The last is a premise, with the status P1 has, and the function's header says so
(`premises: ... P1/P8(b) a callee-saved register reloaded from its save slot holds its entry
value`). The slot is one every store of which writes the register's entry value (STACK.md
section 3, rule 5, without the conditions of promotion); the stack stage records the reload per
exit (`ExitFrame::restored`: the snapshot's value is such a load, alone or merged with the entry
value through block parameters), and `check_summary` accepts a register called preserved there.
Anything else in the register at a return (a constant, a computation, a load from memory that is
not known to be its save slot, another register's entry value, a callee's output) wins: the
register is modeled as written.

On IA-32, an unresolved call cleanup can obscure a return load's address, e.g. when a function
pops a saved register after calling a callback. If a callee-saved output is modeled as written
and its only non-entry return values are direct loads with addresses derived from unknown call
ESP, direct callers report those registers in an `unproven-stack` diagnostic. This is not a
claim that the load restores the register: the modeled outputs and unknown cleanup remain
unchanged. A plain `ret` or an `add esp, N` after the callback does not prove either fact.

Until this rule a save slot kept in memory made its register *written*, and every caller without
its own save of that register inherited it and printed an output the callee does not have
(`v21 = sub_14074ddd0(20, v15, /*out r15*/ &v22)`). The slots stayed in memory for two reasons,
both fixed in the stack stage (STACK.md section 3): a callee whose summary reads `rbp` (an
unresolved jump's continuation may read every general register) made the caller's frame pointer,
which MSVC sets with `mov rbp, rsp` right after the pushes, an escape at the address of the last
register pushed; and a call whose stack pointer is not provable (after `alloca`) put every slot
"below the call". Measured (`/*out reg*/` of a callee-saved register in whole exports, occurrences
and functions; `main` 3f73f8f → this change):

| Binary | before | after | what remains |
| --- | --- | --- | --- |
| GZDoom 4.7.1 | 7,048 (897) | 34 (17) | calls of the C runtime's assembly math routines (`_libm_sse2_*`, which jump into shared code that changes `rbx` and `rsi` under its own convention) and of their callers |
| OpenRCT2 0.5.7 | 3,315 (632) | 17 (7) | the same routines |
| OpenTTD 14.1 | 1,681 (551) | 14 (9) | the same routines |

After the proof of calls that do not return (DISCOVERY.md, "noreturn"; `main` 82765db → the
branch): OpenTTD 1,681 (551 functions) → 14 (9), GZDoom 7,048 (897) → 34 (17), OpenRCT2 3,315
(632) → 2 (1). OpenRCT2's fifteen others went with the proof (not traced one by one: the
shape is a block after a call that does not return running on into a `ret` without the
epilogue). OpenTTD's fourteen, traced to two roots: the C runtime's
`update_thread_multibyte_data_internal` (`0x140a8eb98`) and its callers, whose path through
`call abort` reaches a bare `ret` (`abort` is not proven: DISCOVERY.md), and `sub_1409c5700`, a
function with a jump table whose cases discovery made functions of their own (found by
`UnwindHint`, "stack not proven balanced"). GZDoom's are the assembly math routines of the
table above, unchanged.

A function with no returning exit gets the ABI's defaults (a vacuous "preserves everything"
would be a claim about paths the graph may lack: exception landing pads).

So a summary is the ABI default plus proven facts: preserved volatile registers, result registers
that are never results. That is why it is valid wherever the default is.

**Reads.** A backward marking from everything that has an effect: stores, loads, unknown effects,
intrinsics, trapping divisions, conditions and selectors, call targets and call snapshots (the
lifter already narrowed those to the callee's reads), through pure operations and block
parameters. Exit snapshots count as follows:

- a `Return` slot of a register in `writes`: its value, except the register's own entry value
  passed back unchanged (through parameters): the caller gets a `calldef` there, an arbitrary
  value as far as its IR says, so those paths need nothing from its snapshot;
- a tail call slot: when the tail callee reads it; when it preserves it and it is in `writes`, as
  for a return (for an assumed `Opaque` callee: whenever it is in `writes`, whatever the
  assumption says the callee does with it, again so that the marking only grows);
- an unresolved jump: every register of the snapshot (the continuation is code nothing is known
  about; the lifter lists every general register, and the vector argument registers are added to
  `reads` although it does not list them).

`reads` = the registers whose `EntryReg` is marked, without the stack pointer (always read) and
the status flags (compiled code reads no flag at entry; the lifter never passes one, as for an
unknown callee), plus the callee-saved registers the stack stage took out of a tail call's
snapshot as holding their entry value (`ExitFrame::preserved`) that the tail callee may read: the
function hands those entry values on unchanged.

**Exits to code without a summary.** A summary is computed before its callers (PIPELINE.md,
"Scheduling"), so most calls and tail calls have their callee's. Where they do not, what the
callee may do is fixed by the kind of transfer:

| Transfer | The callee | Reads | Preserves |
| --- | --- | --- | --- |
| a call (indirect, of an import without prototype, of a function in the caller's own call-graph component) | `Unknown`: the ABI's defaults (premise P1) | the argument registers (and `al` on System V) | the callee-saved registers |
| a tail call of a function in the caller's component but outside its tail cycle | `Summary`: the units of a component are scheduled tail callees first | its summary's | its summary's |
| a tail call of a member of the caller's own *tail cycle* (the strongly connected components of the tail calls inside a component) | `Opaque`: the summary of the previous fixpoint round (below) | the assumption's | the assumption's |
| a tail call of a function whose processing failed, of an address that is no function entry (a jump into another function, a dangling exit), and a tail cycle without a fixpoint | `Opaque`: `opaque_summary` | every register a call may change or must preserve (not the status flags, nor the state premises P2 and P3 fix) | the callee-saved registers (P1) |
| an unresolved jump | (no callee) | every register its snapshot lists, and the vector argument registers | the callee-saved registers (P1); every volatile register is the ABI's default |
| a tail call through a pointer (rule D1) or an import slot | `Unknown` / `Proto` | as a call | as a call |

The lifter is given read lists to match (section 4): a tail call of an `Opaque` callee lists
every register of `opaque_summary` in a fixpoint round, the assumption's reads in the final pass.

**IA-32 stack cleanup.** A `ret` contributes its immediate (zero if absent) only when the
stack stage proves its post-return height. A direct tail transfer contributes its target's
proven cleanup only when the stack stage independently proves entry ESP at the transfer.
A published, proven non-returning target contributes no exit. All returning exits must agree;
no proof is published for an indirect or unresolved transfer, or from an `Opaque` assumption
inside a tail cycle.

**Tail cycles: the fixpoint.** The members of a tail cycle are processed in rounds (PIPELINE.md),
each round with the previous round's summaries of the others (`Callee::Opaque`), the first with
`bottom_summary` (reads nothing, preserves everything, the narrowest read widths). A round lifts
every tail call inside the cycle with every register, so its IR does not depend on the
assumption: only the interface stage sees it, through the two growth rules above. With them the
summary of a member is monotone in the summaries assumed for the others (more reads assumed:
more snapshot slots marked; a register assumed less preserved: an exit kind at least as high,
hence written or clobbered rather than preserved, and every slot of a register in `writes` is
marked anyway), so the rounds climb a finite lattice (a bit set per register and member, two
bits of width per argument register) from its bottom and stop. When a round changes no sound set
(`reads`, `writes`, `clobbers`, `read_widths`, `noreturn`), the last summaries are a fixpoint;
the final pass of every member takes them, with its tail calls inside the cycle lifted with
their reads, and publishes what it computes. Rounds are bounded (`MAX_ROUNDS` = 32); a cycle still
changing then takes `opaque_summary` for its members in the final pass.

*Why the fixpoint is sound.* Take a fixpoint `S` (every member's summary computed with the
others assumed `S`) and a run of the machine code entering member `f`. Consider the chain of
tail transfers inside the cycle that run makes, `f → g → … → h`, until it returns or leaves the
cycle; by induction on the number of transfers that follow a point of the chain, every suffix
starting at a member `g` behaves as `S(g)` says (reads only registers of `S(g).reads` from its
entry state, leaves the registers of `S(g)` preserved holding their entry value when it returns):
the last member returns or leaves without such a transfer, and its own code is what its summary
was computed from; a member followed by a suffix that behaves as `S` says behaves as its
summary computed under that assumption says, which is `S`. A run that never returns reads its
registers at finite points of the chain, so the same induction covers its reads. The final
pass computes each member's published summary from its own code with the assumption `S`, sound
for the others: it is sound. The opaque fallback is sound without any assumption about the
members (P1 aside). Every round reads only the previous round's results (two summaries per
member, by round parity), so the rounds, the fixpoint and the output are the same for any number
of threads.

A round processes only the members one of whose tail callees in the cycle changed in the round
before (the others would compute the same: their IR and assumptions did not change) and carries
the others' summaries over. Measured (`fast-decomp bench`, `tail-cycle fixpoints` line;
section 7b): every cycle of the corpus reaches its fixpoint, in at most 4 rounds on SQLite and
5 on Godot, node and zig, 12 on bun (whose cycles of up to 68 fragments pass a register on one
member per round); none needs the fallback.

Also: `noreturn` (discovery's proof), `balanced` (`FrameInfo::balanced`), `stack_bytes` (incoming
stack inputs from the first argument position).

**Read widths** (`Summary::read_widths`, `Summary::read_bits`): per argument register, how many
low bits of its entry value the function may use, from the masks of the sound marking (it is
bit-precise): 64, 32, 16 or 8 bits of an integer register, 128, 64 or 32 of a vector register
(rounded up). At a call the marking demands of each snapshot entry only the bits its callee reads
(`reads::callee_read_bits`: the callee summary's width, or a parameter of a prototype the call
was lifted with: an integer at least 32 bits, as compilers extend `bool`, `char` and `short`
arguments to 32 bits and rely on it; a float its width), so widths pass through wrappers. All
widths are full in a function with an unresolved jump. Sound like `reads`: the other bits of the
register matter to nothing a caller can observe. The presentation passes them on
(`Arg::bits`): an argument of which the callee reads fewer bits prints as the low part of its
value (EMIT.md, "Narrow values"; MSVC's `mov dl, 1` after a call is `f(1)`, not
`f((__clobbered_rdx & 0xffffffffffffff00) | 1)`). Where nothing narrower is proven, `Arg::likely_bits`
is the *likely* width (`likely_read_bits`, 8 or 16 bits: a 32-bit write zero-extends): the
callee's presented parameter width (`ParamShape::int_widths`; a parameter its body does not use, `ParamShape::unused`, and a callee
without a summary take the width the call site wrote of the register). The presentation's own
marking demands those widths at calls too, so presented widths pass through wrappers.

**Snapshot narrowing** (IR changes the stage proves):

- *Tail calls.* A tail call of a function with a summary keeps only the registers its callee
  reads or preserves (and the stack pointer): the lifter lists every callee-saved register at a
  tail call, and one the callee overwrites unread (`writes ∪ clobbers` minus `reads`) can reach
  nothing. What was computed only for it is removed at once (`dead::remove_dead_values`), so that
  the summary and its check see the function as it is (bun's `sub bh, ch` before a jump to a
  fragment that overwrites `rbx` reads nothing). An `Opaque` callee keeps the snapshot (a round's
  IR must not depend on the assumption).

- *Returns.* Every `Return` snapshot is narrowed to `writes` (and the stack pointer where the stack
  stage kept it): a caller sees the other registers as preserved (its own value) or clobbered.
  Re-simplification then removes the plumbing that only fed them (calldefs, parameters).
- *Variadic calls.* System V passes in `al` an upper bound of the vector registers used: with `al`
  a constant `n`, a library function reads no vector argument register from the `n`-th on, and a
  function of the image whose `va_start` saves the vector registers only under `al != 0`
  (`ParamShape::al_guarded`) reads none when `n` is 0. A library function whose format (or `open`
  flag) argument is a constant the rules read reads its fixed parameters and the arguments the
  format describes, nothing else. Both are the library's or the callee's contract, bound by
  identity.

## 3. The presentation

**Prepared values.** A call slot `r` holds an *unprepared* value when it is what `r` held anyway:
`EntryReg r` while `r` may be untouched since entry (no call or unknown effect wrote or clobbered
it on some path: a forward dataflow), a `calldef` of `r` (left by the previous call), its clobber,
or a merge with one of those on some path: a compiler prepares an argument on every path to its
call, so a register that holds a leftover on one path is no argument whatever it holds on the
others (`xmm2` zeroed for a `memset` on one path and left by a call on another;
`sqlite3VdbeExec`'s `__clobbered_` reads went from 3,391 to 282). For a System V variadic callee
whose format is not read, `al` bounds the guessed vector arguments: a constant `n` there passes
at most `n` vector registers.

**Semantic marking.** The same backward marking as `reads`, with narrower roots: no return slots;
call slots only where the callee proves the argument (a summary's proven parameters and its
non-argument reads such as `al`; a prototype's fixed parameters and the variadic arguments a format
proves); no unresolved-jump snapshot. Separately marked `likely`: the slots of the prepared-prefix
rule (below). Then the uses by the printed result (`RESULT`).

**Parameters**, in ABI order (System V: integer slots, vector slots, then stack; Win64: by
position, then stack):

| Rule | Evidence |
| --- | --- |
| an argument register whose entry value is semantically used (or reaches the printed result) | proven |
| an unused register below a used one of the same sequence (the ABI places the later one there) | proven when a proven one lies above it |
| an argument register whose entry value reaches only `likely` arguments of other calls | **not printed**; the list is marked incomplete (`params_evidence = likely`). Measured on SQLite: printing these was wrong 9 times in 10 |
| an incoming stack slot the function reads (`FrameInfo::inputs`), and the unused slots below it | proven |
| with a stack parameter: every register position before it (Win64: the four positions; System V: the integer registers), unused where not read (without them the declaration numbered the first stack parameter as a register one: 2,551 functions of Godot, 388 of OpenTTD, 5 of SQLite's PE build) | proven |
| width: an integer parameter used only through `trunc`/low `extract` is that wide; a vector one used as 32 or 64 bits is `float`/`double` | from the uses |
| own prototype (global symbol named like a library function) | replaces the list (names, types) when consistent with the body; `likely` |
| a register every direct caller sets for the function although the function only passes it on (`InterfaceContext::extra_params`, return demand's second pass; below) | likely |
| Win64: a register whose entry value the function hands on, never touched, in a call of unknown code that prepares a stack argument (the fifth argument proves the four register positions; "Stack arguments prove the register positions", below) | likely |
| an incoming stack slot the function neither writes nor reads that a tail call at the entry stack pointer hands on to a callee that reads it (`PresentScratch::handed_stack`; unused), and the register positions and unused slots below it | proven |

**The status of the list** (`params_evidence`, `params_extra`; the header's `[parameters ...]`,
`decompile --json`'s `signature.params_list`):

- `proven`: every printed parameter is read by the function (or lies below a read one), none is
  `likely`, and the list is *complete*: the summary reads no other argument register
  (`summary.reads ∩ argument registers ⊆ the printed registers`; a variadic function's `...`
  covers the rest);
- `likely`: some printed parameter is a heuristic;
- `at least these (an indirect call may also read rcx, r8, r9, ...)` (or `likely, at least these
  (...)`): the summary reads argument registers the list leaves out. They reach code without a
  summary unchanged (`params_extra_why`: an indirect call, a call without a summary, a tail call,
  an unresolved jump, or a merge the analysis does not follow), which may read them as arguments
  (premise P1). The list is what the function's own code proves, not all its callee needs.
  `ParamShape::extra` carries those slots to the callers.

A call of a callee whose list is "at least these" prints the callee's parameters (proven read),
and no extra register: measured against the source (section 7, "Call sites against the source"),
a register a call *sets for* such a callee (`set_for_call`: no leftover, and a constant set after
a call that changes the register, or a value computed in the call's block, not a merge, whose only
use is this snapshot entry) made 23 call sites of `sqlite-gcc-O2` exact and 342 print too many
arguments: what the caller left there for itself (`sqlite3Malloc(n)` with `n` also in `rdx`). The
slots a call sets are recorded per call (`CallArgs::extra_passed`), and those it holds a constant
in that `set_for_call` cannot place after a change of the register (`CallArgs::extra_constant`):
the evidence of passed-on parameters. A computation the call's registers hold that the text would
leave out is the text's check to catch (`fd_emit::check_likely_lowered`, EMIT.md section 9): the
call's list is then taken back to its argument registers.

**Passed-on parameters through a component** (`demand::forwarded_params`): a function whose
own entry value of an integer argument register reaches, unchanged, that slot of a call of a
member of its component (`FuncOutput::guesses` records the slots per call), where the callee
reads it as a proven parameter, takes it as a `likely` parameter. The analysis could not see it:
the call read every argument register (premise P1), the entry value was only a guessed argument.
A callee's own `likely` parameters are no evidence, nor are vector registers (left untouched,
they reach every vector parameter): following them gave `sqlite-clang-O2` four parameter counts
above the source's (`vdbeMemAddTerminator` took `sqlite3VdbeMemGrow`'s guessed fourth one). `sqlite3VMPrintf(db, zFormat, ap)`,
`renderLogMsg`, `pushstr(B, str, l)` of Lua: their lists had one parameter, their callers now pass
three; the fixture's `odd(n, count, extra)` (`crates/fd-pipeline/tests/component.rs`).

**Passed-on parameters** (`demand::passed_on_params`, PIPELINE.md "Return demand"): after the
bottom-up pass, an extra slot of a function becomes a `likely` parameter when every direct call or
tail call of it (at least two) sets it or holds a constant in it, and one of them at least sets
it, taken in the ABI's order from the first integer slot after the printed parameters (Win64:
positions), without a gap. That is the rule for gcc and clang code. Where the program's compiler
compiles every function for callers it cannot see, and every caller for callees it cannot see
(MSVC without link-time code generation: the compiler family, `Session::keeps_unread_results`),
a value in an argument register at a call is there for the call far more often, and the rule
counts more (`callers_apart`; "Lost parameters and arguments on MSVC code" below has the
measurements, and those of the same rule on gcc code, where it is wrong):

- a value the code put in the register again after the last change of the register
  (`set_after_change`, `CallArgs::extra_set_again`: `lea rcx, [rbp+0x17]; call ctor; lea rdx,
  [rbp+0x17]; call f`, one value in the IR with two uses) sets the slot;
- any other value the caller made (no leftover: not the register's entry value, nor what a call
  left there; `CallArgs::extra_prepared`) is no evidence against the slot: a boolean written
  into the low byte of what a call left (`mov dl, 1`), a value loaded before the previous call;
- a call that moved the caller's own entry value of an argument register into the slot
  (`CallArgs::extra_forwards`: through copies, `mov ebx, edx` … `mov edx, ebx`) sets it once that
  register is a parameter of the caller;
- one direct call is enough when it sets the slot.

On every compiler, a caller that *moved* its own entry value into the slot of a callee that
gained it takes its own register as a passed-on parameter in turn, and its callers print it
(OpenTTD's `GetString(result, id)`, `0x1408e4060`: `id` saved in `ebx` across a call and handed
to a callee whose slot was gained; its 166 callers printed one argument). The slots only grow,
so the rule runs to a fixpoint together with the component rule above (`run.rs`, at most 8
rounds of the pair; chains of forwarding functions are short). A constant counts as set only after a call that changes the register
(`set_again`): the IR keeps one instruction per constant, placed at its first use, so a caller's
own `xor ecx, ecx` before its first call cannot be told from a constant `rep stos` leaves in
`rcx`; such a call is not evidence on its own. The function is processed again with
`InterfaceContext::extra_params`: the slots are `likely` parameters, and its call of an unknown
callee passes their entry values on (the prepared-prefix rule counts them as prepared). Its
callers are processed again too, with its summary carrying the new parameters
(`Callees::overrides`), so that they print them. Measured below (section 7, "Passed-on
parameters"). Example: `btreeGetPage(pBt, pgno, ppPage, flags)`, whose `flags` goes on in `ecx`
to `pPager->xGet(...)` (13 of its 15 callers set `ecx` after a call, two with `xor ecx, ecx`
before any): `a3@rcx (likely)`, the indirect call prints four arguments, and `btreeDropTable`'s
three calls print their `0` (`/* likely */`).

**Variadic definitions.** System V: every integer argument register from slot `k` on stored, as
its entry value, at consecutive 8-byte offsets of one frame area whose address is used as a value
(the `va_list`): `k` fixed integer parameters, then `...`; the vector registers saved whole say
nothing about named float parameters (they are not parameters unless used otherwise). Win64: the
registers are stored into the caller's home area (`entry_sp + 8 + 8k`), up to the last one, and
the address of a home slot of that run is used as a value: MSVC homes all four registers, the
fixed ones too, and `va_start` takes the address of the slot after the last fixed parameter
(`lea r8, [r11+0x10]` for one fixed parameter), mingw stores only the variadic ones. The lowest
such address gives the number of fixed parameters; a home slot from there on that the function
loads directly makes it no `va_list` (an unoptimised function homes its registers and may take a
parameter's address). The save stores are no use of the registers: a home-area spill is not a
read of a parameter. Never 14 parameters (ARCHITECTURE.md lesson 6). An -O0 function that homes
its registers without taking the area's address is not variadic. Not recognised: a function with
four or more fixed parameters, whose `va_list` is the address of an incoming stack slot (nothing
tells it from the address of a named stack parameter): 5 of OpenRCT2's 22 variadic functions
(`DiagnosticLogWithLocation`, `Guard::ArgumentInRange`, and two stubs that never read their
arguments). Printed with `...`, of the PDB's variadic own functions: OpenTTD 0 → 4 of 6, GZDoom 1
→ 33 of 41, OpenRCT2 0 → 17 of 22; call sites printing more arguments than the prototype has
positions: OpenTTD 1,155 → 311, GZDoom 6,030 → 657, OpenRCT2 7,885 → 636 (the four "parameters"
of a variadic function had spread to every caller that leaves `r8` and `r9` alone, and to its
callers).

**Arguments per call** (`Interface::calls`, `CallArgs`):

| Callee | Arguments | Evidence |
| --- | --- | --- |
| summary | the callee's parameter list, values from the snapshot (`None` when the callee does not read an unused parameter) and from the prepared stack arguments (`FrameInfo::stack_args`: the store that reaches the call at the position, STACK.md section 5); a stack slot the callee does not read (`ParamShape::stack_unread`) without such a store passes nothing (`Arg::unread`, `__noarg`); a position without one reaching store that some store writes, or a tail call's own incoming argument, is the slot's content at the call (`StackArgLoad::Frame`). IA-32 with unknown entry-relative ESP: if the callee reads a formal word and a full-word write in this block establishes its location but not its reaching value, load it from the call's ESP snapshot (`StackArgLoad::CallSpWord`). Win64, after a list that reaches the stack: the further stack arguments the call prepares, in order and without a gap, each `StackArg::only_argument` (below) | the summary's; `likely` with further stack arguments |
| prototype | the fixed parameters (with names); variadic: the arguments the constant format describes, placed by class (System V integer / vector sequences, Win64 positions with a `double` in the integer register), else the prepared prefix | proven (identity) / likely (name only, or prefix) |
| unknown (indirect, own cycle, no prototype) | open-decomp's prepared prefix: argument slots in order, a slot counts when prepared, the list ends at the last prepared one that holds no part of the call itself (below), unprepared slots inside it are passed-on parameters, and one holding what a call left there (its `undef.clobber`) passes nothing (`Arg::value` `None`, printed `__noarg`: premise P1); stack arguments only after a full register prefix; a passed-on parameter of the function (`extra_params`) still in its register counts as prepared. A computation a leftover merge leaves out of the list is the text's check to catch (EMIT.md section 9: the list is taken back to the argument registers; clang's `selectCheckOnClausesExpr`, a loop counter merged into `r9` before `sqlite3ErrorMsg`) | likely |
| a virtual call whose static class is known (`InterfaceContext::virtual_args`, the second pass) | the receiver and every parameter some implementation of the slot has (Win64: one register per position, the integer one where implementations disagree), then the integer registers the call sets for its callee (`caller_sets`), in order and without a gap: an argument no implementation reads (`xor edx, edx; call [rax+0x38]` for `Close(0)`, whose `data` no `Close` uses, printed `vf7(this)` until this rule) | likely |
| own cycle, the callee's summary known (`CalleeFacts::presented`) | the guessed list above stays the call's arguments (`CallArgs::args`); the text shows the callee's parameters (`CallArgs::shown`), below | likely, `open` |

**Lost parameters and arguments on MSVC code** (measured; the rules are the four paragraphs
that follow, the passed-on parameters above, and the virtual call's row of the table). Call
sites of own functions against the PDB prototypes (`scripts/bench/msvc_measure.py`: printed
argument count against the prototype's positions; exact / too few / too many), `main` 82765db →
the first session's branch (the variadic rule) → this change:

| | OpenTTD 14.1 | GZDoom 4.7.1 | OpenRCT2 0.5.7 |
| --- | --- | --- | --- |
| `main` | 148,565 / 2,733 / 1,155 | 60,683 / 1,458 / 6,030 | 113,195 / 2,384 / 7,885 |
| before these rules | 149,117 / 3,028 / 311 | 66,050 / 1,452 / 657 | 120,157 / 2,676 / 636 |
| now | 147,118 / 2,659 / 317 (98.0 %) | 66,196 / 1,089 / 645 (97.4 %) | 120,319 / 2,381 / 653 (97.5 %) |
| parameter positions exact / more / fewer, now | 19,245 / 132 / 2,539 | 7,836 / 179 / 1,382 | 8,314 / 142 / 739 |

(OpenTTD has 2,400 sites fewer in all: calls in code after a call that does not return, no
longer printed.) The parts, on the three games in turn (too few, too many; each added to the
ones before): the passed-on rule with moved entry values 2,922 / 314, 3,925 / 669, 2,851 / 645
from 3,028 / 312, 3,937 / 665, 2,861 / 640 (with recognition on, before `main`'s repair of it);
values set again 2,899 / 314, 3,897 / 669, 2,815 / 644; values the caller made as no evidence
against 2,785 / 314, 3,576 / 649, 2,527 / 641; the stack-argument, tail-call and virtual-call
rules and one call being enough 2,747 / 318, 3,537 / 653, 2,484 / 656.

On gcc and clang code the wider passed-on rule is wrong, which is why it follows the compiler
family: on `sqlite-gcc-O2` it took the exact parameter counts from 1,350 to 1,338 (too many 15
→ 28) and the call sites of the stripped build from 31 to 69 with too many arguments; values
set again alone 1,350 → 1,340; a moved entry value counting as set took `sqlite-gcc-O0` from
2,550 to 2,544 (unoptimised code moves every parameter through the argument registers). With
the family's rule the six ELF builds of section 7 are unchanged in parameter counts and results,
and the stripped builds lose no argument (`scripts/callsites.py --compare`: `sqlite-gcc-O2`
9,042 / 53 / 31 → 9,046 / 49 / 31, `lua-gcc-O2` 3,240 / 8 / 6 unchanged, 0 arguments lost by
position).

*Stack arguments prove the register positions* (Win64, `prefix`): the fifth argument of a call
lies on the stack, so a call of unknown code that prepares a stack argument passes all four
register positions, whatever the registers hold. The store must be one nothing else explains
(`argument_only`): its slot is never loaded in the function and no escaping frame address can
reach it, so the store would be dead if it were no argument. The list then takes the four
positions and the stack arguments; a register that still holds the function's own entry value
(never touched since the entry) is a parameter the function hands on, `likely`
(`PresentScratch::positioned`), and its callers print it. GZDoom's `asmjit::CodeEmitter::emit`
(`0x14059c520`: `sub rsp, 0x38; mov rax, [rcx]; lea rax, [rcx+0x50]; mov [rsp+0x28], rax; mov
[rsp+0x20], rax; call [..+0x20]`) printed `sub_14059c520(void *a1)` with `((fn_t)v1)(a1)` and
two stores to locals; it prints `sub_14059c520(void *a1, uint64_t a2, void *a3, void *a4)` and
`VCALL(a1, 4)(a1, a2, a3, a4, v1, v1)`, and its callers their four arguments. Not on System V,
where a stack argument does not imply the registers before it (a record by value).

*A tail call passes the function's parameters* (`tail_calls_pass_parameters`): a jump to code
nothing is known about (`jmp [rax+0x28]`) hands the callee the function's own arguments in
place, and the prepared prefix, which sees only what the function set, ends before them. The
guessed list of such a tail call is extended to the last register parameter of the function
(proven or `likely`) that is still in its register; a position before it that holds what a call
left passes nothing. OpenTTD's `GetTileTrackStatus` (`0x1406e5150`: `return
_tile_type_procs[GetTileType(tile)]->get_tile_track_status_proc(tile, mode, sub_mode, side);`,
eight instructions ending in `jmp r10`) printed its jump without arguments. Not for a call that
returns: there a register the function has not touched since its entry is as often a leftover
(the measurement of the passed-on parameters above).

*The first argument of a call through an object's table* is the object: where the target is
loaded from a table loaded from the first integer argument register (`mov r8, [rcx]; call
[r8+8]`), position 0 is that register on Win64, whatever its vector register holds (`xmm0`
zeroed for a 16-byte store: OpenRCT2's `Config::ReadGeneral` printed `VTCALL(v1, 1)(a1, 0,
local_68)` for `reader->ReadSection("general")`).

*Where a guessed list ends* (`holds_call_operand`, not for a variadic callee): not at a register
that holds the vtable the call's target is loaded from (`call [rax+0x28]` with the table, itself
a load, also in `rdx`: gcc's `VTCALL(v2, 6)(v1, &local_48, v2)` of `pager_truncate`), nor at a
non-constant value an earlier argument register holds too (`mov rcx, [rdi+0x48]; mov rdi, rcx`).
Such registers inside the list are still printed (no gaps). Measured on a stripped
`sqlite-gcc-O2`: 48 of the 974 indirect call sites print fewer arguments (2,215 → 2,144
arguments), none of the true arguments of a sample of twenty read against the machine code
(section 7c). Not taken, because it drops true arguments: a value an earlier argument is
computed from (`analyzeTable(pParse, pIdx->pTable, pIdx)`: two calls of `sqlite-gcc-O2` lost
their last argument), a value with other uses (the brief's "only use is this call": 202 call
sites of `sqlite-gcc-O2` and 101 of `lua-gcc-O2` lost arguments, among them `xTruncate(fd,
newSize)` of `pager_truncate`, whose `newSize` is also stored and compared), a value made before
the previous call (65 and 43 sites), or registers not written since the previous call in the
register form (2 sites of `lua-gcc-O2`, and few junk arguments removed).

**Calls inside a component.** A direct call of a member of the caller's own call-graph component
is lifted with the ABI's defaults (premise P1), and its first text guesses the arguments with the
prepared prefix: on stripped builds 137 of the 170 call sites of `sqlite-gcc-O2` that print more
arguments than the callee has in the source, and 90 of 91 of `lua-gcc-O2`, are such calls
(`statement(a1, rsi, v7)` for `statement(ls)`), and so are 47 and 21 sites that print fewer
(`even(a1 - 1)` for `even(n - 1, count, extra)`, the caller's own entry registers passed on). When
the callee's summary is known (`CalleeFacts::presented`, a pipeline answer only in a run with
return demand, PIPELINE.md "Calls inside a component"), the text shows instead
(`presented_args`, `CallArgs::shown`):

- the callee's parameters, each the snapshot's value of its register; a position the callee
  does not read (`(unused)` in its list) only when the call sets it (a constant that is no
  leftover, or a value made for the call alone, `caller_sets`), else no value (`__noarg`, as a
  call lifted with the summary, which has no value there, prints);
- after them, the integer registers the call sets for the callee, in order and without a gap:
  the unused trailing parameter of the source the guess showed (`sqlite3InitCallback(&initData,
  5, azArg, 0)`, whose `NotUsed` its body never reads; without this, one argument of
  `sqlite-gcc-O2` was lost);
- the stack arguments of its list; no register a call left there (P1); no narrowing to the
  callee's read widths, and the call keeps the guess's `likely` mark, so that where the two lists
  name the same registers the texts are the same (the second pass relies on it).

Everything else reads the guessed list: the markings (so the function's own parameters, result
and summary do not depend on whether the callee was done when the function was analysed), the
types, the records. A presented call is `open`: the likely-facts check takes it back to every
argument register when one it does not show holds a computation (EMIT.md section 9). An entry
value a function hands on, unchanged, to such a callee's parameter makes a passed-on parameter of
it (`demand::forwarded_params`, below), which its callers then print.

*Unread positions* (`interface::unread_entry`). `__noarg` is right only where the callee does
not read the position and the caller does not set it for the call. The lifter lists, at a call
of a callee with a summary, the registers of every position of its list, read or not
(`fd_pipeline::resolver`: `ParamShape::registers`; the tail-call narrowing removes them again);
the function's own entry value of the register at such a position is no read (the sound
marking and the summary's check leave it out: an untouched `rdx` handed on to a callee that
does not use it makes no parameter); any other value there is a read like every argument, and a
frame address there an escape (leaving those out made the marking and the structural check,
and the frame checker, which lets a callee read every entry, disagree on `node`'s and `bun`'s
hand-written code and on `openttd-msvc.exe`). Not at tail calls: kept there, the values at such
positions (`add rcx, 8; jmp` of OpenTTD's blitters, values handed back through a register the
tail callee preserves) made the marking and the check disagree on OpenTTD, Godot, bun and zig,
so a jump still prints `__noarg` there (`this` reloaded before the jump of OpenTTD's
`Blitter_40bppAnim::ScrollBuffer`). The text prints the value there when the call sets it for the callee: a value
made for the call alone or a constant set again (`caller_sets`), a value put in the register
again after a call changed it (`set_after_change`: the function's own argument reloaded), a
frame object's address (`lea rcx, [rbp+0x2d8]` for a method that does not use
`this`), when what it is computed from is named in the text (constants, frame addresses, loads,
results, the function's printed parameters: `unread_values_from_parameters`; a value made only
from an entry register the function reads for nothing else would name a register its
declaration lacks); otherwise `__noarg`, as before. Counted (`__noarg` in whole exports, OpenTTD / GZDoom
/ OpenRCT2): 3,327 / 2,579 / 4,664 on `main`, 3,370 / 2,594 / 6,377 after the stack positions the
callee does not read became `__noarg` (above), 1,219 / 1,641 / 6,092 with this rule (OpenRCT2's
are mostly stack slots its track-painting functions list and do not read); on `main` e5af3e1
2,903 / 1,516 / 3,665, merged with this branch (at calls only) 888 / 685 / 5,142. Read against the
machine code on OpenTTD (`objdump`, the straight-line code before the call): of the 3,144
register `__noarg` at calls on `main`, 2,547 had the register written before the call; with the
rule (before the filter on named values) 482 of 1,028 (446 a copy or load of a value the IR
shares with another use, a limit below). The call-site counts against the PDB do not change (a
`__noarg` is an argument there as a value is), nor do the ELF builds' (`sig.py`,
`callsites.py`); inputs named after a register: 1,731 / 683 / 1,504 → 1,733 / 684 / 1,504.

*An unused trailing parameter the caller sets* (the sized `operator delete(p, size)` printed
`f(p)`: its body never reads `rdx`). Measured against the PDB prototypes on OpenTTD, at the
direct calls of callees whose list is complete with fewer than four positions (machine code, the
straight-line code before the call): where the caller writes the register of the position after
the list and reads it for nothing else before the call, the prototype has that parameter at
2,029 sites and not at 320; where it does not write it, 179 and 104,389. The rule built on the
IR, measured (`main` 3c7ce5f with this branch, call sites exact / too few / too many): lifting
that register at every such call and printing it (`likely`) when the call sets it for the callee
(`caller_sets`) took OpenTTD from 147,555 / 2,442 / 95 to 142,894 / 1,724 / 5,516, GZDoom from
66,685 / 1,007 / 237 to 65,147 / 720 / 2,071, OpenRCT2 from 120,855 / 2,301 / 203 to 119,833 /
2,230 / 1,309; with a value made for the call alone and no constant (`set_for_call`) OpenTTD
147,335 / 1,984 / 815. "Too many" rises by more than "too few" falls on every game: the IR keeps
one instruction per constant and a dead computation left in the register has the snapshot as
its only use, so neither tells a value set for the callee from one left there. Not done: such a
value is not printed (the list stays the callee's).

*Prepared stores.* A stack argument claims the store `FrameInfo` found for it; `store_removable`
says the emitter may leave the store out of the statement list (it stays in the IR): the slot has
no load anywhere in the function, and by P8(a) the callee owns its argument area and the caller
does not read it again before writing it. The same for every list (a summary's, a prototype's,
a guessed one, a self call's): until this change a guessed list printed the stack argument and
the store too (`local_88 = a4; sqlite3ErrorMsg(.., a4)` in `sqlite3JoinType`, the `push` of a
variadic call's seventh argument). A slot the code reads again after the call (gcc's `sub rsp,
8; push rax; call f; pop rax; pop rdx`) is no prepared argument (STACK.md section 5).

*Stack arguments on Win64* (measured on the three MSVC games' whole exports, OpenTTD / GZDoom /
OpenRCT2, `main` cf0b34f → this change; call sites against the PDB prototypes, exact / too few /
too many, and the `__unset(` printed):

| | OpenTTD 14.1 | GZDoom 4.7.1 | OpenRCT2 0.5.7 |
| --- | --- | --- | --- |
| `main` | 147,118 / 2,659 / 317; 746 | 66,196 / 1,089 / 645; 901 | 120,319 / 2,381 / 653; 7,391 |
| the store that reaches the call (STACK.md section 5), unread slots, relative positions | 147,118 / 2,659 / 317; 433 | 66,196 / 1,089 / 645; 518 | 120,319 / 2,380 / 654; 4,101 |
| further stack arguments after a list that reaches the stack | 147,282 / 2,490 / 322 | 66,233 / 1,048 / 649 | 120,362 / 2,334 / 657 |
| a slot's content, a tail call's own incoming argument and its parameter | 147,326 / 2,442 / 326; 22 | 66,274 / 1,007 / 649; 122 | 120,391 / 2,296 / 666; 46 |
| `main` e5af3e1 (after `expr-idioms`, `classes-plain`) | 147,347 / 2,659 / 86; 746 | 66,607 / 1,089 / 233; 901 | 120,783 / 2,386 / 190; 7,391 |
| this branch merged with it (unread positions at calls only) | 147,559 / 2,438 / 95; 22 | 66,687 / 1,005 / 237; 122 | 120,855 / 2,301 / 203; 46 |

The further stack arguments, measured against the prototypes before the rule was chosen: printed
after any list (the register positions in between `__noarg`), 2,093 / 799 / 2,034 too few and
1,444 / 888 / 956 too many: a slot at the first stack position that only the compiler's runtime
reads (MSVC's exception-handling state, `mov dword ptr [rsp+0x20], 1`) looks like a fifth
argument, and 1,078 exact sites of OpenTTD printed it; printed after lists "at least these"
only, 2,643 / 1,077 / 2,371 and 1,246 / 765 / 853; after a list that reaches the stack (the rule:
a callee handing its own incoming arguments on, or not reading its last ones, `&cur_company` of
OpenTTD's `CommandHelper::Execute`), 2,490 / 1,048 / 2,334 and 322 / 649 / 657; the same with the
store in the call's block only, 2,490 / 1,048 / 2,342 and 321 / 645 / 656. The six ELF builds
are unchanged (`sig.py`; System V is left as it was), and the stripped builds lose no argument
(`callsites.py --compare`: `sqlite-gcc-O2` 9,046 / 49 / 31, `lua-gcc-O2` 3,240 / 8 / 6, 0
arguments lost by position). What `__unset(` remains is a position the callee reads that no
store of the caller writes (a callee whose summary reads a slot its callers leave alone) and
calls of import thunks whose jumps hand their callers' stack arguments on.

*Results per call*: the callee's result register(s) whose `calldef` is used (`results`, primary
first), those used other than by being returned unchanged (`semantic`; `likely_use` when only as
`likely` arguments), and `forwards_result` (`return f(...)`, a tail call). For return demand,
`result_use` records, for the ABI's first integer and first vector result register whatever the
callee prints, what the function does with it: `Semantic` (computed with, stored, tested, a
proven argument), `Likely` (only a `likely` argument), `Forwarded` (returned unchanged as this
function's printed result; every register of a tail call), `None`. IA-32 also records the use of
EDX. The whole-program demand pass can follow that word through forwarding calls.

**The function's result:**

| Rule | Evidence |
| --- | --- |
| own prototype | likely (name) |
| the primary integer and vector result registers each hold their entry value or a clobbered value at some returning exit | **void, proven** |
| `rax` holds a value at every returning exit, but on some path into an exit only what it held anyway (its entry value, a clobber, the result of a void callee, a void tail callee): one return block for paths that compute something there and paths that leave it | **void, likely**, unless every exit gives `xmm0` a float (computed, a constant, a load, a callee's float result): then `xmm0` |
| exactly one of `rax` / `xmm0` holds a value at every returning exit (ARCHITECTURE.md lesson 4) | value, likely; in `rax`, a *weak candidate* unless some exit holds a value **set for the caller** (below) |
| both | `rax`, likely, with a note; `xmm0` when every exit computes it as a float and `rax` holds a leftover nothing else reads (TYPES.md section 1), or when leaving `xmm0` out would leave a computation out of the text and leaving `rax` out would not (section 5's second rule, per register: `clamp_sum<double>` returns its sum in `xmm0` beside a pointer the loop walks in `rax`) |
| width: the widest of what the exits put there: an extension counts with its source width, a low-lane insertion with the lane's (in a general register too: `mov al, 1` is a `bool`, whose upper bits the ABI leaves undefined), a small constant as 32 (as 8 or 16 when some exit writes only the low part; a string literal's address in full), a `select` with its wider arm, a `calldef` with the callee's result width; the full register when the insertion's base holds a computation done for the result (section 5's second rule: `narrow_hides_computation`) | |
| `forwarded`: at some exit the register holds another call's result | a candidate for return demand |

On IA-32, the pair check looks for EAX and EDX values on every returning path. Adjacent word
loads, forwarding an existing pair, or proven caller use of EDX can establish a `likely` pair.
Emission preserves the two machine words in register order. The value's source type and signedness
remain unknown.

**Set for the caller** (`set_for_the_caller`). `f(); return;` and `return f();` are the same
machine code, and so are a scratch value left in `rax` and a returned one. What the code can
show is that a value was *put* in the register for the return; some returning exit must hold:

- the entry value of an integer argument register (`mov rax, rcx`: a constructor's `this`, the
  hidden pointer of a class returned through memory, `return dst;`);
- a value with no other use in the function (no semantic or `likely` use of it or of what it
  extends): a load, a computation, a constant, a partial write (`mov al, 1`, `setcc al`);
- a value that was live across a call or unknown effect that changes `rax` (defined before it
  in the exit's block, or outside the block): it was moved back for the return
  (`p = f(); g(); return p;`);
- two different constants on different paths, or the constant 0 or 1 beside nothing else;
- less surely (`FuncResult::unused_voids`): a constant on one path beside a call's result on
  another (`if (!p) return 0; return f(p);`), or 0 or 1 beside values with other uses.

Otherwise the value is a **weak candidate** (`ResultShape::weak`): every exit leaves a callee's
result (a tail call included), a value the function also stores, tests or passes on, or a
constant other than 0 and 1 with other uses (MSVC leaves a vtable's address in `rax` after
storing it). The callers' summaries see the candidate as a `likely` value
(`Summary::result`), so a caller that reads the register prints `v = f(...)`; the function's
own text prints it or `void` by return demand (section 5). The callee chain needs no guess per
link: a tail call or `call; ret` of a callee whose result is `void` is a leftover (the rule
above), of any other callee a weak candidate, and the candidates of a chain are decided
together by the demand of its head, which the forwarding edges carry down
(`ResultUse::Forwarded` is recorded for what reaches a candidate too).

**IA-32 written stack pointer.** When every normal exit leaves the same full-width incoming
first stack word in EAX and every returning path stores through that pointer (directly or at a
fixed displacement), the text retains EAX even if callers ignore it. The entry value must be
established by a promoted stack input or a witnessed load in the entry block. Tail transfers,
unresolved exits and opaque effects are not used as witnesses. The interface describes the
storage flow; it does not infer a hidden result, an aggregate type or a convention. A caller's
use or a prototype remains separate evidence about the result.

## 4. The call resolver (pipeline)

`fd_pipeline::resolver` answers both the lifter (`fd_x86::CallResolver`) and the interface stage
(`CalleeFacts`) from one table, so that they agree:

- a call through an import slot, of an import stub or thunk (`Program::import_at`, `thunk_import`)
  with a prototype bound by identity (a DLL, soname or symbol version): `reads` = the fixed
  parameters' registers (+ every further candidate register and `al` when variadic), `writes` =
  the result register by return type (none for `void`), `clobbers` = the rest of the ABI's
  volatile set, `noreturn`. A name-only prototype serves the presentation only (the call keeps the
  defaults);
- runtime helpers by import name (an assumption by name, `lifted` and marked `likely`):
  `__chkstk`, `___chkstk_ms`, `__chkstk_ms`, `_alloca_probe`, `__alloca_probe` (read `rax`, clobber
  `r10 r11` and the flags), `__security_check_cookie` (reads `rcx`, clobbers `rcx` and the flags),
  `__stack_chk_fail` (noreturn). Helpers with a body in the image get their own summary;
- a direct call of a function outside the caller's call-graph component, or a tail call
  (fall-out) of a function outside the caller's unit, whose summary is published and known:
  `reads` = `summary.reads` in ABI order (integer, vector, the rest by id) + stack pointer,
  `writes`, `clobbers`, `noreturn`;
- a tail call (fall-out) without such a summary (section 2, "Exits to code without a summary"):
  `Callee::Opaque` with the pass's assumption for a member of the caller's tail cycle (the
  bottom summary, the previous round's, or in the final pass the fixpoint's), `opaque_summary`
  for a target whose summary is not known or that is no function entry; the lifter's read list
  is `opaque_summary`'s (every register) in a round and the assumption's in the final pass;
- anything else (a direct call inside the caller's component included): the ABI's defaults. For
  the presentation only, `CalleeFacts::presented` answers such a call (not a tail call) with the
  callee's published summary (the second pass's, with its gained parameters) when
  `Callees::presented` says the run prints them (PIPELINE.md, "Calls inside a component").

The read lists of the direct callees are built before lifting into the worker's buffers (no
per-call allocation). The answers are memoised per (site, target, tail call): the lifter and the
analysis may name a fall-out by different addresses (its last instruction, the block's last
byte), and a call and a fall-out can share a site.

## 5. Return demand

(Measured; the pipeline integration is described in PIPELINE.md.) The callers' use of a result is
known only after every caller is analysed. Per call the interface records, for each of the
callee's possible result registers (`rax` and `xmm0` on both ABIs: `result_use`), whether it is
used semantically, only as a likely argument, only returned unchanged, or not at all. After the
bottom-up pass, per function and register: `Used` (`UsedProven` for a semantic use) when some
caller uses it (a caller that returns it unchanged counts as its own callers' demand, to a
fixpoint), `Unused` when the function has direct callers, none of which uses it, and is not
exported, an entry point or address-taken; otherwise `Unknown` (`ResultDemands { int, vec }`).

Two rules decide what demand may do with a `likely` value (both measured below):

- **A result is `Unused` only when no caller can read it.** Any use of the register a caller
  makes counts: a proven or `likely` argument, a store, a comparison, a return of it. The use is
  recorded per register: until this rule, only the register the callee printed was looked at,
  so `clamp_sum<double>` of `small/cpp.cpp`, whose `rax` held a pointer at every exit (chosen by
  the tie rule of section 3) while its only caller read `xmm0` (stored it, then passed it to
  `printf("%f")`), was `Unused` and printed `void`. Now: when the printed register is `Unused`
  and a caller computes with the other one (`UsedProven`) that every exit sets, the other one is
  the result (`double`, likely). A use of the other register only as a `likely` argument is no
  evidence (a leftover a caller passes on to an unknown callee).
- **A `likely` decision never deletes computation.** `void` (by demand, or by the leftover rule
  of section 3) is refused when it would leave out of the text a computation done for the result
  (`void_deletes_computation`, enforced in `decide_result`): the *dead slice* is the set of
  values that reach a result register (`rax`, `xmm0`) at a `Return`, unchanged through block
  parameters, and what they are computed from, back to what something else the text prints uses
  (a semantic or `likely` use). Leftovers (entry values, a call's or effect's outputs, clobbered
  or undefined values, constants, loads: premise P7 lets the text drop a load nothing uses) and
  copies (block parameters, extensions, truncations, insertions, extractions, concatenations)
  are no computation; the output of a pure intrinsic (`pshufb`) is (its operands are needed only
through the uses of its results: a pure intrinsic is no root of the presentation's markings).
When the slice holds an operation computed from another operation of the
  slice (a chain, or a loop that accumulates the value: `s += x`), the value was computed for the
  result; that is itself evidence of a result, and the function keeps it (`likely`). One
  operation alone on values the text prints anyway is the shape of an instruction's second
  output and does not count: the quotient of a `div` whose remainder is used, `x * 3` left in
  `rax` beside the address `p + x * 24` an indexed store forms, the target address of a resolved
  jump table. Leaving it out of a `void` text hides no operand. The same definition is checked
  independently on the text (`fd_emit::check_likely`, EMIT.md section 7).

What demand does with a `likely` integer result depends on whether the program's compiler keeps
a result nobody reads (`InterfaceContext::weak_unread_void`). That is a property of the
compiler, not of the ABI, so the pipeline sets it from the image's compiler family
(`Session::keeps_unread_results`, from `Image::toolchain`, IMAGE.md "Compiler family"): on for
`Msvc`, off for `Gnu` (every ELF, and a PE built for mingw-w64: Godot, the corpus's PE builds),
and for a PE that says nothing (`Unknown`) on, the rule of the tool's main target. "MSVC" and
"gcc, clang" below name the family, whatever the ABI:

| | callers all known, none reads it (`Unused`) | a caller reads it (`Used`, `UsedProven`) | callers not all known (`Unknown`) |
| --- | --- | --- | --- |
| gcc, clang (they drop the computation of a local function's unread result) | `void` (likely, by demand), under the second rule | value; proven when a caller computes with it | value (likely) |
| MSVC, set for the caller | value (likely): MSVC without link-time code generation cannot change the interface, so `return 0;` stays in a function nobody asks | value; proven when a caller computes with it | value (likely) |
| MSVC, a constant beside a call's result (`unused_voids`) | `void` (likely) | value | value (likely) |
| MSVC, weak candidate | `void` (likely) | value, `likely` whatever the use (a leftover merged into the register on another path is used too) | `void` (likely) |

So for MSVC code the first text of a weak candidate is `void`, and the second pass prints the value
of those a caller reads; a run without demand prints them `void`. All of it under the second
rule (a `void` that would delete computation is refused). Measured on the functions of three
MSVC games whose PDB prototype is known (own functions both tools print; `main` 3f73f8f → this
change; Ghidra 12.2 in parentheses):

| | void or value right | a value printed for `void` | `void` printed for a value |
| --- | --- | --- | --- |
| OpenTTD 14.1 (21,915) | 16,771 (76.5 %) → 20,716 (94.5 %) (96 %) | 4,275 → 522 | 869 → 677 |
| GZDoom 4.7.1 (9,396) | 7,739 (82.4 %) → 8,633 (91.9 %) (98 %) | 1,300 → 426 | 357 → 337 |
| OpenRCT2 0.5.7 (9,195) | 6,399 (69.6 %) → 8,825 (96.0 %) (99 %) | 2,236 → 303 | 560 → 67 |

**The mingw side, against truth.** Until this was keyed on the family, gcc and clang code on
the Win64 ABI took MSVC's rule unmeasured. Measured on clang 22 code for mingw-w64 (zig; no
mingw gcc exists on the build machine, and Godot has no truth): `sqlite-cv.exe` and `lua-cv.exe`
are SQLite 3.54.1 and Lua 5.4 built `-O2 -g -gcodeview`, exported without their PDB and compared
by address with its prototypes (every function, statics included); `sqlite-pe-O2.exe` and
`lua-pe-O2.exe` are the corpus builds, whose PDB names only the public functions, against the
source (`scripts/sig.py`, export with `--pdb`). `--compiler msvc` gives MSVC's rule, `--compiler
gnu` the rule before the first change (the System V row), which is also the final rule for the
family:

| Build (functions compared) | MSVC's rule: value for `void` / `void` for value (right) | gcc and clang's rule, final (right) |
| --- | --- | --- |
| `sqlite-cv.exe` (2,016) | 75 / 137 (89.5 %) | 120 / 66 (90.8 %) |
| `lua-cv.exe` (652) | 36 / 37 (88.8 %) | 41 / 17 (91.1 %) |
| `sqlite-pe-O2.exe` (285 public) | 8 / 30 | 20 / 1 |
| `lua-pe-O2.exe` (333 public) | 28 / 8 | 25 / 10 |

MSVC's rule prints `void` for the weak candidates nobody is known to read, which on this code
are mostly API functions that return a callee's result (30 of SQLite's 285 public functions):
the rule belongs to MSVC's code, where a function nobody reads is `void` four times in five.

The evidence behind the table, from the same three PDBs (functions by what their returning exits
hold in `rax`, truth `void` / value): an argument register's entry value 2 / 31,173; a
computation with no other use 0 / 5,647; a load with no other use 8 / 3,897; a tail call of a
function printed with a `likely` value 5,208 / 1,191 (and of one whose PDB prototype returns a
value: 3,687 / 1,700, so knowing the callee does not decide the jumper); a call's result left
there 2,022 / 491; a load with other uses 1,868 / 596; a constant beside a call's result with
every caller known and none reading it 86 / 0; an argument's entry value with every caller
known and none reading it 35 / 1,192. On the six ELF builds of section 7 the result columns are
unchanged (the System V row is the rule they were measured with).

**One answer per virtual slot** (`vcalls::slot_families`, `demand::compute`). The
implementations of a virtual slot have one return type, so what one shows holds for the
others. A slot is the slot of the class that introduces it (the last class up the primary
chain whose table at that offset has it) with every function the tables of that class and of
its descendants hold there. Measured on the three games (own functions with a PDB prototype in
some vtable, by what the first pass decided for them and what another implementation of the
same slot shows; truth `void` / value, OpenTTD, GZDoom, OpenRCT2):

| The function | another implementation is proven `void` | another prints its value, none is proven `void` | neither |
| --- | --- | --- | --- |
| a weak candidate | 412 / 0, 187 / 0, 339 / 0 | 32 / 92, 34 / 17, 0 / 10 | 114 / 201, 313 / 121, 375 / 20 |
| prints its value (set for the caller) | 33 / 0, 10 / 0, 40 / 0 | 16 / 1,483, 0 / 1,055, 0 / 454 | 4 / 100, 10 / 370, 21 / 676 |

So: (1) a slot one of whose implementations is proven `void` (it returns with what `rax` held
anyway on some path) is `void` in all of them, without exception in 1,021 functions; the ones
that printed a value are told so (`Demand::slot_void`: their demand is `Unused` unless a direct
caller reads the register, and the rule for compilers that drop unread results decides, still
never deleting computation). (2) Otherwise an implementation that prints its value whatever its
callers do makes the weak candidates of the slot print theirs, when they belong to that slot
alone: a function folded into the tables of several slots (identical code folding) says nothing
about any one of them (GZDoom: 22 `void` against 4 for the folded ones). (3) A call site through
the slot whose function stores or tests the result, or passes it as a proven argument
(`ResultUse::Semantic`), does the same; a site that only returns the result, changed or not,
is not followed (of the implementations such sites reach, 1 in 10 returns a value). Rule 1 applies to MSVC code only (`agree`); on gcc and clang code the
functions it would change print their value by the family's rule and no truth was measured.
Only the sites whose receiver's class the first pass knows are attached to a slot.

With the slot rule and the family's rule, `main` 82765db → now (own functions both tools
print; void or value right, a value printed for `void`, `void` printed for a value): OpenTTD
16,771 of 21,915 (76.5 %), 4,275, 869 → 20,786 of 21,916 (94.8 %), 524, 606; GZDoom 7,739 of
9,396 (82.4 %), 1,300, 357 → 8,656 of 9,397 (92.1 %), 419, 322; OpenRCT2 6,399 of 9,195
(69.6 %), 2,236, 560 → 8,885 (96.6 %), 252, 58.

What remains wrong on the games: `void` functions that leave a value with no other use in `rax`
(a shift count folded into its instruction, a loop's last value: 55 / 40 / 88 functions in the
simulation of the rule on GZDoom / OpenRCT2 / OpenTTD), constants (`return 0`-shaped code in
`void` functions, 30 / 64 / 39), and value functions whose callers are not known and whose exits
only pass a callee's result on (thread procedures, factory callbacks, virtual methods that
forward: 187 / 11 / 338). Not done: one answer per virtual slot from its implementations and its
call sites.

Measured with the first pass alone (functions whose result is a likely value; demand changes the
decision of those with direct callers none of which uses it):

| Binary | likely values | demanded | direct callers, none uses it | no direct callers |
| --- | --- | --- | --- | --- |
| `sqlite-gcc-O2` | 1,527 | 580 | 378 (25 %) | 569 |
| `godot-win64.exe` | 110,817 | 11,372 | 18,038 (16 %) | 81,407 |

The two rules against the source (`scripts/sig.py`, every DWARF build of the corpus, whole
exports; `main` at 720f557 → this change). *Value printed void*: functions returning a value in
the source printed `void`; *void printed with a value*: the reverse; exact parameter counts in
the last column (section 3's passed-on parameters included):

| Build | value printed void | void printed with a value | parameter count exact |
| --- | ---: | ---: | ---: |
| `sqlite-gcc-O2` | 9 → 9 | 140 → 140 | 1,342 → 1,346 |
| `sqlite-gcc-O2-distro` | 12 → 12 | 158 → 158 | 1,347 → 1,351 |
| `sqlite-gcc-O3` | 11 → 11 | 153 → 153 | 1,242 → 1,244 |
| `sqlite-gcc-Os` | 7 → 7 | 115 → 117 | 1,514 → 1,521 |
| `sqlite-gcc-O0` | 52 → 51 | 225 → 225 | 2,549 → 2,550 |
| `sqlite-clang-O2` | 33 → 33 | 142 → 143 | 1,452 → 1,456 |
| `lua-gcc-O2` | 7 → 7 | 24 → 24 | 639 → 640 |
| `minigzip-gcc-O2` | 11 → 11 | 0 → 0 | 115 → 115 |
| `m-gcc-O2`, `m-gcc-O0`, `m-clang-O2` | 0 → 0 | 0 → 0 | unchanged |

*Value printed void* barely moves: what remains (read on `sqlite-gcc-O2`, `lua-gcc-O2`,
`minigzip-gcc-O2`) is functions whose machine code computes no result (gcc's and clang's
interprocedural passes drop the return value of a static function nobody uses:
`sqlite3VdbeAddOp4Int` sets no `eax` on its fast path, `pagerUnlockDb` leaves only an indirect
call's result), and API functions whose every caller in the program ignores a constant or a
callee's result (`inflateReset` of zlib: `return -2` or a tail call). Printing them `void` hides
no computation (the second rule), so neither rule changes them: they are not the defect the rules
address. The three new *void printed with a value* are each a computation chain left in `rax` of
a `void` function (`sqlite-gcc-Os`: `freeCursorWithCache`, `vdbeChangeP4Full`; clang:
`unixepochFunc`): printing the value is what the rule asks for.

Before this change `clamp_sum<double>` printed `void` with a loop that computed nothing;
`parse_positive` (`small/cpp.cpp`, `0x39b0`) `void` too: it now prints `int32_t`, its only
caller using the result.

## 6. Verification

- `check_summary` (with `InterfaceContext::verify`, on the function after the call snapshots are
  narrowed and before the returns are): independent of how the summary was computed: every
  `EntryReg` used by a non-exit instruction, or by an exit in another register's slot, is in
  `reads`; every entry value an exit hands to code that may read it is in `reads`: in a tail
  call's slot of a register the tail callee reads (by its facts: a summary's, a prototype's,
  the assumption's or `opaque_summary`'s for an `Opaque` callee, the argument registers for an
  unknown one), among the callee-saved registers the stack stage took out of a tail call's
  snapshot as unchanged when the tail callee reads them, and in any slot of an unresolved jump;
  a register called preserved is visible at every return as its own entry value, or removed
  there by the stack stage, or never written; at a tail call the tail callee preserves it; no
  volatile register is preserved in a function with an unresolved jump; a result register that a
  return gives a plain value is not clobbered. So a summary that leaves out what its own exits
  hand on fails at the function itself (`tailcall hands entry rbx on unchanged to code that may
  read it (at 0x…)`), not one call up where a caller's value reaches a slot its callee was
  wrongly said not to read. What a premise (P1) says an unknown callee reads is not checked.
  An entry value used only through copies of its bits (truncations, extensions, extracts,
  inserts, block parameters) is read where the first copy of one of its bits meets any other
  use; a register whose every copied bit is overwritten by an insert first is not read (MSVC's
  `movzx ebx, r9b` of a by-value empty lambda in obs64, `bl` then overwritten by a comparison
  result in a loop before any read: the check had reported `trunc reads entry r9`).
- The frame checker (`fd_analysis::check`) between the stack stage's output and the interface
  stage's, with `independent_answers`: callees answer independently of their snapshot and do not
  write through pointers (a snapshot-hashing oracle would see a narrowed call as a different call).
- `tests/interface.rs`: every rule above in the IR text form, positive and negative, both ABIs
  (verified, checked, frame-checked on 32 states).
- `fast-decomp selfcheck` runs all of them per function.

## 7. Accuracy against the source

`scripts/sig.py SOURCE EXPORT` (open-decomp's signature-comparison method, so the numbers
compare: functions with a unique definition in the source and in the export, local clones
skipped). Unstripped builds, whole export (return demand on):

| Build | Compared | Parameter count equal / fewer / more | Void in the source printed with a value | Value in the source printed void | Result width agrees (both a value) | Pointer printed narrower than 64 bits |
| --- | ---: | --- | --- | ---: | --- | ---: |
| `sqlite-gcc-O2` | 1,435 | 1,341 (93.4 %) / 79 / 15 | 140 of 530 (26.4 %; 41.3 % before the leftover rule; without demand 84 %) | 9 (9) | 788 of 896 | 4 |
| `sqlite-clang-O2` | 1,559 | 1,452 (93.1 %) / 89 / 18 | 143 of 588 (24.3 %; 55.8 % before) | 33 (26) | 802 of 938 | 4 |
| `sqlite-gcc-O0` | 2,586 | 2,549 (98.6 %) / 32 / 5 | 225 of 944 (23.8 %; 38.1 % before) | 52 (49) | 1,474 of 1,590 | 5 |
| `lua-gcc-O2` | 654 | 638 (97.6 %) / 16 / 0 | 24 of 220 (10.9 %; 12.7 % before) | 7 (7) | 407 of 422 | 0 |
| `sqlite-pe-O2.exe` (with its PDB, `--pdb`) | 285 | 260 (91.2 %) / 11 / 14 | 20 of 47 (42.6 %; 78.7 % before) | 1 (1) | | |
| open-decomp (its last measurement) | 1,426–1,460 | 80–83 % | 44–45 % | | | 22 |

(In parentheses: before the leftover rule.) The value-printed-void cases that the rule added on
clang are compiler output: clang drops the return value of a static function nobody uses
(`sqlite3VdbeChangeToNoop`, `invalidateTempStorage`, `codeCompare` below), so the code returns
nothing there.

By evidence (`sqlite-gcc-O2`): parameter lists printed proven: 1,317 equal, 69 fewer, 8 more;
marked incomplete (`likely`): 24 / 10 / 7. Results printed proven void: 70, all void in the source;
value printed `likely`: 896 right, 140 void in the source; void (`likely`: demand or the leftover
rule): 320 right, 9 a value in the source.

The void functions still printed with a value (`sqlite-gcc-O2`, 140, read by hand: the first
thirty and every name): most are callbacks and API functions whose callers are not all known
(the `*Func`, `*Step`, `*Finalize` SQL functions of the `FuncDef` tables, `sqlite3_result_*`,
`sqlite3_str_*`), so demand cannot decide; they leave in `rax` a value at every exit that is a
scratch value of their last statement (`sqlite3_result_int`: `return 4;` is the `MEM_Int` flag
stored just before, `measureAllocationSize` the size it adds) or the result of a tail callee of
the same kind (`sqlite3_result_text` → `setResultStrOrError`, `deleteTable` → `sqlite3DbFreeNN` →
`sqlite3_free`), or `memcpy`'s result forwarded by a tail call (`sqlite3_str_append`). Nothing in
the code says these values are no results; they stay `likely` values. On Win64 (`sqlite-pe-O2.exe`, names from its PDB) the exported API functions have callers
return demand cannot see, so the leftover rule is most of what decides; parameter pointer recall
there went from 70.1 % to 68.7 % (302 → 296 of 431, precision 100 %): a parameter passed on only
through a register that holds a call's leftover on another path (`sqlite3_exec`'s `zSql` into
`sqlite3_prepare_v2`) is no longer a guessed argument, so it no longer borrows the callee's
pointer kind. Result pointer recall 7.4 % → 17.6 %.

What the disagreements are (read against `objdump -d -M intel` and the source, 38 cases):

| Class | Examples | Verdict |
| --- | --- | --- |
| parameter unused in the body (`UNUSED_PARAMETER`, interface methods, window-function callbacks) | `noopMutexAlloc`, `memdbUnfetch`, `memdbDl*`, `getPageError` (trailing `flag`), `nolockLock`, `sqlite3ExprWalkNoop`, `noopStepFunc`, `pcache1Init`, `total_changes`, `rankStepFunc` | nothing in the code says it exists: unable, and not an error (most of the 79 "fewer") |
| parameter only passed on to an indirect call untouched | `btreeGetPage(…, flags)` → `pPager->xGet`, `walBusyLock(…, lockIdx, n)` → `walLockExclusive` → `xShmLock`, `posixOpen(…, mode)` → `open`'s variadic slot with a non-constant flag | unable: the prepared-prefix rule ends before an untouched register; such lists are marked incomplete |
| a `va_list` passed on | `sqlite3VMPrintf(db, zFormat, ap)` | unable (same) |
| struct passed by value in two registers | `sqlite3AddColumn(Parse*, Token, Token)` printed with 5 | ABI, not an error (a type-stage question) |
| clang dropped a return value of a static function nobody uses | `codeCompare` (an exit returns without setting `eax`) | compiler; our "proven void" is what the code does |
| `void` function leaving a value in `rax` at every exit (a forwarded call result, a scratch value) | `vfsUnlink`, `sqlite3Dequote`, `pcacheManageDirtyList`, `sqlite3VdbeIntegerAffinity`, `sqlite3_result_subtype` | demand fixes those whose callers are all known (address-taken ones, `xDestroy` callbacks, stay) |
| `rax` and `xmm0` both written at every exit, `rax` chosen | `sqlite3MemRealValueNoRC`, `sqlite3_value_double`, `sqlite3_column_double` (forwarding it); with demand also `vdbeSorterGetReal` printed `void` (callers read `xmm0`) | our rule: a heuristic without types; the tie stays `likely` |
| result of an indirect call or of a callee with an undecided width | `pagerUnlockDb`, `sqlite3_msize`, `unixGetSystemCall` | unable: 64 bits |
| partial register writes merged across paths (`setne r9b` style, `insert` of a byte kept in a 32-bit use) | `sqlite3_soft_heap_limit64` (`rdx` counted) | the IR's bits really flow; conservative |
| our rule, since fixed | `sqlite3MutexInit(0->7)` (leftovers merged with entry values), `memIntValue`/`sqlite3Atoi64` (`r9` through a byte write), `sqlite3SelectNew` (stores of the arguments into a struct taken for `va_start`), `xmm0`–`xmm7` of every variadic function, `sqlite3_malloc` width through its tail call | fixed: likely marking stops at merges and at untouched forwards, bit-precise relevance, `va_start` needs the vector save area or the overflow area, save-area stores are no use, tail calls count for widths |

**Passed-on parameters and the list status** (exports of `main` at 720f557 and of this change,
compared function by function): functions whose list gained a parameter (passed-on parameters,
and the register positions now kept before a stack parameter, section 3), functions whose header
status changed (nearly all from `proven` to `at least these`: a summary that reads an argument
register its list leaves out, mostly the vector argument registers that calls inside a
call-graph cycle or unknown callees may read, premise P1), and call sites that print more
arguments than before (register outputs `/*out rdx*/ &v` included):

| Binary | Functions with a parameter more | Header status changed | Call sites with more arguments (functions) |
| --- | ---: | ---: | ---: |
| `sqlite-gcc-O2` | 4 | 1,263 of 1,646 | 34 (22) |
| `sqlite-pe-O2.exe` | 9 | 1,353 of 2,188 | 76 (59) |
| `lua-gcc-O2` | 1 | 375 of 778 | 12 (4) |
| `godot-win64.exe` | 2,588 | 74,089 of 137,813 | 3,312 (2,903) |

**Call sites against the source** (`sqlite-gcc-O2`, `sqlite-clang-O2`, `lua-gcc-O2`, unstripped:
every direct call printed in a function's body whose callee has a unique, non-variadic
definition in the source, `sig.py`'s rule; the printed argument count, register outputs not
counted, against the callee's parameter count): exact / too few / too many, at `main`
(720f557), at the first version of this change (61c5219, which printed the extra registers a
call sets for a callee whose list is "at least these"), and now:

| Binary | Sites | `main` | 61c5219 | now |
| --- | ---: | --- | --- | --- |
| `sqlite-gcc-O2` | 10,319 | 10,020 / 131 / 168 | 9,701 / 108 / 510 | 10,046 / 103 / 170 |
| `sqlite-clang-O2` | 9,543 | 9,192 / 147 / 204 | 8,835 / 131 / 577 | 9,204 / 120 / 219 |
| `lua-gcc-O2` | 3,416 | 3,287 / 38 / 91 | 3,264 / 33 / 119 | 3,291 / 34 / 91 |

At 61c5219, 342 sites of `sqlite-gcc-O2` went from exact to too many and 23 from wrong to
exact: of the extra values, 330 were variables of the caller, 41 its own entry registers
(`rcx`), 28 constants, 22 expressions and 11 `__unset(...)`; read against the machine code, they
were values the caller computed or kept for itself (`sqlite3Malloc(n)` with `n` also left in
`rdx`), so the extra registers are no longer printed. Now, against `main`: 27 sites of
`sqlite-gcc-O2` from wrong to exact (the passed-on `flags` of `btreeGetPage`, `getAndInitPage`
and `btreeGetUnusedPage`, the third parameter of `alterRtrimConstraint`) and one from exact to too
many (`sqlite3VdbeCreate` in `yy_reduce`, a call whose list the likely-facts check took back to
its argument registers); on `sqlite-clang-O2` 14 to exact, 2 exact to too many and 13 too few to
too many, all calls taken back by that check (`realAuthCheck(pParse, code, zArg1, ...)` now
prints its real arguments, followed by leftovers).

## 7c. Call arguments on stripped builds

`scripts/callsites.py SOURCE EXPORT UNSTRIPPED OUT.tsv` reads an export of a stripped build made
with `--addresses`, maps each called `sub_<addr>` to the unstripped twin's symbol and its source
definition (`sig.py`'s rule), and writes one line per site; `--compare OLD.tsv NEW.tsv` matches
the sites of two exports and counts the arguments lost by position (a site that printed `k`
arguments of a callee with `n` parameters and prints fewer than `min(k, n)`). `main` (2c3d285)
against this change, `sqlite-gcc-O2-stripped` and `lua-gcc-O2` stripped, whole exports:

| | `sqlite-gcc-O2-stripped` (10,317 sites) | `lua-gcc-O2` stripped (3,416 sites) |
| --- | --- | --- |
| exact / too few / too many | 10,046 / 101 / 170 → 10,229 / 54 / 34 | 3,291 / 34 / 91 → 3,402 / 8 / 6 |
| arguments missing / printed beyond the source's | 276 / 368 → 200 / 69 | 43 / 220 → 10 / 6 |
| true arguments lost | 0 | 0 |
| too many: a callee in the caller's call cycle (guessed list) | 137 → 9 | 90 → 6 |
| too many: a callee whose list is "at least these" (passed-on parameters a mutex's indirect call makes) | 19 → 19 | 0 → 0 |
| too many: a list taken back by the likely-facts check (every register) | 14 → 6 | 1 → 0 |
| without return demand (`--no-demand`: no presented call) | 10,019 / 127 / 171 → 10,035 / 127 / 155 | 3,287 / 38 / 91 → 3,289 / 38 / 89 |

The 9 and 6 sites still too many in a call cycle print the constants the call sets after the
callee's list (`luaV_execute(L, ci, 4)`'s guess shows what `rdx` holds; `statement(ls, 7)` in
`forbody`): the price of not losing `sqlite3InitCallback(&initData, 5, azArg, 0)`'s unused fourth
argument, which no IR evidence tells from them (the IR places a constant at its first use). The
54 and 8 too few are parameters the callee's own code never reads (`noopMutexAlloc`,
`lua_typename(L, t)` whose `L` is unused, printed `__noarg`) and parameters handed on to an
indirect call (`btreeGetPage`), as in section 7.

Indirect calls have no source truth. Of the 974 distinct indirect call sites of
`sqlite-gcc-O2-stripped`, 40 print fewer arguments (2,215 → 2,161) and none more. A sample of
twenty (seed 20261125, read against the machine code and the source): 17 exact (`main`: 15),
3 with registers set for something else (`xCachesize(pCache, n)` printed with 4 of which `main`
printed 5; `xFileControl(fd, 37, 0)` with 5; a mutex enter with 4 whose `rdx`, `rcx` hold
`setne` results), none missing an argument. The two fixed: `indexCellCompare`'s tail call
`xRecordCompare(nCell, pCell + 2, pIdxKey)` (the target and `pIdxKey` again in `rcx`, `r8`),
`pagerUnlockDb`'s `xUnlock(fd, eLock)` (the vtable in `rdx`). Of the 40 every one was read: all
remove the vtable, the target or a repeated value; `lua-gcc-O2`'s `(*f)(L)` calls of C functions
lose the `rsi` an earlier call left (`__unset(rsi)`) and the target.

The package's text counters (`main` 2c3d285 → this change before merging the next `main`,
aea40f7; occurrences and, in parentheses, functions; exports with `--addresses`, function
bodies only; the `__unset(` of Godot that remain are stack arguments, 60,910 in 2,755
functions):

| Counter | `sqlite-gcc-O2-stripped` | `lua-gcc-O2` stripped | `sqlite-pe-O2.exe` | `openttd-msvc.exe` | `godot-win64.exe` |
| --- | --- | --- | --- | --- | --- |
| `/*out reg*/` of calls | 828 (99) → 272 (85) | 721 (39) → 710 (36) | 1,063 (132) → 1,021 (125) | 5,097 (2,249) → 3,749 (1,597) | 16,461 (3,621) → 16,145 (3,542) |
| `__unset(` | 229 (87) → 73 (34) | 73 (30) → 36 (7) | 642 (141) → 277 (65) | 5,273 (2,292) → 976 (296) | 77,085 (12,944) → 60,910 (2,755) |
| `__noarg` | 0 → 136 (59) | 0 → 23 (16) | 0 → 422 (83) | 0 → 4,323 (2,033) | 0 → 15,470 (9,734) |
| `__clobbered_` | 2,663 (72) → 624 (65) | 478 (14) → 423 (9) | 1,501 (176) → 1,487 (176) | 2,284 (1,041) → 2,234 (1,013) | 21,215 (1,762) → 20,326 (1,692) |
| inputs named after a register | 274 (60) → 260 (52) | 110 (19) → 103 (12) | 806 (197) → 806 (198) | 2,188 (1,627) → 2,187 (1,627) | 10,530 (3,634) → 10,317 (3,502) |
| `/* likely */` calls | 3,259 (711) → 3,269 (716) | 749 (268) → 757 (272) | 4,829 (825) → 4,832 (825) | 15,177 (8,220) → 15,182 (8,223) | 150,445 (36,774) → 150,504 (36,771) |
| body lines | 186,569 → 183,771 | 33,700 → 33,578 | 238,763 → 237,104 | 2,007,957 → 2,000,411 | 12,969,738 → 12,923,043 |
| C tokens | 1,463,944 → 1,443,062 | 263,100 → 261,755 | 2,305,306 → 2,292,482 | 14,082,988 → 14,012,671 | 104,815,265 → 104,437,526 |

What remains of each:

- `/*out reg*/`: an output a computation, store or comparison reads (a pair result: `rdx` of a
  division helper, `xmm0` beside `rax`); the base of a partial register write the text narrows
  away but the statement tree still reads (Win64's `cvtsi2sd xmm0, rax` after a call: 551 of the
  1,021 of `sqlite-pe-O2.exe`; `setcc dl`); an argument of a later call; and on Lua the x87 state
  every call is said to write (`fpr0`–`fpr7`, `fpsw`, `fptw`: a callee's summary writes the x87
  data registers, ABI result registers) that the unlifted `fld` of `luaV_execute` reads: 510 of
  Lua's 710, a limit of the x87 model (X86.md), not of the calls. Read in the IR for
  `sqlite-gcc-O2-stripped` (what reads the output, through block parameters): `rdx` 97 a call
  argument, 65 a return snapshot, 60 a partial write's base; `rax` 14 / 11; `xmm0`/`xmm1` 25.
- `__unset(stack_…)`: a stack argument whose store is in a predecessor block or whose slot the
  code reads again after the call (gcc's `push rax; call; pop rax; pop rdx`): STACK.md section 5
  finds prepared stores in the call's block only, below the slots read after the call.
- `__noarg`: by design, every position a callee does not read and the call does not set
  (`sub_1452c1890(v2, a1, a2, __noarg, a4, v1)` on Win64).
- `/* likely */` grows by the presented calls, which keep the mark of the list they replace.

*What it costs.* A function whose first text could not present such a call and whose guess
prints otherwise is processed again (PIPELINE.md, "Calls inside a component"); the first design,
processing again every function whose guess differs from its callees' lists, cost +14 % of the
function phase's CPU time on `sqlite-gcc-O2` and +30 % on `lua-gcc-O2`. Measured now
(`bench --jobs 6`, `main` 5032642 against this change, alternating runs on a machine shared with
other work, minima): `sqlite-gcc-O2` CPU 1,669 → 1,675 ms (+0.4 %; an earlier, quieter
measurement gave +5 to +7 %), wall 442 → 457 ms; `lua-gcc-O2` CPU 395 → 446 ms (+13 %), wall 138
→ 188 ms: `luaV_execute` (50 ms of thread time) is processed again, its guesses of the
interpreter's calls into its own component printing other lists, and it is the last function of
the second pass; Godot CPU 111.4 → 112.9 s (+1.3 %), wall 27.1 → 29.7 s (two runs each), peak
RSS 1,082–1,147 → 1,037–1,181 MB. Not done: keeping the analysed IR of the functions with such
calls to present them again without lifting (most of the cost is the large interpreters' and
parsers' functions).

## 7b. Exits without a summary: exposure and cost

`cargo run --release -p fd-pipeline --example cycles -- FILE` prints, from discovery alone, an
image's call-graph cycles, the tail calls inside them, its tail cycles and how discovery found
their members.

Measured with `fast-decomp bench --json --jobs 6` (one run per binary, quiet machine), the
`cycles:` and `tail-cycle fixpoints:` lines (PIPELINE.md). *In cycles*: functions in a call-graph
cycle (their machine instructions); *tail cycles*: members of a tail cycle; then the sites by
kind (section 2, "Exits to code without a summary"): calls inside the component (premise P1),
tail calls inside the component outside the tail cycle (exact since the units are ordered) and
inside it (the fixpoint), direct calls and tail calls of an address that is no function entry
or of a function without a known summary (`unknown`: a call keeps the defaults, a tail call
takes `opaque_summary`), unresolved jumps of the lifted IR.

| Binary | In cycles (insts) | Tail cycles (insts) | Calls in component | Tail calls in component / in tail cycle | Unknown calls / tails | Unresolved jumps | Fixpoints: cycles, rounds (max), functions processed in rounds | Calls in cycles: callee reads a volatile / callee-saved register beyond the arguments |
| --- | --- | --- | --- | --- | --- | --- | --- | --- |
| `sqlite-gcc-O2` | 232 (93,134) | 10 (1,278) | 752 | 27 / 10 | 0 / 0 | 0 | 5, 13 (3), 24 | 431: 0 / 0 |
| `sqlite-pe-O2.exe` | 227 (104,464) | 6 (659) | 754 | 12 / 6 | 0 / 0 | 1 | 3, 9 (3), 16 | 454: 40 / 171 |
| `godot-win64.exe` | 1,770 (926,539) | 10 (5,514) | 6,392 | 102 / 11 | 5,425 / 0 | 232 | 4, 12 (5), 26 | 2,238: 74 / 490 |
| `openttd-msvc.exe` | 431 (63,449) | 3 (63) | 909 | 12 / 4 | 0 / 48 | 91 | 1, 3 (3), 7 | 597: 19 / 315 |
| `node` | 4,217 (1,084,452) | 73 (16,136) | 9,467 | 759 / 87 | 582 / 0 | 1,610 | 29, 85 (5), 187 | 6,443: 540 / 2,714 |
| `zig` | 25,892 (5,372,941) | 1,071 (118,785) | 73,971 | 11,490 / 1,853 | 17 / 0 | 12,337 | 149, 502 (5), 2,629 | 53,823: 38,091 / 48,448 |
| `bun` | 4,740 (1,697,442) | 1,772 (277,944) | 10,728 | 379 / 4,633 | 506 / 6,674 | 9,992 | 314, 1,225 (12), 5,653 | 5,624: 2,015 / 4,733 |

What the earlier design did with these: a tail call inside a component and an
unresolved jump's continuation were assumed to read only the argument registers (P1), and the
stack stage's removal of unchanged callee-saved registers from tail-call snapshots made a tail
callee's reads of them invisible. With the direct check of section 6 applied to that computation,
bun has 19,644 functions whose summary leaves out a register their own exits hand on (most:
`tailcall hands entry rbx on unchanged`, 13,581 with only that fix missing; unresolved jumps:
4,230); the routine check saw 137 of them, one call up, where a caller happened to put another
register's value in the slot. Those 137, by the code of the callee the failing slot leads to:
90 a callee that hands a callee-saved register on unchanged to a tail callee reading it (the
stack stage had taken it out of the snapshot; 63 of them confirmed by an experiment build with
only that fix off), 20 a callee with a tail call inside its component, 16 a callee with an
unresolved jump and 7 an unresolved jump in the failing function itself, 3 a tail call to an
address that is no function entry, 1 other. The P1 assumption at calls inside a component is not checked (a
premise): the last column counts how often the callees' final summaries read beyond it. Read by
hand on SQLite and Godot these are the summary's over-approximations (upper vector bits kept by
a partial write: `sqlite-clang-O2`'s 64 are `xmm11` and the like; callee-saved registers saved
in a frame slot kept in memory: `sqlite-pe-O2.exe`'s `xmm14`; every general register at an
unresolved jump), not arguments passed in a custom convention; on bun and zig they are mostly the
last kind.

**The alternatives.** (a) The opaque summary for every tail call inside a component (no
fixpoint, no ordering): reads every register handed on, also the callee-saved registers that go
round a cycle unchanged, and through the callers of the cycle everything above it (the
`a_tail_cycle_converges_to_what_its_members_read` test: `r12` read under (a), not at the
fixpoint). (b) The fixpoint over whole components, calls included: it would process every
function of a call-graph cycle in rounds, 43 % of SQLite's instructions (232 functions; Godot 4.8
%, node 10.8 %, bun 12.8 %, zig 19 %), at 2 to 3 processed rounds per member as measured on the
tail cycles (a round is the summary half of a function's processing, about 60 % of its thread
time): roughly +50 to +70 % of SQLite's function phase (inferred, not built); and the calls'
lifted IR changes from round to round, so the monotonicity argument above would not hold as it
stands. The design chosen orders the units of a component by their tail calls (no extra pass),
runs the fixpoint only over tail cycles (24 functions processed in rounds on SQLite, 5,653 on
bun), and keeps P1 for calls inside a component.

**What it does to the text and the time.** Main and this design (`bench --json --jobs 6`;
`scripts/noise.py` on single-file exports; times: the function phase, alternating runs on the
quiet machine, SQLite the fastest of 10 per run):

| Binary | Snapshot registers per call | Parameters proven / likely | `__clobbered_*` | Inputs read at entry (`entry_input`) | C gotos | Typed `this` | Text lines | Output bytes | Function phase wall |
| --- | --- | --- | --- | --- | --- | --- | --- | --- | --- |
| `sqlite-gcc-O2` | 8.676 → 8.676 | 1,602 / 44 → 1,604 / 42 | 2,663 → 2,663 | 266 → 266 | 4,119 → 4,119 | 0 → 0 | 184,768 → 184,762 | −0.02 % | 251.9–262.0 → 249.3–261.5 ms |
| `sqlite-pe-O2.exe` | 5.865 → 5.873 | 2,150 / 38 → 2,151 / 37 | 1,503 → 1,500 | 777 → 777 | 3,759 → 3,759 | 0 → 0 | 235,112 → 235,096 | −0.00 % | |
| `lua-pe-O2.exe` | 5.028 → 5.280 | 1,315 / 23 → 1,316 / 22 | 3,440 → 3,440 | 991 → 990 | 2,616 → 2,616 | 0 → 0 | 85,351 → 85,357 | +0.03 % | |
| `godot-win64.exe` | 4.187 → 4.204 | 136,807 / 1,006 → 136,810 / 1,003 | 21,092 → 21,125 | 10,481 → 10,486 | 167,939 → 167,923 | 49,176 → 49,178 | 12,787,353 → 12,787,541 | +0.01 % | 15.48–15.94 → 15.41–16.04 s |
| `openttd-msvc.exe` | 4.833 → 6.536 | 112,222 / 490 → 112,258 / 454 | 1,992 → 1,992 | 1,909 → 2,143 | 8,316 → 8,327 | 5,852 → 5,863 | 1,821,129 → 1,823,206 | +0.54 % | 2.65–2.66 → 2.61–2.71 s |
| `node` | 6.583 → 6.763 | 101,306 / 2,838 → 101,398 / 2,746 | 42,845 → 42,748 | 43,445 → 48,144 | 96,621 → 96,735 | 11,410 → 11,410 | 7,640,103 → 7,663,529 | +0.29 % | 10.23–10.24 → 10.22–10.58 s |
| `zig` | 9.246 → 10.104 | 183,545 / 5,301 → 183,920 / 4,926 | | | 488,959 → 489,271 | 31,775 → 31,791 | | +0.55 % | 30.2 → 30.4 s (one run) |
| `bun` | 8.413 → 9.410 | 85,090 / 2,703 → 85,188 / 2,605 | 83,455 → 82,848 | 130,294 → 135,558 | 155,303 → 155,818 | 0 → 0 | 10,921,230 → 10,938,387 | +0.77 % | 14.32–14.36 → 15.32–15.34 s |

On SQLite and Godot nothing measurable changes in time. Read by hand (thirty changed functions
of `sqlite-gcc-O2`, `sqlite-gcc-Os`, `sqlite-pe-O2.exe`, `lua-pe-O2.exe`): tail calls inside a
component now print their callee's parameters, proven, instead of the prefix guess
(`return sqlite3WalkExprNN(a1, a2);` for `sqlite3WalkExprNN() /* likely */`, `dbReallocFinish`,
`sqlite3WhereExprUsageFull`), so the jumper's parameters are used and typed (`sqlite3ExprDelete`'s
`a1` no longer unused) and result widths and pointer kinds come from the tail callee
(`sqlite3DbRealloc` returns `void *`); one loop of `lua-pe-O2.exe` structures differently
(`while` → `for (;;)` with the exit inside, same control flow) because its IR changed. The rest
is the cost of the unresolved-jump rule: a function with an unresolved jump reads every general
register it hands on, and every caller that does not touch a register before calling it hands
its own entry value on, up the call graph (OpenTTD: 41,904 summaries read more, mostly `r12`–`r15`
from MSVC switches whose table bound is unproven, snapshot registers per call +35 %; node: 14,800
summaries, 4,699 more declared inputs such as `uint64_t r15; // = r15 at entry` that the text
does not visibly use, since a call prints only its callee's parameters). Measured alternative,
not chosen: at an unresolved jump, a callee-saved register that still holds its own entry value
is not read (premise P1: unknown code uses callee-saved registers only to preserve them): OpenTTD
4.840 snapshot registers per call, node 6.695 — but bun's interpreter dispatch keeps its state
in callee-saved registers across such jumps, which that premise would get wrong.

(c) Fewer fragments in discovery: of bun's 1,772 tail-cycle members 1,591 are shared-code heads
(`SharedTail`: two functions reached their code, which discovery keeps as a function on purpose,
DISCOVERY.md "Function boundaries"), 173 pointer candidates and 8 call targets; 317 have one
jumper and no caller, but shared tails among them would be shared again by a merge, and zig's
858 such members are functions with their own unwind record. Not changed: the summaries are
sound without it.

## 7a. Where the time goes

Measured with temporary per-phase timers (not kept), `fast-decomp bench --jobs 6`, thread time:

| Phase of `analyze_interface` | `sqlite-gcc-O2` | `godot-win64.exe` |
| --- | ---: | ---: |
| `Cfg` | 4 ms | 0.22 s |
| `narrow_variadic_calls` | 5 ms | 0.59 s |
| exit classification | 6 ms | 0.37 s |
| sound `reads` marking and `read_set` | 31 ms | 1.55 s |
| `present` (calls 1.14 s, semantic marking 1.40 s, parameters and call results 1.19 s, the rest 0.98 s on Godot) | 74 ms | 4.71 s |
| `value_addresses` | 17 ms | 1.03 s (before the fix below) |
| `narrow_returns` | 0.5 ms | 0.03 s |
| re-simplification after narrowing | 4 ms | 1.37 s |

About 10 s of Godot's 22 s of `analyze` thread time is this stage (the rest is the stack stage
and its re-simplification). `value_addresses` looked at the edge arguments once per instruction
instead of once per block; fixed (output unchanged).

## 8. Limits

- A tail call's stack argument slot that the jumping function neither writes nor reads is
  printed as the jumper's own parameter, a slot handed on (`StackArgLoad::Frame`), when the tail callee has
  a summary; a jump of an import thunk to a prototype's stack parameters is not
  (`__unset(stack_30)`).
- A value the caller keeps for itself in a register at a callee's unread position (`mov rcx,
  r14` of a pointer also used later) is not told from one it sets for the call: the IR has one
  value for both registers; it prints `__noarg` (OpenTTD: 446 of the 1,323 `__noarg` left have
  such a move before the call, with the frame-address rule and before the filter on named
  values).
- Weak result candidates of functions reached only through pointers print `void` on MSVC code
  (section 5). A virtual method takes its slot's answer only where another implementation
  shows one; the call sites count only where the first pass knows the receiver's class (the
  class flow runs after return demand).
- A prototype of a recognised library function is not used to complete an "at least these"
  list (LIBID.md): the passed-on rules above work from the callers alone.
- "Does not return" is not proven for the C runtime's `abort` and `exit` family (DISCOVERY.md,
  "noreturn": their bodies return for other arguments), so the code after a call of the
  program's own fatal-error functions is still printed, and a function that returns from such
  a path with its callee-saved registers unrestored still writes them.

- Reads are noisy through unknown callees: an indirect call reads every argument register, so a
  function that passes its untouched entry registers to one (mutex hooks, `aSyscall` in SQLite)
  reads them all, and its callers pass theirs. Sound, and it keeps call snapshots near the default
  size on SQLite.
- Void functions that leave a value in `rax` at every exit are printed as returning it (`likely`)
  unless return demand says otherwise; demand needs every caller, so it runs in whole-program runs
  only, and a caller's use never makes a result proven (measured 83 % right on clang: leftovers
  in `rax` merged across paths).
- The summary's structural check (`check_summary`) does not look at the base of a partial register
  write (`insert`) taken directly from an entry register: whether its remaining bits matter is the
  bit-precise marking's question. Copies of an entry register's bits it follows bit by bit.
- No differential test lifts a caller twice (ABI default against resolver) under an oracle that
  runs the callee's own IR; validity rests on the structural check, the verifier and the frame
  checkers on every corpus function.
- Callee-saved registers not proven preserved (a save slot kept in memory, often because a
  frame-sharing cold fragment escapes the frame) are written, and every caller that does not save
  them inherits that (`sqlite-pe-O2.exe`: 70 such functions make 213 summaries write a
  callee-saved register).
- Records by value and `long double` make a prototype unusable (defaults).
- A call of another member of the caller's own call-graph component keeps the ABI's defaults
  (premise P1): its callee's summary is computed in parallel with the caller's. Its text shows the
  callee's parameters in a run with return demand (section 3), not in a run without
  (`--no-demand`, a selection, `decompile_one` of a large binary), whose texts print the guess. Measured after
  each run (`calls inside cycles` in the statistics, section 7b): the summaries of those callees
  read beyond the argument registers at a few percent of such calls on SQLite (upper bits of a
  vector register a partial write keeps, a callee-saved register saved in memory, what an
  unresolved jump's continuation may read: over-approximations, not values passed), none on
  `sqlite-gcc-O2`. A real custom convention in a recursion (hand-written code calling, not
  jumping, between labels) would be lost there; the fixpoint could cover calls too, at the cost
  measured in section 7b.
- An unresolved jump's continuation is assumed to read no vector register beyond the argument
  registers (the lifter lists the general registers only), no x87 or upper-YMM state, and no
  status flag; and to preserve the callee-saved registers (P1). The same holds for every exit:
  no flag is passed.
- A call's text shows the callee's parameters, not the other registers its summary reads: a
  fragment that takes a value in `rbx` from `mov rbx, rdi; jmp frag` makes `a1` a used
  parameter of the jumper, but the printed tail call does not say where it goes (presentation,
  `fd-emit`).
- Parameter types are widths and classes only; signedness and pointers are the type stage's.
- A result is one register. A function returning a pair (`rax:rdx`: an `__int128`, a structure of
  two words, Zig's error unions in `bun`) prints `rax`; what it computes into `rdx` for the
  result is left out of the text. `check_likely` compares only the first integer and vector
  result registers, so it does not see that (the routine check on `bun` before that choice: 888
  functions with a chain in `rdx` or `xmm1` at a return).
- A constant in an argument register counts as set for a call only when a call that changes the
  register lies between the constant's definition and the call (`set_again`): the IR keeps one
  instruction per constant, placed at its first use, so a caller's own `xor ecx, ecx` before its
  first call cannot be told from a constant `rep stos` leaves in `rcx`. Such a call counts for a
  passed-on parameter only beside a call that sets the register (`btreeGetPage`: 13 of its 15
  callers set `ecx`, two pass `0` before any call); a function whose callers all pass a constant
  that way keeps its "at least these" list. Telling them apart needs the defining machine
  instruction of the register's value at the site.
- A call of a callee whose list is "at least these" prints the callee's parameters; when the
  registers it leaves out hold a computation, the likely-facts check takes the list back to every
  argument register (EMIT.md section 9): in 349 functions of the corpus, a true but noisy text.
- A project's asserted signature replaces the result decision: an asserted `void` on a function
  whose code computes a result leaves that computation out (the header notes it only when the
  analysis proved the value).
