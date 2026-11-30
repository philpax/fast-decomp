# fd-analysis: the stack frame

`fd_analysis::stack` turns the machine frame of one SSA-form function (after `fd_opt::optimize`) into
facts and SSA values: which values are addresses in the frame, which frame slots exist, which of them
can become SSA values (promotion), which callee-saved registers are proven preserved, whether every exit
is balanced, what each call has in its outgoing argument area, which incoming stack slots the function
reads, and whether the function carries a stack protector. It never states something the code does not
do: what it cannot prove stays memory, stays in the snapshot, or is reported as unknown.

Code: `crates/fd-analysis/src/stack/` (`mod.rs` the pass and the slot decisions, `classify.rs` frame
addresses, `slots.rs` accesses, escapes, sites and slots, `live.rs` slot liveness and call bounds,
`promote.rs` renaming, `canary.rs`, `exits.rs` exits and call facts, `frame.rs` the `FrameInfo` data);
`src/lib.rs` the per-function driver; `src/check.rs` the frame-aware equivalence checker.

```rust
let mut scratch = AnalysisScratch::new();              // one per worker thread
let mut facts = Facts::default();                       // reused; `facts.frame` is the FrameInfo
let ctx = Context { stack: StackContext { canary: CanaryFacts { sources, is_check }, escape_rule } };
let stats = fd_analysis::analyze(&mut func, abi, &ctx, &mut facts, &mut scratch);
// the stage alone:  stack::analyze_stack(&mut func, abi, &ctx.stack, &mut frame, &mut stack_scratch)
```

`analyze` runs `analyze_stack`, then `fd_opt::simplify` when it changed something, then drops from
`FrameInfo` what simplification removed (`FrameInfo::retain_live`). The function is not compacted (the
ids in `FrameInfo` stay valid); the later interface and type stages slot in after the stack stage in
`analyze`. The crate is ISA-neutral: everything comes from `AbiDesc` (stack pointer, callee-saved
registers, shadow space, return address size), the function's sites, and `StackContext` (the canary
sources and the check functions of the image, supplied by the pipeline).

## 1. Model

**Offsets.** Every frame position is an offset from `entry_sp`, the stack pointer at function entry
(`EntryReg sp`): `[0, return_address_bytes)` is the return address; above it the caller's area (Win64:
the home area `[8, 0x28)`, then the stack arguments; System V: the arguments from 8); negative offsets
are this function's frame. Offsets beyond ±16 MB are not frame offsets (such arithmetic is `Derived`).

**Frame values.** Each SSA value gets one class, from an optimistic fixpoint over the function (like
sparse conditional constant propagation: parameters start at "not computed", classes only go down;
sweeps in reverse postorder until every parameter is the meet of its arguments, one or two sweeps on
real code):

| Class | Meaning | Produced by |
| --- | --- | --- |
| `Frame(entry, c)` | provably `entry_sp + c` | `EntryReg sp`; `add`/`sub` of a `Frame` and a constant; a parameter all of whose arguments are the same `Frame` |
| `Frame(aligned k, c)` | a realigned base plus `c` | `and(Frame(entry, c), -2^j)` (`and rsp, -32`): the base lies in `entry_sp + [c - 2^j + 1, c]`, a bounded unknown |
| `Indexed(base, c, nonneg)` | `base + c + x`, `x` a run-time index | `add` of a `Frame` and a non-constant (`lea rax, [rbp + rdx*4]`), then constants added (`- 0x10`); `nonneg` when `x` is a zero extension, masked non-negative, or a shifted zero extension |
| `Below(base, c)` | derived from the stack pointer, at or below `base + c` | `sub` of a run-time amount (`sub rsp, rax`), `and` with a negative mask, constants added after: a dynamic allocation (premise P8(d)) |
| `Derived` | derived from the stack pointer, offset not provable | any other pure operation of pointer width with a stack-derived operand; a parameter mixing different classes; a stack pointer written by an effect (`calldef`/`effectdef` of `sp`) |
| none | not derived from the stack pointer | everything else |

**Accesses.** A `Load`/`Store` whose address is `Frame(base, c)` is an access of `w` bytes at `c`; its
*entry-offset range* is exact on the entry base and widened by the base's interval on an aligned base.
A `Load`/`Store` through an `Indexed`, `Below` or `Derived` address is *unclassified* (it touches the
frame somewhere; counted in `FrameInfo::unclassified_accesses`).

**Escapes.** Every other use of a `Frame` or `Indexed` value is an escape: an operand of a call other
than the stack pointer of its snapshot (and the call target), of an unknown effect or an intrinsic, the
stored value of a store, a comparison, arithmetic yielding `Below`/`Derived`, an edge argument whose
parameter does not have the same class, a non-stack-pointer entry of a tail call snapshot, the address
of an unclassified access (an `Indexed` one). Not escapes: the stack pointer entry of a call, tail call
or return snapshot (that is how arguments are passed and balance proven); any entry of a `Return`
snapshot (after the return nothing of this activation runs); any entry of an `IndirectJump` snapshot
(the unknown continuation is handled by keeping every store that reaches it, section 3); a canary's xor
with a frame address (section 7). An escape has a location (the offset, or the constant part of an
`Indexed` address) and a *floor*: the lowest entry offset the escaping value can take: its offset for a
`Frame` or a non-negatively indexed address, unbounded otherwise (a signed index, arithmetic yielding
`Below`/`Derived`, an unknown effect that sees a stack value or writes the stack pointer, a call that
writes the stack pointer). A `Below` escape does not point into the fixed frame (P8(d)), and a
comparison accesses nothing: neither counts as located inside a slot for saved-register and canary
slots.

**Slots.** Accesses are grouped into *slots*: maximal sets of accesses whose entry-offset ranges overlap
transitively. A slot has a range (the hull), its accesses and a decision (section 3).

**Sites.** For every `Call`, `TailCall`, `Return` and `IndirectJump`, `s(X)` is the entry offset of the
stack pointer in its snapshot: exact on the entry base, an interval on an aligned base, an upper bound
for `Below`, unknown otherwise.

## 2. Premises

Promotion and store removal are not provable from the IR's semantics alone: a `mem=rw` call may write any
byte of memory. They rest on ARCHITECTURE.md's P4 (calls return with the caller's frame intact; the return
address slot is not accessed by the body) and P6 (accesses through pointers not derived from the stack
pointer do not touch non-escaped slots), and on two premises specific to the frame (P8 and P9 of
ARCHITECTURE.md):

- **P8 Frame ownership.**
  (a) *Arguments.* A callee reads and writes only its stack arguments, which occupy one contiguous range
  starting at the stack pointer of the call plus the shadow space, and (Win64) the shadow space itself;
  the caller does not read any of those bytes after the call (directly, or by passing them to another
  callee) before writing them again. Between the stores that prepare a call's stack arguments and the
  call, nothing but the caller's stores addressed from the stack pointer writes those positions: the
  outgoing area is the compiler's, no object of the program lies there, so a pointer the program
  computes (a field of `this`, an element of a local array) does not reach it (section 5).
  (b) *Compiler slots.* The slots where the function saves the entry value of a callee-saved register,
  and its stack-protector slot, are accessed by nothing but the function's own loads and stores: no
  pointer to a frame object, a dynamic allocation or an argument area reaches them, and a callee does not
  write them even where they lie in its shadow space (Win64 `__chkstk` is called right after the pushes).
  (c) *Escapes.* A pointer to a frame object may reach every other slot of the frame and of the incoming
  area: after an escape anywhere, no slot other than those of (b) is assumed private (rule **whole
  frame**, the default). The alternative rule **floor** assumes instead that it reaches only bytes at or
  above the escape's floor. It is offered for measurement and is *not* the default, because it is false
  for valid programs: a C++ pointer to a base subobject that is not the first (`f(&d.base2)`, then a
  `static_cast` back to the derived class inside `f`) and `container_of` on a stack-allocated node reach
  bytes below the escaped address.
  (d) *Dynamic allocation.* A stack pointer moved by a run-time amount (`sub rsp, rax`) moves down: the
  dynamic area and the outgoing area below it lie under the fixed frame.
- **P9 Stack protector.** The stack-protector check passes: at each check the canary slot still holds
  the value stored there, and the canary source the same value.

P8(a), (b), (d) describe what every compiler does: the outgoing area belongs to the callee, saves and the
canary are placed outside every object (reaching them is an overflow), `alloca` grows down. Hand-written
code that passes `rsp` to a callee as a pointer shows an escape or an unclassified access, and loses the
promotions that need the premises; hand-written code that reads its saved registers through a computed
pointer would violate P8(b).

## 3. Promotion and its validity argument

### Which slots are promoted (`mod.rs::decide`)

A slot is promoted when all of these hold, checked in this order; the first that fails is its memory
reason (`MemoryReason`):

1. it is on the entry base and does not overlap the return address (`ReturnAddress`), or it is a
   private aligned slot as described below (`Aligned` otherwise);
2. it is at most 64 bytes and every store writes exactly the slot's range (`Shape`). Loads may read any
   part: a narrower load becomes `trunc`/`extract` of the slot's value. Partial overlaps and mixed widths
   beyond that (a struct written by fields and copied whole, an `int` read as a `long`) stay memory;
3. the entry block has no predecessors (`EntryLoop`: entry values could not be merged);
4. it is not live after a call while (partly) below that call's stack pointer (`BelowCall`: the return
   address push and the callee's frame overwrite it). A call whose stack pointer is not provable (after
   a dynamic allocation) counts for every slot except a saved-register slot (rule 5): the registers are
   saved before the frame is allocated and the frame only grows down from there (P8(b), P8(d)), so the
   function's `mov rbx, [rbp+0x30]` after `_alloca` reads what it saved;
5. it is a *saved-register slot* (every store writes `EntryReg r` of one callee-saved `r`, its range is
   `r`'s width, no escape is located inside it): promoted under P8(b), whatever the escapes; otherwise An escape "located inside it" does not count when it is a frame address in a
   callee-saved register that a call's snapshot lists (`Escape::handed_on`): a callee whose summary
   reads `rbp` gets the caller's frame pointer, which MSVC's `mov rbp, rsp` after the pushes leaves
   pointing at the last register saved, and by premise P1 code uses a callee-saved register it
   did not set only to hand it back. (It stays an escape for every other slot.) A slot of this shape
   that is still not promoted is reported per exit that reloads its register from it
   (`ExitFrame::restored`), for the interface stage (INTERFACE.md section 2);
6. it is not live after a call while (partly) inside the call's shadow space (`BelowCall`), and
7. the escape rule allows it (`Escaped`): under *whole frame* no escape exists in the function; under
   *floor* the slot lies entirely below every escape's floor and no escape is unbounded.

"Live after a call" is the first liveness run (loads only, section "Liveness").

A straight-line IA-32 leaf with one aligned base, no frame escape or unclassified access, no
opaque or trapping operation, and a balanced return that returns no frame address may also promote
aligned locals. First group accesses by their widened entry ranges as usual. If a whole group is below entry SP and uses only
the aligned base, split it by exact relative overlap: alignment shifts all its accesses together.
A split slot still needs full-width stores and must not be live at entry. A group that might
alias an entry-base access stays in memory. This does not change call cleanup or treat the copied
return address in an aligned frame as an incoming word.

### Why the promoted values are the memory contents

Fix an execution and a promoted slot `S` with range `R`. Claim: at every load of `S`, the bytes of `R`
are what the renamed SSA form says (the value of the last store of `S` on the path taken, or the initial
contents).

- *No classified store of another slot writes `R`*: slots are maximal overlap groups, so another slot's
  ranges are disjoint from `R`.
- *No store through a pointer that is not derived from the stack pointer writes `R`*: P6, since `S` is not
  escaped: under the whole-frame rule no frame address escapes at all, under the floor rule `S` is below
  every floor, and a saved-register slot is protected by P8(b) whatever escapes.
- *No unclassified access writes `R`*: an `Indexed`, `Below` or `Derived` address comes from an escape;
  under the whole-frame rule `S` is then a saved-register slot (P8(b)); under the floor rule an
  `Indexed` access is above its floor (and `S` below it) and the others are unbounded escapes.
- *No unknown effect writes `R`*: one that saw a stack value or writes the stack pointer is an unbounded
  escape (same argument); one that did not is covered by P6.
- *No callee writes `R` in a way a later load sees*: by P8(a) a callee writes only its argument area and
  its shadow space. If `S` is live after the call, P8(a) puts it outside the argument area (the caller
  reads it before writing it), and conditions 4 and 6 put it above the stack pointer and outside the
  shadow space (a saved-register slot may lie in the shadow space: P8(b)). If `S` is not live after the
  call, every path to a load of `S` stores `S` first, so what the callee wrote is never read.
- *Code after an exit* does not run within this activation.

So `S` behaves like a variable written by its stores and read by its loads, and the renaming is the
classic SSA construction for such a variable, so each replaced load gets the value in memory. A narrower
load reads bytes `[k, k + w)` of the last stored value: `extract` at bit `8k` (little-endian memory).

**Initial contents.** A load of `S` reached by no store reads what was there at entry: below `entry_sp`
that is stale data of earlier calls, `undef.uninit` (the IR's "some value"); at or above
`return_address_bytes` it is the caller's data, and the canonical definition is one `load(entry_sp + c)`
placed right after `EntryReg sp` in the entry block (a *stack input*, section 6). Moving that load to the
entry is valid because nothing but `S`'s own stores writes `R` in between (the claim above), and a load
has no effect besides its value (the incoming area is mapped: it is the caller's frame).

### Which stores are removed

A store of a promoted slot is removed unless the value it writes can be read by something other than a
load of the slot, i.e. unless its definition (directly, or through the block parameters it flows into)
reaches, with no store of the slot in between:

- an `IndirectJump` (the continuation may be code of this function that reads the slot);
- a call `X` while the slot intersects `[s(X) + shadow, L(X))`, `L(X)` being the lowest start at or
  above `s(X) + shadow` of an exact slot live after `X`, capped at 0 (0 when `s(X)` is not exact, and for
  a `noreturn` call): the possible argument area. By P8(a) the argument area is one range from
  `s(X) + shadow` holding no slot read after the call, so it ends at or below `L(X)`. A saved-register
  slot is never an argument (P8(b));
- a tail call `T` while the slot intersects `[s(T) + return_address_bytes + shadow, ∞)`: the tail
  callee's stack arguments;
- with an unknown `s(X)` or `s(T)`, every slot except saved-register slots.

Nothing else can read the bytes: other slots' loads are disjoint; unclassified and foreign loads and
unknown effects are excluded by the same arguments as for writes; after a `Return` the frame below
`entry_sp` is dead and the incoming area is the caller's outgoing area, which the caller does not read
again (P8(a) for our caller). When the stack pointer itself is lost somewhere (a site whose stack pointer is
not a frame offset: dynamic allocation; an unknown effect on the stack; a call that writes the stack
pointer) the stores of saved-register slots are kept: their reloads might then happen through an
unclassified address, which reads the kept store. (`Below` also arises from pointer arithmetic on a local
array, an inlined `memcpy` stepping back; that is an unbounded escape, but the stack pointer is not
lost.)

### Liveness (`live.rs`)

Bitsets per block over the slots (gen/kill sets from one backward walk per block, then the usual
backward dataflow until stable). A load makes its slot live; a store kills its slot (it overlaps it:
exact for promotion candidates, whose stores all cover the slot; an under-approximation for memory slots
with partial stores, which can only raise `L(X)` and so keep more stores). Two runs:

1. loads only: `L(X)` per call and conditions 4 and 6;
2. loads and the sites' reads (a call reads its possible argument area `[s(X) + shadow, L(X))`, a tail
   call its arguments, an unresolved jump everything): where promotion needs block parameters, so that
   a store reaching such a site through a merge is seen there. (Found on `m-pe-O2.exe`: a store on one
   path into the argument area of a call after the merge, never loaded, was removed by the first
   version, which placed parameters only where loads needed them.)

`L(X)` comes from a static liveness: a path in the graph, not proven feasible. A load on an infeasible
path makes a slot look live and lowers `L(X)`. That cannot make a promotion wrong (loads are renamed
whatever `L(X)` is), only the removal of a store between `L(X)` and the true end of the argument area;
it needs a compiler to read, on a path that never executes, a slot that is an argument of the call: a
read of an uninitialised variable placed in the outgoing area. Liveness costs `3 × blocks × slots / 64`
words; above 4 M words it is not computed and the conservative answers are used (`StackStats::cut_off`:
no argument area is bounded, every slot is taken as live across every call).

### Renaming (`promote.rs`)

Near-linear SSA construction for many variables at once (Cytron et al.): dominance frontiers once; per
promoted slot the iterated frontier of its store blocks and the entry, pruned to blocks where the second
liveness run says the slot is live; one walk of the dominator tree with a stack of current definitions
per slot (one undo log). Loads are forwarded to the current definition (or replaced in place by
`trunc`/`extract`), stores become definitions, edges into blocks with new parameters get the current
definition as argument, each site marks the definitions it can read, and the marks are propagated
backwards through the parameters. Unmarked stores are removed; forwarded values are resolved in one
sweep over the function. Edges out of unreachable blocks (none after `optimize`) pass a fresh `undef`.

## 4. Saved registers, the frame pointer and balance (`exits.rs`)

After renaming, `push rbx … pop rbx` makes the `Return` snapshot's `rbx` the stored value, `EntryReg rbx`.
For each `Return` and `TailCall` and each callee-saved register of its snapshot whose value is
`EntryReg` of that register (looking through block parameters whose arguments all are, up to 64
values), the register is removed from the snapshot (IR.md "Narrowing") and recorded in
`ExitFrame::preserved`. It is *proven preserved* (`FrameInfo::preserved`) when that holds at every exit
and the function has no `IndirectJump`. An exit is *balanced* when its stack pointer is
`Frame(entry, return_address_bytes + return_pop)` (a `Return`) or `Frame(entry, 0)` (a `TailCall`).
A direct IA-32 callee can supply a cleanup amount when all returning exits are proven and agree.
The stack pointer
is then removed from the snapshot. An exit that is not provably balanced keeps its stack pointer and
gets an `unproven-stack` warning. Snapshot registers holding their own `undef.clobber` (left by a call,
not a result) are recorded in `ExitFrame::clobbered`; the interface stage decides results. A frame
pointer needs nothing special: after simplification `rbp` is a `Frame` value like any other, `leave`
restores the stack pointer from it, and the saved `rbp` is a saved-register slot. A stack probe
(`mov eax, SIZE; call __chkstk; sub rsp, rax`) is a constant frame once the pipeline's call resolver
says the probe preserves `rax`; until then `rax` after the call is a `calldef` and the frame is `Below`.

## 5. Call-site stack facts

For each `Call`: `s(X)` (`CallFrame::sp`, when exact), `L(X)` (`area_end`) and the *prepared stack
argument* candidates. Each position `s(X) + shadow + k * abi.stack_slot_bytes` below `L(X)`
(`k` < 16) can name the store that reaches the call there (`reaching_stores`, reaching definitions over the outgoing area). A backward
walk from the call over every path ends, on each path, at the first of:

- A store of up to eight bytes starting at the position can supply the value. On IA-32 an
  eight-byte store spans two words and can supply one wide argument.
- A store overlapping the position without supplying a value there leaves that position unresolved.
- a call or unknown effect: no candidate (P8(a): a callee writes its own argument area, which
  may include the position), except for the IA-32 proof below;
- the entry: no candidate.

The position has a candidate when every path ends at the same store, which then dominates the
call (the store may be in an earlier block: `f(..., c ? a : b)` stores nothing in the call's
block when both arms store the same value earlier). Different stores on different paths give
none (the value is a merge the IR has no instruction for). Stores through any other address
(a pointer that is no frame address, a frame address whose offset is not provable) do not end the
walk (P8(a)): MSVC schedules `this->field = 0` between the argument stores and the call. A walk
looks at 64 blocks at most; it is made only for positions some store of the function writes. The
candidates are recorded in position order with gaps (a position the callee does not read needs no
store); `StackArg::only_argument` says the slot is never loaded and no escaping frame address
points into it, so the store would be dead if it were no argument. A slot live after the call
(read again) is above `L(X)`: by P8(a) no argument of it.

On IA-32, one intervening returning direct call at the **same exact stack offset** can be crossed
within the consumer's block. The caller must have no frame escapes, unclassified accesses or opaque
intrinsics, and the argument words must lie below caller entry SP. The intervening call must have a
proven machine summary of a balanced, zero-pop leaf (`Summary::stack_neutral_leaf`). Its body,
checked before frame promotion, accesses its stack only below its own entry SP, has no other stores
or opaque effects, and does not escape a stack-derived address (including in a return register).
The return-address push and all its stack accesses are then below the pending words, and none of
those words are popped (P4/P8).
Reads through non-frame pointers cannot observe the pending private words (P6). Neither a read
extent of zero nor a cleanup amount of zero alone proves this: a callee could write an incoming
word without ever reading it, or use a pointer into an escaped caller frame. Missing or weaker
facts leave the call barrier in place. This exception does not apply to x64, tail calls or the
relative-position walk.

A call without an exact entry stack offset (for example after `alloca`) has relative positions
(`CallFrame::relative`): the offsets `shadow + k * abi.stack_slot_bytes` from the call's stack
pointer. On IA-32, constant displacements from a shared SSA base also prove relative positions
(e.g. `[v - 4]` at a call with `esp = v - 8`). The IA-32 relative walk stays in the call's own
block and stops at an effect or a store whose address cannot be proved relative to the same
base. It neither infers an entry offset nor determines what the callee pops. The relative stores
stay in the text.

These stores stay in the IR (they are observable by the rule of section 3). The interface stage
decides which are arguments.

Measured (positions a printed call needed and did not find, by reason, from the three MSVC
games' whole exports, OpenTTD / GZDoom / OpenRCT2): before this walk `__unset(` printed 746 /
901 / 7,391 times; the walk past stores through other pointers and into earlier blocks took that
to 526 / 598 / 6,044; positions the callee lists but does not read (`ParamShape::stack_unread`,
printed `__noarg`, INTERFACE.md) to 498 / 581 / 4,329; relative positions to 433 / 518 / 4,101.
What remains: different stores on different paths (231 / 191 / 411 positions), a tail call's
position the jumping function neither writes nor reads (its own incoming argument, handed on
unchanged: 3,319 of OpenRCT2's, the track-painting functions that adjust a register and jump;
INTERFACE.md section 8), positions the callee reads that the caller never writes, a store that
covers part of the position (25 on GZDoom), and calls of import thunks that jump with their
caller's stack arguments (139 on OpenTTD).

For each `TailCall` made at the entry stack pointer (`FrameInfo::tail_calls`): the callee's stack
arguments are the function's own incoming argument slots (`entry_sp + return_address_bytes + shadow +
k * abi.stack_slot_bytes`), so the record is that of a call made one return address higher, and its candidates are found
by the same walk: a slot the function did not write still holds its
own incoming argument, which the interface stage prints from the slot's entry load
(`sub_140972250(v10, v11, a3, a4, v6, v7); return;` for MSVC's stores into `[rsp+0x28]` and
`[rsp+0x30]` before `jmp`; until this record the text printed the stores and then
`__unset(stack_28), __unset(stack_30)`). The stores are left out of the statement list: after the jump
nothing of this function reads the slots.

## 6. Stack inputs

Slots at or above `return_address_bytes + shadow_space` are incoming stack arguments; on Win64 the slots
in `[8, 0x28)` are the home area, where unoptimised code spills its register arguments: ordinary slots of
this function once written. A promoted input slot read before any store gets the canonical entry load of
section 3, listed in `FrameInfo::inputs` with offset, width, area and that load (`StackInput::load`); a
memory input slot live at entry is listed with no load (its loads stay where they are).

On IA-32 an exact incoming address passed to a call can expose a word without a direct load. A
backward walk checks which bytes of its containing four-byte word can still hold their entry value
at the escape. If a reachable path has such bytes and no existing input overlaps the word, the
interface shows a `likely` parameter. This binds the address to caller-supplied storage without
claiming to know the callee's access width. A definite overwrite on every path needs no input.

When a join loses the exact address of an IA-32 load, a bounded replay of individual entry prefixes
can witness a read of the first incoming word. The same prefix must supply both the exact address and
an untouched word: calls, opaque effects and stores that may overlap it stop the replay. The join
itself is not reclassified. This gives a `likely` parameter, not a read extent or a stack cleanup
fact. A direct caller can show the word only when a definite local store prepares it; the store stays.

## 7. Stack protector (`canary.rs`)

Only with `StackContext::canary` facts (`sources`, `is_check`); without them nothing happens. All or
nothing per function.

- *Canary value*: a 64-bit `load` of a source: `Tls { base, offset }` (System V: `load(fs_base + 0x28)`),
  `Global(a)` (`load(a)`: `__security_cookie`, `__stack_chk_guard`), `Indirect(a)` (`load(load(a))`:
  mingw's `.refptr.__stack_chk_guard`). It may be xored with an exact frame address (MSVC xors with
  `rsp`, mingw-clang with `rbp`; `Canary::mask`); that xor is not an escape.
- *Canary slot*: one 8-byte slot on the entry base, every store a canary value of one source with one
  mask, no escape located inside it.
- *Check, branch form* (gcc, clang, mingw): `branch (eq|ne a, b)`, one side a (masked) load of the slot,
  the other a canary value of the same source; the failing edge leads to a block of parameters and pure
  instructions, a `noreturn` call whose static target satisfies `is_check`, and `unreachable`. Besides
  the comparison the two sides may only meet in `a - b` or `a ^ b` (gcc's `sub rdx, fs:0x28; jne`
  leaves the difference in `rdx`): those become 0 (P9). The branch becomes a jump along the passing edge.
- *Check, call form* (MSVC): a call of a check function whose first integer argument is a masked load of
  the slot and whose projections are all unused. Removed. (With today's lifter the call has ABI
  clobbers and `rax` after it is often read; such a check is not removed until the pipeline supplies the
  check function's real register effect.)

When every load of the slot is in a recognised check, the checks and the slot's stores are removed, the
loads of the slot and of the source become unused and go (P7), the slot is reported as `Canary`, and the
analysis restarts on the changed function. Anything else leaves the code as it is (a canary slot whose
address is taken elsewhere: 2 of 528 functions of `sqlite-gcc-O2-distro`).

## 8. `FrameInfo` (`frame.rs`)

Plain data, cleared and refilled per function; instruction ids refer to the function after `analyze`.

| Field | Meaning |
| --- | --- |
| `frame_size` | bytes from `entry_sp` down to the lowest provable stack pointer at a site or the lowest entry-base slot |
| `dynamic` | the stack pointer is not provable somewhere (unclassified accesses, or a site whose stack pointer is not `Frame`) |
| `aligned_bases` | realigned bases: the `and` instruction and the entry-offset interval `[lo, hi]` of the base |
| `slots` | every slot (`Slot`) by base and offset: `base` (`Entry` / `Aligned(k)`), `offset`, `size`, `kind`, `area` (`Local`, `ReturnAddress`, `Home`, `Incoming`), `loads`, `stores` (static counts before promotion), `outgoing` (a call has a prepared stack argument in it) |
| `Slot::kind` | `Saved(r)` (promoted saved-register slot), `Canary` (removed protector slot), `Promoted` (SSA values now; its kept stores are the observable ones), `Memory(reason)` (its accesses stay; the emitter names it as a local) |
| `escaped`, `escape_floor` | some frame address escapes; the lowest floor (`None`: unbounded, or no escape) |
| `unclassified_accesses` | loads and stores through `Indexed`/`Below`/`Derived` addresses |
| `preserved` | callee-saved registers equal to their entry value at every exit (no `IndirectJump`) |
| `exits` | per `Return`/`TailCall`: `inst`, `tail_call`, `balance` (`Balanced` and removed / `Offset(d)` / `Unknown`, kept), `preserved` (removed from that snapshot), `clobbered` (`undef.clobber` entries) |
| `balanced` | every exit is balanced and there is one |
| `calls` | per `Call`: `inst`, `sp` (exact entry offset), `args` (range into `stack_args`), `area_end` (`L(X)`) |
| `stack_args` | prepared stack argument candidates: `offset`, `size`, stored `value`, the `store` (kept) |
| `inputs` | stack inputs: `offset`, `size`, `area`, canonical `load` (promoted) or `None` (memory) |
| `canary` | `offset`, `checks` removed, `source`, `mask` |
| `premises` | `call_frame` (P4/P8(a): promotion in a function with calls, or an IA-32 argument reaches across a call), `compiler_slots` (P8(b): saved slots promoted with an escape or a call), `escape_floor` (P8(c), floor rule used), `protector` (P9) |
| `diagnostics` | `unproven-stack` warnings for unbalanced exits |

`StackStats` counts accesses promoted / memory / unclassified, slots, loads replaced, stores removed and
kept, parameters added, escapes, canaries, `changed`, `cut_off`.

## 9. Verification

- **Rules** (`tests/stack.rs`, `tests/frames.rs`): every rule and refusal in the IR text form (x86-64
  registers): saved registers, spills across calls, loops, uninitialised reads, narrow loads, mixed widths,
  partial overlaps, escaped struct fields (`s.a = 1; s.b = 2; f(&s)`), both escape rules, frame pointer
  and `leave`, unbalanced exits, red zone, live below a call, outgoing arguments on both ABIs, the Win64
  shadow space, home-area spills, stack inputs, a store reaching a call through a merge, canaries of gcc,
  clang, mingw-clang and MSVC (and refusals: no context, wrong check target, slot read elsewhere, used
  call result), realigned frames, dynamic allocation, a stack probe, unknown effects on the stack,
  escapes after the accesses, indexed arrays, tail calls with stack arguments, unresolved jumps, an
  entry with predecessors, a variadic register save area, `noreturn` calls, clobbered registers at
  exits. Every case is verified and run through the checker below on 64 states.
- **Random programs** (`tests/random.rs`): `fd_opt::gen` programs (pushes, pops, `sp`-relative spills,
  calls) of both shapes through `optimize` and `analyze`: no panic, verifier, checker. 400 per shape by
  default; 30,000 per shape with `FD_STACK_RANDOM=30000` (release): no failure, 31,085 accesses promoted,
  359,988 runs compared, 28 s.
- **Corpus** (`tests/corpus.rs`, `FD_CORPUS`): every function of the small binaries and `lua-gcc-O2`
  under both escape rules: verifier and checker clean. `examples/stack_corpus.rs` measures (section 10).
- **V3, the frame checker** (`check.rs`). `fd_opt::equiv` knows nothing about the frame, so the check
  has its own oracle and harness: the entry stack pointer is a stack address far (64 MB) from every other
  register value, so no unrelated pointer aliases the frame by chance; stores into that window are not
  compared, but the callee's view of the stack is: at every call the oracle reads the call's possible
  argument area `[s + shadow, L(X))` and, with scribbling (odd runs), the 64 bytes on both sides of every
  pointer argument (only above it under the floor rule), records a hash of what it read, and then
  overwrites those bytes, the argument area and the shadow space (what P8 lets a callee write), never a
  saved-register or canary slot or a canary source (P8(b), P9). Both runs' records must be equal, as
  must the traces (`common_registers_only`, `dropped_clobbers`). Before each run the saved-register slots
  and the canary slot are preseeded with what the original stores there, so that a load the function
  makes through an unclassified pointer that strays onto them (an out-of-bounds read on random inputs,
  excluded by P8(b)) reads the same in both versions. Calls of check functions are not compared, and a
  run is not compared (but counted) when the analysed version evaluates an `undef.uninit` (the original
  read stale memory), the original's stack protector fires (the random inputs overflowed a buffer), or
  the original stores into a saved-register or canary slot a value other than the one preseeded there
  (its own stores there write exactly that value, so the store went through a pointer the random
  inputs drove out of its object: P8(b) excludes it, and the promoted version, which no longer
  writes the saved value back, would read the stray bytes; OpenRCT2's brotli
  `BrotliBuildCodeLengthsHuffmanTable` indexes an array by input bytes the random states make 255).

  What it can detect: a load forwarded from the wrong store or across a write the premises allow (a
  callee writing its argument area, shadow space or an escaped object; a merge missing a parameter); a
  removed store that a callee, a tail callee or a later load would read; a wrong narrow extract; a
  wrongly narrowed snapshot or balance claim (the snapshot value differs); a canary rewrite that changes
  anything else. What it cannot: whether the premises hold (its callees obey them by construction);
  liveness claims on paths the random states never take; a callee reading more of its argument area
  than `L(X)` (the bound is the analysis' own); aliasing that needs a pointer value equal to a frame
  address (excluded by construction); and, like all of V3, it is evidence on sampled states, not proof.

## 10. Measured on the corpus

`target/release/examples/stack_corpus --check 4 --reasons FILE` (discovery, lift, `optimize`,
`analyze`, verifier, checker with 4 states per function; godot with a 6 GB memory cap with 2
states). One thread, CPU time; the machine was shared.

| Binary | Functions | Fully proven | Accesses promoted / memory / unclassified | Floor rule: promoted | With escape | IR after analyze | `analyze` M machine insts/s (% of `optimize` time) | Checker: violations / differences / runs |
| --- | --- | --- | --- | --- | --- | --- | --- | --- |
| `small/m-gcc-O2` | 34 | 33 (97.1 %) | 49.1 / 47.3 / 3.6 % | – | 3 | 1,896 → 1,478 (−22.0 %) | too small to time | 0 / 0 / 136 |
| `small/m-gcc-O0` | 36 | 35 (97.2 %) | 75.7 / 24.3 / 0.0 % | 89.5 % | 3 | 2,048 → 1,382 (−32.5 %) | too small to time | 0 / 0 / 144 |
| `small/m-clang-O2` | 29 | 28 (96.6 %) | 78.0 / 22.0 / 0.0 % | – | 3 | 1,860 → 1,365 (−26.6 %) | too small to time | 0 / 0 / 116 |
| `small/m-pe-O2.exe` | 561 | 548 (97.7 %) | 48.0 / 40.1 / 11.9 % | – | 131 | 102,479 → 86,107 (−16.0 %) | 1.71 (37 %) | 0 / 0 / 2,244 |
| `bin/sqlite-gcc-O2` | 1,646 | 1,596 (97.0 %) | 39.8 / 59.4 / 0.8 % | 57.5 % | 415 | 497,113 → 459,945 (−7.5 %) | 1.35 (57 %) | 0 / 0 / 6,436 |
| `bin/sqlite-gcc-O0` | 2,678 | 2,676 (99.9 %) | 55.6 / 44.2 / 0.2 % | 67.5 % | 516 | 441,352 → 361,371 (−18.1 %) | 1.77 (56 %) | 0 / 0 / 10,584 |
| `bin/sqlite-clang-O2` | 1,640 | 1,576 (96.1 %) | 46.7 / 52.4 / 0.9 % | 49.2 % | 401 | 589,721 → 546,376 (−7.4 %) | 1.36 (48 %) | 0 / 0 / 6,468 |
| `bin/sqlite-pe-O2.exe` | 2,188 | 2,111 (96.5 %) | 50.7 / 46.7 / 2.6 % | 53.7 % | 528 | 641,471 → 561,448 (−12.5 %) | 1.45 (59 %) | 0 / 0 / 8,604 |
| `bin/lua-gcc-O2` | 778 | 748 (96.1 %) | 70.7 / 28.6 / 0.7 % | 75.6 % | 149 | 106,058 → 93,073 (−12.2 %) | 1.25 (69 %) | 0 / 0 / 3,104 |
| `bin/sqlite-gcc-O2-distro` | 2,150 | 2,034 (94.6 %) | 41.2 / 58.1 / 0.7 % | – | 530 | 636,273 → 569,262 (−10.5 %) | 1.24 (58 %) | 0 / 0 / 8,347 |
| `big/godot-win64.exe` (*) | 138,419 | 128,592 (92.9 %) | 30.7 / 62.4 / 6.9 % | – | 51,933 | 35,532,084 → 30,894,049 (−13.1 %) | 1.70 (60 %) | 0 / 0 / 274,574 |

(*) godot was measured with the build before `Indexed` addresses existed (they lift a few saves on
other binaries out of "slot in memory"); the floor column comes from a run of the same build (`--floor`).
`analyze` includes the re-simplification; it costs 37 to 69 % of `optimize` on every binary large
enough to time (target: below 100 %). Runs not compared because of an uninitialised read or a fired
protector: 0 to 253 per binary (2,264 on godot).

*Fully proven*: every callee-saved register proven preserved and every exit balanced. The others, by
first reason:

| Binary | noreturn (no exit) | unresolved indirect jump | exit stack pointer unknown (dynamic) | exit at another offset | callee-saved not proven |
| --- | --- | --- | --- | --- | --- |
| `m-*` (each) | 1 (`_start`) | 0 | 0 (`m-pe`: 10) | 0 | 0 |
| `sqlite-gcc-O2` | 10 | 40 | 0 | 0 | 0 |
| `sqlite-gcc-O0` | 2 | 0 | 0 | 0 | 0 |
| `sqlite-clang-O2` | 9 | 52 | 0 | 0 | 3 |
| `sqlite-pe-O2.exe` | 13 | 52 | 10 | 0 | 2 |
| `lua-gcc-O2` | 26 | 4 | 0 | 0 | 0 |
| `sqlite-gcc-O2-distro` | 68 | 48 | 0 | 0 | 0 |
| `godot-win64.exe` | 1,319 | 4,923 | 275 | 2,966 | 344 |

*Unresolved indirect jump*: tail calls through pointers (`sqlite3_mutex_enter` jumps through
`sqlite3GlobalConfig.mutex`), which discovery leaves unresolved; no register can be claimed preserved.
*Exit stack pointer unknown*: Win64 functions with a stack probe (`call ___chkstk_ms; sub rsp, rax`, 10
in each mingw binary) until the pipeline's resolver says the probe preserves `rax`, and `alloca`. *Not
proven*: a save slot also accessed otherwise (`lock or [rsp], 0` on the saved `rbp` in mingw code);
the 3 clang functions (`balance`, `vdbeSorterSort`, `rowSetEntrySort`) were not investigated further.

Canaries: `sqlite-gcc-O2-distro` (`-fstack-protector-strong`) has 528 functions calling
`__stack_chk_fail`; 526 protectors were recognised and removed, the 2 others take the canary slot's
address elsewhere. The other corpus binaries have no protector.

What stays memory, measured: escaped slots dominate, then *partial overlap / mixed widths*, which on
inspection are struct locals (`Mem` objects in SQLite initialised field by field and copied with 16-byte
moves) whose address also escapes; a finer slot model would not promote them under the whole-frame
rule. The floor rule would promote 2.6 (clang) to 17.7 (gcc `-O2`) more points of the accesses; it is
not the default (section 2).

## 11. Limits

- Escapes are flow-insensitive: a local whose address escapes after its last use stays memory.
- No slot model inside a slot: a struct with field stores and a whole-copy load stays memory, as does a
  slot written narrower than it is read.
- Aligned-base slots outside the private IA-32 leaf case above stay in memory; a frame address stored
  to a slot and reloaded (gcc's DRAP in realigned `main`) is an escape.
- A canary is recognised only in the shapes of section 7; a protector with a canary slot whose address
  escapes stays.
- MSVC's `__security_check_cookie` is removed when the pipeline supplies its register effect (by
  name, or for a statically linked one recognised by its `cmp rcx, [cookie]`, MSVC.md: OpenTTD
  3,726 of 3,829 protectors); MSVC's `__chkstk` preserves `rax` by its own summary (all 78 callers
  in OpenTTD have a constant frame). A cookie slot whose address is also the end of a frame
  array escapes and stays (103 in OpenTTD).
- The asynchronous zone below the stack pointer is checked only at calls (compiled code keeps nothing
  below `rsp - red_zone`).
- Liveness has a size cut-off (section 3); `holds_entry` looks at 64 values at most.
- On godot, 2,966 functions have a tail call whose stack pointer is not `entry_sp` (and so are not
  fully proven): on inspection (`0x140021850`) a jump from a cold fragment into the middle of the
  fragment region, still on the caller's frame, which discovery made a separate function: a
  discovery boundary to fix there, not a stack fact.
