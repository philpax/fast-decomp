# Just Cause 2 IA-32 validation

Use the [MSVC x86 target and reference cases](https://gist.github.com/philpax/d2114dc6e276c6e86dd1cf7248bc7d3b) to measure the decompiler's output quality on Just Cause 2. Correct stack positions and call arguments come first. Compare the output with linked instructions and known signatures, record any uncertainty, and add focused regressions for the behavior each change corrects. The reference's source matches provide ground truth for this comparison.

## Initial acceptance targets

| Area | What to compare |
| --- | --- |
| Call argument ownership | `0x005239a0`, `0x00642110`, `0x00abf6c0`, `0x00ac0450`, `0x00ac1420`, `0x00ac4bd0`. Follow each push or store to the intended call and check the independently established callee purge. |
| ESP across calls | `0x0049bf40` and `0x00c31310` combine caller cleanup across calls. `0x00ac1960` and `0x0040aa70` address arguments through a moving ESP. Check every stack read and the resulting arguments. |
| Register inputs and returns | Use the linked register reads for the custom static functions (`0x00aaa120`, `0x00bb00d0`, `0x00bd7520`, `0x00c09f90`) and the source-matched signatures from the reference for ordinary conventions. Check both EDX:EAX words and the hidden result pointer separately. |
| Aligned frames | Check argument recovery through EBX and locals through the realigned EBP at `0x00831ac0`, `0x00996290`, and `0x009c4610`. |
| x87 | Start with the SSE-to-ST0 bridge and its caller. Check x87 stack and 80-bit value behavior against the CPU before relying on emitted arithmetic. |
| Switches, RTTI, and exception metadata | Check bounded direct and two-level switch targets. Compare PE32 absolute-pointer RTTI, adjustor thunks and registered exception frames with the supplied anchors. |

A `ret n` describes cleanup for a return at a proven stack height. Unknown indirect cleanup stays visible until the analysis can justify the purge. A source signature helps judge the output. The linked code determines how a private function actually receives its inputs.

## First game comparison

A shared resident baseline captured 133 decompile and disassembly pairs, 128 at exact function
starts. Of the first ten stack cases, eight have exact starts. The other two, `0x00ac0450` and
`0x00ac4bd0`, are included in graphs rooted at unwind actions. Each action loads ECX with an
address in its parent's EBP frame and jumps to the real function. Compare those boundary errors
separately from missing arguments inside correctly discovered functions. The narrow VC8 unwind
parser now uses validated MSVCR80 `__CxxFrameHandler3` metadata to seed each destructor and its
unwind stub separately. The game probe runner improved from 30/32 to 32/32 exact starts.

The first identity-bound PE32 import cases make the frameless function at `0x0040aa70` recover
one incoming word and all three call argument lists, verified against disassembly. It previously
had four unknown-stack diagnostics. The emitted likely result still differs from the matched
`void` signature. The other named stack cases still need their own checks. The resident protocol
now reports the configured `windows-x86` ABI instead of labeling it `sysv`.

At `0x00aaa120`, ESI and EDI are in the sound read set and the resolved callers' snapshots.
The baseline omits them. The updated signature and both calls show the physical inputs by
register. `0x00c09f90` likewise shows its EAX, ESI, and EDI dependencies. At `0x00bb00d0`,
loads through entry EAX, ECX, and `[ESP+4]` make all three physical inputs visible even without
a resolved direct caller. The x87 result at that address still has no logical ST(0) signature.
At `0x007de175` the
call now keeps the third prepared word inside `0x005c5100`'s proven `ret 0xc` purge. The
callee still has two read parameters. The displayed `__stdcall` is likely, while the 12-byte
purge is proven. Project signatures can instead supply an asserted convention. Win32 project
record layouts also accept numeric `#pragma pack` and restore the active alignment on `pack(pop)`.

The real static cookie check at `0x00a9d4b0` gets one ECX input, a zero purge, and no result when
the PE32 cookie address, exact passing path and nonreturning failure path match. The call at
`0x00991f0f` takes one argument with no unknown ESP output. The MSVCR80 `sprintf` call at
`0x00991f01` now has a proven zero purge and two fixed arguments. `_snprintf`, `vsprintf_s`,
and `memset` also get their fixed arguments and zero purge from verified import identities.
This resolves `0x00ac0f20`'s 12-byte callee purge and its edge in the initializer at `0x00ac1380`.
The literal `%s` at `0x00ac0f33` and `%d` at `0x00991f01` each bind one additional stack word.
The format-specific proof limits recovery to operands required by the parsed format. Unsupported
formats leave the variadic tail open. The two other initializer edges still depend on the
vector constructor and exit registration paths.

Along the moving-ESP chain ending at `0x00ac1960`, the IAT load at `0x00aeab83` puts
`MSVCR80.dll!_invalid_parameter_noinfo` in EBP. The paths through the returning calls and the
paths that skip them agree at each join because this import preserves EBP. The decompiler now
identifies the calls at `0x00aeab8b`, `0x00aeaba5`, and `0x00aeabac`. Their lifted target
remains the register value. The three functions at `0x00aeab60`, `0x00ad1a40`, and `0x00ac1960`
lose their unproven-stack diagnostics and prove callee purges of 4, 8, and 16 bytes, respectively.
A separate `KERNEL32.dll!InterlockedIncrement` contract accounts for the four-byte purge at
`0x0047080e`. Other calls still prevent a balanced summary for that allocator routine.

The first switch pass resolves the three two-level game cases to 36, 33, and 6 selector-ordered
cases, respectively. Their entries matched independent reads of the two tables. The three plain
switch controls still print switches. Whole-game discovery changed from 437 to 593 proven tables
and from 681 to 525 unresolved indirect jumps in the isolated comparison.

The four-seed whole-game check passed all 76,221 discovered functions after a regression fix for
one call result rendered into multiple argument positions. The build with binary32 x87 stores,
x87 comparisons and stack-reload input proofs withdrew likely facts for 231 functions, down
from 747 in the prior full run. With the status comparisons, stack-probe recognition and
Win32 packing changes, the next run withdrew likely facts for 229 functions. The run with
`FMUL m32` and the expanded status comparisons also passed all 76,221 functions, with 229
withdrawals. After the IAT join proof and `InterlockedIncrement` contract, all 76,221 passed
with 209 withdrawals. The combined run with `FADD m32`, normal-return stack-probe registers,
and VC8 registration import proofs also passed with 209 withdrawals. These runs reported zero
verification failures, internal errors or size cut-offs.
The initial snapshot passed 78,431 discovered functions. Discovery now covers more instructions (3,047,146 versus 3,046,795),
with fewer entries from gaps and shared tails.

At `0x0049bf40`, the first call now shows the prepared `0x78` at `0x0049bf51` as a likely
stack operand. The read witness in `0x00499730` reaches the incoming word on the path that
skips initialization. At `0x0049bf70` and `0x0049bf7d`, the cdecl calls read different stack
words after the intervening stores that could alias them. The output retains the initial
pushes and the unresolved cleanup at `0x0049bf51`. The enclosing function's balanced exit and
hidden result pointer are still open.

At `0x00642110`, the earlier `push 1` at `0x00642115` supplies the third stack word for the call
at `0x00642126`. The callee's 12-byte purge is proven. Attaching the word requires proving the
intervening getter's cold path and ruling out writes to the pending stack slot. The allocator
callback at `0x004ef139` still lacks a complete target proof. At `0x005239a0`, the lifted
`FSTP m32` keeps its write guard and destination check. Recovering the older words at
`0x005239c5` still requires the preceding accessor's cleanup and frame preservation.

The aligned-leaf analysis at `0x00831ac0` and `0x009c4610` removes the copied return address
and saved EBP bookkeeping while leaving the EBX-relative argument and mixed-width EBP-relative
accesses in their proper frames. The case with calls at `0x00996290` still has unknown cleanup.

When every return leaves the same first stack pointer in EAX after a write through it, the
function reports that storage flow. `0x004ea930` shows this relationship. The leaf at
`0x00469f20` now shows the pointer return as well as both writes. The evidence applies equally
to an explicit output buffer and to hidden result storage.

## PE32 RTTI evidence

The `vtables` CLI and serve query validate signature-0 MSVC Complete Object Locators and their
absolute-pointer type and hierarchy records. Rows report code-pointer prefixes and raw PMDs.
The `function` field is populated only for exact entries ordinary discovery already identified.
The prefix can extend past a table's true end, and dynamic PMDs carry a null static offset.

On the local game image the query finds 4,282 address points. Independent raw reads matched
five adjustor and two deleting-destructor slots. `CWeapon`'s subobject offset is `0xa0` at table
`0x00e441ac`, and the slot 10 thunk adjusts ECX by `-0x9c`. `CAvatar`'s table at `0x00e32704`
records a dynamic `CRtti` virtual base with PMD `(0, 4, 4)`.

```sh
CARGO_BUILD_JOBS=2 cargo test --locked -p fd-classes --test pe32_rtti jc2_pe32_rtti_anchors -- --ignored --nocapture
target/debug/fast-decomp vtables "$JC2_EXE" --no-project --no-debug --jobs 2 > /tmp/jc2-vtables.tsv
```

## PE32 exception metadata

Matching EBP-framed VC8 registrations and bounded catch-all records add evidence to the parent
function's header. Independent reads matched `0x00740840 → 0x007408c0`,
`0x00487df0 → 0x00487e67`, and `0x00478ea0 → 0x00478ff5, 0x00479001`. The records leave
existing control flow, FS accesses and state stores visible. Typed catches and source-level
try and catch structure are still unsupported.

A linked PE32 fixture also validates the VC8 split SEH helpers. A fully decoded single-block
caller with the exact two helper bodies replays the frame effects and preserves the continuation.
In the multi-block game routines at `0x00c482dc` and `0x00a9d8ac`, the prologue establishes the
incoming frame and recovers four and one incoming words, respectively. Their epilogues still
need proof that the calls preserve the outer frame anchor and save slots. The IAT proof now
identifies `_decode_pointer` at `0x00a9d8ed` and `0x00a9d8f8`, and `_encode_pointer` at
`0x00a9d91f` and `0x00a9d929`. The proof carries ESI through identity-bound CRT calls and
byte-matched import thunks. The combined game probe at `0x00a9d8ac` went from six stack warnings
to two. The shared epilogue still requires proof that writes through the CRT's decoded table
pointer cannot reach saved frame slots.

## VC8 stack probe

An executable byte match of the allocating probe lets SSA refine its normal-return registers.
For pre-call ESP `S` and EAX `N`, post-call ESP is `subsat_u32(S - 4, N) + 4` and EAX is the
call continuation. The lifted call retains the ordered page reads and return-slot write, which
can fault before that continuation. At `0x00b27a5a`, the next load reads `[S + 4]` when the
subtraction does not borrow. If it borrows and the call returns, the load reads `[0x2730]`.
The output therefore keeps the computed address until the no-borrow condition is proven.

## First x87 stack transfer

The linked PE32 instructions identify `FLD m32` in all three ST0 cases from the independent gist:

| Entry | Read-only disassembly evidence |
| --- | --- |
| `0x004cc000` | `movaps xmm0,[ecx]`; `movss [ebp-0x10],xmm0`; `fld dword [ebp-0x10]` at `0x004cc021`; returns with the value in ST0. |
| `0x004af520` | SSE selects the value. The paths spill `xmm1` or `xmm0` to `[ebp+8]`, load it at `0x004af55b` or `0x004af569`, and tail-jump to the `_CIasin` import thunk at `0x00a9dc58`. |
| `0x00b05cc0` | Starts with `fld dword [esp+8]` at `0x00b05cc1`. It also uses `fld st(0)`, `fabs`, `fstp`, `fld1`, and `fcomip`. The SSE path spills/reloads at `0x00b05cef` / `0x00b05cf5`; the other calls the `_CIacos` import thunk at `0x00a9dc52`, then stores and reloads at `0x00b05d00` / `0x00b05d04`. |

IA-32 lifting covers `FLD m32`, `FLD m64`, `FLD ST(i)`, `FXCH ST(i)`, `FLDZ`, `FLD1`, `FABS`,
`FCHS`, and the discard `FSTP ST(0)` seen at `0x0075f969`. `FLD m64` sites at `0x0042bbe4`
and `0x00af7e8d` show the binary80 conversion. `0x00b05cc5` and `0x00b05cc7` show the
physical register copy followed by the sign-bit change.
Native differential fixtures check all 80 payload bits, TOP, occupancy, defined
status bits, and full tags read back via `FNSTENV`. They check pending `#MF` before the memory
access, operand faults before a new overflow, and deferred delivery at `WAIT` for unmasked
invalid and denormal operands. `FILD m32` also preserves the exact signed integer in the 80-bit
payload at `0x00bd7537`. Its native test covers all TOP values, `INT32_MIN`, and an integer
that would round if converted through binary32. Only fixture instructions are executed.

The analyzed return at `0x004cc000` retains all eight physical x87 payloads, TOP/status and
tags. A logical ST0 result still requires a proof of the caller-state premises for occupancy
and exceptions. The header for `0x004cc000` reports that `FLD m32` supplies ST(0) on its
successful push path. The direct caller at `0x006b4860` reports the adjacent `FSTP m32` use
at `0x006b4a90` with the store's own completion conditions.

`FST/FSTP m32` now performs binary80-to-binary32 rounding and ordered write
permission checks, including where a new exception suppresses the write. The linked stores at
`0x0075f95c` and `0x00b05d00` use the new lift. At `0x00b05cd1`, `FCOMIP` produces the carry
used by the following branch. The comparison exposes uncertainty for flag bits where documented
Intel behavior and the tested AMD behavior differ. `FCOMPP`, `FCOM ST(i)`, `FCOMP ST(i)`,
and `FCOM m32` supply the status word for later tests. `FMUL m32` and `FADD m32` use exact
integer significand arithmetic on the binary80 and binary32 operands, with partial uncertainty
on reserved precision and disputed NaN paths. `FADD m32` at `0x0046efbb` follows the same
pending-exception and memory-read ordering as `FMUL m32`. Three register `FADD` and `FADDP`
instructions inside `0x0046efa0` remain opaque.

## Matched signature audit

The frozen build with `FMUL m32` was checked against the gist's eight convention examples,
four custom-register examples, and eight return examples. Nineteen addresses resolved to exact
starts. `0x0079d440` is still grouped under its adjustor thunk at `0x00813820`. The audit checked
453 instruction records against the local PE. Physical argument locations, proven cleanup,
physical results, and agreement with the source signature were scored separately.

Two failures in outgoing argument lists still stand out. At `0x004bec7f`, the linked code pushes
seven words for a callee that ends in `ret 0x1c`, while the output shows six stack words. At
`0x0047c48a`, the linked `MSVCR80.dll!memmove_s` call sets up four words, while the output lists
eight operands. The return pair at `0x0091d020` is visible in both EAX and EDX, while
`0x009837a0` still loses the high word. `0x004cc000` has a conditional ST(0) report, but the
signature still prints `void` and the output does not carry a logical float through the call.

## Inputs and reproduction

Set `JC2_EXE` to the local PE32 game executable. Keep it outside the repository and use the supplied addresses. The inspected image has base `0x00400000` and imports `MSVCR80.dll` and `MSVCP80.dll`. At `0x0049bf40`, independent disassembly shows `push 0x78`, `mov ecx, ebx`, and the call to `0x00499730` described in the reference. Verify the other landmarks when using a different copy.

```sh
fd=target/debug/fast-decomp
objdump -d -M intel --start-address=0x0049bf40 --stop-address=0x0049bfc0 "$JC2_EXE"
"$fd" decompile "$JC2_EXE" --address 0x0049bf40 --exact --addresses --verify --no-debug --no-project
```

Capture the initial probes in one `serve` run with
[`scripts/jc2_probes.py`](../scripts/jc2_probes.py):

```sh
python3 scripts/jc2_probes.py "$JC2_EXE" /tmp/jc2-probes --fd target/debug/fast-decomp
```

Compare the requested address and selected entry before judging arguments or statements. The
JSON files contain exact text when a function has that start, and `summary.tsv` counts unresolved
stack diagnostics and unlifted instructions. Those counts describe coverage. Confirm call and
statement behavior independently against the linked instructions. Keep the shareable IA-32
fixtures and x86-64 output comparisons in the regression loop.
