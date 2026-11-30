# fd-emit: SSA + region tree → C-like text

`fd-emit` prints one function: its SSA IR ([IR.md](IR.md)) and its region tree
([STRUCTURE.md](STRUCTURE.md)), plus whatever analysis knows about it (`Facts`) and a name resolver
(`Names`). Code: `crates/fd-emit/src/` (`ast.rs` the tree, `lower/` IR → AST, `print/` AST → text,
`interp.rs` the AST interpreter, `check.rs` the validity check, `facts.rs`, `fd_prelude.h`).

```rust
let mut scratch = EmitScratch::new();                          // one per thread, reused
let input = EmitInput { func: &func, cfg: &cfg, dom: &dom, regions: &regions, abi,
                        facts: &Facts::default(), names: &NoNames, options: EmitOptions::default() };
let stats: EmitStats = fd_emit::emit(&input, &mut text, &mut scratch);   // appends to `text`
fd_emit::check_ast(&input, &[1, 2, 3])?;                        // --verify: AST vs IR traces
```

`func` is in SSA form and verifier-clean; `cfg`, `dom` and `regions` are up to date (`regions` is
what `fd_structure::structure` produced, `verify_regions` accepts it). `emit` never fails and never
panics on such input. `EmitOptions { addr_comments, raw, no_coalesce }`: a `// 0x401234` comment
after each statement; the raw presentation (all facts ignored, every snapshot register printed);
no coalescing (debugging). `lower` and `print` are the two halves of `emit`.

## 1. Two layers

1. **Lowering** (`lower/`) turns IR + regions into an `Ast`: every decision that has a meaning is
   taken here (which value is a variable, where copies go, what is inlined, how the tree maps to
   statements).
2. **Printing** (`print/`) turns the `Ast` into text: types, casts, precedence, names, literals.

The `Ast` is executable: `AstInterp` runs it with the IR's own evaluation function (`fd_ir::eval`),
`Memory`, `Oracle` and `Trace`, so the lowering is checked by comparing traces with
`fd_ir::Interp` (section 7). The printer is checked separately by compiling the text (section 7).

### The AST (`ast.rs`)

Arena vectors in one `Ast`, cleared and reused per function; ids are `u32` (`ExprId`, `StmtId`,
`VarId`, `EffectId`).

| `Expr` (each node has a bit width) | Meaning |
| --- | --- |
| `Const`, `ConstWide` | a constant |
| `Var(v)` | a variable |
| `FrameAddr(off)` | `entry sp + off` |
| `Op { op, sub, aux, args }` | a pure IR op, evaluated by `fd_ir::eval`; `Select` evaluates the chosen arm only |
| `Load(addr)` | a little-endian read |
| `Undef(site)` | an `Undef` (`undef.clobber r` keeps its register) |
| `Intrinsic { id, args }` | a pure single-result intrinsic |
| `Call(effect)` | a call evaluated here; its value is the primary output |
| `Not`, `And`, `Or` | logical, short-circuit |
| `Seq { assigns, value }` | `(v1 = e1, .., value)`: an operand block of a condition |

| `Stmt` | Meaning |
| --- | --- |
| `Assign`, `Store`, `Effect(call or unknown)`, `Intrinsic`, `Eval(e)` (a division kept for its trap), `TrapIf` | straight-line |
| `If`, `Loop` (`for (;;)`), `While`, `DoWhile`, `For { init, cond, step, body }`, `Switch { value, cases }` | structured; a case body that completes falls into the next, as in C |
| `Break`, `Continue`, `Goto(block)`, `Label(block)` | jumps, with C's meaning (`continue` in a `for` runs the step) |
| `Exit(effect)` (`Return`, `TailCall`, `IndirectJump`), `Trap`, `Unreachable` | the end of a path |

An `Effect` keeps the target, the full register snapshot (`args`, site order), which of them the
text shows (`shown`), the outputs (`outs`: register → variable), the primary output (`v = f(..)`),
`writes`, memory effect, `noreturn` and the `likely` mark. Variables (`Var`) have a width, a kind
(`Local`, `Input(reg)` = the register at entry, `Temp`), a declared class (`Unsigned`, `Signed`,
`Float`, `Pointer(struct)`) and optional fact links.

## 2. The dialect

The text is C as gcc compiles it for x86-64 with `-std=gnu17 -fwrapv -fno-strict-aliasing
-ffp-contract=off`, with `fd_prelude.h` (shipped in the crate as `fd_emit::PRELUDE`). The prelude
includes only `<stdint.h>` and `<stdbool.h>` and uses `__builtin_*` otherwise, so it declares no
library function a decompiled function could be named like; its internal names start with `fdp_`.
Rules the printer follows:

- **Types.** Widths print as `bool` (1 bit), `uint8_t … uint64_t`, `uint128_t`; signed variables
  `int8_t … int64_t`, `int128_t`; `float`/`double` for float values; a width C has no type for
  (9, 33 bits) lives in the next container (`uint16_t`, `uint64_t`) and is kept exact by masking.
  Lane-wise values are `uint128_t` (`v128_t`), `v256_t`, `v512_t`.
- **Memory** is read and written through the prelude's types of alignment 1 (`*(uint32_u *)p`,
  `uint16_u … uint128_u`, `int16_u … int64_u`, `float_u`, `double_u`, `ptr_u` for a `void *`;
  bytes as `uint8_t`), since machine code may use any address (gcc -O2 compiles a 16-byte access
  through `uint128_t *` with an aligned SSE move); sizes without a C type through `load_w(p,
  bytes)` / `store_w(p, v, bytes)`. A pointer loaded into a pointer variable or stored from a
  pointer value goes through `ptr_u` (`v1 = *(ptr_u *)a1;`, `*(ptr_u *)v2 = "text";`): C
  converts a `void *` to and from any pointer type, so neither side needs a cast. A store of a
  value the text has as two halves (a `concat` of two halves; of 128 bits, a zero-extended low
  half or a constant other than 0) prints as two stores of the halves, low half first, when its
  address is computed from variables and constants only (`*(uint64_u *)(v1 + 224) = 1624;
  *(uint64_u *)(v1 + 232) = 0;`, or two fields): the same bytes, in one statement position (the
  AST keeps one store; the printer splits it, so the compiled-C tests are its check).
- **Arithmetic is modular on the printed type** (`-fwrapv`); a conversion to a narrower or signed
  type keeps the low bits (gcc's definition); `>>` of a signed value is arithmetic. A signed reading
  is always an explicit cast or a signed-typed operand. Integer promotion is handled by the
  representation rule below; nothing relies on undefined behaviour except the division traps,
  which are the IR's traps as well (x86 `idiv` faults on `INT_MIN / -1` and on zero).
- **Representations.** Each expression node is printed in one of: `Z` (the C value is the node's
  value zero-extended; at 32 bits and more exactly the unsigned type of that width), `S` (the value
  sign-extended in a signed type), `D` (only the low `w` bits are right: narrow arithmetic after
  promotion, odd widths in a container), `F`, `P` (a pointer), `Lit`. Each operator asks its
  operands for the representation it needs (`Want`: exact unsigned, exact signed, low bits,
  any-integer, call argument, float) and the printer inserts the cast, mask, `sext(x, bits)` or
  `as_f64(x)` that converts. So `slt` on a value also used unsigned is `(int32_t)a < (int32_t)b`,
  8-bit `add` is `(uint8_t)(a + b)` where the full value is needed, `ashr` is
  `(int32_t)x >> n`, `sext` is a cast chain, and a 9-bit compare is `sext(a, 9) < sext(b, 9)`.
- **Conversions C makes itself print no cast** (`print/expr.rs`, `converts_implicitly`,
  `converted_operand`): an extension or truncation whose value is assigned, stored or returned
  (the destination's type converts it: `v4 = a1->f0x34_16;` for a 16-bit field in a 32-bit
  variable, `v3 = v4 > v6;`); an extension that is an operand of narrow wrapping arithmetic
  (promotion to `int` does it); an extension that is an operand of a 32- or 64-bit operator next
  to a non-literal operand of the operator's own type (the usual arithmetic conversions convert
  the narrower operand by its value: `v3 + a2` for `uint64_t v3` and `uint32_t a2`), and in a
  comparison next to a literal too when the extension's value is the operand's as a number (a
  zero extension, or a sign extension in a signed comparison); a signed operand next to an
  unsigned non-literal one of the same width (converted modulo: its bits). The operator's C type
  is always the one the representation rule gives it.
- **Signedness per variable.** A variable read only by signed operations (and as a standard
  width) is declared signed; one only produced and read by float operations is `float`/`double`;
  everything else unsigned. A type fact overrides. A pointer without a structure (`void *`) is
  declared an unsigned integer instead when the text would convert it more often
  (`lower/vars.rs`, `untyped_pointers`): a vote per variable, +1 for each definition from an
  integer (a field, a call's result, arithmetic) and each read by an integer operator (masks,
  shifts, ordered comparisons, a copy into an integer variable), -1 for each definition from a
  pointer, each copy into a pointer variable and each call argument; a variable an import's
  call takes as an argument or returns keeps its type (the library's prototype is in scope
  where the text is compiled: `v1 = memset(v1, 0, n)`); loads and stores through it, byte
  arithmetic on it, equality tests and stored values print alike either way and do not vote.
  Parameters keep the type of the signature, except one the text only calls and tests against
  null: it is code, declared `fn_t` and called by its name (`xJump(..)`, not `((fn_t)a4)(..)`;
  `code_parameters`).
- **Shifts.** `<<`/`>>` only when the count is provably below the width (a constant, or masked
  by a constant below it); otherwise `shl32(x, n)`, which is exact for every count.
- **Pointers.** Two pointers compare as they are (`(void *)` on one side when their types
  differ), a pointer and 0 as `p == NULL` (the prelude includes `<stddef.h>`), and a pointer
  variable assigned 0 is assigned `NULL`. Where a pointer is wanted (an address loaded or stored
  through, an argument, a pointer variable, a pointer result), `p + x`, `x + p` or `p - x` of a
  pointer `p` and an integer `x` (not a constant outside -64 KiB to 1 MiB) prints as byte
  arithmetic on the pointer, GNU C's arithmetic on `void *` (`sizeof(void)` is 1): `p + x` when
  `p` is a `void *`, a frame array, a string literal or a global declared as a byte array,
  `(void *)p + x` otherwise, and `&p->field` when `p`'s structure has a field at the constant
  `x`; the offset prints without the extension C's addition makes (`p + v1` for a `uint32_t
  v1`). Such a sum assigned to a pointer variable is a `void *`, which C converts to the
  variable's type. Ordered comparisons stay on integers (`(uint64_t)a1 < (uint64_t)v1`): gcc
  assumes that pointer arithmetic does not wrap (`-fwrapv` does not cover pointers) and folds
  `p + n < p`, whereas an address that is only loaded or stored through is computed as written. A
  zero-extended argument prints without the cast (its value is the operand's).
- **Constants.** Small values decimal, masks and large values hex, `u128(hi, lo)` above 64 bits,
  signed literals in signed contexts (`INT64_MIN` for the one without a literal), and in an
  equality with an exact 32- or 64-bit unsigned value a small negative number as it is written
  (`x == -1`: C converts it to that type). A pointer-sized
  constant that the resolver knows prints as its name: a string literal (`"..."`, every byte
  outside printable ASCII as a three-digit octal escape, `?` escaped), `name`, `&data_name`,
  `sub_401230`, `&g_14000a0c0`, and `g_eb692` without `&` for a global the function indexes
  (declared `uint8_t g_eb692[]` in `globals.h`, DATA.md section 2). Such a name has the pointer
  representation: where an integer is needed it gets the cast any pointer gets (`v = (uint64_t)"select 1";`).
  So does the value of a call of an import without a fact (its library prototype may return a
  pointer): `v = (uint64_t)calloc(..)`.
- **Floating-point constants.** A constant wanted as a float (an operand of a float operation)
  and a constant passed in a vector argument register (`xmm0`–`xmm3` on Win64, `xmm0`–`xmm7` on
  System V) print as a float literal with exactly its bits: Rust's shortest decimal form, which C
  reads back to the same value (`1.0f`, `64.0`, `0.1`, `-0.0`, `1e-45f`), `as_f32(0x7fc00001)` /
  `as_f64(..)` for infinities and NaNs (their payload has no literal). An argument's width is the
  callee's (the 32 or 64 bits its narrowing reads); a whole 128-bit register is a `float` when only
  its low 32 bits can be non-zero (`movss`) and a `double` otherwise. So `VTCALL(v, 5)(a1, v2,
  0x3f800000)` is `VTCALL(v, 5)(a1, v2, 1.0f)`. Compiled: `tests/compile.rs`,
  `float_literals_have_the_constants_bits` (144 constants at the edges of both widths and random
  bit patterns, added to an input that is no NaN; every result has the IR's bits). On
  single-file exports without the PDB, float literals as call arguments went from 148 to 215
  (OpenTTD), 1,623 to 2,233 (GZDoom), 588 to 781 (OpenRCT2). Left as integers: floats passed on
  the stack (the register class says nothing there), doubles a variadic call also receives in an
  integer register, and lane constants (`u128(0x3f8000003f800000, ..)`).
- **Readability.** `else if` chains; a condition is negated rather than leaving an empty `then`
  arm, comparisons are negated by their inverse (`x < 10`, not `!(x >= 10)`); constants on the
  right; `x - 8` for `x + 0xff..f8`; `a < b == c` and similar mixes get parentheses; switch cases
  sorted by value, `case 1: case 2:` grouped, values in the selector's signedness.

### Helpers (`fd_prelude.h`)

| Group | Names (`W` = 8, 16, 32, 64, 128; `_w(.., bits)` forms for other widths) |
| --- | --- |
| shifts and rotates | `shlW lshrW ashrW rolW rorW` (count of any width) |
| min/max, saturation | `uminW umaxW sminW smaxW`, `addsat_uW subsat_uW addsat_sW subsat_sW`, `truncsat_uW truncsat_sW truncsat_suW` (operand of any width) |
| bit counts | `clzW ctzW popcntW bswapW`, `parity8(x)` (x86 PF of the low byte) |
| products | `mulhi_uW mulhi_sW` |
| flags | `add_carry_uW adc_carry_uW(a, b, c) sub_borrow_uW sbb_borrow_uW add_overflow_sW adc_overflow_sW sub_overflow_sW sbb_overflow_sW` |
| bits | `sext(x, bits)`, `insert128(a, b, lo, bits)`, `store_w(addr, value, bytes)`, `u128(hi, lo)`; `ptr_u` (a `void *` of alignment 1) |
| floats | `as_f32 as_f64 as_u32 as_u64` (bit reinterpretation); `f32_`/`f64_` + `abs sqrt fma round_nearest round_trunc round_floor round_ceil round_away lessgreater unordered min_x86 max_x86 min_ieee max_ieee min_num max_num` (exact IR semantics: x86 `MINSS` order, AArch64 NaN and signed-zero rules, a NaN result is the NaN operand quieted); `f64_to_i32_trunc` (`_nearest _floor _ceil _away`, `_sat`; `i`/`u`, 32/64; the result is unsigned like every helper's) |
| lanes (128-bit vectors) | `v_<op><lane>x<lanes>(..)`: `add sub mul mulhiu mulhis and or xor umin umax smin smax addsatu subsatu addsats subsats`, the ten integer comparisons (`v_slt32x4`: all-ones lanes), shifts and rotates by one count (`v_shl32x4(a, n)`) or one count per lane (`v_shlv32x4(a, b)`), `not neg clz ctz popcnt bswap`, `v_select32x4(m, a, b)` (lane of `a` where the mask lane's top bit is set), `v_shuffle32x4(a, b, t0..t3)` (`-1` = zero lane), integer conversions `v_zext8to16x8 … v_truncsats64to32x2` (exact result types), float lanes (`v_fadd32x4`, `v_fmin_x86_32x4`, `v_fcmp_olt64x2`, `v_fsqrt32x4`, `v_sitof32x4`, `v_ftosi_rtz32x4`, `v_fconvert32to64x2` …) |
| not defined | 256- and 512-bit vectors (`v256_t`, AVX), scalar operations above 128 bits (`<op><bits>(..)`), lane `fround`, `fmuladd`, saturating float conversions and the narrowing `f64 → i32` lane conversion: named in the text only |
| virtual calls | `VCALL(p, k)` (slot `k` of the vtable whose pointer is at `p`), `VTCALL(vt, k)` (of the vtable `vt`): `fn_t` values to call |
| tail calls | `__tailcall(call)` (a function returning `__regs_t`), `__tailcall_value(T, call)` (a call of an import without a fact: compiles whether the library prototype in scope is `void`, an integer or a pointer, and evaluates the call once) |

Integer helpers are exact for every input (counts at or above the width, the most negative
value, zero for bit counts) and are tested against `fd_ir::eval` by compiling them (section 7).

### Markers: everything not proven is visible

| IR | Text |
| --- | --- |
| `Unknown` | `__unknown("unlifted <mnemonic> mem=rw", /*rdi*/ x, /*out rax*/ &v3);` |
| `IndirectJump` | `__indirect_jump(target, /*rax*/ v1, ..);` |
| `Undef` | `__undef64()` (a value nobody defines; one per use) |
| `undef.clobber r` | `__clobbered_rcx` (what a call left in `rcx`, premise P1) |
| a fact's argument without a value | `__noarg` (a register or stack position the callee does not read, `UnsetArg::noarg` for a stack one; the same name everywhere, defined in the prelude as `__undef64()`: it names no variable and no register, so it reads as no value of the caller), `__unset(stack_10)` (a stack argument no store of the function writes); a stack argument that is a frame slot's content at the call (`StackArgLoad::Frame`: no single store reaches it, or a tail call's own incoming argument) prints as that slot's variable (`local_20`, a stack parameter `a5`), a load of the slot in the statement tree; `StackArgLoad::CallSpWord` lowers to a word load from the call's ESP snapshot, without showing ESP as a separate argument |
| `Trap`, `TrapIf` | `__trap("ud");`, `if (c) __trap("de");` |
| `Unreachable` | `__unreachable();`, or `/* does not return */` after a `noreturn` call |
| a `likely` fact | a call whose argument list is a guess: `/* likely */` after it; the signature's and the declarations' heuristic facts: one line under the address line, `// likely: the result; parameter a2; the types of 3 variables (heuristic)` |
| diagnostics, notes | `// ...` lines of the header comment |

## 3. Lowering (`lower/`), in four linear passes

1. **`classify`.** A worklist from the roots (stores, calls, unknown effects, impure intrinsics,
   trapping divisions, terminators, everything in unreachable blocks) marks the needed
   instructions: a needed value needs its operands, a needed parameter the argument on every edge
   into its block. Values that only feed dead parameters, and dead cycles of parameters, vanish.
   The same pass counts uses. Then, per block in reverse postorder, every needed instruction gets a
   class: `Leaf` (constants, `entry sp + c`, `undef.clobber`: rebuilt at each use), `Cast` (a width
   cast of a variable used several times, or `p + c` where `p`'s structure has a field at `c`:
   rebuilt, so that accesses through it print `p->field`; it reads `p` wherever it is repeated,
   which liveness sees), `Alias` (a repeated `EntryReg`), `Inline` (part
   of its only user's expression), `Var`, `Out` (a projection), `Param`, `Input`, `Stmt`.
   A division whose value the text does not use stays for its trap (`Stmt::Eval`), except when
   another division of the same operands and signedness stands within eight instructions of it in
   the same block, with no barrier (store, call, unknown effect, impure intrinsic, `TrapIf`)
   between them, and the text prints that one for its value (or keeps it, earlier, for its
   trap): `div` gives quotient and remainder, gcc uses one, and the text traps exactly when the
   code does without the other (`drop_repeated_traps`). On the stripped `sqlite-gcc-O2` this left
   no `(void)(a % b);` of 23.
2. **`coalesce`** (out of SSA, section 4).
3. **`assign_vars`**: one variable per coalescing class or lone variable-like value, in position
   order.
4. **`build`**: one walk of the region tree writes the statements (section 5); then
   `finish_vars` decides the declared classes and the frame layout.

### When a value may be inlined (validity conditions)

A value used exactly once becomes part of its user's expression when moving its evaluation there
cannot change the trace:

- a pure op that cannot trap: always, within the depth limit (12 levels), except into a block the
  entry does not reach;
- a `Load`, or a division that can trap: only into a user in the **same block** with no
  store, call, unknown effect, impure intrinsic or `TrapIf` between them (per-block *epochs*
  count those barriers; the load's epoch must equal its user's);
- a call's primary result (its fact's first result register, else the ABI's first integer result
  register; any other output is an explicit `/*out reg*/ &v` argument): only into the **next
  statement**, as the only call of that statement, and not next to a load or a trapping division
  whose order relative to the call C would leave unspecified;
- a division or call is never moved into a block argument (the copy runs only when its edge is
  taken), into an arm of a `?:`, or into a snapshot operand a fact hides.

Because of these rules every statement has at most one effect-sensitive operation, so C's
unspecified evaluation order of operands cannot change what the text does. The rules look at the
operands a statement *prints*, which are not always the instruction's own: a narrowed call
argument (section 6) is the low part of its snapshot value, and a call fact may name arguments
beyond the snapshot (`for_each_operand_read`). Looking only at the instruction's operands let a
load in a narrowed argument stand next to an inlined call in one statement (node,
`RecordVirtualExternalStringDetails`: `f(.., (uint32_t)(*(uint64_u *)p ..), g(p))`, the load
after the call in the code; the AST check found it). The other way round, a snapshot entry the
text hides is no operand of the statement and no longer keeps a call out of it. On exports this
changed 1 of 1,646 functions of `sqlite-gcc-O2`, 67 of 112,712 of OpenTTD and 167 of 137,813 of
Godot, both ways. Everything else is a variable assigned where the instruction stands.

## 4. Out of SSA

Block parameters become variables; the arguments of each edge are a parallel copy placed where
STRUCTURE.md section 2 puts the edge's transfer (after the block, first in an `if` arm or case,
after a loop for a `while` exit). A parallel copy is sequentialised by repeatedly emitting a copy
whose destination no pending source still reads; when none is left, every pending copy is on a
cycle and one source is saved in a temporary (`stats.temps`). This is the classic algorithm: no
lost copy, no swap problem.

**Coalescing** merges a parameter with its arguments when their live ranges do not intersect, so
most copies vanish and a loop counter prints `i = i + 1`. Candidates are the needed parameters and
the variable-like values passed to them. Liveness is computed for the *lowered* program: a value is
read where the statement that contains its (possibly inlined) user stands, block arguments are read
on their edge. Each candidate's live range is walked once from its reads up to its definition. Two
classes merge when no member of one is live just after the definition of a member of the other; the
test walks the union in dominance order with a stack of dominating members and checks each member
against its nearest dominating member of the other class (Budimlić et al.; dominance is a preorder
interval test), which is exact for strict SSA. Back edges are tried first (their copies run most
often). Limits: classes stop growing at 256 members; past `32 ×` the function's instructions of
live-range entries nothing is coalesced (`stats.coalesce_skipped`). A register input stands for the
value at entry, so when the entry block is entered again it keeps its own variable.

## 5. Statements from the region tree

- **Blocks, `if`, conditions.** Head instructions, then the condition tree: the head's branch value,
  operand blocks as expressions (`Seq` when an operand block assigns a variable it uses twice).
  Arms print their copies first; a copy of a constant into the variable the test just found
  equal to it (`if (v9 == NULL) { v9 = NULL; ...`, the arm where `==` holds, or the `else` of
  `!=`) is left out (`drop_known_copy`; the AST check sees the tree without it); an empty `then`
  arm swaps with the `else` arm under a negated condition; an `if` with two empty arms disappears
  unless its test calls or can trap.
- **Loops.** `for (;;)` always; `while (c)` and `do { } while (c)` only when STRUCTURE.md's
  permissions hold for the copies the coalescer left (the exit arm's copies go after the loop only
  when it is the loop's only `break`). A `while` whose last node is a block of at most three
  assignments and copies becomes `for (init; c; step)`, the assignment in front of the loop moving
  into `init` when the step assigns the same variable.
- **The way back of a `do-while`** (`hoisted_test`). The arm that repeats may have copies: the
  simplifier writes `(i + 1) != 5` as `i != 4` on the value before the step, which then stays on the
  back edge, and printed in the arm it read `if (i != 4) { i = i + 1; } else { break; }` at the end
  of a `for (;;)` (SQLite's `sqlite3ClearStatTables`, a `do … while (i != 5)` in the source and the
  machine code). The copies run in front of the test instead, `do { ..; i = i + 1; } while (i != 5);`,
  when that is the same program: the test calls nothing (the copies' loads would cross the call);
  it reads none of the variables the copies assign, or reads one only as `x == c` / `x != c` with
  the copy `x = x + k` (then the test is `x == c + k`, exact in modular arithmetic); a variable `y`
  that a copy `x = y` reads is read as `x` (both hold the value), so the test reads what the next
  iteration starts with and a guard in front of the loop can make it a `while` (rotated loops,
  below); the assigned variables are dead where the loop exits (no live range of their class enters
  that block) and the exit's own copies, printed after the loop, do not read them; `continue` is
  then printed as a `goto` to the latch (C's `continue` would skip the copies). Otherwise the loop
  is `for (;;)` with the test as before.
- **`break`/`continue`/`goto`.** As the transfers say, with C's own meaning checked: `continue` is
  printed only where C's `continue` reaches the loop's continue target (the header, or a tail that
  prints nothing, or the `for` step, or the `do-while` test that prints nothing else); otherwise a
  `goto` to a label the emitter adds. An `if` whose only arm is one of these jumps takes one line,
  `if (c) goto L;` (the printer), and an `if` one of whose arms ends in a jump (a `break`, `continue`,
  `goto`, exit, trap, or a call that does not return) has no `else`: the other arm's statements
  follow it (`if (c) { ..; return x; } rest`; with two such arms the shorter is the `if`'s).
- **Switch.** Cases sorted by value with their fallthrough runs kept together; a case that completes
  ends with `break;` unless it ends in a jump; `default: break;` alone is dropped.
- **Exits.** `return expr;`, `return f(args);` for a tail call (`f(args); return;` when a fact says
  the callee returns nothing, `return __tailcall_value(uint64_t, f(args));` for an import without a
  fact), `__indirect_jump(..)`, from the instruction itself. An assignment right before the exit of
  a local the exit reads once, as one operand, is merged into it (`v1 = 0; return v1;` is
  `return 0;`, mostly the copy of a block argument into a copied exit, `fuse_returns`): nothing runs
  in between and nothing reads the variable after the exit; the value calls nothing, and in a tail
  call reads no memory (the call's other operands may be loads).
- **Copied blocks** (STRUCTURE.md, "Copies"). A copy prints the whole block at its place, with its
  statements, address comments and the copies of the edge entering it; its values are assigned anew
  (variables are declared once per function). Labels stand in front of the original only.
- **Rotated loops.** Compilers turn `while (c(x)) body` into `if (c(x0)) do body while (c(x'))`.
  The `if` prints as `copies; while (c) { body }` (`lower/rotate.rs`) when, on the lowered
  expressions: the guard's arm is the `do-while` (between blocks that print nothing but its entry
  copies) and nothing runs after it in the arm; the guard's test equals the latch test with every
  variable an entry copy assigns replaced by the copy's source (a comparison may be written the
  other way round, `n > i` for `i < n`); no copy reads a variable another one assigns; the other arm
  runs nothing or only some of the same copies; and every other entry-copy variable is dead where the
  other arm goes (no live range of its class enters that block, no parameter of it shares the
  variable; without live ranges nothing is rotated). The latch test reads at the end of an iteration
  what the next one starts with (a `do-while` has no back-edge copies), and between the guard and the
  loop only the copies run, which touch no memory: so the `while` test computes the guard's value
  first and the latch's after. The AST check is the oracle: 84 rotated loops on `sqlite-gcc-O2`, 80
  on `sqlite-clang-O2`, 105 on `sqlite-pe-O2.exe`, 10 on `lua-gcc-O2`, all checked.

## 6. Facts, names, presentation

### `Facts` (all optional; `Facts::default()` is the raw presentation)

| Field | Meaning |
| --- | --- |
| `params: Option<&[ParamFact]>` | the parameter list in order: `loc` (`Reg(r)`: the function's `EntryReg r`; `Stack(off)`: the frame location at `entry sp + off`, a scalar at least as wide as `ty` says, section 6 "Stack parameters"), `ty`, `name` (else `a<n>`), `likely`. `None`: the ABI's argument registers the text reads, in ABI order, named after the register. A `ty` of `Int { bits }` or `Bits(bits)` narrower than the register (8, 16 or 32 bits) declares the parameter with that width when the text reads at most those low bits of the register (only `trunc`/`extract` within them); otherwise the register's width stays |
| `variadic: bool` | the function takes further arguments after `params`: `, ...` closes the signature (`/* ... */` when there is no fixed parameter: C before C23 has no prototype for that) |
| `result: Option<ResultFact>` | which registers of the `Return` snapshot are the result (`regs`, empty = `void`), `ty`, `bits`, `likely`. A `ty` of `Int`/`Bits` narrower than the register (8, 16, 32), or `Float` with `bits` 32/64 in a 128-bit register, declares the result with that width (`uint8_t f(..)`, `double f(..)`): every `return` gives the low part (section 6, "Narrow values"). `None`: the shown candidate registers decide: none → `void`, one → that register's type, several → `__regs_t` with `return __regs(/*rax*/ a, /*rdx*/ b);` |
| `calls: &[CallFact]` (sorted by `call`) | per `Call`/`TailCall`: `args` (values in order: snapshot operands or any dominating value, e.g. a stack argument), `results` (primary first; empty: the callee returns nothing, a tail call prints `f(..); return;`), `likely`; `unset` (`UnsetArg { position, loc }`: an argument without a value, inserted before the `args` value of index `position`: a register position the callee does not read prints `__noarg`, a stack argument whose store was not found `__unset(stack_10)`; it is no snapshot entry); `removable_stores` (prepared stack-argument stores whose values `args` passes and that nothing else reads: left out of the text); `narrow` (`(register, bits)`: the callee reads only the low 8, 16, 32 or, of a vector register, 64 bits: the argument prints as the low part of its value, section 6); `narrow_likely` (the same, likely: section 6). Without a fact the call prints its snapshot: `f(/*rdi*/ a, /*rsi*/ b)` |
| `values: &[ValueFact]` (sorted by `value`) | per value: `ty`, `name`, `likely` for the variable that holds it |
| `structs: &[StructFact]` | `name` and `fields` (`offset`, `bits`, `name`, `float`): a pointer-typed variable prints `p->field` for an access of a field's width at its offset, and `p + c` with a field at `c` prints `&p->field`; a `float` field's declaration has a float member over the same bytes, `f0x<offset>_f<bits>`, which loads wanted as a float and stores of a float value use (`p->f0x20_f64 = x * 1.5`) |
| `notes: &[&str]` | header comment lines (diagnostics, premise notes) |
| `StructFact::vptrs` | a class layout's vtable pointers (`VptrFact`: offset, member `vt` or `Other_base.vt`, vtable type, slot count): `p->vt->vf35` for a slot load or call through it, `(uint64_t)p->vt` for a load of it, `p->vt = (void *)&vtable_X;` for a store (CLASSES.md section 14) |
| `CallFact::vcall` | a virtual call (`VcallFact`: slot, resolved target, vtable type): printed through the class (`p->vt->vf35(..)`, `((struct C_vtbl *)v)->vf35(..)` for a vtable pointer in a variable), generically (`VCALL(p, 35)(..)`, `VTCALL(v, 35)(..)`), or resolved (`Label__vf35(..) /* virtual call, resolved … */`); the shape is checked on the AST, so the text is the two loads whatever the fact says |
| `CallFact::this_cast` | the callee's first parameter is a pointer to this class: a first argument of another type prints `(struct Base *)v1` (an upcast at offset 0) |
| `size: Option<u64>` | bytes, for the header |

`TypeHint`: `Int { bits, signed }`, `Bits(bits)` (an integer whose signedness the uses decide),
`Bool`, `Float`, `Ptr { pointee: Option<struct index> }`; a hint whose width disagrees with the
value is ignored (except for the narrow parameters above).

What the pipeline fills (`fd-pipeline/src/facts.rs`, from `fd_analysis::interface::Interface`):
`params` from `Interface::params` (`Bits(p.bits)` for an integer register parameter of 8, 16 or 32
bits), `variadic` from `Interface::variadic`, parameter names from the debug information
(`Session::param_name_in`: DWARF or PDB, by argument register; a prototype's name wins), `result` from the result shape, one `CallFact` per
call with `args` the found values in order, `unset` for each `Arg` with `value == None` (its `loc`,
position = values before it), `removable_stores` the `Arg::store` of every `store_removable`
argument. Not mapped: `CallArgs::variadic_from`. A name that is not a C identifier is ignored; one
that looks like a generated name, a keyword or a register name gets a trailing `_`.

### `Names` (every method optional)

`function_name(va)`, `import_name(va)` (an import's slot or stub), `import_at(site)` (the import a
call or jump instruction at `site` goes to), `data_name(va)`, `string_literal(va) -> Option<&[u8]>`,
`address_kind(va)` (`Code` → `sub_<hex>`, `Data` → `&g_<hex>` for unnamed addresses: asked for every
pointer-sized constant, so a resolver answers only what it is sure is an address),
`accessed_address(va)` (asked for a constant the code loads from or stores to, which is an address
by that use: answer `Data` for any address in the image's data, and `*(double_u *)8352` becomes
`*(double_u *)&g_20a0`; defaults to `address_kind`),
`mnemonic(va)` (for `__unknown`), `wide_literal(va)` (the UTF-16LE units of a wide string: prints
`u"..."`, units outside printable ASCII as `\x` and four hex digits, the literal closed and
reopened before a hex digit), `forwards_to(va)` (the target of a thunk that is a plain `jmp`: a
call of the thunk prints as a call of the target). Names must be C identifiers.

### Snapshots in the readable presentation

Without facts, a snapshot shows every register except those that provably carry nothing: what a
call left in the register (`undef.clobber` of itself), the stack pointer where the call model puts
it (any frame offset at a call, `entry sp` at a tail call, `entry sp + return_address_bytes` at a
return), and at exits a register that still holds its entry value when the caller expects it kept
(any register but the result registers at a `Return`, a callee-saved one at a tail call or indirect
jump). A call keeps an argument register that holds the caller's own entry value (a wrapper passes
its arguments on). With facts, a call shows its fact's arguments and a return its result registers.
`raw` shows everything. One predicate decides (`lower::entry_shown`).

### Narrow values

A register holds more bits than the value the source meant: MSVC writes a `bool` argument with
`mov dl, 1` and leaves in the rest of `rdx` what an earlier call left there; a `bool` result is
`mov al, 1`; a `double` lives in the low lane of `xmm0`. Three mechanisms print the value at its
width (`lower/mod.rs`: `low_arg`, `low_part`; `classify.rs`: `demanded_bits`; `vars.rs`:
`narrow_vars`):

- **Arguments.** A call fact's `narrow` says the callee reads only the low `w` bits of a
  register (the callee summary's sound read width, INTERFACE.md section 2; a prototype's
  parameter). The argument is the *low part* of the snapshot value: through constants, masks that
  keep or clear the low bits, `or`/`xor` with a side whose low bits are zero, insertions at bit 0,
  extensions and truncations, so `(x & 0xffffffffffffff00) | 1` is `1`; zero-extended to the
  register (printed without the cast). When nothing simplifies the full value stays (it is just as
  right), except for a parameter declared that narrow, passed on (`f(a2)` for `uint32_t a2`).
  `CallFact::narrow_likely` does the same where the callee *likely* reads no more
  (`fd_analysis::likely_read_bits`, 8 or 16 bits): its presented parameter there is that narrow (its body uses
  no more, whatever a call without a summary it passes the register on to may read: the case of
  most MSVC callees, whose sound width is the whole register); a parameter its body does not use,
  or a callee nothing is known about (a guessed list), takes the width the call site wrote
  (`mov r9b, 1`: an insertion of 8 or 16 bits at bit 0). A likely width is a decision like a
  guessed list (`CallFact::is_decision`): the likely-facts checks take it back (the insertion is
  a copy, no hidden computation), and so does a withdrawal. On single-file exports without the
  PDB, byte merges `(x & 0xffffffffffffff00) | c` written as a call argument went from 1,391 to
  30 (OpenTTD), 680 to 6 (GZDoom) and 2,499 to 27 (OpenRCT2); the clobbered ones (`__clobbered_r9
  & ...`) from 881, 401, 1,763 to 11, 3, 8. Left: callees whose body reads the whole register
  (the upper bits are real), callees that pass it on to a tail callee, and merges assigned to a
  variable (`rbp = (rbp & 0xffffffffffffff00) | 1` when `rbp` is kept for several calls).
- **Results.** A narrow result fact: every `return` gives the low part (`return 1;` in a
  `uint8_t` function), and a `double` result is the low lane (`return v1 * 2.0;`).
- **Variables.** A variable all of whose reads in the text read only its low 8, 16, 32 or (of a
  128-bit value) 64 bits is declared that wide; its definitions and copies assign the low part.
  The reads: a truncation or low extraction reads its width, a narrowed argument or result its
  width, a block argument what its parameter's reads need, and the base of an insertion into the
  low `w` bits of a value read in at most `w` bits nothing (the old lane of
  `v = insert128(v, x, 0, 64)`): a fixpoint over these (16 rounds, else everything). An
  insertion's base or part is left out only when the insertion itself is narrowed to at most the
  part (checked after the variables are decided, un-narrowing to a fixpoint); a variable holding
  an input or a call output is not narrowed (a narrowed input is the parameter rule of the facts
  table).

Validity: the text states less than the register holds only in bits that are not read: by the
callee (the summary's read width is sound: the bit-precise marking proves the other bits
matter to nothing a caller of it can observe), by the callers of a narrow result (a `likely`
width, the result's fact), or by the text itself (variables). `lower::narrow` gives the AST check
the same program: each narrowed argument and result operand of a site becomes
`zext(trunc(v, w))` in the IR it runs; the variables need nothing, the traces compare in full.

### Hidden snapshot entries

When an IA-32 call may read a callee-saved register and the callee's return loads for that
register depend on unknown stack cleanup, the call shows the snapshot value as `/*in reg*/ value`.
This is a machine input, not a recovered source parameter. It does not equate the input with
`/*out reg*/` or establish cleanup.

A snapshot entry the text leaves out is **no use** of its value: the needed-instruction marking
(section 3) does not count it, so a value only hidden entries read gets no variable, no assignment
and no declaration, and neither do the block parameters it reaches, their edge arguments and the pure
instructions feeding them (typically a merge of a register's entry value with what a call left in
it, or the copy of a callee-saved register). Effectful instructions are roots and stay.
Validity: the text omits computations whose results nothing printed reads; it never changes one.
What it does omit is the claim that those entries are passed: by the facts (the analysis says the
callee does not read them, or the function does not return them), or because they provably carry
nothing (the rules above, under premise P1 and the call model). The AST check states exactly
this: `AstChecker` runs the IR with the same entries removed from its sites (`lower::narrow`, the
same predicate) and compares the traces in full, snapshots included, against an AST whose effects
carry only the printed entries. So the oracle sees the same questions on both sides, and the check
still covers every value the text prints. Removable prepared stores (`CallFact::removable_stores`)
are handled the same way: the text states them as arguments, `lower::narrow` removes them from the
IR the check runs; that the callee's argument list is what they prepare is the analysis' claim. Measured on exports (`fast-decomp export --single-file`,
with the pipeline's facts): `sqlite-gcc-O2` from 33,203 `__clobbered_` in 802 functions to 7,115 in
214, from 7,329 inputs declared `// = rdx at entry` to 593, 19.6 to 13.2 declared names per
function, 11.5 to 9.3 MB; a Godot sample (the 1,662 functions named `sub_1401…`): 7,683 to 1,151
`__clobbered_` (488 to 128 functions), 2,180 to 421 entry inputs, 15.3 to 13.5 names per function,
9.0 to 8.4 MB. The `__clobbered_` left are values a printed argument passes: mostly `likely`
call arguments the analysis guessed from registers that hold, on some paths, what an earlier call
left there, and calls without a fact.

### Names and layout of the text

Header comment (`// 0x401000 name (N bytes)`, notes), signature, declarations (inputs that are not
parameters with `// = rbx at entry`, locals grouped by type in order of first appearance, frame
objects), a blank line, the body, the blocks the entry does not reach under
`// not reached from the entry:` (the pipeline never prints a block there that the IR it
analysed reaches: PIPELINE.md, "The tree check"). Locals are `v1, v2, …` in order of first appearance in the text;
inputs are named after their register (`rdi`) or `a<n>`/the fact name; labels `L_<hex address>`
(`_b<n>` when two blocks share an address, `L_b<n>` for synthetic blocks), `break_<hex address>`
when every jump to the label is a `break` out of more than the innermost loop or switch (the
label stands right after the construct it leaves), `continue_<hex address>` when every one is a
`continue` C cannot write (C labels have their own name space). No trailing whitespace.

**The frame.** `entry sp + c` is the address of frame offset `c`. Accesses through such an address
form objects: overlapping or mixed-width accesses merge into one byte array (`uint8_t local_20[12]`,
accessed with explicit memory syntax `*(uint32_t *)&local_20[4]`), a location always accessed with
one C integer width is a scalar named by its offset (`local_18` below the entry stack pointer,
`ret_addr`, `shadow_<n>`, `stack_arg_<n>` above it, using `return_address_bytes` and
`shadow_space`; the latter are marked `// in the caller's frame`). Its address prints as
`&local_18`. Naming frame locations as C variables relies on premise P6. An object that is only
addressed (an array passed to a callee) reaches up to the next object, not across the stack
pointer at entry, and not into the slots only the function's own accesses reach
(`Facts::private_frame`: the saved registers and the stack protector, premise P8(b)): SQLite's
`char zTab[24]` at `rsp + 0x10` below six saved registers is `uint8_t local_58[40]` (it was
`[88]`, up to the return address); the callee could write 40 bytes there, not more.

**Stack parameters** (`lower::param_slots`, `build.rs` `param_load`). An incoming stack
parameter is a C parameter, and C has no array parameters (an array's name would read as its
address): each is one scalar object, never part of another, declared in the signature with the
unsigned type of its size. Its size covers the parameter fact's width and every load and store of
the function inside the parameter's stack word (a byte read of an `int` slot makes it 4 bytes
wide), rounded up to 1, 2, 4 or 8 bytes. A load inside parameters becomes their values: the
whole (`a8`), a part (`(uint8_t)a8`, `(uint16_t)(a8 >> 16)`), or the concatenation of two for a
load that spans them (a 16-byte copy of two parameters: `((uint128_t)a8 << 64) | a7`). In the AST
the parts are loads of the whole parameter slot followed by a shift and a truncation, which read
exactly the bytes the load reads when it reads them: a parameter's variable is its stack slot, as
C passes it. Stores and addresses inside a parameter go through its address (`a8 = v` for a
whole store, `*(uint8_t *)((uint8_t *)&a8 + 1) = v`, `bump(&a7)`). An access the parameters
cannot express (a store that spans two of them, a load that reaches past the last one: `bun`'s
16-byte copies) leaves the parameters it touches as plain frame locations in the caller's frame
(`stack_arg_<n>`, accessed as memory): the signature still declares them, unused. That is
decided to a fixpoint: a parameter left as a frame location can leave another access reaching
past the parameters that remain. Until this rule a parameter
narrower than its word was declared `uint64_t a8` while a byte read made its object a byte array,
printed `*(uint8_t *)a8`: a load through the parameter's value (46 parameters in 24 functions of
a stripped `sqlite-gcc-O2` export, 157 in 101 of `sqlite-pe-O2.exe`, 35 in 25 of
`lua-pe-O2.exe`; none now).

For an IA-32 EDX:EAX result, `__regs_t` holds EAX in `.reg[0]` and EDX in `.reg[1]`. A call
that uses one word projects that field. A call that uses both evaluates the callee once and
unpacks the words with `__unpack_regs`. An exact frame address passed to a call can share
storage with adjacent, directly accessed IA-32 locals, stopping at a gap or a private slot.
The resulting object's layout preserves the relative offsets. Callee access bounds remain
unknown.

## 7. Verification

- **AST vs IR (`check_ast`, `AstChecker`).** Lowers the function, then for each seed runs
  `fd_ir::Interp` and `AstInterp` on `RegState::random(seed)`, the same `Memory::new(seed)` and a
  `HashOracle::new(seed)` (odd seeds scribble over memory at `mem=rw` calls), and compares the
  traces with `first_difference`. Step limits: 20,000 IR instructions, 80,000 AST statements (the
  pipeline's `--verify` passes 4,000); a run cut by the limit is compared on the events both
  produced, so when the IR's run is cut the AST's stops as soon as it has as many events
  (`AstInterp::run_until`): what it would do after them is compared with nothing. Random register
  states make most loops run to the limit; this cut made the check about 5 times cheaper (with
  the interpreter memory's lazy pages, IR.md section 7). When the IR's run ends and the AST's is
  cut, the AST runs again with 64 times the IR's steps plus the largest number of block
  parameters (the copies of an edge, which the IR passes for free); if it still does not end,
  the run is a difference, not a run compared up to the cut. `AstInterp` executes `goto` into
  nested statements by resuming along the path to the label. This checks out-of-SSA copies,
  inlining across effects and the mapping of the region tree; it does not check the printer.
  For declared IA-32 register pairs, a structural check requires both words on each return
  before the reference snapshot is narrowed. A linked fixture also compiles and runs the
  printed pair, forwarding calls and word projections (`fd-pipeline/tests/ia32_return_pair.rs`).
- **Definite assignment (`check_assigned`, part of `check_ast`).** The AST interpreter starts
  every variable that is not an input at zero, so a read no assignment reaches runs without a
  difference. The check is a forward "must" analysis over the printed tree, as C runs it
  (`goto` into nested statements, loops, `break`/`continue`, switch fallthrough; labels and
  loop heads met to a fixpoint): every variable read is assigned on every path to the read,
  or is an input (a parameter, a register at entry). The blocks printed under `// not reached
  from the entry:` are entered from nowhere; with `AstChecker::unreachable_reads` (default,
  turned off by the fuzz tests' arbitrary graphs, whose unreachable blocks take parameters
  nothing passes) a read there needs an assignment of the variable somewhere. That part is what
  fails on the text of `sqlite3SubqueryColumnTypes` that un-threading had cut off: the block
  read `v33`, the parameter its lost edges passed. On the corpus (`selfcheck_all.sh`) the
  first part has found nothing; see OPT.md section 5 for what the second found before the fix.
- **Frame objects (`check_frame`, part of `check_ast`).** The interpreters see one stack; the
  printed C has one variable per frame object. So the tree is checked for what C would do
  differently: every load and store whose address is a frame address stays inside the object
  that holds its first byte, and a stack parameter's object is a scalar of a C integer size.
  (The old stack parameter printing failed it; the AST itself was right, the printer read the
  object as an array.) It is a walk over the tree, so the pipeline runs it on **every** text it
  prints, not only in verify mode: a text that fails it is reported as an internal error
  (`emit: frame: …`), like a pointer sum on a pointer that is not to bytes. Found by it under
  `selfcheck`: dav1d's assembly in SumatraPDF, where the stack parameters were decided in one
  pass, so a 16-byte load the first three covered kept the first as a parameter after a store
  across the other two had made those frame locations (`*(uint128_u *)((uint8_t *)&a5 + 3)`, a
  read past an 8-byte parameter); the decision is now repeated until nothing changes.
- **Likely facts (`check_likely`, part of `AstChecker::check`).** A `likely` fact may change names,
  types and the shape of a declaration, never the computation the text shows. The function is
  classified twice: with its facts, and with the `likely` ones taken back (a `likely` result,
  `void` or a register of some width, returns the first integer and the first vector result
  registers whole; a call whose argument list is `likely` shows every argument register of its
  snapshot, its proven narrowings kept; on Win64 one register per position, the one the list
  shows when it shows one). A pure
  operation or load that is no copy and no constant, needed in the second presentation and not
  in the first, is *hidden*; a hidden load and the address computed only for it are allowed
  (premise P7: an unused load may be dropped). A hidden computation computed from another hidden
  one (through copies and block parameters: a chain or a loop) fails the check; one operation
  alone on values the text prints is an instruction's second output (INTERFACE.md section 5).
  Tests that hand the lowering random facts (`tests/fuzz.rs`) turn it off
  (`AstChecker::check_likely`): those facts hide computation on purpose. Cost: one more
  classification per function in `--verify` and `selfcheck` only (measured in PIPELINE.md).
  What it found, every case fixed in the analysis: `likely` argument lists that left out a
  computed argument merged with a leftover or handed to two calls (INTERFACE.md section 3, the
  prepared prefix), a callee's incomplete list leaving out a computed extra argument, a pure
  intrinsic's result (`pshufb`) that the presentation's marking took for used, a Win64 virtual
  call whose implementations take an integer where the call sets a `float`, an `__int128`
  returned in `xmm0` beside its high half in `rax`, the `rax`/`xmm0` tie, a `likely` narrow
  result width over a register whose other bits hold a computation, and, before the second
  rule of return demand, `clamp_sum<double>`'s sum. Not compared: a value an unknown callee
  takes in a register that is no argument register (MSVC's guard dispatch target in `rax`), and
  a second result register (`rdx` of a pair): the presentation has no place for them.
- **Likely facts on every text (`check_likely_lowered`, `fd-pipeline`'s worker).** The same
  property, checked on every function of every run (not only under `--verify`), on the lowering
  just printed: the presentation without the likely decisions prints beyond it only what it reads
  beyond it, the snapshot entries of likely calls and of the returns (a likely result) that only
  it shows and the operands of the stack-argument stores a likely list removes; from those, back
  through operands and block parameters to the values the lowering needed, the computations met
  are the hidden set, judged as above. When it fails, the likely decisions whose entries reach
  what is hidden (per call, and the result) are taken back (`with_withdrawn_facts`: those calls
  pass their argument registers, the result is the first integer and vector result registers),
  the function is printed again with state `likely-withdrawn` and a warning naming what was hidden
  and what was taken back; should that text still hide something, every likely decision is
  taken back (`with_proven_facts`), and that text has no likely fact left. Under `--verify` the
  AST checker then runs `check_likely` (the reference) on the facts the text was printed from:
  a computation the lowered check missed would fail there. `tests/fuzz.rs` checks on random
  facts that the lowered check fails wherever the reference does and that the reference passes
  after the withdrawal it names (1,500 emissions, 72 withdrawals). A call of a callee whose list
  is incomplete (`CallFact::open`: "at least these") counts as a decision too: its text prints the
  callee's parameters only. Cost: 1.8 % of the function phase's thread time on `sqlite-gcc-O2` and
  1.5 % on Godot (`text.likely` in `bench --profile`), no allocation in the steady state. On the
  corpus (`selfcheck_all.sh`, 651,911 functions) it takes decisions back in 374 functions: in 349
  argument lists (mostly calls of a callee whose list is incomplete, holding a computation the
  callee may read: bun's float-to-integer conversions before Zig calls, loop counters left in
  `r9` before a variadic call), in 26 the result (Zig's two-word results); never every decision
  (the second step) on the corpus. The texts are noisier there (every argument register of such
  a call), not wrong.
- **Stack parameters, compiled (`fd-pipeline/tests/stack_params.rs`).** The functions of
  `tests/fixtures/stack_params.c` (nine parameters of mixed widths; a byte and an int read of one
  slot; a parameter's address passed to a callee and a parameter written; a structure passed by
  value; two parameters copied by one 16-byte move; register parameters the function does not read
  before its stack ones) are decompiled from System V builds (host
  `cc`, `-O2` and `-O0`) and committed Win64 builds (zig), compiled with `gcc` and run against
  the source compiled natively on 200 argument sets. Fails on the old printing (it dereferences
  the parameters).
- **Conversions left to C, compiled (`tests/conversions.rs`).** The casts section 2 leaves out
  are C's own conversions, which neither the AST check (it runs the tree) nor the other compiled
  tests (no facts, so no declared narrow or signed parameters) see. Random integer expressions,
  two to four operators deep (wrapping arithmetic, bitwise operators, shifts by constants and by
  masked counts, the ten comparisons with their bit extended, divisions and remainders that
  cannot trap, `select`, negation, complement, and every extension and truncation between 8,
  16, 32 and 64 bits) over two to five parameters declared through facts with every width and
  signedness, literals at the edges of both readings (0, 1, 2, the largest positive, the
  smallest negative, all ones and their neighbours), and values used twice (variables, signed
  where every use is), are printed by the real printer after the AST check, compiled at `-O2`
  with the dialect's flags and run on twelve input sets each (the parameters' bits at the
  edges, garbage above them): every result must equal the IR interpreter's. The result is
  declared with any width and signedness (or as the register), and a third of the functions
  return through a join whose `return` the structurer copies into an arm, so that `v = e;
  return v;` fuses into `return e;` (also through an extension of a narrow variable). 20
  batches of 1,000 expressions by default (`FD_EMIT_CONVERSIONS=N` for N batches; 40,000
  expressions, 480,000 runs agree). It found four wrong rules, fixed: a right operand at its operator's precedence
  printed without parentheses regroups once an operand prints narrower than the operator's type
  (`x32 | (y | z64)`) or a division hides in a product (`a * (b / c * d)`), so right operands
  keep their parentheses (except under `&&` and `||`); a `uint32_t` compared signed with a
  negative literal compares unsigned; `-2147483648` is a `long` in C (now `INT32_MIN`); and a
  `return` of a narrow result dropped the IR's own truncation below the declared width
  (`(uint8_t)x` returned as a `uint16_t` printed `x`; a rule older than this test). A
  second test compiles byte arithmetic on a `void *` and on a structure pointer and a pointer
  loaded and stored through `ptr_u` at odd addresses.
- **Byte arithmetic is on byte pointers (always on).** Every `p + x` printed without a cast is
  checked against the declaration the text gives `p` (read back from the printed type: `void *`,
  `char *` or `uint8_t *`; a frame object declared `uint8_t[]`; a string literal; a global
  declared as a byte array): C scales the sum by the pointee's size. `EmitStats::pointer_sums`
  counts both; the pipeline makes a text that breaks it an internal error, so every run and
  `selfcheck` enforce it, and `bench` prints the counts.
- **Compiled C (`tests/compile.rs`, seed of V5).** Every scalar integer op, comparison, width
  change, flag helper and `select` at widths 1, 8, 9, 16, 17, 32, 33, 64, 127, 128, with variable
  and constant operands, once on plain inputs and once on a first operand computed at its width
  (2 × 1,431 functions), and 150 random pure programs with loops, switches and odd widths, are
  emitted, compiled with `gcc -O2 -fwrapv -fno-strict-aliasing` against the prelude, run on random
  inputs and compared with the IR interpreter (70,495 runs, all equal). What it found while being
  written: missing 128-bit and odd-width helpers, `--` from nested negations, pointers assigned to
  integers, wide constants read as negative (`x + 0xff..f3` at 127 bits printed as `x - 13`).
  Also run, compiled with `-lm`: 455 lane-wise and scalar float functions (every helper of the lanes
  row, scalar float arithmetic, comparisons, rounding, conversions; inputs include NaNs of both kinds,
  signed zeros, infinities and conversion bounds; 10,920 runs equal), and 150 random programs that
  load and store through `r2` and return two registers (`__regs_t`, raw presentation), run with `r2`
  pointing into a page mapped at the address the IR interpreter used and filled with its background
  memory: results and the memory window afterwards equal on 1,708 runs. Inputs reach the compiled
  functions through a volatile array (gcc folding a NaN operation at compile time gives another NaN
  than the CPU), and float inputs carry at most one NaN per lane: with two NaN operands C leaves open
  which propagates (gcc commutes `+` and `*`), so the text does not promise the IR's choice there.
  150 random programs with memory, calls, unknown effects, traps and clobbers, whose constants a test
  resolver names strings, data and code by thirds, pass `gcc -fsyntax-only -Wall`.
- **Random functions (`tests/fuzz.rs`).** Structured programs and arbitrary graphs from
  `fd-structure`'s generators, filled with typed computation, loads and stores on a few shared
  addresses (frame slots of mixed width among them), calls with outputs and clobbers, chained calls
  (`f(.., *p, g(p))`: a result passed straight to the next call next to a load from what that call
  may write, in an argument shaped like a register written in its low bits), unknown
  effects, intrinsics, traps, undefs, wide and vector values, and block parameters that rotate on
  every edge; each is verified, structured four ways (default, flat, no short-circuit, depth 1),
  emitted in three presentations and, in each structuring, once more with random analysis facts
  (per call: arguments with some snapshot entries hidden, argument registers the callee reads in
  their low 8, 16 or 32 bits, the primary result, `likely` marks; sometimes a result narrower than
  its register), trace-checked on 8 seeds and checked for balanced brackets and labels printed
  once. Without facts nothing exercised the narrowed and hidden operands; the default run fails on
  the inlining bug above without its fix. The default structuring copies exit tails: 247 of the 900 emissions of
  `structured_programs_behave_like_their_ir` have trees with copies.
  Deep run: `FD_EMIT_FUZZ=N cargo test --release -p fd-emit --test fuzz -- --ignored`
  (`N = 1000`: 25,200 emissions, 6.3 M statements, no difference, 18 minutes). The default test run
  checks 4,800 emissions. Every generated function is bounded (graph generators of bounded size,
  expressions of depth 3 to 4, a few statements per block) and every run by the step limits.
- **Shapes (`tests/shapes.rs`).** Hand-written functions with their exact text, among them copied
  exit tails and rotated loops (64 rotated-loop variants all become `while` and pass the AST check;
  a guard on another value keeps its `do-while`).
- **Real code.** `tests/corpus.rs` (with `FD_CORPUS`: the small binaries and 300 SQLite functions)
  and `examples/emit_corpus.rs` (any binary, `--show ADDR`, `--dump DIR`): discovery, lift,
  `optimize`, `structure`, `emit` and the AST check on every function.

## 8. Measured

AST check over whole binaries (`cargo run --release -p fd-emit --example emit_corpus -- FILE
--seeds 2`; no facts):

| Binary | Functions | IR instructions | Text | Check failures |
| --- | --- | --- | --- | --- |
| `sqlite-gcc-O2` | 1,646 | 497,113 | 13.0 MB | 0 |
| `sqlite-clang-O2` | 1,640 | 589,721 | 14.7 MB | 0 |
| `sqlite-pe-O2.exe` | 2,188 | 641,471 | 14.7 MB | 0 |
| `lua-gcc-O2` | 778 | 106,058 | 2.4 MB | 0 |
| `m-gcc-O2` / `m-pe-O2.exe` | 34 / 561 | 1,896 / 102,479 | | 0 |

Compiled alone with the prelude (`gcc -fsyntax-only -std=gnu17 -fwrapv -w`, the integrator's
`compile_check.py` on a `fast-decomp export --single-file`, no facts): 24 of 34 `m-gcc-O2`
functions (21 before the fixes of this page's string, void-tail-call and header rules) and 206 of
the first 300 `sqlite-gcc-O2` functions (192 before). What remains needs declarations of callees and
globals and matching prototypes (interface facts): undeclared callees (57), undeclared globals
(43), calls that do not match a prototype in scope (28: builtins like `strcmp` take pointers; raw
snapshots pass 14 arguments), and self-recursive calls of a function returning `__regs_t` (8).

Throughput (`cargo run --release -p fd-emit --example emit_bench`, one core of the shared
6-core VM at load 4 to 8, best of five, scratch reused): `sqlite-gcc-O2` (13.0 MB of raw text)
lowering + printing 2.6 to 2.75 M IR instructions/s (70 MB/s of text), lowering alone 3.65 to 3.9
M/s; one allocation per pass over all 1,646 functions (none per function in the steady state). Per
pass (timers added for the measurement, not kept): classify 37 ms (use counting 19, classes 17),
coalesce 46 ms (effective uses 15, live ranges 12, merging 15), variables 5, region walk 44 (calls
12, edge copies 10), finishing 7; printing 52 (statements 40). A synthetic function of chained loops
with rotating parameters (120,000 instructions, 20,000 blocks, 10,000 copy cycles): 2.2 M/s; time
grows linearly with size.

### Readability noise

`scripts/noise.py` counts noise patterns over the function bodies of an export (and the
declarations): before and after the narrow values, the field addresses and float members, the
pointer printing, the quieter `likely` convention, `types.h` deduplication and the interface
and type rules of INTERFACE.md / TYPES.md (single-file exports of the whole program, return and
kind demand on):

| Pattern (occurrences, functions) | `sqlite-gcc-O2` | `sqlite-pe-O2.exe` | `openttd-msvc.exe` | `godot-win64.exe` |
| --- | --- | --- | --- | --- |
| `__clobbered_` reads | 6,959 (208) → 648 (71) | 4,031 (349) → 1,367 (176) | 6,386 (1,942) → 1,928 (802) | 58,471 (8,315) → 19,205 (1,683) |
| `(x & 0xff..00) \| c` merges | 197 (107) → 131 (74) | 1,406 (410) → 848 (274) | 25,373 (10,486) → 3,586 (1,910) | 22,461 (6,058) → 17,831 (4,203) |
| `/* likely */` marks | 4,342 (1,377) → 3,130 (717) | 6,327 (1,818) → 4,683 (826) | 101,560 (88,066) → 14,776 (8,200) | 237,311 (103,216) → 146,540 (36,781) |
| `(void *)((uint64_t)p + c)` | 5,364 (997) → 0 | 6,460 (1,047) → 1 (1) | 48,165 (17,692) → 0 | 273,514 (58,641) → 7 (5) |
| `(uint64_t)aN + c` | 2,549 (788) → 216 (87) | 2,993 (857) → 444 (131) | 50,744 (28,242) → 5,447 (2,248) | 206,402 (52,681) → 36,493 (12,951) |
| raw accesses `*(T_u *)` | 33,703 (1,257) → 24,600 (1,118) | 37,254 (1,505) → 26,268 (1,389) | 353,717 (50,460) → 261,710 (45,857) | 2,455,241 (95,742) → 1,987,148 (91,042) |
| `as_u64`/`as_f64`… | 232 (53) → 142 (43) | 1,562 (155) → 1,561 (193) | 1,697 (200) → 1,367 (218) | 220,821 (8,194) → 144,543 (7,630) |
| `(uint64_t)(uint32_t)` | 5,356 (665) → 1,230 (294) | 5,318 (831) → 1,480 (447) | 12,339 (4,224) → 2,466 (1,018) | 124,681 (21,976) → 36,499 (10,477) |
| casts | 94,268 (1,477) → 61,811 (1,420) | 115,178 (1,871) → 78,140 (1,787) | 690,888 (61,570) → 425,199 (42,022) | 4,881,702 (120,237) → 3,453,209 (106,619) |
| `(T *)0` | 491 (179) → 0 | 950 (266) → 0 | 4,055 (2,518) → 19 (5) | 12,840 (4,843) → 93 (16) |
| casts on both sides of a comparison | 570 (250) → 260 (140) | 450 (208) → 205 (116) | 11,355 (4,717) → 1,343 (648) | 57,978 (15,080) → 14,867 (6,302) |
| 16-digit hex literals | 1,102 (342) → 1,013 (322) | 3,646 (642) → 3,001 (539) | 45,506 (16,513) → 22,986 (8,268) | 97,932 (18,284) → 89,292 (15,142) |
| `0xffffXXXX` literals | 910 (322) → 777 (300) | 1,131 (401) → 1,051 (384) | 8,912 (3,938) → 7,491 (3,400) | 46,126 (12,160) → 31,873 (8,785) |
| inputs `// = reg at entry` | 505 (201) → 323 (117) | 923 (291) → 777 (175) | 6,830 (6,080) → 1,855 (1,328) | 16,573 (9,398) → 11,101 (4,240) |
| `__unset(..)` | 394 (109) → 225 (87) | 647 (151) → 603 (141) | 6,396 (2,719) → 5,204 (2,385) | 73,004 (13,038) → 72,488 (12,902) |
| body lines | 194,110 → 180,817 | 242,316 → 232,596 | 1,882,099 → 1,810,902 | 13,074,048 → 12,738,242 |
| declaration bytes | 1,108,543 → 759,700 | 1,230,029 → 861,439 | 16,627,045 → 7,830,373 | 88,415,265 → 44,497,341 |
| structure definitions | 3,836 → 1,946 | 3,770 → 1,943 | 61,275 → 16,099 | 296,268 → 84,371 |
| `u"…"` literals | 15 (6) → 20 (8) | 22 (6) → 26 (8) | 1 (1) → 171 (105) | 165 (74) → 518 (201) |

No function's signature disagrees with its returns (`value_sig_void_body`, `void_sig_value_body`:
0 before and after: a tail call of a callee whose fact says it returns nothing prints
`f(..); return;` only in a `void` function). Frequent and left: indexed address arithmetic with
its casts (`(uint64_t)((int64_t)(int32_t)i * 24)`), unnamed globals (`&g_…`), `sub_…` names of
stripped images, `__unset` arguments of guessed lists, pointer fields declared as integers.

### Expressions, variables and types

`scripts/expr_noise.py BINARY EXPORT.c` counts, over the function texts of a single-file export
(declarations and bodies), the casts by class (`access`: the type of a memory access; `width`,
`sign`, `ptr-int`, `ptr-ptr`, `float`, `same`: from the declared type of the operand;
`expr`: an operand whose type the text does not declare), vector helpers, 128-bit variables and
parameters, `as_f64`/`as_u64`…, image addresses printed as numbers, `(void)` statements,
declared variables, lines and C tokens. Before (`main` at b13c4e0) and after the rules of this
page's sections 2 to 6 that print C's own conversions, byte arithmetic on pointers, `ptr_u`,
split stores, scalar shuffles (OPT.md), image addresses (DATA.md), the untyped-pointer vote and
code parameters:

| Counter | stripped `sqlite-gcc-O2` | stripped `lua-gcc-O2` | `sqlite-pe-O2.exe` |
| --- | --- | --- | --- |
| C tokens | 1,421,818 → 1,308,361 (-8.0 %) | 246,411 → 231,473 (-6.1 %) | 2,018,504 → 1,883,002 (-6.7 %) |
| casts | 90,307 → 62,626 (-30.7 %) | 12,548 → 8,891 (-29.1 %) | 111,812 → 77,782 (-30.4 %) |
| casts other than memory access types | 60,299 → 32,523 (-46 %) | 9,657 → 5,995 (-38 %) | 78,451 → 44,380 (-43 %) |
| `ptr-int` / `width` / `expr` casts | 13,469 / 7,457 / 36,143 → 5,640 / 4,837 / 18,034 | 1,620 / 1,513 / 5,824 → 889 / 1,039 / 3,429 | 16,608 / 11,547 / 46,241 → 7,507 / 7,830 / 24,125 |
| vector helpers (`v_shuffle…`) | 193 (164) → 54 (25) | 50 (36) → 29 (15) | 1,611 (863) → 1,501 (753) |
| `uint128_t` variables / parameters | 636 / 7 → 604 / 7 | 187 / 5 → 166 / 5 | 2,980 / 133 → 2,985 / 124 |
| image addresses as numbers (decimal) | 77 (4) → 15 (0) | 14 (0) → 0 | 84 (5) → 4 (1) |
| `(void)(…);` statements | 23 → 0 | 6 → 0 | 9 → 0 |
| declared variables | 24,617 → 24,507 | 5,014 → 4,958 | 34,291 → 34,294 |
| median tokens per function | 278.5 → 260.5 | 149 → 144 | 323 → 305 |

On OpenTTD and Godot (single-file exports, measured against `main` at 5032642, before the fixes
that compiling the generated expressions and the whole exports called for): tokens
13,740,619 → 13,038,849 (-5.1 %) and 103,202,804 → 98,061,364 (-5.0 %), casts 730,089 →
558,648 (-23.5 %) and 5,931,397 → 4,632,825 (-21.9 %), image addresses as numbers 2,195 → 68
and 12,250 → 4,333, vector helpers 2,209 → 2,169 and 152,454 → 126,091, `(void)` statements
35 → 10 and 191 → 19.

What is left, by class: the types of memory accesses (`*(uint64_u *)p`, half of the casts: an
access the structures do not name); pointer fields read into pointer variables (`(void
*)a2->f0x10_64`: fields are declared as integers, TYPES.md section 4; about 4,000 casts on
SQLite); signed readings of unsigned values (`(int32_t)a1->f0x20_32 > 0`), which carry
information; truncations of call results (`(uint32_t)sub_b0170(..) != 0`: the caller does not
know the callee's declared width); real vector code (byte and word shuffles, lane arithmetic);
`double`s in vector registers that also reach a call or a return snapshot (TYPES.md); 128-bit
constants made of two pointers (DATA.md); register parameters saved to a frame slot in a
function whose frame has an escaping address (`local_60 = a4;`: under premise P8(c) the slot
stays memory, STACK.md section 3).

## 9. Limits

- Throughput is below the 3 M IR instructions/s target for lowering + printing: printing the raw
  presentation (26 bytes of text per IR instruction, mostly call snapshots) takes 30 % of the time;
  no pass dominates the rest.
- Without facts the text is the raw presentation: snapshots of six to fourteen candidate argument
  registers at calls, `__regs_t` returns, inputs named after registers. It is valid, not concise;
  `fd-analysis` facts are what make it read like source.
- 256/512-bit vector and wider-than-128-bit scalar helpers, lane `fround`/`fmuladd` and a few lane
  float conversions are named but not defined in the prelude (the "not defined" row).
- Float results agree with the IR up to which NaN propagates when both operands are NaNs, and up to
  NaN bits of operations gcc evaluates at compile time (C leaves both open).
- `__clobbered_<reg>` is declared in the prelude for x86-64 registers only. Linking float helpers
  may need `-lm` (gcc lowers some `__builtin_` rounding to libm calls).
- Values used only by hidden snapshot entries still get a variable (gcc's "set but not used").
  A call's or unknown effect's register output whose variable no expression of the tree reads
  is left out (`prune_dead_assigns`: no `/*out rdx*/ &v`, no assignment); one read only as the
  base of an insertion a narrowed variable prints without it is still printed (the tree is
  executable and reads the whole base; only the printer narrows): Win64's `cvtsi2sd xmm0, rax`
  after a call keeps `/*out xmm0*/` (551 of the 1,021 register outputs of `sqlite-pe-O2.exe`).
- Compilation covers scalar integers, memory through one buffer, two-register returns, 128-bit lanes
  and scalar floats; calls, frame locals and unknown effects are only syntax-checked.
- Rotated loops: a guard and a latch written with different predicates (`n != 0` for `0 < n`
  unsigned) are not recognised; neither are loops whose skip arm runs copies other than the entry
  ones.
- Coalescing is greedy (back edges first) and capped (section 4); the remaining copies are correct,
  sometimes avoidable.
- Narrow values: a variable that holds a call's output or an input is not narrowed (`v1 =
  f(); if ((uint8_t)v1 ...)`); a low part is found through masks, insertions and extensions,
  not through arithmetic (`trunc(a + b)` stays a truncation of the 64-bit sum); the simplifier
  narrows the 128-bit masks and negations of a `double` itself (OPT.md), except where the
  128-bit value also reaches a call or a return snapshot. A narrow result's width is the
  interface's `likely` width.
- Assignments of variables nothing reads are left out only when no value of the variable is
  read anywhere; one dead assignment of a variable shared with live values stays.
- Frame objects are separate C variables (premise P6), but a pointer to one that escapes may be
  used by the callee to reach the next one (premise P8(c)): a structure built field by field on
  the stack and passed by address prints as `local_18 = a7; local_10 = a8; f(&local_18);`, which
  compiled C would not lay out contiguously. `check_frame` sees only accesses through a frame
  address, not those of a callee. Found while writing the stack parameter fixture
  (`struct Pair pair = {g, h}; pair_sum(&pair)` at gcc `-O2`); not fixed: the fix (one object
  for what an escaped address may reach) changes the layout of most frames with an escape.
