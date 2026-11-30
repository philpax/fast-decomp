# fd-opt: SSA construction and simplification

`fd-opt` takes the register-form IR a lifter writes ([IR.md](IR.md)), puts it in SSA form and
simplifies it to a fixpoint. Every rewrite is an equivalence of the IR semantics (IR.md section 8), under
the premises of [ARCHITECTURE.md](../ARCHITECTURE.md) where stated. The crate is ISA-neutral: everything it knows about
registers comes from the function's `IsaDesc` and its sites.

Code: `crates/fd-opt/src/` (`ssa.rs` construction, `params.rs` redundant parameters, `simplify/` the
rules by family, `equiv.rs` equivalence checking, `gen.rs` random programs; `unthread.rs`,
`merge.rs`, `split.rs`, `cond.rs`, `undo.rs` the CFG rewrites in front of structuring, section 5).

```rust
let mut scratch = OptScratch::new();                 // one per worker thread, reused for every function
let stats: OptStats = fd_opt::optimize(&mut func, &mut scratch);   // SSA form, simplified, compacted
// or the steps:  build_ssa(&mut func, &mut scratch.ssa);  simplify(&mut func, &mut scratch.simplify);
```

`OptStats` has the instruction and block counts before and after, and `SimplifyStats`: rounds, visits,
runs of each phase, rewrites applied by `RuleKind` (`const-fold algebra width compare select division cse
dce param control-flow trap call`). In steady state nothing is allocated (measured, see below).

## 1. SSA construction (`build_ssa`)

The algorithm is Braun, Buchwald, Hack, Leißa, Mallon, Zwinkau, "Simple and Efficient Construction of
Static Single Assignment Form" (2013), adapted to a control-flow graph that is complete beforehand and to
block parameters. It works in place and produces exactly what IR.md section 4 asks for.

1. **Prepare.** Compute the CFG; remove unreachable blocks; if the entry has predecessors, put a new
   entry block in front (entry values cannot live in a merge block). Collect the set of registers any
   instruction writes (`SetReg`, the write and clobber sets of calls and unknown effects).
2. **Fill** the blocks in reverse postorder. A table holds, per block, the current definition of each
   register (`blocks × registers` 32-bit entries, a row reset when its block is filled; no hashing).
   - `SetReg r, v`: the row entry becomes `v`; the instruction is removed.
   - `GetReg r`: replaced by `read(block, r)`; a forwarding table maps the removed instruction to the
     value and every later operand is resolved through it.
   - A site instruction (`Call`, `Unknown`, `Return`, `TailCall`, `IndirectJump`) gets `read(block, r)`
     for each register of its read list appended to its operands. For `Call`/`Unknown`, every register
     of the write set then gets a *pending projection* entry in the row: the `CallDef`/`EffectDef` is
     created only when something reads it, directly after the instruction. Every register of the clobber
     set gets a *clobbered* entry: reading it gives the function's one `undef.clobber r`, created in the
     entry block when first read. So a register clobbered by several calls has one value, and a merge of
     paths that both clobbered it needs no parameter.
3. **`read(block, r)`**, without recursion (pending merges are kept on an explicit stack):
   - a register nothing writes or clobbers is its `EntryReg`, wherever it is read (callee-saved
     registers, unused vector registers: no walk at all);
   - defined in the block's row: that value (materialising a pending projection);
   - block not *sealed* (a predecessor is not filled yet: a loop header): a new parameter, completed when
     the block is sealed;
   - no predecessor: `EntryReg r`, created in the entry block;
   - one predecessor: the value there (every block walked through remembers the answer, so each
     (block, register) pair is resolved once);
   - several predecessors: read each one. If they agree, that value, and no parameter is created. If
     they differ, a parameter with those values as edge arguments. If the walk comes back to the block
     while its predecessors are being read (a loop through a sealed merge), the parameter is created at
     that moment, and removed again if it turns out to receive one value and itself.
4. **Sealing.** When the last predecessor of a block is filled, its waiting parameters are completed in
   the order they were created, before anything else can add a parameter to the block. That ordering is
   what keeps the arguments of an edge aligned with the parameters of its target, since arguments can
   only be appended.
5. **Redundant parameters.** A parameter removed after it was handed out leaves stale operands behind;
   a parameter can also become redundant after it was completed, and sets of parameters that only
   receive each other and one outside value (irreducible loops) are redundant without any single one
   being trivial. Braun's Algorithm 5 handles all of it: strongly connected components of the "receives"
   graph in topological order; a component with one outside value is replaced by it; one with several
   is searched again without the members that touch the outside (to depth 8). Only parameters that
   receive another parameter and at most one other value take part; the rest are settled when they are
   created. Removal is in bulk, then the instructions that name a parameter (recorded during filling)
   have their operands resolved.

**In place or into a second function?** In place. Measured on generated functions of 500 to 50,000
instructions: simplifying a compacted copy of the SSA form instead of the in-place result is 12 to 43 ns
per input instruction faster (5 to 12 %), and that explicit compaction costs 17 to 40 ns per input
instruction, so the two cancel. A builder that copies would pay most of a compaction (every kept
instruction, every edge and site) to gain the same density; it was not built. On lifted x86 the question
is weaker still: the lifter already reuses values inside a block, so construction removes only 10 to 20 %
of the instructions and adds parameters and projections. `optimize` compacts once, at the end.

**Entry values of the calling convention** (`build_ssa_with(func, scratch, entry_values)`, what
`optimize_with` calls with `AbiDesc::entry_values`). A register the convention fixes at entry and at
every call (x86-64: `df` = 0, premise P3) reads as that constant wherever the walk would have made its
`EntryReg` (one `const` in the entry block). Calls neither write nor clobber it, so after a call it
holds what it held before; a write in the code (`std`, `cld`) flows like any other. So string
instructions step by `+size` and functions lose their `df` input. `build_ssa` is
`build_ssa_with(…, &[])`.

Unreachable blocks are removed. The input must be a register-form function the verifier accepts.

## 2. Simplification (`simplify`)

A worklist over SSA form with exact use counts (`fd_ir::Uses`), plus four phases that need the whole
function, repeated until nothing changes:

```
round:  seed the worklist
        repeat:  drain the worklist (rules below, dead code)
                 control-flow phase   (when an edge changed or a block emptied)
                 parameter phase      (when an edge argument changed or a parameter lost its last use)
                 conditions over parameters, common subexpressions (when anything changed since their last run;
                   common subexpressions not when every edit since was a removal: such a run finds nothing)
        until the worklist is empty and no phase is pending
until a round changes nothing
```

**Fixpoint and idempotence.** Each instruction records when it last changed (its contents, an operand,
or a use count dropping to one or zero) and when it was last visited. The first round visits everything.
A later round visits an instruction only if something it is computed from, transitively, changed since
its last visit, plus the few instructions whose rules also look at their block neighbours (divisions,
`TrapIf`). A visit is a function of exactly that cone (known bits are a stateless walk of fixed depth for
this reason), so a skipped instruction would have been kept. The last round changes nothing, which makes
`simplify(simplify(f)) = simplify(f)`; the tests check it on every random program and on lifted corpus
functions, also after compaction renumbers the function (no rule depends on instruction ids).

### Rules

Constants that fit 64 bits are meant where a rule computes a new constant; identities with 0 and all-ones
hold at every width. "Scalar" excludes lane-wise instructions. `c`, `c1`, `k` are constants.

**Constant folding** (`const-fold`)

| Rule | Side condition |
| --- | --- |
| a pure operation on constants → its value, through `fd_ir::eval` / `eval_small` | the evaluation does not trap (a trapping division is left alone). `Undef` is not a constant |
| `and or xor shl lshr ashr mul` with a constant operand and every result bit known → the constant | scalar, ≤ 64 bits (`(x << 8) & 0xff`, `undef & 0`) |

**Arithmetic and bitwise** (`algebra`). Canonical forms: constants on the right (of a multiply-high
too: MSVC writes `mov rax, M; imul rcx`, which lifts as `mulhis M, x`); `x - c` is `x + (-c)`;
`x * 2^k` is `x << k`; `x ^ -1` is `not x`; `x + x` is `x << 1`.

| Rule | Side condition |
| --- | --- |
| `x + 0`, `x - 0` → `x`; `x - x` → 0; `0 - x` → `neg x` | also lane-wise for the first three |
| `(x + c1) + c` → `x + (c1 + c)`; `(c1 - x) + c` → `(c1 + c) - x`; `c1 - (x + c2)` → `(c1 - c2) - x` | this is what folds `rsp - 8 + 16` |
| `x + (-y)` → `x - y`; `(-x) + y` → `y - x`; `x - (-y)` → `x + y` | |
| `x + (y - x)` → `y`; `(x + y) - x` → `y`; `(x + y) - y` → `x`; `x - (x + y)` → `-y`; `x - (x - y)` → `y` | |
| `(not x) + 1` → `-x`; `not (x + -1)` → `-x`; `not (-x)` → `x + -1`; `not (x ^ c)` → `x ^ ~c` | |
| `-(-x)` → `x`; `not (not x)` → `x`; `-(x - y)` → `y - x`; `-(x * c)` → `x * -c`; `-(zext b)` → `sext b` | `b` is 1 bit wide (`sbb r, r`) |
| `x + x * c`, `x + (x << k)` → `x * (c + 1)`; `x * c - x`, `(x << k) - x` → `x * (c - 1)` | the forms `lea` produces |
| `x * 0` → 0; `x * 1` → `x`; `x * -1` → `-x`; `(x * c1) * c`, `(x << k) * c`, `(-x) * c` → one multiplication | |
| `x & x`, `x \| x` → `x`; `x ^ x` → 0; `x & 0` → 0; `x & -1`, `x \| 0`, `x ^ 0` → `x`; `x \| -1` → -1 | any width, any lane |
| `x & ~x` → 0; `x \| ~x`, `x ^ ~x` → -1; `~x ^ ~y` → `x ^ y`; `x & (x \| y)`, `x \| (x & y)` → `x` | |
| `~x & ~y` → `~(x \| y)`; `~x \| ~y` → `~(x & y)` | both complements have no other use (one instruction less) |
| `(x op c1) op c` → `x op (c1 op c)` for `and or xor`; `(~x) ^ c` → `x ^ ~c` | |
| `x & c` → `x` | every bit of `x` outside `c` is known zero |
| `x \| c` → `x` | every bit of `c` is known one in `x` |
| `sext(x) & c` → `zext(x) & c` (→ `zext x` when `c` is the mask of `x`'s width) | `c` has no bit above `x`'s width |
| `(zext(h) << n) \| zext(l)` → `concat h, l` | `l` has `n` bits and `h` the rest |

**Shifts and rotates** (`algebra`)

| Rule | Side condition |
| --- | --- |
| shift by 0 → `x`; `shl`/`lshr` by ≥ width → 0; `ashr` by ≥ width → `ashr x, width - 1` | constant count |
| two shifts of the same kind by constants → one (0 when the sum reaches the width; `ashr` saturates) | |
| `(x << c) >>u c` → `x & (mask >> c)`; `(x >>u c) << c` → `x & ~(2^c - 1)` | same `c` |
| `(x << c) >>s c` → `sext(trunc x)` | `width - c` is 8, 16 or 32 |
| `x >>s c` → `x >>u c` | the sign bit of `x` is known zero |
| `(x * c1) << c` → `x * (c1 << c)`; `(x /u d) >>u c` → `x /u (d << c)` | `d << c` does not overflow |
| rotate by a multiple of the width → `x`; two rotates of the same kind → one; 16-bit rotate by 8 → `bswap` | |
| `bswap(bswap x)` → `x` | |

**Width changes** (`width`). `extract x, 0` is spelled `trunc x`. `zext(trunc x)` back to the width of
`x` is kept as it is (it is how a 32-bit register write reads) unless the cleared bits are known zero.

| Rule | Side condition |
| --- | --- |
| `zext(zext x)`, `sext(sext x)` → one extension; `sext(zext x)` → `zext x`; `sext x` → `zext x` | the last: sign bit of `x` known zero |
| `zext(trunc x)` → `x` | same width as `x`, the bits cut off known zero |
| *slice*: bits `lo..lo+w` of `v` (an `extract` or `trunc`) are taken from further up when `v` is: `trunc`, `extract` (offsets add); `zext`/`sext` (inside the source: the source; above a `zext`: 0; reaching past the source from bit 0: a narrower extension); `concat` (one half); `insert` (inside the field: the part; clear of it: the base); `shl`/`lshr`/`ashr` by a constant (only when the slice holds operand bits, or only shifted-in zeros); `and`/`or`/`xor` with a constant that keeps (or clears) the whole slice | a slice that straddles two sources stays |
| `extract x, width-1` of 1 bit → `x <s 0` | |
| `extract(zext(x) * zext(y), n)` → `mulhiu x, y`; with `sext`: `mulhis` | the product is `2n` bits wide, `x` and `y` `n` bits; one factor may be a constant the extension can produce |
| `trunc(a op b)` → the operation at the narrow width, for `add sub mul and or xor`, and `shl` by a constant | each operand is a constant or an extension from exactly that width; the wide operation has no other use |
| `insert b, p, lo` → `p` (whole width); → `b` (`p` is that slice of `b`); over an earlier insert of a field it covers → one insert | |
| `insert b, p, 0` → `zext p` | `b` is zero above the field (constant 0, a `zext` of no more bits, or known bits) |
| `insert(zext l, h, bits(l))` → `concat h, l` | the two halves fill the width |
| `concat 0, l` → `zext l`; `concat (l >>s w-1), l` → `sext l`; `concat` of two adjacent slices of one value → that slice | |
| `trunc(x op y)` → `trunc(x) op trunc(y)` for a 128-bit `add sub mul and or xor`, `trunc(op x)` for `not neg` | the wide operation has no other use; the result is at most 64 bits (a `double` in a vector register masked with `andpd`, negated with `xorpd`) |
| `shuffle` of 32- or 64-bit lanes of 128-bit values → `concat` of the lanes | every result lane is a slice of a scalar of at most 64 bits, a constant or zero, looked up through `zext` and `concat` (`movd`/`movq` then `punpckldq`/`punpcklqdq` building `b:a` from two scalars) |

**Comparisons and flags** (`compare`). Constants on the right; a non-strict comparison with a constant
becomes strict (`x <=u 9` is `x <u 10`).

| Rule | Side condition |
| --- | --- |
| `cc(x, x)` → constant; `x <u 0`, `x >=u 0`, `x >u max`, `x <s min`, … → constant; `x <u 1` → `x == 0`; `x >u 0` → `x != 0` | |
| `cc(zext a, zext b)` → `cc'(a, b)`; `cc(sext a, sext b)` → `cc(a, b)` | same source width; a signed predicate on zero extensions becomes the unsigned one |
| `cc(zext x, c)`, `cc(sext x, c)` → the comparison at the width of `x` | `c` is a value the extension can produce; otherwise the result is a constant (for `sext`: `eq`/`ne` only) |
| `(x - y) == 0`, `(x ^ y) == 0` → `x == y`; `(x + k) == c` → `x == c - k`; `(x ^ k) == c` → `x == c ^ k`; `(x & sign) == 0` → `x >=s 0` | `eq` and `ne` only |
| a comparison decided by known bits: a bit known to differ (`eq`/`ne`); disjoint unsigned ranges; signed when both sign bits are known | |
| 1-bit `x != 0`, `x == 1` → `x`; `x == 0`, `x != 1` → `not x`; `x != y` → `x ^ y`; `x == y` → `not (x ^ y)` | |
| `not (icmp cc a, b)` → the inverse predicate; same for `fcmp` | |
| `subborrow(a, b, 0)` → `a <u b`; `subborrow(a, b, 1)` → `a <=u b` | constant borrow in |
| `suboverflow(a, 0, 0)`, `suboverflow(a, a, 0)`, `addoverflow(a, 0, 0)` → 0 | |
| `addcarry(a, k, 0)` → `a >u ~k`; `addcarry(a, k, 1)` → `a >=u ~k` | constant `k` |
| **flag formulas**: a 1-bit expression of `and or xor not`, 1-bit `eq`/`ne`, `select` and constants over comparisons of one operand pair → the single predicate (or constant) with the same truth table | see below |
| **flags through parameters**: such an expression over at least two 1-bit parameters of its block is computed in each predecessor from the arguments passed, and passed as one parameter | the parameters and the inner nodes have no other use; no self-loop (section "Flags") |

*Flag formulas.* The expression is evaluated over every outcome an operand pair `(a, b)` can have, and
the resulting truth table is looked up among the predicates. For integers the outcomes are "equal", and
"different" with each combination of three facts: `a <u b` (C), `a <s b` (S), the sign of the wrapped
difference `a - b` (N); nine rows. The leaves are `icmp cc a, b` (and with swapped operands), `subborrow`
(C; with borrow in, C or equal), `suboverflow(a, b, 0)` (N xor S), and tests of the difference against
zero, `(a - b) == 0` and `(a - b) <s 0` (N), where the difference may be spelled `a + (-k)` for a constant
`b = k`. With `b = 0` only three rows are possible (no borrow, no overflow). Treating impossible rows as
possible can only make fewer expressions match, never a wrong one. For floats the outcomes are less,
equal, greater, unordered, and the fourteen `FloatCC` predicates are subsets of them. Examples: `ZF |
(SF ^ OF)` → `sle`; `!CF & !ZF` → `ugt`; after `ucomis`, `ZF | CF` → `fcmp.ule`, `!ZF | PF` →
`fcmp.une`, `ZF & !PF` → `fcmp.oeq`. A formula that is not one predicate (`OF` alone, flags of two
compares) stays.

*Vector registers through parameters* (`width.rs`, `narrow_vector_params`, run with the flag
sinking). 128-bit block parameters that pass their values only to each other and are otherwise
read only as one low part (`trunc` to at most 64 bits) become parameters of that width: an edge
from outside the set passes `trunc` of its argument, and the truncations read the parameters.
A `double` carried in `xmm1` through a loop is then a 64-bit value. A value that reaches a call
or a return snapshot is read whole and keeps its width: the sound IR keeps what a function
leaves in `xmm0` and `xmm1`, so a parameter set that reaches a `Return` stays 128 bits even when
the text later hides those entries.

*Flags through parameters.* When `jl` and `jle` test one `cmp` from different blocks, or the flags of a
`cmp` reach a `jcc` through a merge, the condition reads parameters and no rule can name the compared
values. Computing the formula at the end of each predecessor puts it next to its `cmp`, where the rule
above applies. The rewrite removes at least one parameter each time, so it terminates; the operations
are pure and cannot trap, so computing them on every path out of a predecessor is unobservable.

**Select** (`select`)

| Rule | Side condition |
| --- | --- |
| `select c, x, x` → `x`; constant condition → that arm; `select (not c), x, y` → `select c, y, x` | the first also lane-wise |
| `select c, 1, 0` → `zext c` (or `c`); `select c, 0, 1` → `zext (not c)` | |
| 1-bit `select c, x, 0` → `c & x`; `select c, 1, y` → `c \| y` | |

**Division** (`division`)

| Rule | Side condition |
| --- | --- |
| `x / 1` → `x`; `x % 1` → 0; `x /u 2^k` → `x >>u k`; `x %u 2^k` → `x & (2^k - 1)`; `(x /u c1) /u c` → `x /u (c1·c)` (0 when the product overflows) | constant divisors, non-zero |
| `x - (x / c) * c`, `x + (x / c) * (-c)` → `x % c` (the product may be a shift) | signed: `c` is not -1 |
| `zext(x) /u zext(y)` → `zext(x /u y)`, same for `%u`, and with a constant divisor that fits | the wide and the narrow division trap for the same inputs (`y = 0`) |
| `sext(x) /s sext(y)` → `sext(x /s y)`, same for `%s` | `MIN / -1` must be excluded, where the narrow division traps and the wide one does not: the divisor is a constant other than -1, or a zero extension from fewer bits, or known bits exclude it, or a narrow division of the same operands executes earlier in the block |
| `trapif.de (sext(trunc q) != q)` after `q = sext(a) /s sext(b)` → removed, with a narrow `a /s b` placed before the first wide division or remainder of those operands | only unobservable instructions between that point and the check. Together the wide division (traps for `b = 0`) and the check (`MIN / -1`) trap exactly when the narrow division does. This is `cqo; idiv` |
| a division by a constant from its multiply-high sequence → `udiv` / `sdiv` | the multiplier and shift are proven exact for every input, see below |
| `(x + bias) >>s k` → `x /s 2^k`; `((x + bias) & (2^k - 1)) - bias`, `x - ((x + bias) & -2^k)` → `x %s 2^k` | `bias` is `(x >>s w-1) >>u (w-k)`, `(x >>s w-1) & (2^k - 1)`, `x >>u w-1` for `k = 1`, or the sum is `x <s 0 ? x + (2^k - 1) : x`; `1 ≤ k ≤ w - 2` |

*Division by constants.* The matcher describes a value as `floor(X · m / 2^s)` for some `x`, read
signed or unsigned, following what compilers put between the multiplication and the quotient:
`mulhiu`/`mulhis` by a constant; a multiplication of an extended `x` that cannot wrap; right shifts;
`trunc`/`extract`; `mulhis(x, c) + x` for a negative `c`; the add-back form `t + ((x - t) >>u 1)` for a
multiplier one bit too wide. It tracks how many low bits of the value are exact and what is above them,
and uses the range of the exact result to decide whether the value *is* that number. Then:

- unsigned: with `d = ceil(2^s / m)` and `e = m·d - 2^s`, writing `x = q·d + r`, the value is
  `floor(x / d)` for every `x ≤ max` exactly when `q·e + r·m < 2^s` at `(max / d, max % d)` and at
  `(max / d - 1, d - 1)`. Both are checked in 128-bit arithmetic; any overflow rejects.
- signed: the same for `0 ≤ x < 2^(w-1)`; for negative `x`, `floor(x·m / 2^s) + 1 = trunc(x / d)` exactly
  when `0 < q·e + r·m ≤ 2^s` for `|x| ≤ 2^(w-1)`, which needs `e > 0`. The `+ 1` must be there as
  `t - (z >>s w-1)` or `t + (z >>u w-1)`, with `z` a value that is negative exactly when `x` is; the
  reversed subtraction gives division by `-d`.

A sequence that fails the proof (a wrong multiplier, a multiplier exact for 32-bit inputs applied to 64
bits) stays as multiplications and shifts.

MSVC's sequences are the same up to the operand order of the multiply-high: its one-operand `mul` and
`imul` take the multiplier in `rax`, so the lifted product is `mulhiu M, x`, which the matcher (it reads
the multiplier as the second operand) missed until the canonical form above put constants right. The
signed sign fix reads the shifted estimate itself, `t + (t >>u 63)` (`z = t`: an exact
`floor(x * m / 2^s)` with `m > 0` is negative exactly when `x` is), the size of a vector of 24-byte
elements is `(end - begin) / 24` (`fd-opt/tests/rules.rs`, `division_by_constants_msvc_spellings`).
`mulhi_` in single-file exports, before and after: OpenTTD 2,618 → 204, GZDoom 2,002 → 215,
OpenRCT2 3,107 → 134. What is left: the estimate's sign bit kept for a register's leftover value
(`rax = (uint64_t)(... >> 3) >> 63`, the upper bits of a byte result), 128-bit products (`fmt`'s
dragonbox, `mulhi_u64(n, 0x20c49ba5e353f7cf) >> 7`, exact only for the `n` its caller passes),
overflow tests of `new[]` sizes (`mulhi_u64(n, 24) != 0`), and `/ 255` estimates whose shift is
merged into a later operation. Not recognised: negative multipliers other than the `+ x`
form, and products wider than 64 bits other than `mulhiu`/`mulhis` (a 128-bit product is first turned
into one by the width rule above).

**Dead code** (`dce`): an unused instruction is removed when `Function::is_removable_when_unused` says
so; an unused `Load` (premise P7); an unused division whose divisor is known non-zero (and, signed, not
`MIN / -1`), or that traps only when another division of the same operands does: one earlier in the
block, or one later with only unobservable instructions in between.

**Block parameters** (`param`): a parameter that receives one value (and itself) is that value; the
component search of section 1 for sets of parameters; an unused parameter is removed with its arguments.

**Common subexpressions** (`cse`): one walk of the dominator tree with a hash table of pure instructions;
an instruction equal to a dominating one is replaced by it. Operands of commutative *integer* operations
match in either order; float operands never do (NaN results depend on operand order); `Undef`s are never
merged, except `undef.clobber` of one register (one value per execution, IR.md section 8); nothing that
reads state takes part. A division merges into an identical dominating one (which has not trapped).

**Call snapshots** (`call`), under premise P1:

| Rule | Side condition |
| --- | --- |
| a register of a `Call` or `TailCall` read list whose snapshot value is `undef.clobber` of that register leaves the read list and the operand list | that register's own clobbered value (another register's is a value like any other here); `Return`, `IndirectJump` and `Unknown` snapshots are left alone (analysis decides about them) |

A compiler never passes a register a callee was allowed to destroy, so such a register is not an argument.
The trace changes (the call's snapshot is shorter), which is why the equivalence checker accepts exactly
this difference (section 3).

**Constant memory** (`const-fold`, only with a `ConstMemory`: `simplify_with` / `optimize_with`),
under premise P5; [DATA.md](DATA.md) section 1 has the pipeline's answers and the V3 setup:

| Rule | Side condition |
| --- | --- |
| `load c` → the constant the memory holds at `c` | `c` constant; width a multiple of 8, at most 128 bits; the memory answers (`SimplifyStats::loads_folded`) |
| `call c` / `tailcall c` → static target `c` | `c` pointer-sized constant, no target yet (`SimplifyStats::calls_made_direct`; no trace change) |

`fd_opt::equiv::EquivChecker::fixed_memory()` gives both sides the true, read-only bytes at the
folded addresses, so that a wrong fold is a difference.

**Control flow** (`control-flow`, `trap`)

| Rule | Side condition |
| --- | --- |
| `branch` on a constant, or with identical edges → `jump`; `branch (not c), A, B` → `branch c, B, A` | identical: same target and arguments |
| `switch` on a constant, or with all edges identical → `jump` | |
| unreachable blocks are removed | |
| a block is appended to its only predecessor | that predecessor ends in a `jump` to it; parameters become the arguments |
| edges into a block that only jumps on are redirected to where it jumps | the jump passes no arguments; not the entry, not a self-loop |
| `trapif` on constant 0 → removed; on constant 1 → `trap`, the rest of the block deleted | |

Provenance: a rewritten instruction keeps its address; an instruction a rule creates gets the address of
the instruction the rule was applied to.

### Known bits

`known_bits(value)`: for a value of at most 64 bits, a mask of bits known 0 and one of bits known 1,
looked up through scalar pure operations to depth 6 (`and or xor not add sub neg mul mulhiu udiv urem
umin umax`, shifts and rotates, extensions, `trunc extract insert concat select clz ctz popcnt bswap`);
parameters, loads, register values and wider values are unknown. The adder is the usual carry-aware one
(checked exhaustively on 4-bit patterns). It has no memo: see "Fixpoint and idempotence".

## 3. Equivalence checking (`fd_opt::equiv`)

Validity check V3 as a module any crate's tests can use:

```rust
let mut checker = EquivChecker::new();
let options = EquivOptions { runs: 32, seed, step_limit: 20_000, scribble_skip, ..Default::default() };
checker.check(&before, &after, &options)?;       // Err(Mismatch { run, seed, scribble, difference })
```

Each run executes both functions (either form) in `fd_ir::Interp` on the same register state, the same
unknown memory (`Memory::new(seed)`) and the same `HashOracle`, and compares the traces with
`Trace::first_difference`. Every comparison accepts what the `call` rule does: a `Call`/`TailCall` snapshot
of the second function may lack entries of the first that hold their register's clobbered value
(`TraceCompare::dropped_clobbers` with the run's seed; `HashOracle` leaves such entries out of its answers,
so the oracle behaves the same on both sides). Nothing else about snapshots is relaxed by default. Odd runs use a scribbling oracle (calls write through their pointer-sized
snapshot values; put the stack pointer in `scribble_skip`). Register states are biased
(`edge_biased_state`): 0, ±1, sign bits and maxima of the 8/16/32/64-bit types, small numbers, powers of
two, copies of other registers, and one state in six draws from the extremes only, which makes pairs such
as "minimum divided by -1" common. When both sides stop at the step limit only the events both
produced are compared. When one side ends (returns, traps, tail-calls) and the other stops at
the limit, the other runs again with 32 times the first side's steps, plus twice its own
instructions, plus the limit (`one_sided_limit`: a pass adds at most a test block per block
executed, un-threading, or removes straight-line instructions, the simplifier: bun's
`0x5753050`, thousands of constant comparisons, is 33 steps optimized and more than 5,000
lifted); if it still does not end, the run is a difference (`before returns after 17 steps, after does not end within
20544 steps`), after the events both produced are compared. Before this rule such a run was
compared up to the cut and passed: an endless cycle a pass made was invisible.
`EquivOptions::compare` takes the `TraceCompare` relaxations a later pass needs
(narrowed snapshots, removed stack stores). `check_run(…, seed, scribble, …)` reproduces one failing run.

**Premises of the convention.** `EquivOptions::entry_values` (the pipeline passes
`AbiDesc::entry_values` when the optimized side was built with them) sets those registers in the
shared register state instead of a random value: both sides enter with `df` = 0, the premise made
explicit on the register-form side too. Calls change `df` on neither side (it is in no call's write or
clobber set; the interpreter leaves registers outside them alone), so after a call both see what it
held before: 0 unless the function wrote it. Without the option the random states disagree with the
constant and the check fails (tested in `tests/ssa.rs`).

`fd_opt::gen::Generator` produces random register-form functions for any ISA with four general registers
and four flags: sub-register reads and writes, flag formulas and fused comparisons feeding branches and
`setcc`/`cmov`, loads and stores, calls with sites (the ABI's write and clobber sets; one in five with each
volatile register written, clobbered or preserved at random; one in ten with everything written), unknown
effects (some with a clobber set), intrinsics, `Undef`s (`undef.clobber` among them), trapping
divisions, wide divisions with and without their overflow check, multiply-high divisions (one in eight
with a wrong multiplier), carry chains, float and lane-wise operations; arbitrary control flow
(irreducible loops, unreachable blocks, jumps to the entry) in `Shape::Stress`, structured control flow in
`Shape::Lifted`.

Tests (`cargo test -p fd-opt`):

| Test | What |
| --- | --- |
| `tests/equiv.rs` | the step limit: a function that no longer ends, or now ends, differs; a slower one that ends is run to its end; a difference before the cut is still the one reported |
| `tests/rules.rs` | every rule: text before, text expected after, and a case where its side condition fails; each case is also verified, compared on 64 states and checked to be a fixpoint |
| `tests/ssa.rs` | construction on text cases (entry values, snapshots, projections, clobbered registers and merges of paths that clobber them, merges, loops, an entry with predecessors, an irreducible loop) and 1,500 random programs |
| `tests/random.rs` | 3,600 random programs through `optimize`: verifier, V3 on 8 to 10 states, idempotence; every rule family must have fired |
| `tests/random.rs deep_sweep` (`--ignored`, release) | `FD_OPT_SWEEP` programs (default 200,000), 24 states each. Last run (with clobber sets): 200,000 programs, 4,800,000 runs (310,764 cut at the step limit), no violation, no difference, all idempotent; the `call` rule fired 154,321 times; 190 s. `one_seed` with `FD_OPT_SEED` reproduces one program |
| `tests/corpus.rs` (`FD_CORPUS`) | every function `fd-discover` finds in six corpus binaries (1,505), lifted with `fd-x86`: verifier, V3, idempotence |

Six deliberate mutations of the rules (a slice through shifted-in bits, a wrong predicate table, signed
narrowing without its check, accepting any multiplier, a trap moved across a store, common subexpressions
without dominance) are each caught by `tests/random.rs`.

## 4. Measurements

All on the shared 6-core development VM, one thread, CPU time of the thread (other builds were running;
figures moved by up to 30 % between runs).

### Lifted x86-64 functions

`cargo run --release -p fd-opt --example opt_corpus -- --check 8 --repeat 5 --slowest 5 FILE...` lifts
every function `fd_discover::discover` finds (real graphs, jump tables included) with `fd-x86`,
optimizes, verifies, and compares with the lifted function on 8 states (2 for godot). Before: calls wrote every volatile register (one `calldef` per register read after each
call); after: calls write their results and clobber the rest (section 1, IR.md section 4), plus the
`call` rule.

| Binary | Functions | Machine instructions | IR per machine instruction: lifted / SSA / simplified, before → after | Construction, M machine instructions/s, before → after | `optimize`, M machine instructions/s, before → after | Verifier violations, V3 differences (after) |
| --- | --- | --- | --- | --- | --- | --- |
| `sqlite-gcc-O2` | 1,646 | 214,508 | 3.50 / 3.70 / 2.86 → 3.50 / 3.17 / 2.32 | 3.15 → 3.16–3.46 | 0.84–0.87 → 0.87 | 0, 0 in 13,168 runs |
| `sqlite-clang-O2` | 1,640 | 254,272 | 3.55 / 3.66 / 2.79 → 3.55 / 3.19 / 2.32 | 3.23 → 3.35 | 0.82 → 0.87 | 0, 0 in 13,120 runs |
| `sqlite-pe-O2.exe` | 2,188 | 292,787 | 3.53 / 3.28 / 2.44 → 3.53 / 3.03 / 2.19 | 4.07 → 3.86 | 0.98 → 0.95 | 0, 0 in 17,504 runs |
| `lua-gcc-O2` | 778 | 44,998 | 3.29 / 3.70 / 3.03 → 3.29 / 3.10 / 2.36 | 3.75 → 3.75 | 1.02 → 0.94 | 0, 0 in 6,224 runs |
| `big/godot-win64.exe` | 138,419 | 19,386,021 | 3.22 / 3.24 / 2.42 → 3.22 / 2.65 / 1.83 | 4.74 → 5.46 | 1.16 → 1.19 | 0, 0 in 276,838 runs |

What the result consists of, before → after (share of the simplified IR; snapshot operands per call in the
result, after):

| Binary | `calldef` | `param` | `entryreg` | `undef` | call snapshot operands |
| --- | --- | --- | --- | --- | --- |
| `sqlite-gcc-O2` | 19.2 → 6.8 % | 18.5 → 15.0 % | 5.2 → 6.4 % | 0.0 → 1.3 % | 9.64 |
| `sqlite-clang-O2` | 17.7 → 6.2 % | 18.3 → 15.5 % | 4.5 → 5.5 % | 0.0 → 1.3 % | |
| `sqlite-pe-O2.exe` | 10.4 → 2.9 % | 11.0 → 9.0 % | 7.9 → 8.8 % | 0.0 → 0.7 % | |
| `lua-gcc-O2` | 26.6 → 10.3 % | 13.2 → 11.2 % | 11.0 → 14.2 % | 0.0 → 0.9 % | |
| `big/godot-win64.exe` | 24.6 → 6.4 % | 10.0 → 6.5 % | 7.6 → 10.0 % | 0.0 → 0.7 % | 4.68 |

(The shares of `entryreg` and `undef` grow because the total shrinks: their counts barely change, and
`undef` is the one `undef.clobber` per register and function.) The result is 19 to 24 % smaller; the
`call` rule removes about 5.5 registers from each System V call snapshot (60,309 on sqlite-gcc-O2, 8.6 M on
godot). What is left of the plumbing on System V comes from the result registers that are also argument
registers: `rdx`, `xmm0` and `xmm1` (results of the previous call) are read by the next call's snapshot and by
every return snapshot, so they keep a `calldef` per call and a parameter at merges of paths with
different calls. Narrowing writes to what a callee really writes (analysis) removes them.

**Time did not follow the volume.** Construction and `optimize` run at the same speed per machine
instruction as before on the SQLite builds (within the 10 % the shared machine moves between runs), and
5 to 15 % faster on godot. Projections and parameters were cheap instructions: a phase timing of
`optimize` on sqlite-gcc-O2 after the change (one pass over the binary, 250 ms) gives SSA construction
78 ms (filling the blocks 59, preparing 9, redundant parameters 10), rule visits 77, common subexpressions
45, block parameters 17, seeding the later rounds 14, `Uses::compute` 14, control flow 11, flag sinking 2.
That is the work per instruction and per block of the IR that remains, not call plumbing; the `call` rule
itself costs 7 ms.

The slowest functions of godot: 34,876 machine instructions in 105 ms, 86,556 in 100 ms, 57,366 in 89 ms,
49,825 in 83 ms, 48,955 in 74 ms (1 to 3 µs per machine instruction against 0.85 on average).

**Measured targets** (what the next change is compared with): construction 3.2 to 5.5 M machine
instructions/s (11 to 18 M IR instructions/s); `optimize` 0.85 to 1.2 M machine instructions/s (2.9 to 3.8 M
IR instructions/s) on one core, about a fifth of the lifter's 6 M; about 2.3 IR instructions per machine
instruction after simplification on ELF, 1.8 to 2.2 on PE.

### Call summaries: the headroom

`opt_corpus --crude-summaries` and `--optimistic-summaries` lift direct calls through
`fd_x86::CallResolver` with read lists computed from the binary itself (see the example's documentation;
writes and clobbers stay the ABI's). On sqlite-gcc-O2:

| | Read lists | IR per machine instruction after simplification | Call snapshot operands | V3 |
| --- | --- | --- | --- | --- |
| ABI defaults | | 2.32 | 9.64 | 0 differences |
| crude (a register passed on to a callee counts when the callee reads it; three rounds) | 13.8 registers each | 2.32 | 10.13 | 0 differences, 0 violations |
| optimistic (what callees read is ignored) | 7.1 registers each | 2.17 | 6.70 | 0 differences, 0 violations |

Crude summaries gain nothing: most SQLite functions pass their arguments on to imports (`memcpy`, `malloc`,
...), whose PLT stubs are indirect jumps that read everything, so they keep every candidate argument; the
read lists also gain registers the ABI does not list (`rax`, `r10`), which then stay in the snapshots. Even
the optimistic bound saves only 7 % of the IR: what remains is the result registers above and the return
snapshots (11 operands each). Library prototypes for imports and narrowed write sets are where the next
reduction is.

### Generated functions

`cargo run --release -p fd-opt --example opt_bench`: functions from `Generator` in `Shape::Lifted` over
an x86-64-like register table (59 registers, System V-like ABI).

| Size (IR instructions) | Blocks | Construction, M input instructions/s | `optimize`, M input instructions/s | SSA / input | Output / input | Rounds | Visits per SSA instruction | Runs: control flow / parameters / CSE | Allocations |
| --- | --- | --- | --- | --- | --- | --- | --- | --- | --- |
| 20 | 1 | 21.5 | 5.4 | 1.17 | 0.90 | 1.8 | 1.2 | 1.0 / 1.0 / 1.0 | 0 |
| 100 | 3 | 19.6 | 4.9 | 0.83 | 0.50 | 2.0 | 1.4 | 1.2 / 1.2 / 1.5 | 0 |
| 500 | 16 | 17.8 | 4.4 | 0.73 | 0.35 | 2.1 | 1.6 | 2.0 / 2.0 / 2.5 | 0 |
| 2,000 | 66 | 17.3 | 4.2 | 0.70 | 0.28 | 2.3 | 1.6 | 2.7 / 2.6 / 3.3 | 0 |
| 10,000 | 329 | 16.7 | 4.0 | 0.69 | 0.23 | 3.0 | 1.6 | 3.1 / 3.5 / 4.5 | 0 |
| 50,000 | 1,646 | 14.2 | 3.1 | 0.69 | 0.19 | 3.6 | 1.6 | 3.2 / 4.5 / 5.8 | 0 |
| 554,000 in 12,611 blocks | 12,611 | 13.4 | 2.5 | 0.69 | 0.14 | 4.0 | 1.4 | 5.0 / 6.0 / 7.5 | 0 |
| 43,000 in one block | 1 | 69.7 | 4.8 | 0.61 | 0.17 | 3.7 | 2.1 | 1.1 / 1.0 / 3.8 | 0 |

(One run, with the generator's calls carrying clobber sets; the construction column in particular moved
between 13 and 50 M/s from run to run for the multi-block sizes in earlier runs, and reached 138 M/s for the
single block on a quiet machine.) The generated code is
deader than lifted code (a random register write is often overwritten unread), which is why the output
is a seventh to a half of the input here and 55 to 70 % on real functions. The number of phase runs grows with
the size of the function: each run is a wave of rewrites that enabled further ones.

The second pass over the same functions with the same `OptScratch` performs no allocation (counted with
a wrapping global allocator; column `allocs`). Memory: the function itself (IR.md, 36 bytes per
instruction plus pools) and for construction `4 × blocks × registers` bytes of definition table plus
4 bytes per instruction.

## 5. CFG rewrites in front of structuring (`unthread`)

Compilers thread jumps (a path on which the outcome of a later test is known jumps straight to
the arm that test would take) and duplicate tails (a test is copied into the paths that lead to
it). Both leave joins that cross, which C prints with `goto`. Measured on SQLite 3.54.1 built
with the corpus' own command line and gcc 14: `-O2` gives 5,233 C gotos, `-O2 -fno-thread-jumps`
3,303, `-O2` without threading, DOM/VRP threading and cross-jumping 3,074 (STRUCTURE.md section
5). This section's pass takes the compiler's transformations back where that makes the tree
better. Code: `unthread.rs` (the driver and the redirects), `merge.rs`, `split.rs`, `cond.rs`
(deciding a test on a path), `undo.rs` (taking rewrites back); `examples/unthread_ir.rs` runs
the pass on one function's IR text (`fast-decomp ir FILE --address VA --stage analyzed`) and
prints the edges it changed, the blocks no longer reached and what V3 sees on `--seeds N`.

```rust
let mut scratch = UnthreadScratch::new();                      // one per worker thread, reused
let stats = fd_opt::unthread(&mut func, &mut scratch);         // merges and redirects, to a fixpoint
// what the pipeline runs: rewrites kept only when the tree improves; cfg, dom, regions left current
let stats = fd_opt::unthread_structured(&mut func, &mut scratch, &mut cfg, &mut dom, &mut regions, &mut st);
for pairs in scratch.copies().blocks() { /* (instruction, copy) of each copied block */ }
```

The input is any verifier-clean SSA function; the output is verifier-clean and equivalent
(IR.md section 8; no trace relaxation is needed). Instructions are added and removed, none is
renumbered: the pass runs after the analysis, whose facts are keyed by instruction id, and the
pipeline gives each copy made by node splitting the facts of its original
(`UnthreadScratch::copies`). In steady state nothing is allocated.

### Merging duplicated tests (`merge.rs`)

Two or more blocks whose terminators are `branch`es to the same two blocks (in either order) and
whose ends compute the same thing are given one common end: a new block `J` receives the end
of the first of them (moved, ids kept), the others lose theirs, all jump to `J`, and `J` takes
as parameters the values in which the ends differ. The end is the longest run of instructions
before the branch, paired from the branch up, such that

- paired instructions have the same operation, sub-kind, type and aux word (constants: the same
  value); the two conditions may be comparisons with inverse predicates when the targets are the
  other way round;
- every instruction is pure and cannot trap, or is a `Load` (`Undef`, projections, `EntryReg`,
  `Shuffle` are not moved), and no value it defines is used outside its block except as an
  argument of the block's own branch;
- the branch condition is in the end (a merged block that tests a parameter would only say which
  path came in);
- operands correspond: values of the end pair with the paired instruction's, values from outside
  are the same in all blocks, or become a parameter of `J` (one per distinct column of values;
  equal constants defined outside are copied into `J`, different constants are refused).

It is done only when one of the two targets then has `J` as its only way in (it becomes an arm
of the merged test). **Validity**: each block executes its own instructions up to the cut, then
jumps to `J`, which executes the same operations on the same values (the parameters receive
exactly the values the moved instructions read) in the same order, then the same branch with
the same arguments. Nothing executes between the cut and `J`, so a `Load` reads the same memory.
The moved values were used only in their block and its branch, so nothing else sees them move.
Every operand of `J` is a parameter, a value of `J`, or a value used by all blocks of the class,
whose definition dominates all of them and therefore `J`.

### Redirects (`unthread.rs`)

An edge `e: S → T` is sent to a block `J` (instead of `T`) with arguments `A` for `J`'s parameters
when

1. `J` ends in a `branch` with an edge `eT` to `T` (and not both edges to `T`);
2. `J` may run again on a path that skipped it (`cond::retestable`): every instruction before
   its branch is pure and cannot trap or is a `Load`, and every value it defines that is used
   outside `J` is *invariant*: computed only from constants, values of the entry block (when no
   edge enters the entry) and other invariant values of `J`;
3. `J` does not dominate `S`, and `idom(J)` dominates `S`;
4. `eT` is not a back edge (`T` does not dominate `J`: the edge would enter a loop at its
   latch), and the new edge closes no cycle without a back edge (`J` does not reach `S` along edges whose
   target does not dominate their source; a search of at most 512 blocks, refused when cut);
5. on `e`, `J`'s branch takes `eT`, decided by `cond::CondEval`: `J`'s instructions are
   evaluated with `fd_ir::eval_small` from constants, the arguments `A`, and *facts* known at the
   end of `S`: the outcome of `S`'s own branch when `e` is one of its edges, and the outcome of
   every branch whose edge enters a block that dominates `S` and is entered only from that edge
   (back edges into it aside). An instruction equal to a fact's (same operation and operands) has
   its value. A `Load` is never evaluated;
6. `eT` passes what `e` passes: at each position, the same value from outside `J`, or a
   parameter of `J` whose argument in `A` is `e`'s value there. Parameters this does not fix are
   chosen: one that decides the branch gets the first of 0, 1, all ones and the constants of `J`
   (and their neighbours) that gives `eT`; one that does not matter gets an argument another edge
   into `J` passes and that dominates `S` (so that it coalesces), else 0;
7. `T` is not a tail (everything reachable from it within 8 blocks ends the function: jumps there
   are copies already), and every other way into `T` is `J`'s edge or another redirect to `J`
   (`T` becomes an arm of `J`; measured, redirects to targets that keep other ways in add more
   gotos than they remove).

All redirects of a round are planned on one graph and applied together. Planned on one graph,
they are proven one at a time; applied together they can contradict each other, so a round also

8. drops a redirect whose decision read a parameter of another redirect's test (on its new path
   that parameter may hold the other redirect's argument), and one whose `eT` is the edge of
   another redirect of the round (edge order decides which of the two stays): its test would
   no longer go to `T`. This filter and the one of condition 7 that keeps only targets with a
   single way in read the plan; they run on each other's result until neither drops anything
   (one after the other, a redirect could be dropped for another that 7 then removes). Two tests of one variable, each with an edge into the same block,
   redirected to each other, form an endless cycle and leave the block unreachable (SQLite's
   `sqlite3SubqueryColumnTypes`: `m & 1` and `m & 2` both lead to the BLOB affinity; every
   check passed, see below);
9. proves every redirect again on the graph the round makes, after applying them all
   (`prove_round`): `eT` still goes to `T` and passes, with `J`'s parameters replaced by the
   arguments the edge now passes, what the edge passed before; `J`'s branch, evaluated on those
   arguments and on the facts at the end of `S` collected in the new graph, takes `eT`; and the
   entry still reaches every block it reached. In the new graph `J` may dominate `S` (an edge
   redirected away from a block leaves it fewer ways in), and a fact may then be about `J`'s
   own branch on its earlier run: an instruction of `J` that reads a value of `J` is computed
   anew, never taken from a fact (`CondEval`; before this two Godot functions,
   `0x141cef750` and `0x141d324b0`, had sound redirects refused). A redirect that fails is taken back with the
   round, and the round is applied again without it (`UnthreadStats::refused`; condition 8
   drops are `UnthreadStats::dropped`, and both are in the run's `unthread:` line).

**Validity.** On an execution that takes `e`, the old program goes to `T` with `e`'s arguments.
The new one goes to `J` with `A`; `J`'s instructions read nothing that changes (pure, its loads
are dead or feed only the branch, and only memory is read), its branch takes `eT` by 5 (the
facts are true there: a branch value is defined in a block dominating the branch, and every path
to `S` crosses the fact's edge after the branch last ran), and `eT` passes `e`'s arguments by 6;
so `T` is entered with the same values. What `J` defined differs from what the old program had:
its invariant values are equal anyway; its other values are used only in `J`; its parameters are
read only where `J` dominates, and by 3 any path from `T` to such a read re-enters `J` first
(else, prefixed with a path to `S` that avoids `J`, it would reach the read without `J`), and the
re-entry assigns them as in the old program. Dominance: adding `S → J` keeps every dominance
relation when `idom(J)` dominates `S` (a new path is a path to `S`, then `J`, then an old path;
a block that dominated `J` dominates `idom(J)`, hence `S`; one that did not lies on every old
path from `J` onwards); removing `e` only adds relations. For a batch the dominance argument
holds by induction on the new edges of a path, and the argument about `J`'s values is about
paths of the old program, so conditions 3 and 6 checked on the original graph suffice. The
control-flow argument does not carry over: it needs `J` to take `eT` *to `T`* in the program
with every redirect applied, and the facts true there; a fact of a block entered from one
edge is false once a redirect enters that block too, and `eT` itself may be redirected. That
is what condition 9 proves on the new graph (and 8 keeps it from failing). An execution of the
new program is then one of the old with the visits of `J` on redirected edges inserted, each
followed by `T` with the old arguments. Condition 4 keeps the graph reducible where it was:
the new edge is not a back edge and the forward graph stays acyclic.

### Node splitting (`split.rs`, in `unthread_structured` only)

A *join* is copied once per predecessor beyond the first, each copy entered by one of them, when
it has 2 to 8 predecessors, all by forward edges; it ends in a `jump` to another join; it holds
at most 16 instructions besides parameters and its jump, none an `Undef` (one unknown value per
instruction: a copy would be another), a `Shuffle` or an `EntryReg`, and at most one with an effect;
and none of its values or parameters is used outside it except by its jump. An effect is valid in a
copy (in every execution a copy runs exactly when the original would have, once); the bound is the
text's: a copy repeats the join's statements at every way in, and like the exit tails the structurer
copies (STRUCTURE.md, "Copies") one statement repeated reads as well as a `goto` past it, more is
code the text should state once. Without the bound the copies of joins held 12,725 instructions
(848 calls) on stripped `sqlite-gcc-O2` once exits with effects were no longer copied (8,455 before
that change): un-threading bought back the `goto`s to the shared exits with copies of what leads
to them. Calls and other site instructions get their own
site and operand storage. **Validity**: an execution entering through predecessor `P` runs the
copy for `P`, the same instructions on the same values in the same order, and jumps to the same
target with the corresponding arguments; no use of the join's values outside it exists to
re-route. Each copy has one predecessor, which dominates it, so every value it reads still
dominates it.

Only joins a `goto` crosses are copied: in the tree before the round, a block that a jump C
prints as `goto` enters, or one that jumps to the target of such a jump without being that jump
(the `goto` skips it). Measured on `sqlite-gcc-O2` with every candidate tried alone: the other
candidates help one time in thirty, a join whose own jump is the `goto` one time in eight, these
one time in two.

### The structured driver (`unthread_structured`)

1. Structure the function. Without a jump C prints as `goto`: merge the tests the compiler
   duplicated on the way to the same two blocks (the merges of `merge.rs`, no redirects, everywhere in
   the function), keep them if the tree is better (below), and stop. A loop's exit test copied into
   both arms of an `if` (SQLite's `vdbeFreeOpArray`: `if (p == a) break;` printed in each arm) is then
   written once.
2. *Phase A*: one round of merges and redirects, limited to what jumps C prints as `goto` go to
   (the labelled blocks). Structure again; keep the round when the tree has fewer C gotos (then
   fewer labels), else take it back.
3. *Phase B*, at most two rounds: copy every crossed join of the current tree (budget: a quarter
   of the function's instructions in all), structure, keep when the tree is better, else take it
   back and stop.

"Better" compares, in order, the jumps C prints as `goto`, the labels, and the instructions that
print something (all but parameters and jumps, copies of exit tails counted): a phase that removes no
`goto` but prints less (a merge) is kept, one that prints more for as many `goto`s is not. Every rewrite is logged (`undo.rs`: edge targets and arguments, replaced operands, created
instructions, parameters and blocks, instructions moved out of a block); taking a phase back
replays the log backwards, keeping it turns the detached instructions into tombstones. So no
function's tree gets more gotos (or, at as many, more labels) than without the pass, by
construction; the price is one or two more structurings of the functions that have gotos
(phase `unthread.trial` of `bench --profile`; on godot 37,596 trials, 3.2 s of thread time,
against 3.6 s for the 152,833 first structurings). `structure` stays total and deterministic:
every order is block or edge order.

### Tests

`tests/unthread_rules.rs`: each rewrite in the text form, positive and negative (an effect in
the test, a test on a load, arguments that differ, a test dominating the edge, different
constants, an effect between test and branch, a join without a goto, two tests whose edges
into one block would be sent to each other), each verified, checked to keep every block
reached, compared on 64 states and checked to be a fixpoint. `tests/unthread.rs`: 1,500 programs of `fd_opt::gen`
and 2,000 generated *threaded programs* (chains of `if`s that set a flag tested after the join,
with arms threaded to the arm their flag decides or the test copied into them) and 1,000
*bit-test programs* (two bit tests of one value, each with an edge into one block, as in
`sqlite3SubqueryColumnTypes`; on the old code the first lost block came at the thirteenth
program), both entry
points, verifier, every block still reached, V3 on 8 to 16 states, fixpoint, the tree left
verified and not worse; with `FD_CORPUS`, the same on every function of `sqlite-gcc-O2`,
`lua-gcc-O2` and `m-pe-O2.exe` (2,985 functions; before conditions 8 and 9 it failed on
`sqlite3SubqueryColumnTypes`, where V3 cannot: random states do not get past the function's
first test, a byte loaded from memory that must be 0, and its next loop needs a null pointer
from random memory). The deep run (`deep_sweep`, ignored,) does 100,000
programs of each of the three kinds on 12 to 24 states. In the pipeline, `--verify` (and `selfcheck`) checks
the function before and after the pass with V3 and the IR verifier (`verify(unthread)`), and
every run checks that the entry still reaches every block it reached before the pass
(`UnthreadScratch::lost_block`, PIPELINE.md "The tree check"): random states seldom reach the
paths a redirect changes, so that structural check is the one that does not depend on them.

### Measured

`goto_census` without and with `--unthread` (OPT.md's pass as the pipeline runs it; Godot and
OpenTTD: the 20,000 functions `selfcheck --sample 20000` takes, with a 6 GB memory cap), C
gotos by the class of STRUCTURE.md section 5 (classes below 5 everywhere left out):

| class | `sqlite-gcc-O2` | `sqlite-clang-O2` | `sqlite-gcc-O0` | `sqlite-pe-O2.exe` | `lua-gcc-O2` | `openttd-msvc.exe` | `godot-win64.exe` |
| --- | --- | --- | --- | --- | --- | --- | --- |
| Irreducible | 103 → 62 | 42 → 49 | 0 → 0 | 70 → 86 | 77 → 91 | 114 → 119 | 834 → 803 |
| Continue | 45 → 52 | 17 → 25 | 4 → 6 | 16 → 25 | 8 → 8 | 11 → 11 | 137 → 184 |
| ExitChain | 26 → 14 | 32 → 2 | 0 → 0 | 48 → 29 | 1 → 1 | 130 → 110 | 2,491 → 1,661 |
| MultiBreak | 154 → 167 | 165 → 160 | 1 → 1 | 173 → 161 | 7 → 7 | 10 → 5 | 396 → 398 |
| CondShape | 319 → 166 | 368 → 163 | 85 → 33 | 352 → 155 | 53 → 33 | 283 → 47 | 3,283 → 1,707 |
| ToLatch | 150 → 135 | 169 → 175 | 5 → 0 | 232 → 202 | 60 → 89 | 117 → 120 | 607 → 573 |
| KnownTest | 420 → 266 | 507 → 339 | 32 → 24 | 577 → 368 | 58 → 46 | 228 → 69 | 2,747 → 1,695 |
| Threaded | 660 → 284 | 689 → 320 | 4 → 2 | 904 → 441 | 82 → 56 | 47 → 119 | 3,300 → 1,472 |
| SkipsTest | 1,636 → 1,543 | 1,228 → 1,140 | 107 → 94 | 1,287 → 1,187 | 146 → 117 | 353 → 366 | 6,133 → 5,738 |
| Switch | 341 → 308 | 410 → 285 | 0 → 0 | 339 → 241 | 410 → 392 | 85 → 66 | 1,273 → 756 |
| LoopExit | 72 → 47 | 98 → 49 | 6 → 5 | 95 → 44 | 10 → 7 | 17 → 9 | 419 → 236 |
| Join | 1,303 → 1,088 | 1,470 → 835 | 126 → 90 | 1,407 → 837 | 125 → 85 | 735 → 371 | 9,108 → 6,086 |
| C gotos | 5,233 → 4,136 | 5,200 → 3,546 | 370 → 255 | 5,506 → 3,782 | 1,038 → 933 | 2,142 → 1,418 | 31,288 → 21,609 |
| labels | 2,836 → 1,897 | 2,938 → 1,679 | 204 → 131 | 3,081 → 1,797 | 342 → 247 | 1,451 → 838 | 19,046 → 10,832 |
| functions with a C goto | 445 → 370 of 1,646 | 565 → 442 of 1,640 | 129 → 96 of 2,678 | 615 → 483 of 2,188 | 86 → 68 of 778 | 380 → 266 of 20,000 | 3,866 → 2,710 of 20,000 |
| IR instructions structured | +4.6 % | +5.2 % | +0.4 % | +3.9 % | +4.2 % | +0.9 % | +2.4 % |

On every binary of `corpus/bin` and `corpus/small` and on both samples, compared function by
function, no function has more C gotos (by construction: a phase is kept only when the tree
improves). Other binaries: `sqlite-gcc-O3` 8,664 → 6,896, `sqlite-gcc-Os` 1,866 → 1,299,
`lua-pe-O2.exe` 3,012 → 2,624, `minigzip-gcc-O2` 329 → 284, `m-pe-O2.exe` 307 → 211,
`cpp-gcc-O2` 62 → 50. What the pass did on `sqlite-gcc-O2`: 274 functions changed (11 of which had
their merges and redirects taken back), 278 blocks merged into common tests, 60 edges sent back,
1,742 copies of joins; Godot sample: 2,706 functions, 1,357 merged, 315 redirected, 12,986 copies.
Some gotos change class (copies inside an irreducible region repeat its entries: `Irreducible`
grows on three binaries while the total falls).

Printed text (`export --single-file`, with and without `--no-unthread`): `sqlite-gcc-O2` 9.70 →
9.84 MB (+1.4 %), printed `goto` statements 6,107 → 5,053; `sqlite-pe-O2.exe` 13.29 → 13.52 MB
(+1.7 %), 6,911 → 5,254; `sqlite-gcc-O0` +0.1 %, 758 → 651; `lua-gcc-O2` +1.3 %, 1,133 → 1,036.
The growth is concentrated: `sqlite3VdbeExec` prints 10,671 lines instead of 7,991 (536 → 473
gotos), most other functions grow by a few lines or shrink.

Time (`fast-decomp bench --jobs 6 --repeat 5`, shared machine at load 2 to 3, thread ms):
`sqlite-gcc-O2` structure 55 → 184, emit 298 → 310, all stages 1,177 → 1,328 (+13 %), functions
phase 215 → 251 ms wall; `sqlite-pe-O2.exe` structure 74 → 216, emit 354 → 386, all stages
1,485 → 1,650 (+11 %); `lua-gcc-O2` structure 13 → 45. `bench --profile` on `sqlite-gcc-O2`:
`unthread.structure` 127 ms for 2,500 structurings (1,894 the pipeline does anyway, 132 trials of
merges and redirects, 474 of copies), `unthread.split` 22, `unthread.redirect` 20,
`unthread.merge` 5. One round of copies instead of two saves about 25 ms and costs 143 gotos.

**Redirects that undid each other.** Until conditions 8 and 9, a round could send two edges
into one block each to the other's test (the block's two ways in were two copies of one test,
or two tests of one value: `sqlite3SubqueryColumnTypes`'s `m & 1` and `m & 2`, libstdc++'s
inlined `basic_string` move assignment, Godot's `ERR_FAIL_NULL` and `CowData::size`). Applied
together they made an endless cycle; the block either became unreachable (printed under `//
not reached from the entry:`, its parameters undefined) or stayed reachable from elsewhere,
and the text then looped forever on the paths that should have entered it. Where the cycle
made the tree worse the phase was taken back and the text stayed right. Directory exports
before and after the fix (`main` at `2c3d285`; changed functions, all of them functions
where condition 8 dropped a redirect; condition 9 has dropped none since `CondEval` computes
the test anew):

| binary | functions | changed | printed with the comment before | other wrong texts found | printed `goto`s before → after |
| --- | --- | --- | --- | --- | --- |
| `sqlite-gcc-O2` (and `-stripped`) | 1,646 | 1 | 1 | | 5,048 → 5,048 |
| `sqlite-gcc-O2-distro` | 2,150 | 1 | 1 | | 6,453 → 6,453 |
| `sqlite-gcc-O3` | 1,538 | 2 | 2 | | 8,182 → 8,178 |
| `sqlite-clang-O2`, `-O0`, `-Os`, `sqlite-pe-O2.exe`, both Lua builds, OpenTTD | | 0 | 0 | | unchanged |
| Godot | 137,813 | 53 | 8 | 1 (`0x14234c010`, an endless loop, no comment) | 204,022 → 203,825 |
| node | 104,144 | 8 | 6 | | 119,906 → 119,896 |
| bun | 87,793 | 39 | 23 | | 204,944 → 204,896 |
| zig | 188,846 | 3 | 1 | | 577,284 → 577,279 |

The other changed functions had their phase taken back before and now keep the redirects
that hold (Godot: 44 of 53); 11 functions in all have more `goto`s than before (one Godot
function +1; ten of bun +1 to +13, four copies of one function +13 each), the rest as many or
fewer. Every function the comment marked was this defect; with the fix no export of
the corpus prints the comment, and the worker's reachability check has not fired.

V3: `tests/unthread.rs` deep run, 100,000 threaded, 100,000 bit-test and 100,000 general
programs, 6,611,628 runs, 275,426 redirects (37,452 dropped by condition 8, none refused by
9), 66,782 merges, no difference, every block still reached, every result a fixpoint (84 s);
`selfcheck` (with `verify(unthread)`) passes on every x86-64 binary of the corpus. Before
conditions 8 and 9, `verify(unthread)` with the one-sided step limit failed on one function of
node (`recursive_directory_iterator`'s constructor: the path into the cut-off block is
reached by random states there), and the AST check's definite assignment on the three
`sqlite-gcc-O2` builds.

## 6. Limits

- The CFG rewrites (section 5) undo threading only where the copy still computes what its
  original does: the threader also specialises its copies (a test folded, a constant
  propagated), and those copies are not recognised. Compiling SQLite without threading gives
  3,303 C gotos, the rewrites reach 4,136 from 5,233. Merging whole copied blocks (cross-jumping)
  was tried and found 84 merges on `sqlite-gcc-O2`, for no fewer gotos; it is not kept.
- The structured driver costs two to three structurings of each function that has gotos; the
  phases are all-or-nothing per function (trying copies one at a time finds 3,991 C gotos on
  `sqlite-gcc-O2` for six times the time).

- Nothing here knows about the stack, calls or types: stack slots are not promoted (a `push`/`pop` pair
  stays a store and a load), snapshots are narrowed only by the P1 `call` rule, `rsp` arithmetic is only
  folded to `entry_rsp + c`, and a call's write and clobber sets are taken as given. That is `fd-analysis`.
- The `call` rule drops a clobbered register only when its value is that register's own `undef.clobber`:
  a copy into another register, or a merge with a real value, stays in the snapshot.
- Memory is never forwarded: two loads of one address are two values; only an unused load is removed (P7).
- Common subexpressions do not cross sibling blocks (no hoisting), so a constant used in two arms of a
  branch exists twice.
- A flag formula stays when its flags are parameters with another use (two different conditions tested
  after a merge), when it reaches the test through a self-loop, or when it mixes two compares.
- `x != y` next to `x == y` is kept as a second comparison (seen after `cmpxchg`), and `ne`/`eq` pairs are
  not merged into one value and its complement.
- Dead cycles through block parameters (a loop counter nothing reads) are not removed: dead code
  elimination is by use count. Construction does not create them; a later pass that drops readers can.
- Division by a constant is recognised in the forms listed; the overflow check of a signed wide division
  is recognised as `sext(trunc q) != q` only (what `fd-x86` emits).
- `select (x <s c+1), x, c` and similar are not turned into `smin`/`smax`; rotates are not recovered
  from shift pairs (compilers emit `rol`/`ror`).
- Known bits stop at parameters, so facts do not flow around loops.
- The component search for redundant parameters stops at depth 8, and `read` asserts fewer than 2^30
  instructions.
- Lane-wise instructions get constant folding, the bitwise identities and nothing else; a
  shuffle is turned into scalar operations only when all its lanes are scalars (32- and 64-bit
  lanes), so byte and word shuffles of scalars (`pshufb`, `pshuflw` broadcasts) stay.
