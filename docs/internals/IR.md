# The IR

`fd-ir` is the one intermediate representation of fast-decomp. A lifter writes it in *register form*,
`fd-opt` turns it into *SSA form* and simplifies it, analysis, structuring and emission read it. This
page is normative: a lifter, an SSA builder or a pass can be written from it. Where the code and this
page disagree, one of them has a bug.

Code: `crates/fd-ir/src/` (`function.rs` container, `ops.rs` op table, `eval.rs` semantics of pure ops,
`interp.rs` interpreter, `text.rs` printer/parser, `verify.rs` verifier, `builder.rs`, `cfg.rs`, `uses.rs`,
`isa.rs` descriptors, `value.rs` wide values). Foundation types (`Va`, ids, `IdxVec`, bitsets, `FuncGraph`)
are in `fd-core`, see [CORE.md](CORE.md).

## 1. Data model

### Ids and containers

Every id is a `u32` newtype (`fd_core::define_id!`): `Inst` (prints `v12`), `Block` (`b3`), `Edge`, `Site`.
`Id::NONE` (`u32::MAX`) is the "no id" value; `expand()` gives an `Option`. Per-id side tables are
`IdxVec<Inst, T>` or `SecondaryMap<Inst, T>`, sized with `Function::num_insts()` / `num_blocks()`.

**An instruction and the value it produces are the same thing**: operands are `Inst` ids. An instruction
that produces no value has type `Ty::VOID`.

### `Function`

Plain vectors, no per-node allocation. `clear()` empties a function and keeps every allocation; building
the same function again allocates nothing (tested).

| Storage | Element | Bytes | Holds |
| --- | --- | --- | --- |
| instructions | `InstData` | 16 | op, sub byte, type, three words (operands / aux / immediate / pool range) |
| order | prev, next, block | 12 | the doubly linked instruction list of each block |
| provenance | `Va` | 8 | address of the machine instruction, or `SYNTHETIC` |
| blocks | first, last, param count, removed | 16 | |
| operand pool | `Inst` | 4 | operands of variadic instructions, block arguments of edges |
| edges | `EdgeData` | 24 | target block, argument range (with capacity), switch case value |
| sites | `SiteData` | 96 | static target, write set, clobber set, memory effect, reason, `noreturn`, read list range |
| register lists | `RegId` | 2 | the ordered read lists of sites |
| wide constants | `u64` | 8 | limbs of constants that do not fit 64 bits |
| shuffle tables | `u8` | 1 | lane tables of `Shuffle` |

Fields of a function: `isa()` (the `&'static IsaDesc` it is written against), `form`, `va` (its address, for
display), `entry()`.

### Types and values

A type `Ty` is a bit width from 1 to 512 (`Ty::I1 … I512`, `Ty::new(bits)`). No signedness, no float types,
no pointers: the operation says how bits are read. `Ty::VOID` (width 0) only marks "no value".
The address type is `isa.ptr_ty()` (32 bits on IA-32 and 64 bits on x86-64).

`Value` is a concrete bit vector with its type (eight `u64` limbs, `Copy`, bits above the width always
zero). It has the arithmetic the evaluator needs (`add`, `mul`, `udiv_rem`, `shl`, `sext`, `extract`,
`insert`, `concat`, …) and is what the interpreter, traces and constant folding exchange.

### Instructions

`InstData { op: Op, sub: Sub, ty: Ty, args }`. `Sub` packs a *sub-kind* (5 bits: comparison predicate,
rounding mode, trap kind, …; 0 if the op has none) and a *lane* (3 bits: scalar, or 8/16/32/64/128/256-bit
lanes). How the three words of `args` are used is the op's `Shape`:

| Shape | Words | Ops |
| --- | --- | --- |
| `Nullary` | aux in the third word; `Const` keeps a 64-bit immediate in the first two | constants, `Undef`, `Param`, `GetReg`, `EntryReg`, `Trap`, `Unreachable` |
| `Fixed(n)`, n = 1..3 | n operands inline; aux in the third word when n ≤ 2 | all pure ops with operands, `Load`, `Store`, `SetReg`, projections, `TrapIf` |
| `Variadic` | pool start, count, aux | `Call`, `Unknown`, `Intrinsic`, `Return`, `TailCall`, `IndirectJump` |
| `Jump` | edge in the third word | `Jump` |
| `Branch` | condition, first edge (the second edge is the next id) | `Branch` |
| `Switch` | selector, first edge, edge count | `Switch` |

Never read the words directly. Accessors: `func.args(inst)` (value operands), `func.succ_edges(inst)`,
`data.aux()`, `data.imm()`, `data.reg()`, `data.site()`, `data.lane()`, `data.int_cc()` and its siblings,
`func.const_value(inst)`, `func.shuffle_table(inst)`, `func.for_each_use(inst, f)` /
`func.map_uses(inst, f)` (operands *and* the block arguments on the instruction's edges).

The aux word is: the bit offset of `Extract`/`Insert`; the register of `GetReg`, `SetReg`, `EntryReg`,
`CallDef`, `EffectDef`, `undef.clobber`; the site of site-carrying ops; the intrinsic id of `Intrinsic`; the result index of
`Result`; a pool index for `ConstWide` and `Shuffle`.

### Blocks, parameters, edges

A block is an ordered list of instructions: its parameters (`Param` instructions, SSA form only) first,
then the body, then exactly one terminator. Order inside a block is execution order.

An edge (`EdgeData`) belongs to one terminator: `target`, block arguments (`func.edge_args(edge)`, one per
parameter of the target, in order), and `case` (the selector value of a `Switch` case edge, 0 otherwise).
`Jump` has one edge; `Branch` has two (taken when the condition is 1, then not taken); `Switch` has its case
edges followed by the default edge. All parameters of a block are assigned simultaneously when an edge is
taken.

The entry block has no parameters. It may have predecessors (a function that starts with its loop); an SSA
builder that needs a merge at the entry adds a new entry block in front.

### Sites

`Call`, `Unknown`, `Return`, `TailCall` and `IndirectJump` carry a *site*:

- an ordered **read list** of registers (`func.site_reads(site)`): the instruction's *snapshot*;
- `writes: RegSet` (`Call`, `Unknown`): the registers the instruction gives a meaningful new value (a call's
  result registers, an unknown effect's write set), read through `CallDef`/`EffectDef` in SSA form;
- `clobbers: RegSet` (`Call`, `Unknown`): the registers it may change without leaving anything meaningful in
  them. After the instruction each `r` of `clobbers` holds `undef.clobber r` (section 3), a value that within
  one execution of the function depends only on `r`, not on which instruction clobbered it. This is premise
  P1 made explicit. Disjoint from `writes`; a register in neither set is unchanged. Both are empty for
  terminators;
- `target: Option<Va>` (the statically known callee of a `Call`/`TailCall`), `noreturn` (`Call`),
  `mem: MemEffect` (`none`, `read`, `rw`; what a `Call`/`Unknown` may do to memory; a call defaults to `rw`),
  `reason: UnknownReason` (`Unknown`).

A site belongs to exactly one instruction. `func.site_mut(site)` edits the facts,
`func.set_site_reads(site, regs)` replaces the read list. `SiteData::call(target, noreturn, writes)` has no
clobbers; `.with_clobbers(set)` adds them (and takes them out of `writes`).

### Registers and ABIs

`RegId` indexes `isa.regs`, a table of `RegDesc { name, bits, class }` supplied by the ISA crate. Registers
are *roots*: disjoint pieces of machine state. Sub-registers do not exist in the IR; the lifter writes
`extract`/`insert`/`zext` on the root. `RegSet` is a 256-bit `Copy` bitset over `RegId` (so an ISA has at most
256 roots). `IsaDesc` also lists the ISA's intrinsics (`IntrinsicDesc { name, params, results, pure }`).

`AbiDesc` is plain data over the same register ids: `int_args`, `vec_args` (in argument order),
`args_share_positions` (Win64), `int_results`, `vec_results`, `callee_saved`, `sp`, `shadow_space`,
`red_zone`, `call_clobbers`, `stack_align`, `return_address_bytes`, `link`, and `entry_values`: the
registers the convention fixes at entry and at every call, with their value (x86-64: `df` = 0, premise
P3), which SSA construction reads as constants (OPT.md section 1). `call_reads`, `return_reads` and
`tail_call_reads` produce the default snapshot lists (section 4); `call_results()` is `int_results ∪
vec_results`, and `call_site_sets()` the write and clobber sets of a call to an unknown callee (the results,
and the rest of `call_clobbers`).

`fd_ir::test_isa` is a small made-up ISA and ABI for tests of ISA-neutral crates.

### Provenance

Each instruction has one `Va`: the machine instruction it was lifted from, or `SYNTHETIC`. A pass that
rewrites an instruction keeps its address; one that creates an instruction gives it the address of the
instruction it derives from. Nothing else is tracked.

### Editing, tombstones, compaction

`create_inst` + `append`/`insert_before`/`insert_after` (or `push_inst`), `detach` (unlink, keep data, may be
re-inserted), `remove` (unlink for good: the slot becomes an `Op::Nop` tombstone and the id is never reused),
`replace(inst, data)` (same id, position and provenance, new contents). Blocks: `add_block`, `remove_block`
(the caller redirects edges first), `add_param` (or `add_param_after(block, ty, last)` in constant time for a
caller that knows the block's last parameter), `remove_param` + `edge_remove_arg`, `edge_push_arg`,
`set_edge_target`; `num_edges()` sizes per-edge tables. Instructions with pool storage are made with `func.variadic(op, sub, ty, head, tail, aux)`,
`func.new_edge(target, case, args)` + `Function::jump_data` / `branch_data` / `switch_data` (the edges of
one `Branch` or `Switch` are created consecutively), `func.new_site(data, reads)`, `func.const_data(&value)`,
`func.new_shuffle_table(table)`. Longer operand lists are appended to the pool; the old range becomes
garbage.

`compact_into(&mut out)` writes a copy without tombstones or garbage, ids dense in layout order. Run it when
a pass has removed much. `structural_eq` compares two functions up to the numbering of ids.

`is_removable_when_unused(inst)` is the one definition of what dead-code elimination may delete: pure ops
that cannot trap, projections, intrinsics the ISA declares pure. Not removable by this rule: `udiv`, `sdiv`,
`urem`, `srem` (may trap; a pass may remove them after proving the divisor harmless), `Load` (see ARCHITECTURE.md),
`Param` (needs its edge arguments removed).

### Uses

A function keeps no use lists. A pass that needs them computes a `Uses` (one linear sweep, 11 ns per
instruction) and edits through it: `count(v)` is exact; `users(v)` is a superset (stale entries stay, a user
appears once per use), which is what a worklist wants. `replace_all_uses(func, old, new)`,
`remove_inst(func, inst)`, `replace_inst(func, inst, data)` and `add_uses_of(func, new_inst)` keep the
counts exact. SSA construction can instead keep its own forwarding table and resolve operands in one final
sweep with `map_uses`.

## 2. The two forms

`func.form` says which form a function is in. Both forms share everything except:

| | Register form (`Form::Register`) | SSA form (`Form::Ssa`) |
| --- | --- | --- |
| Register access | `GetReg`, `SetReg` | forbidden; `EntryReg(r)` is the value of `r` at function entry |
| Block parameters, edge arguments | forbidden | allowed |
| Snapshot of a site instruction | implicit: the current values of the registers in the read list | explicit: one operand per register of the read list, in order, after the fixed operands |
| Registers written by `Call`/`Unknown` | written into the register state | read through `CallDef(call, r)` / `EffectDef(unknown, r)` |
| Registers clobbered by `Call`/`Unknown` | set to `undef.clobber r` | read as the function's `undef.clobber r` |

In both forms a value may be used in another block than the one defining it, when the definition
dominates the use. In register form the lifter normally keeps values inside a block and lets registers
carry state across blocks, but synthetic blocks (a `rep` loop, a conditional tail call) may use values of
the blocks that dominate them.

## 3. Operations

Notation: `T` is the result type, `w` its width; `a`, `b`, `c` are the operands and `ta`, `tb`, `tc` their
types. Values are unsigned residues modulo 2^w; "signed" reads them as two's complement. Text mnemonics are
in `code font`. An op marked **L** may be lane-wise (below). "Pure" ops read only their operands.

### Values without operands

| Op | Text | Result |
| --- | --- | --- |
| `Const` | `const 0x2a` | the immediate, zero-extended to `T` (any width). The immediate must fit `T` |
| `ConstWide` | `const 0x…` | a constant wider than 64 bits from the wide pool. `func.const_data(&value)` picks the right op |
| `Undef` | `undef.flag`, `.value`, `.uninit`, `.other`, `undef.clobber r` | *some* value of type `T`: architecturally undefined or unmodelled state. `undef.clobber r` (the register in the aux word, `T` its width) is what `r` holds after a call or unknown effect that clobbers it. See "Rules for passes" |
| `Param` | in the block header | the argument passed by the edge taken into the block |
| `GetReg` | `getreg rax` | current value of the register; `T` is its width (register form) |
| `EntryReg` | `entryreg rax` | value of the register at function entry (SSA form, entry block only) |

### Integer ops (pure)

`ta = tb = T` unless stated.

| Op | L | Semantics |
| --- | --- | --- |
| `add` `sub` `mul` | L | modulo 2^w |
| `mulhiu` `mulhis` | L | high `w` bits of the unsigned / signed 2w-bit product; `w ≤ 256` |
| `udiv` `urem` | | unsigned quotient and remainder. **Traps `de`** when `b = 0` |
| `sdiv` `srem` | | signed, quotient truncated toward zero, remainder with the sign of `a`. **Both trap `de`** when `b = 0` or when `a` is the minimum and `b = -1` (as x86 `idiv`) |
| `and` `or` `xor` | L | bitwise |
| `shl` `lshr` `ashr` | L | shift `a` by the unsigned value of `b`; `tb` is any type. A count ≥ `w` gives 0 (`shl`, `lshr`) or all sign bits (`ashr`). The lifter masks the count when the ISA does |
| `rol` `ror` | L | rotate by `b mod w`; `tb` is any type |
| `umin` `umax` `smin` `smax` | L | |
| `addsatu` `subsatu` | L | unsigned saturating: clamp to [0, 2^w − 1] |
| `addsats` `subsats` | L | signed saturating: clamp to [−2^(w−1), 2^(w−1) − 1] |
| `not` `neg` | L | bitwise complement; two's complement negation |
| `clz` `ctz` | L | leading / trailing zero count, as a value of type `T`; `w` for a zero operand |
| `popcnt` | L | number of one bits |
| `bswap` | L | byte order reversed; `w` (the lane width) a multiple of 8 |
| `parity` | | `T = 1`, `ta ≥ 8`: 1 when the low 8 bits of `a` hold an even number of ones (x86 `PF`) |
| `addcarry` | | `T = 1`, `ta = tb`, `tc = 1`: carry out of `a + b + c`, i.e. the sum is ≥ 2^ta |
| `addoverflow` | | same types: signed overflow of `a + b + c` |
| `subborrow` | | same types: borrow out of `a − b − c`, i.e. `a < b + c` unsigned |
| `suboverflow` | | same types: signed overflow of `a − b − c` |
| `eq` `ne` `ult` `ule` `ugt` `uge` `slt` `sle` `sgt` `sge` (op `ICmp`, also written `icmp.<cc>`) | L | `T = 1`, `ta = tb`: the predicate. `IntCC::inverse()` and `swapped()` give the related predicates |
| `zext` `sext` | L | `ta < w`: zero / sign extension |
| `trunc` | L | `ta > w`: the low `w` bits |
| `truncsatu` | L | `ta > w`: unsigned `a` clamped to [0, 2^w − 1] |
| `truncsats` | L | `ta > w`: signed `a` clamped to [−2^(w−1), 2^(w−1) − 1] (x86 `PACKSS*`) |
| `truncsatsu` | L | `ta > w`: signed `a` clamped to [0, 2^w − 1] (x86 `PACKUS*`) |
| `extract a, lo` | | bits [`lo`, `lo + w`) of `a`; `lo + w ≤ ta` |
| `insert a, b, lo` | | `a` with bits [`lo`, `lo + tb`) replaced by `b`; `ta = T`, `lo + tb ≤ w` |
| `concat a, b` | | `a` above `b`; `w = ta + tb` |
| `select a, b, c` | L | `ta = 1`, `tb = tc = T`: `b` when `a` is 1, else `c` |

Flags are built from these: x86 `CF` of `add` is `addcarry(a, b, 0)`, of `cmp` it is `ult(a, b)` (or
`subborrow` with a borrow in for `sbb`), `OF` is `addoverflow`/`suboverflow`, `PF` is `parity`.

### Float ops (pure)

Floats are IEEE-754 binary32 and binary64 held in 32- and 64-bit values, evaluated under the default
environment (premise P2): round to nearest even, no traps, no flags, denormals as IEEE. `T` and the operands
are 32 or 64 bits wide unless stated.

| Op | L | Semantics |
| --- | --- | --- |
| `fadd` `fsub` `fmul` `fdiv` | L | IEEE arithmetic |
| `fsqrt` | L | IEEE square root |
| `fmuladd a, b, c` | L | fused `a·b + c`, one rounding |
| `fneg` `fabs` | L | flip / clear the sign bit; a pure bit operation, NaNs are not quieted |
| `fmin.<k>` `fmax.<k>` | L | `x86`: `a < b ? a : b` (max: `a > b ? a : b`): the **second** operand when either is a NaN or both are zeros, bits unchanged (`MINSS`/`MAXSS`). `ieee`: a NaN operand gives a quiet NaN; −0 < +0 (AArch64 `FMIN`/`FMAX`). `num`: exactly one quiet NaN operand is ignored, otherwise as `ieee` (AArch64 `FMINNM`/`FMAXNM`) |
| `fround.<m>` | L | round to an integral float; `m` is `rne` (nearest even), `rtz` (toward zero), `rdn` (down), `rup` (up), `rna` (nearest, ties away) |
| `fcmp.<cc>` | L | `T = 1`, `ta = tb`. `oeq ogt oge olt ole one ord` are false when an operand is a NaN, `ueq ugt uge ult ule une uno` are true. `FloatCC::inverse()` |
| `fconvert` | L | binary32 ↔ binary64 (`ta ≠ w`); narrowing rounds to nearest even |
| `sitof` `uitof` | L | signed / unsigned integer of 1 to 64 bits to float, rounded to nearest even in one step |
| `ftosi.<m>[.sat]` `ftoui.<m>[.sat]` | L | float to signed / unsigned integer of `w ≤ 64` bits: round with mode `m`, then if the rounded value is representable return it. Otherwise (and for a NaN): **without `.sat`** the "integer indefinite" value, 2^(w−1) for `ftosi` and 2^w − 1 for `ftoui` (x86); **with `.sat`** the nearest bound of the range, and 0 for a NaN (AArch64) |

x86 `CVTTSS2SI` is `ftosi.rtz`, `CVTSS2SI` is `ftosi.rne`; AArch64 `FCVTZS` is `ftosi.rtz.sat`.
x86 `UCOMISS` flags are `ZF = fcmp.ueq`, `CF = fcmp.ult`, `PF = fcmp.uno`.

**NaN results.** Normatively an arithmetic op (`fadd fsub fmul fdiv fsqrt fmuladd fround fconvert`, and
`fmin`/`fmax` of kinds `ieee`/`num`) with a NaN result returns *some quiet NaN*. The evaluator returns what
x86 SSE returns: a NaN operand quieted (bit 22 or 51 set), the first NaN operand when several are NaNs
(`fmuladd`: in operand order `a`, `b`, `c`); for an invalid operation without NaN operand (`inf − inf`,
`0 · inf`, `0 / 0`, `sqrt(−1)`) the default NaN `0xffc00000` / `0xfff8000000000000`. `fconvert` keeps a NaN's
sign and the top of its payload. `fmin`/`fmax` kinds `ieee`/`num` follow AArch64 (a signalling NaN wins over a
quiet one, then the first operand). Tests check this against the host CPU.

### x87 store conversion (pure)

`x87storem32 payload, fcw, empty` takes the raw binary80 encoding (`I80`), x87 control word
(`I16`), and physical slot empty bit (`I1`). It rounds directly to binary32 using FCW.RC,
ignoring FCW.PC. Empty slots raise stack fault and invalid operation regardless of the payload.
The x87 mask bits select the results for invalid, overflow and underflow; unmasking any of them
suppresses the store. Unmasked precision does not suppress it. The result is `I64`: bits 0–31
hold the binary32 encoding (zero if suppressed), bits 32–47 hold the newly raised FSW bits,
including C1 (rounding increased magnitude) and ES/B for a newly unmasked exception, and bit 48
is one when the store is enabled. All remaining bits are zero. This does not inspect or change
memory or architectural state, deliver exceptions, or include any prior FSW bits.

### x87 multiply by binary32 (pure)

`x87mulm32 payload, source, env` models `FMUL m32` after pending-exception and memory checks.
It rounds the integer product of the normalized significands.

### x87 add binary32 (pure)

`x87addm32 payload, source, env` models `FADD m32` after the same checks. It aligns the
significands before adding or subtracting magnitudes and retains a sticky low bit for a
nonzero tail beyond the alignment window. Exact cancellation and opposite-sign zeros give
negative zero only for RC=down; like-signed zeros keep their sign.

Both ops take the raw ST(0) binary80 encoding (`I80`), raw binary32 memory operand (`I32`),
and `I17` with FCW in bits 0–15 and an empty-slot bit in bit 16. The operands cannot be
swapped. FCW selects precision, rounding and exception masks; no binary64 intermediate is
involved. Unmasked invalid or denormal operand exceptions suppress the register write;
unmasked overflow/underflow commit an exponent-adjusted result, and unmasked precision also
commits.

The `I128` result contains the following deterministic fields (all other bits are zero):

| Bits | Field |
| --- | --- |
| 0–79 | Result encoding, or zero when suppressed. See the markers below for placeholders. |
| 80–95 | Newly raised FSW exception bits and C1 (rounding increased magnitude); no ES/B or old sticky bits. |
| 96 | Commit the result to ST(0). |
| 97 | Reserved PC (`01`) reached rounding of a finite, nonzero result. The result sign and pre-rounding exceptions are provided; magnitude, OE/UE/PE and C1 are zero placeholders. |
| 98 | A committed NaN tie has equal significands and opposite signs. The encoding is a quiet NaN with zero placeholders for the sign and fraction payload below the quiet bit. |

The lifter substitutes explicit `undef` values only for the marked fields, classifies the
committed payload for the tag, and derives ES/B from newly raised unmasked exceptions. TOP
and the other slots do not change; C0/C2/C3 are undefined after completion. The op itself
accesses no memory or registers and does not deliver an exception.

### Lane-wise ops

An op marked L with lane width `l` (text suffix `.x8` … `.x256`) applies the scalar op to each lane
independently. `T` must be a multiple of `l` with at least 2 lanes; lane 0 is the least significant.

- Same-width ops: every operand has type `T`; each lane is computed from the same lane of the operands.
- Shifts and rotates: when `tb = T` each lane is shifted by its own count lane (x86 `VPSLLVD`); with any
  other `tb` every lane is shifted by the one count `b` (x86 `PSLLD xmm, xmm/imm`).
- Comparisons (`ICmp`, `FCmp`): `T` is the vector type; a true lane is all ones, a false lane all zeros.
- `select.x<l> m, a, b`: `m` has type `T`; a lane comes from `a` when the **most significant bit** of the
  mask lane is 1 (`BLENDVPS`, `PBLENDVB`).
- Conversions (`zext sext trunc truncsat* fconvert sitof uitof ftosi ftoui`): the result has `T / l` lanes
  of `l` bits; the operand is split into the same number of lanes of `ta · l / T` bits. `zext.x32` of a
  32-bit value to 128 bits is `PMOVZXBD`; `truncsats.x8` of 128 bits to 64 is half of `PACKSSWB`.
- Float lane-wise ops need `l` ∈ {32, 64} on the float side.

A lane-wise instruction never traps (the division ops are not lane-capable).

`shuffle.x<l> a, b, [t0, t1, …]` (pure): `ta = tb = T`; the table has one constant entry per result lane.
Result lane `i` is lane `t_i` of the lanes of `a` (indices 0 … n−1) followed by the lanes of `b` (n … 2n−1);
the entry `z` (stored as `0xff`) gives a zero lane. This covers `PSHUFD`, `SHUFPS`, the unpacks, `PALIGNR`,
byte shifts, broadcasts and constant blends. Lane extraction and insertion are `extract` and `insert` at
the lane's bit offset. A shuffle by a non-constant mask is an ISA intrinsic.

### Ordered ops

These read or change state; their order within a block is their effect order.

| Op | Text | Semantics |
| --- | --- | --- |
| `GetReg` | `v1:64 = getreg rax` | register form: read a register |
| `SetReg` | `setreg rax, v1` | register form: write a register; the value has the register's width |
| `Load` | `v2:32 = load v1` | little-endian read of `w/8` bytes at address `a` (`ta` = address type; `w` a multiple of 8) |
| `Store` | `store v1, v2` | little-endian write of `b` (`tb` a multiple of 8) at address `a` |
| `StoreCheckedIf` | `storecheckedif v1, v2, v3` | check write permission over all four bytes at `a` (`ta` = address type); fault on the first denied byte; otherwise write `b` (`I32`) little-endian only if `c` (`I1`) is true |
| `Call` | `v3 = call v1 direct=0x401000 noreturn mem=read [rdi, rsp] -> {rax} clobbers {rcx}` | section 4 |
| `CallDef` | `v4:64 = calldef v3, rax` | SSA form: the value of a register after the call |
| `Unknown` | `v5 = unknown unlifted mem=rw [rax] -> {rax, zf}` | an effect that is not modelled; section 4 |
| `EffectDef` | `v6:1 = effectdef v5, zf` | SSA form: the value of a register after the unknown effect |
| `Intrinsic` | `v7 = intrinsic cpuid(v1, v2)` | a named opaque operation of the ISA; section 4 |
| `Result` | `v8:32 = result v7, 0` | result `k` of an intrinsic |
| `TrapIf` | `trapif.de v1` | trap with the given kind when the 1-bit operand is 1 |

Memory has no types and no SSA: loads, stores, checked stores, calls and unknown effects stay in order. Addresses are
values of the address type; address arithmetic is ordinary `add`/`mul`.

Trap kinds: `de` (divide error), `bp` (breakpoint), `ud` (invalid opcode), `of` (overflow), `br` (bound
range), `abort` (deliberate abort, e.g. fast-fail), `hlt`, `other`. A wider-than-result x86 division is a
128-bit `udiv` followed by `trapif.de` on the quotient not fitting; an ISA whose division does not trap
guards the divisor with `select`.

### Terminators

| Op | Text | Semantics |
| --- | --- | --- |
| `Jump` | `jump b1(v1, v2)` | go to the target, passing block arguments |
| `Branch` | `branch v1, b1, b2(v3)` | 1-bit condition: first edge when 1, second when 0 |
| `Switch` | `switch v1, 0 => b1, 5 => b2(v2), default => b3` | selector of at most 64 bits; the case edge whose value equals it, else the default edge. Case values are distinct and fit the selector type |
| `Return` | `return [rax=v1, rsp=v2]` | return to the caller; section 4 |
| `TailCall` | `tailcall v1 direct=0x401000 [rdi=v2, rsp=v3]` | leave the function by jumping to another function |
| `IndirectJump` | `ijump v1 [rax=v2]` | an indirect jump whose targets were not proven: the function ends here, with an explicit unknown continuation. `ijump const(addr)` is the idiom for "control continues at `addr`, which the graph does not describe" (a lifter's answer to a graph that contradicts the bytes) |
| `Trap` | `trap.ud` | a trapping instruction |
| `Unreachable` | `unreachable` | the point after a call that does not return; never executed |

A conditional tail call is a `Branch` to a block holding the `TailCall`.

## 4. Calls, unknown effects, exits: snapshots and projections

The IR invents no prototypes. A call, an unknown effect and every way of leaving the function say which
registers they *read* (the snapshot) and which they may *write*; later analysis narrows both.

**Register form (what a lifter emits).**

- `Call`: one operand, the target address (a `const` for a direct call, with `site.target` set as well).
  Read list: the ABI's candidate argument registers and the stack pointer (`abi.call_reads`). For an unknown
  callee `writes` is the result registers and `clobbers` the rest of `abi.call_clobbers`
  (`abi.call_site_sets()`; an ISA may count more state as results, see X86.md). Facts about the callee (a
  summary) may replace all three: a register in neither set is preserved across the call. The return
  address push is abstracted away. On IA-32 the lifter models a proven callee cleanup with an add
  to the caller's stack pointer. When the cleanup is unknown, the call can write the stack pointer
  through a `CallDef`. Long-mode calls leave the stack pointer unchanged. A call discovery proved
  not to return has `noreturn` set and is followed by `Unreachable`.
- `Unknown`: no operand. Read list: the registers the instruction may read; `writes`: the registers it may
  write (the decoder's access sets bound both; a lifter does not clobber what the instruction really
  writes); `mem`: `none`, `read` or `rw`; `reason`.
- `Return`: no operand. Read list: candidate result registers, callee-saved registers, stack pointer
  (`abi.return_reads`). The lifter applies the return instruction's own stack adjustment before it (x86
  `ret` adds the return address size, `ret n` adds `n` more), so a balanced function returns with the
  stack pointer at its entry value plus `abi.return_address_bytes` and any encoded cleanup.
  IA-32 returns can carry `pop=N` in their site metadata to record the cleanup immediate.
- `TailCall`: the target operand; read list: candidate argument registers, callee-saved registers, stack
  pointer (`abi.tail_call_reads`). `IndirectJump`: the target operand; read list: every register the
  unknown continuation could read (conservatively all general-purpose registers and the stack pointer).
- `Intrinsic`: explicit operand values of the types the `IntrinsicDesc` lists, no register access; its
  results are `Result` projections, which the lifter writes to registers with `SetReg`. Same in both forms.

**SSA form (what the SSA builder must produce).** The builder does not need the ABI; it rewrites
mechanically:

1. `GetReg r` is replaced by the reaching definition of `r`; `SetReg r, v` makes `v` that definition and
   disappears. At function entry the definition of `r` is `EntryReg r`, created in the entry block.
   Merges become block parameters with one argument per incoming edge.
2. For every site-carrying instruction, in the order of the site's read list, append the reaching
   definition of each register as an operand. The read list itself does not change. The operands of
   `Call r` become `[target, v_1 … v_n]`, of `Return` `[v_1 … v_n]`, and so on.
3. After every `Call` (`Unknown`), for each register `r` of `site.writes` that is read later, create
   `CallDef(call, r)` (`EffectDef(unknown, r)`) and make it the reaching definition of `r`. For each `r` of
   `site.clobbers` the reaching definition becomes the function's one `undef.clobber r`, created in the entry
   block when first needed: no projection, and two paths that both clobbered `r` agree at a merge. Registers
   in neither set keep their definition across the instruction. A projection for a register nobody reads
   may be omitted or removed.
4. Set `func.form = Form::Ssa`.

**Projections** (`CallDef`, `EffectDef`, `Result`) must directly follow their instruction in the same
block, with only other projections of the same instruction in between. They are removable when unused.

**Narrowing.** Analysis may shrink a snapshot (`set_site_reads` plus the operand list) to the registers
that are really arguments or results, and shrink `writes` to what the callee really writes: a register
leaves `writes` together with its projection, whose uses are replaced by the value the register had before
the instruction (or by `undef.clobber r` when it moves to `clobbers`). It may also set `site.target` once a
target is proven. `fd-opt` already drops, under P1, every register of a `Call`/`TailCall` snapshot whose value
is that register's `undef.clobber` (a compiler never passes a clobbered register); `Return` and
`IndirectJump` snapshots are left to analysis.

## 5. Text form

One function per text. Line-oriented; `;` starts a comment, except that a comment of the form `; @0x401234`
after an instruction is its provenance (absent means `SYNTHETIC`).

```
function := "func" "@" number "isa=" name "form=" ("reg" | "ssa") [ "entry=" block ] "{" NL
            { "set" set "=" regset NL }
            { block [ "(" value ":" type { "," value ":" type } ")" ] ":" NL { inst NL } }
            "}"
inst     := [ value [ ":" type ] "=" ] mnemonic operands [ ";" "@" number ]
mnemonic := opname [ "." kind ] [ ".x" lanebits ]          e.g. add   ult.x8   fcmp.olt.x32   ftosi.rtz.sat
value    := "v" digits      block := "b" digits      set := "s" digits      type := 1 … 512
number   := decimal (up to 64 bits) | "0x" hex (up to 512 bits)
regset   := "{" [ reg { "," reg } ] "}"
edge     := block [ "(" value { "," value } ")" ]
reads    := "[" [ reg [ "=" value ] { "," reg [ "=" value ] } ] "]"
```

Operands by instruction (examples are in section 3):

- pure ops: values separated by commas; `extract v, lo`; `insert v, v, lo`; `shuffle.xN v, v, [i, …, z]`;
  `const number`; `undef.<reason>` has none, except `undef.clobber reg`;
- `getreg reg`, `entryreg reg`, `setreg reg, value`, `calldef value, reg`, `effectdef value, reg`,
  `result value, index`, `load value`, `store address, value`, `storecheckedif address, value, commit`,
  `trapif.<kind> value`, `trap.<kind>`;
- `call target ["direct=" number] ["noreturn"] ["mem=" m] reads "->" sets`;
  `unknown reason "mem=" m reads "->" sets`, where `sets := (regset | set) ["clobbers" (regset | set)]` (the
  write set, then the clobber set when it is not empty); `intrinsic name "(" values ")"`;
- `jump edge`; `branch value, edge, edge`; `switch value, { number "=>" edge "," } "default" "=>" edge`;
  `return reads`; `tailcall target ["direct=" number] reads`; `ijump target reads`.

A value-producing instruction must be written `vN:type = …`; `call`, `unknown` and `intrinsic` are written
`vN = …` so that projections can name them; other void instructions have no name. In `reads`, either every
register has a value (SSA form) or none has (register form). Named sets (`set s0 = {…}`) abbreviate write
and clobber sets; the printer names every such set of more than four registers.

Names are arbitrary: the parser numbers blocks and instructions in text order (parameters first, then one
id per instruction line, void ones included), and a value or block may be referenced before its definition.
`print` writes ids as they are; `print_canonical` numbers values and blocks densely in layout order, so two
structurally equal functions print identically. For every function, `parse(print(f))` and
`parse(print_canonical(f))` are `structural_eq` to `f`. To check a pass in a test, parse the expected
text and compare with `structural_eq`, printing both canonically on failure.

`ParseError { line, column, message }`: 1-based position of the offending token and what was expected:

```
line 4, column 17: expected `,`, found end of line
line 3, column 15: value `v7` is not defined
line 3, column 10: `fcmp` needs a kind suffix (`fcmp.<kind>`)
```

The parser checks syntax and names only; types and forms are the verifier's business.

## 6. Verifier rules

`verify(func)` (or a reusable `Verifier`) returns every violation as `Violation { block, inst, rule }`.
`check_inst(func, inst)` checks one instruction alone; the builder runs it in debug builds.

| Rule | Requirement |
| --- | --- |
| `NoEntry`, `EntryHasParams` | the entry is a live block without parameters |
| `EmptyBlock`, `MissingTerminator`, `TerminatorNotLast` | every live block ends with its only terminator |
| `MisplacedParam` | the `Param` instructions of a block are exactly its first `num_params` instructions |
| `NopInBlock`, `BadOperand` | no tombstone in a block; operands are instructions that are in a block |
| `VoidOperand` | operands have a value (a projection's operand is its void parent) |
| `BadResultType`, `OperandType`, `BadOperandCount` | the typing rules of section 3 and 4 |
| `BadLane`, `BadSubKind`, `BadAux` | lane only on L ops, dividing `T` into ≥ 2 lanes; a valid kind (0 when the op has none); offsets in range, and an aux word of 0 when the op has none (one encoding per instruction) |
| `BadRegister`, `BadSite`, `BadIntrinsic`, `BadConstant`, `BadShuffleTable` | registers exist with the right width (`undef.clobber r` has `r`'s); site, intrinsic, constant and table exist and are in range; a site's `writes` and `clobbers` are disjoint, and empty on terminators |
| `WrongForm` | `GetReg`/`SetReg` only in register form; `Param`, `EntryReg`, `CallDef`, `EffectDef` only in SSA form |
| `UseBeforeDef`, `DefDoesNotDominate` | a used value is defined earlier in the same block, or in a block that strictly dominates the use. A block argument is used at the end of the edge's source block. Uses inside unreachable blocks are only checked within their block |
| `BadEdgeTarget`, `EdgeArgCount`, `EdgeArgType` | edges target live blocks and pass one argument of the right type per parameter |
| `BadSwitch` | a default edge; distinct case values that fit the selector type |
| `BadProjection`, `ProjectionNotAdjacent` | `CallDef` of a `Call`, `EffectDef` of an `Unknown`, for a register in its `writes` (not its `clobbers`); `Result` of an `Intrinsic`; directly after it |
| `EntryRegOutsideEntry` | `EntryReg` only in the entry block |

Unreachable blocks are legal. Critical edges are legal.

## 7. Interpreter

`Interp::run(func, &RegState, &mut Memory, &mut dyn Oracle, step_limit, &mut Trace) -> RunStats` executes
either form from the entry block. The function must pass the verifier (the evaluator relies on the typing
rules; ill-typed IR may panic). It is the reference semantics: pure ops go through `eval` / `eval_small`,
the single definition that constant folding must also call (`eval(op, sub, ty, aux, &[Value], table)`,
or `eval_small` with `u64` operands when every width is at most 64 bits and the op is scalar).

**Registers.** `RegState` holds one `Value` per register (`zeroed`, `random(isa, seed)`, `set`, `get`).
After a run `interp.regs()` is the final register state (register form; in SSA form the entry state).

**Memory.** `Memory::new(seed)`: sparse, byte-granular, all 2^64 addresses readable and writable by
default. A byte never written reads as `Memory::background(seed, address)`, a fixed pseudo-random function,
so two runs with the same seed see the same unknown memory whatever they touch. Pages of 4 KiB are
created by writes only, and only the 8-byte words written are filled with their background; a read of a
page nothing wrote computes it (checks on random states read and write through random pointers: one
fresh page per access, which made page filling most of the AST check's time). `read`/`write` bytes,
`load`/`store` values (little-endian), `reset`. `record_accesses(true)` makes the memory log every access
(`Access { addr, len, write }`, in order): a harness comparing with a real CPU preloads its mapped bytes
with `write`, starts recording, runs, and decides from `accesses()` whether an ordinary load or store would
have faulted. `StoreCheckedIf` instead checks at execution time, before any destination data access.
`Memory::set_write_ranges` restricts the check to the union of the supplied ranges; `set_read_only` denies
those bytes with or without a map. Checks themselves do not add `Access` records.

**Oracle.** Everything the IR leaves open is asked of the `Oracle`:

- `begin_effect(&Effect, &mut Memory)` once per executed `Call`/`Unknown` that returns: kind, effect index,
  provenance, target value, static target, memory effect, snapshot registers and values. The oracle may
  read and write memory here.
- `reg_after(&Effect, reg, ty)` once per register of `site.writes`, by increasing register id, in both
  forms (whether or not a projection exists).
- `clobbered(reg, ty)`: the value of `undef.clobber reg`, and in register form what `reg` holds after each
  `Call`/`Unknown` that clobbers it. Within a run the answer must depend on `reg` only, so that both forms
  see the same values. The default implementation asks `undef(SYNTHETIC, Clobber, ty)`.
- `intrinsic(isa, id, index, args, results)`: fills the results. For a pure intrinsic `index` is 0 and the
  answer must depend on `id` and `args` only.
- `undef(va, reason, ty)`: the value of any other `Undef`.

The *effect index* counts executed calls, unknown effects and impure intrinsics; stores do not count.
`HashOracle::new(seed)` answers every question with a hash of the seed and the question (effect index,
target, snapshot values, register; intrinsic id and operands; `Undef` provenance and type), so two versions
of a function that ask the same questions get the same answers. Its clobbered value of `reg` is
`HashOracle::clobber_value(seed, reg, ty)`; a call's snapshot entry that holds its register's clobbered value
is left out of the hash, so dropping it (the `fd-opt` rule above) changes no answer. With `scribble = true` it
also overwrites 8 bytes at every 64-bit snapshot value of a `mem=rw` effect (except registers in
`scribble_skip`, where the stack pointer belongs, and clobbered values): a cheap model of a callee writing
through its pointer arguments.

**Trace.** `trace.events` are the observable events in order, each with the provenance of its instruction:

| Event | Recorded by |
| --- | --- |
| `WriteCheck { addr, len }` | every `StoreCheckedIf`, regardless of predicate or permission |
| `WriteFault { addr }` | a denied `StoreCheckedIf`; `addr` is the first denied byte (ends the run) |
| `Store { addr, value }` | every `Store` and every checked store that writes (the value carries its width) |
| `Call { target, direct, snapshot }` | every `Call`, before the oracle is asked |
| `Unknown { reason, snapshot }` | every `Unknown` |
| `Intrinsic { id, args }` | impure intrinsics only |
| `Return { snapshot }`, `TailCall { target, direct, snapshot }`, `IndirectJump { target, snapshot }` | the terminators (end the run) |
| `Trap(kind)` | `Trap`, a true `TrapIf`, a trapping division (end the run) |
| `NoReturn` | after the `Call` event of a `noreturn` call (ends the run) |
| `Unreachable`, `StepLimit`, `Malformed` | `Unreachable` executed; step limit reached; IR the verifier would reject |

Snapshots are `ListRef`s into the trace: `trace.regs(list)`, `trace.values(list)`. Loads, register
accesses and pure computation are not events. `trace.describe(event, isa)` prints one event.

**Equivalence.** `a.first_difference(&b, &TraceCompare, isa)` is `None` when the traces are equal and
otherwise explains the first difference (event index, what differs, both events). Only `WriteFault`
compares provenance, for the faulting instruction address. A static call target present on one side only is not a difference. Options:
`common_registers_only` compares each pair of snapshots on the registers present in both (needed across a
pass that narrows snapshots); `ignore_stores: Some(range)` skips stores into an address range (needed across
a pass that removes stores to promoted stack slots); `dropped_clobbers: Some(seed)` accepts a `Call`/`TailCall`
snapshot of the right trace that is the left one without some entries holding their register's clobbered
value under that `HashOracle` seed (needed across the P1 rule; `fd_opt::equiv` always sets it).

A register-form function and its SSA form produce equal traces for the same inputs, memory seed and oracle;
so do a function before and after a correct pass. This is validity check V3; V1 compares the final
registers and the stores of one lifted instruction with a native execution.

## 8. Rules for passes

- A rewrite is correct when, for every register state, memory and oracle, the trace is unchanged (up to
  the two `TraceCompare` relaxations a pass documents needing). In register form the final register
  state is not part of the trace: registers matter through the snapshots that read them.
- Fold constants with `eval`; never re-implement an op.
- `Undef` stands for one unknown value per evaluation. Keep it opaque: it may be deleted when unused and
  duplicated, but not folded to a constant, not merged with another `Undef`, and nothing may be concluded
  from its value except what holds for all values (`x & 0`). The exception is `undef.clobber r`: within one
  execution all of them for one register are the same value, so two may be merged (CSE does); nothing else
  may be concluded from it either.
- Float operands are not interchangeable: the reference result of a NaN operation depends on operand order,
  so commuting `fadd`/`fmul` changes traces on NaN inputs with different payloads.
- Trapping: `udiv sdiv urem srem` and `TrapIf` trap where they stand. Do not move them across stores, calls
  or other traps, and do not delete them unless the trap is proven impossible.
- Calls, unknown effects, impure intrinsics, loads, stores and checked stores keep their relative order. A
  checked store may fault even with a false predicate and is not an unconditional memory definition. A `Load` may only
  be removed or moved under the conditions ARCHITECTURE.md gives.
- After a pass: the verifier must accept the function (V2).

## 9. API summary

```rust
// Building (a lifter):
let mut b = Builder::new(&mut func);
let block = b.new_block();            // the first block is the entry
b.switch_to(block);
b.set_va(Va(0x401000));               // provenance of what follows
let x = b.get_reg(RAX);               // typed helpers infer result types
let y = b.iconst(Ty::I64, 8);
let s = b.add(x, y);                  // add sub mul and or xor shl … icmp fcmp zext extract insert select load store …
b.set_reg(RAX, s);
let (writes, clobbers) = abi.call_site_sets();
b.call(target, SiteData::call(Some(Va(0x402000)), false, writes).with_clobbers(clobbers), &call_reads, &[]);
b.branch(cond, then_block, else_block);     // jump, switch, ret, tail_call, indirect_jump, trap, unreachable
b.emit(InstData::binary(op, sub, ty, a, b, aux));   // anything without a helper

// Reading:
for block in func.blocks() { for inst in func.block_insts(block) { func.op(inst); func.ty(inst); func.args(inst); } }
func.terminator(block); func.block_succs(block); func.edge_target(edge); func.edge_args(edge); func.block_params(block);

// Analyses (reusable buffers, recompute in place):
cfg.compute(&func);            // cfg.preds(b), cfg.pred_edges(b), cfg.rpo(), cfg.rpo_index(b), cfg.is_reachable(b)
dom.compute(&func, &cfg);      // dom.idom(b), dom.children(b), dom.dominates(a, b, &cfg)   (Lengauer-Tarjan)
uses.compute(&func);           // uses.count(v), uses.users(v), uses.replace_all_uses(&mut func, old, new), …
```

Lane-wise helpers: `vunary`, `vbinary`, `vbinary_kind` (comparisons, `fmin`/`fmax`), `vcast`, `vselect`,
`shuffle`.

Elsewhere: loops are `fd_structure::LoopForest` (STRUCTURE.md); `fd_opt::equiv` (`EquivChecker`, OPT.md) is
the shared V3 harness any crate's tests use to compare two versions of a function.

## 10. Cost and layout

Measured with `cargo run --release -p fd-ir --example ir_bench` on the 6-core x86-64 development VM
(single thread; other builds were running on the machine, and figures varied by up to 25 % between
runs; the tables show one typical run).

| | |
| --- | --- |
| Building through `Builder` into a reused `Function` (1.0 M instructions, 343 functions of 2,916) | 109 M instructions/s; no allocation after the first function |
| Memory in use | 36.9 bytes/instruction (16 + 12 + 8 per instruction, the rest pools, edges, sites, blocks) |
| Interpreter | 51 M steps/s register form, 42 M steps/s SSA form (a loop with a load and a traced store per iteration) |
| Text | print 4.7 M instructions/s (172 MB/s), parse 0.8 M instructions/s (29 MB/s) |
| Verifier (CFG, dominators and all rules) | 27 M instructions/s |
| CFG + dominator tree | 8 M blocks/s (the earlier iteration: 6 to 11 M on this workload, depending on load; shapes below) |
| `Uses::compute` | 92 M instructions/s |
| `compact_into` | 42 M instructions/s |

**Why a linked instruction order.** Candidates: (a) a doubly linked list threaded through arrays indexed by
instruction id (chosen); (b) a vector of ids per block; (c) one order vector with tombstones, rebuilt to
insert. Measured on 300,000 instructions with a simplifier-like edit mix (about 100,000 removals and
30,000 insertions at positions given by instruction id), per block size:

| Block size | Iterate, ns/instruction: linked / per-block | Edit, ns/edit: linked / per-block |
| --- | --- | --- |
| 16 | 1.3 / 0.7 | 36 / 85 |
| 64 | 2.1 / 0.7 | 29 / 84 |
| 256 | 2.0 / 0.5 | 27 / 133 |
| 4096 | 2.0 / 0.6 | 22 / 958 |

The linked order costs about 1.5 ns more per instruction to walk and 0 to 4 ns more to append (two link
words instead of one id; the build figures are noisy), and its edits are constant time whatever the block
size, because a pass holds an instruction id and needs no search for
its position. Per-block vectors lose on edits from small blocks up and degrade linearly (large unrolled
blocks exist in real code); they also cost one heap allocation per block. Option (c) cannot insert without
a rebuild that costs as much as `compact_into` (24 ns per instruction of the function). Since the lifter
appends in order, a freshly built function's list is also in memory order; `compact_into` restores that
after heavy editing.

**Why no maintained use lists.** Lifting and SSA construction never ask for users; maintaining lists on
every operand write would tax the builder's hot path and add 8 bytes per operand. `Uses::compute` costs
11 ns per instruction and is then kept exact incrementally by the pass that needs it.

Complexity: every operation on a `Function` is O(1) except `add_param` (O(parameters of the block)),
`compact_into` and `structural_eq` (linear). `Cfg::compute` is linear in blocks and edges, `DomTree::compute`
is Lengauer-Tarjan with path compression, O(e log n), the verifier is linear plus those,
`Uses::replace_all_uses` is linear in the listed users.

**Why Lengauer-Tarjan.** The Cooper-Harvey-Kennedy iteration used first walks the tree from every
predecessor up to the current candidate; with many predecessors at increasing depths that is quadratic.
`ir_bench` (dominators alone, blocks/s):

| Shape (n blocks) | CHK, n = 100 / 1,000 / 10,000 / 100,000 | Lengauer-Tarjan, same sizes |
| --- | --- | --- |
| a chain | 28 / 40 / 40 / 35 M | 13 / 21 / 21 / 18 M |
| nested `if`s sharing their exit | 4.5 / 0.56 / 0.06 / 0.01 M | 16 / 16 / 15 / 14 M |
| nested loops (latches chained outwards) | 15 / 2.4 / 0.25 / 0.02 M | 17 / 17 / 17 / 15 M |
| one switch over n cases | 34 / 34 / 34 / 33 M | 17 / 17 / 17 / 15 M |

CHK is about twice as fast on easy shapes; real functions are small enough that this is a few nanoseconds
per block, and a near-linear bound is what the pipeline needs (one generated or obfuscated function must not
stall a whole-program run).

## 11. Limits

- At most 256 registers per ISA, 512-bit values, 65,535 block arguments per edge, switch selectors of at
  most 64 bits.
- `mulhiu`/`mulhis` up to 256 bits; general float ops only binary32/binary64. `x87storem32` and
  `x87mulm32` and `x87addm32` are dedicated operations, not general binary80 arithmetic.
- No atomic or volatile marking on `Load`/`Store`; `lock`-prefixed instructions lift to their sequential
  semantics or an intrinsic, at the lifter's choice.
- Ordinary memory operations do not fault in the interpreter, so an invalid load being introduced is not
  detected by a fault, only by a changed trace. Only `StoreCheckedIf` checks permissions at execution time.
- `HashOracle` calls do not write memory unless `scribble` is set, so a pass that wrongly forwards a store
  across a call is only caught with `scribble` (or a modelling oracle).
- Evaluation of 256/512-bit division is bit-serial (slow, exact); everything up to 128 bits uses native
  arithmetic.
