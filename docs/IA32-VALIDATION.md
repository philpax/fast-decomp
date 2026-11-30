# IA-32 source comparison

This spot check compares the pinned source, disassembly, analyzed IR, and emitted pseudocode for nine functions in the i386 ELF `bin/` corpus. The binaries came from `scripts/corpus/build.sh --ia32` with GCC 16.2.0. The addresses below identify those builds. The function names let the checks run on a rebuild with different addresses. See the [corpus recipe](CONTRIBUTING.md#ia-32-builds-in-bin) and the [MSVC ground-truth method](MSVC-GROUND-TRUTH.md).

| Program and function | Source and machine behavior | Pseudocode result |
| --- | --- | --- |
| SQLite `sqlite3_column_count` (`0x6dd0`, `sqlite3.c:94577`) | Takes a statement pointer. Returns zero for null, otherwise zero-extends the 16-bit field at `+0x88`. | Preserves the null check, field load, and EAX value. Prints an unsigned return type where the source declares `int`. |
| SQLite `sqlite3_limit` (`0x9240`, `sqlite3.c:191407`) | Takes a database pointer, ID, and requested limit. Rejects IDs outside `0..14`, uses the existing limit for a negative request, and otherwise clamps the new limit. Returns the old limit or `-1` for an invalid ID. | Preserves the checks, limit update, and EAX bits. Prints an unsigned return and `0xffffffff` for `-1`. Indirect mutex calls expose conservative stack effects. |
| SQLite `sqlite3_last_insert_rowid` (`0x89c0`, `sqlite3.c:189484`) | Returns the signed 64-bit `lastRowid`. Both exits put the low word into EAX and the high word into EDX. The analyzed IR retains both words. | Originally emitted only the low word as `uint32_t`. Both exits now return an explicit `__regs_t` pair in EAX, EDX order. |
| Lua `lua_absindex` (`0x3af0`, `lapi.c:169`) | Takes `L` and `idx` at entry ESP + 4 and + 8. Adjusts indices in `-1001000 < idx <= 0` using the difference between two stack pointers in 12-byte slots. | Preserves the condition and EAX computation. Prints an unsigned index and includes a scratch EDX value in `__regs_t`. |
| Lua `lua_pushinteger` (`0x4fb0`, `lapi.c:513`) | Loads all eight bytes of a `lua_Integer`, writes the integer tag, and advances the stack top by 12 bytes. | Preserves the stores and top update. Prints the payload as two separate 32-bit parameters. |
| Lua `lua_tointegerx` (`0x47a0`, `lapi.c:389`) | Loads or converts a signed 64-bit value, optionally stores a success flag, and returns through EDX:EAX. `luaL_checkinteger` consumes both return registers. The analyzed IR retains both words. | Originally dropped EDX and split the conversion destination into separate four-byte locals. Now shows a shared `uint8_t[8]` destination, reads its two words at offsets 0 and 4, and returns both. `luaL_checkinteger` unpacks one call and forwards both words. |
| zlib `compressBound` (`0x2300`, `compress.c:72`) | Computes `sourceLen + (sourceLen >> 12) + (sourceLen >> 14) + (sourceLen >> 25) + 13` using unsigned 32-bit arithmetic. | Preserves the argument width, result width, and computation. |
| zlib `gzbuffer` (`0x6420`, `gzlib.c:294`) | Tests the file pointer before dereferencing it, checks the mode and existing buffer size, rejects an overflowing doubled size, then stores the requested size clamped to at least 8. | Preserves the short-circuit conditions and store. Prints `0xffffffff` with an unsigned result where the source returns `-1` as an `int`. |
| zlib `uncompress` (`0xf490`, `uncompr.c:82`) | Takes four arguments. It passes the address of `sourceLen` at entry ESP + 16 to `uncompress2`, which dereferences it. The analyzed IR retains the frame address. | Originally omitted the fourth input and passed an unbound frame object. Now declares a fourth `likely` parameter and passes its address. The caller forwards a `likely` EDX word that `uncompress2` also exposes as a result. |

All nine functions completed `decompile --verify` before the fixes. The verifier compares the
statement tree with IR after applying the selected interface, so the original discrepancies
needed separate tests for the published result and stack input. The linked return-pair test
also compiles and runs the emitted C, with inputs that vary the low and high words separately.

## Windows PE32 comparison

The same corpus archives and Zig 0.17.1 produced the PE32 inputs. The executable files have
no COFF symbol table. Scratch rebuilds gave the function addresses from a matching PDB or
linked DWARF. Each rebuild's `.text` bytes and starting address matched the corpus image
before using those addresses. The decompiler read the original corpus files without debug info.

| Program and function | Independent PE32 evidence | Pseudocode after the fixes |
| --- | --- | --- |
| SQLite `sqlite3_last_insert_rowid` (`0x41a130`) | Loads the low and high words at `db+0x28` and `db+0x2c`. | Both words survive the return. Indirect mutex calls still show unknown stack cleanup. |
| SQLite `sqlite3_column_count` (`0x4101f0`) | Tests for null and zero-extends the word at `+0x90`. | Preserves both outcomes with a recovered 16-bit field. |
| Lua `lua_tointegerx` (`0x401c50`) | Copies or converts an eight-byte result, then writes the success flag when requested and returns EDX:EAX. | Both return words survive. The conversion receives the address into the realigned frame and mode `0`, which originally printed as `__unset`. Frame realignment is still shown as arithmetic. |
| Lua `lua_absindex` (`0x401140`) | Adjusts the same index range as ELF32. The Win32 build uses 16-byte Lua value slots. | Preserves the calculation and prints a single EAX result. Its unsigned declaration differs from the source `int`. |
| zlib `compressBound` (`0x401d40`) | Uses the same three logical shifts and 32-bit unsigned additions as ELF32. | Preserves the formula and wrapping. |
| zlib `uncompress` (`0x40f1f0`) | Passes the fourth incoming word's address to `uncompress2`. | The fourth input is bound and passed by address. The inner call's cleanup remains unknown. |
| zlib `uncompress2` (`0x40f0b0`) | Pushes `Z_NO_FLUSH` before `inflate`; updates `left` in ESI before `inflateEnd`. | The `inflate` call passes `0` for `Z_NO_FLUSH`. The `left` update is printed and enters `inflateEnd` as `/*in esi*/`. The value after the call is a separate `/*out esi*/` with a warning about unknown stack cleanup. |

These comparisons cover selected functions in two compiler builds. They establish the specific
findings above. They give no overall error rate.

## Goal for IA-32 parity

Improve how much of the machine behavior the text explains, especially across calls. Judge
changes against instructions, source-known interfaces and independent execution of selected
outputs. Keep the whole-image checks and byte-identical x86-64 control exports as regression gates.

The first milestone is the PE32 zlib path above. The text should preserve the `left` update
through `inflateEnd` when the binary provides enough evidence to prove the restore. A focused
regression should exercise the branch and reject an invented ESI output. Calls with insufficient
convention evidence must keep their stack effects explicit.

Compare fresh Clang and Microsoft-ABI IA-32 builds against their source and disassembly. Track
wrong or missing return words, arguments and side effects separately from explicit unknowns.
Use a corpus instruction census to choose which x87 forms to validate and implement first.

### First parity pass

- The PE32 callback fixture separates an uncertain ESP-relative pop from an independent ESI
  write and a fixed EBP-relative restore. A balanced return alone is insufficient. For example,
  an unknown cleanup can shift a `pop esi` onto another saved word before `leave` resets ESP.
  The diagnostic explains the possible output on the real zlib call. The text shows the update
  that feeds ESI into the call, and keeps the post-call value separate. Connecting those values
  requires trusted convention or target evidence, or an independent proof of the reload address.
  Clang's ELF32 zlib exhibits the same limitation. Two parts of the PE32 call chain now have
  stronger facts. The resolved UCRT heap imports `malloc` and `free` establish zero callee pop
  for `zcalloc` and `zcfree`. A balanced direct tail transfer propagates a proven cleanup amount
  through the `adler32` wrapper to four calls inside `inflate`. The allocator call inside
  `updatewindow` and the free callbacks in `inflateEnd` still lack proven targets or conventions.
- The linked ELF32 compiled-output test passes the address of one incoming word to two calls.
  It compares 36 boundary-value combinations with an independent C reference and checks both
  aliasing and the first result held in ESI across the second call.
- The first x87 census joined CLI `unlifted-instruction` addresses to GNU objdump. It counted
  8,598 discovered x87 sites across the six original binaries. The two no-wait control and
  status reads cover 215 of those sites. The CPU tests check the exact memory word or AX bits
  and keep all other state intact. The seven separately decoded `WAIT` sites stay opaque.

### Fresh compiler inputs

Rebuild the three Clang i386 ELF programs with the [corpus recipe](CONTRIBUTING.md#ia-32-builds-in-bin)
and the Microsoft-ABI PE32 program with the [fixture recipe](../scripts/fixtures/ia32/README.md#clang-microsoft-abi-fixture).
Zig 0.17.1 supplies Clang 22.1.8 and LLVM LLD. The PE uses the Microsoft calling convention
without the SDK or CRT. These builds test Clang code generation and the Microsoft ABI.

The independent comparison covered 14 source-known functions. It confirmed the corrected
IA-32 return words and addressed argument on Clang ELF, and checked `cdecl`, `stdcall`, and
`fastcall` on the PE. The new Lua ELF input exposed a verifier defect in `correctgraylist`
(`0x22d90` in the measured build). An attempted store to address `2` changed bytes from the
read-only ELF header in the lifted run, while the optimized run still used the folded bytes.
The verifier now keeps those fixed bytes immutable in both runs and still compares the
attempted writes. The seed and the unrelated unresolved PIC jump remain in the check.

### PIC discovery and x87 state validation

The bounded relative-table rule recovered 46 dispatch sites on the Clang i386 corpus. It needs
an exact table base, a code-proven selector bound, immutable table bytes, and valid decoded
targets. Clang Lua's `correctgraylist` at `0x22def` still reloads a base from a stack slot that
opaque writes could change. GCC Lua's `luaV_execute` at `0x2f658` reloads a spilled base and
masks the selector to 127, while its immutable relocated table supplies only 83 entries.
Neither site has the evidence required by this rule.

The native comparison projects IA-32 x87 control and status, occupancy, and all 80 payload bits
from the interpreted result. It maps the payloads using the final TOP. FXSAVE exposes occupancy
and the payloads, but not the full nonempty tag categories. The `FLD m32`, `FLD m64`, `FLDZ`,
`FLD1`, and `FSTP ST(0)` fixtures restore the post-instruction snapshot and read its full tags
with `FNSTENV`. This tests the hardware's tag classes for the saved occupancy and payloads,
not arbitrary tag words that cannot be represented in the snapshot.

`WAIT` checks the already-visible FSW exception summary (ES) bit. The [Intel SDM Vol. 1
§§8.1.3.3 and 8.6](https://cdrdv2.intel.com/v1/dl/getContent/671436) names ES as the bit
checked. The [AMD APM Vol. 1 §6.2.2](https://kib.kiev.ua/x86docs/AMD/AMD64/24592_APM_v1-r3.25.pdf)
specifies that ES is calculated from unmasked sticky flags at instruction boundaries and that
writes to ES and its copy B are ignored. Both vendors specify C0–C3 as undefined after successful
`WAIT` ([Intel SDM Vol. 2D](https://cdrdv2.intel.com/v1/dl/getContent/671143),
[AMD APM Vol. 5, FWAIT](https://kib.kiev.ua/x86docs/AMD/AMD64/26569_APM_v5-r3.16.pdf)).
The delivering instruction, not the earlier x87 operation, is the fault address (Intel SDM Vol. 3A,
Event 16).

On an AMD Ryzen 7 3700X running IA-32 compatibility mode, probes with ptrace state installation,
`FLDENV`, and `FXRSTOR` observed ES/B clear for masked sticky flags and set for unmasked sticky
flags, even with contradictory ES/B values in the input image. Empty, sparse, and full occupancy
and changes to TOP did not change the decision. The differential tests cover all six sticky flags
and use native `FSQRT` of −1 to produce a masked or deferred unmasked exception. They compare
all defined state on retirement and the full pre-instruction state on fault.

`FLDCW` remains opaque. The CPU raises `#MF` rather than accessing an unmapped operand when an
old exception is pending; loading a new word that unmasks a sticky flag then makes the next
`WAIT` fault, not `FLDCW` itself. On this host operands `0x0000`, `0xffff`, and `0xe080` read back
as `0x0040`, `0x1f7f`, and `0x0040`, respectively. Those observations do not prove a portable rule
for reserved FCW bits or a complete exception-priority rule for memory operands.

## Return-demand cost

On `sqlite-gcc-i386-O2`, preserving EDX increased the number of functions rerun after the
bottom-up pass from 232 to 648. A five-pair release comparison on the shared development host
(`bench --jobs 2 --no-debug --no-project --json`) measured median process CPU time of 1.08 s
before the interface fixes and 1.49 s after. Profiling attributed the increase to reprocessing
functions whose return or call text changes. Propagating the new result facts uses a worklist
that visits each dependency once. This keeps propagation bounded independently of the rerun cost.

## Reproduce the comparison

Build the `--ia32` corpus from the pinned archives. The archive under `corpus/src/` contains the source cited above. Run the disassembler independently of the decompiler, then inspect the analyzed IR and printed output from the same binary. Use `decompile --exact` to reproduce the full export's output, or `--local` to restrict analysis to the function and its callees.

```sh
fd=target/debug/fast-decomp
while read -r binary function; do
    input="corpus/bin/$binary"
    objdump -d -M intel --disassemble="$function" "$input"
    "$fd" ir "$input" --function "$function" --stage analyzed --addresses --no-debug --no-project
    "$fd" decompile "$input" --function "$function" --verify --seeds 8 --no-debug --no-project
done <<'FUNCTIONS'
sqlite-gcc-i386-O2 sqlite3_column_count
sqlite-gcc-i386-O2 sqlite3_limit
sqlite-gcc-i386-O2 sqlite3_last_insert_rowid
lua-gcc-i386-O2 lua_absindex
lua-gcc-i386-O2 lua_pushinteger
lua-gcc-i386-O2 lua_tointegerx
minigzip-gcc-i386-O2 compressBound
minigzip-gcc-i386-O2 gzbuffer
minigzip-gcc-i386-O2 uncompress
FUNCTIONS
```

For the PE32 zlib build reviewed above, compare the conditional ESI update at `0x40f191`–`0x40f1a0`,
the call at `0x40f1a4`, and the use after it at `0x40f1c2`:

```sh
fd=target/debug/fast-decomp
input=corpus/bin/minigzip-pe32-O2.exe
objdump -d -M intel --start-address=0x40f0b0 --stop-address=0x40f1e2 "$input"
"$fd" decompile "$input" --address 0x40f0b0 --exact --addresses --verify --seeds 8 --no-debug --no-project
```
