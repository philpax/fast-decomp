# fd-testkit: test infrastructure

`crates/fd-testkit` is a dev-only crate: other crates list it under `[dev-dependencies]` and use it
from their tests. It contains no decompiler logic and knows nothing about the IR. Its main job is
validity check V1 of `ARCHITECTURE.md`: execute one machine instruction on the real CPU from a chosen
state and report exactly what happened, so that a lifter plus the IR interpreter can be compared
with it.

| Module | What it gives |
| --- | --- |
| `native` | `NativeRunner`: one instruction, executed on the host CPU, from a `CpuState` and a `Memory` |
| `state`, `mem`, `layout` | the CPU state, the memory image, the standard code / data / stack layout |
| `generate` | instances of any `iced_x86::Code` with random operands, their constraints, random scenarios, the list of codes the host can execute |
| `flags` | per instruction: flags read, written, cleared, set, and architecturally undefined |
| `cpu` | which instruction-set extensions the host has |
| `corpus`, `cc`, `oracle` | `FD_CORPUS` enumeration, C fixtures compiled on demand, `objdump` as structured lines |
| `rng`, `x86` | the deterministic PRNG; decode / print helpers over iced |

`fd_testkit::iced_x86` re-exports the exact iced version the crate was built with.

## The V1 loop

This is the intended use, with the two IR-side functions stubbed. Everything else is real API.

```rust
use fd_testkit::generate::{Generator, host_codes_by_mnemonic};
use fd_testkit::{flags, Fault, Layout, NativeRunner, Outcome, Signal, skip_without_native};

#[test]
fn lifter_matches_the_cpu() {
    let mut runner = skip_without_native!();          // prints a notice and returns off x86-64 Linux
    let seed = 0x5EED;
    let generator = Generator::new(Layout::default(), seed);
    let rip = generator.layout().rip();

    for (mnemonic, codes) in host_codes_by_mnemonic() {
        if !fd_x86::lifts(*mnemonic) { continue; }     // STUB: what the lifter claims to support
        for &code in codes {
            // form_count indices visit every operand form once; more indices, more operands.
            for index in 0..generator.form_count(code) * 4 {
                let instance = generator.instance(code, index).unwrap();
                let ir = fd_x86::lift_one(&instance.bytes, rip);        // STUB: one instruction to IR
                for variant in 0..16 {
                    let scenario = generator.scenario(&instance, variant);
                    let native = runner.run(&scenario.state, &scenario.mem).unwrap();
                    let model = interpret(&ir, &scenario);              // STUB: see below
                    let undefined = flags::undefined_after(&instance.instruction, &scenario.state);
                    if let Some(diff) = native.mismatch(&model, undefined) {
                        panic!("{instance}\nseed {seed:#x} index {index} variant {variant}\n{diff}");
                    }
                }
            }
        }
    }
}

/// STUB: run the IR interpreter and express its result as an `Outcome`.
fn interpret(ir: &Ir, scenario: &fd_testkit::generate::Scenario) -> Outcome {
    let mut after = scenario.mem.clone();
    let (state, trap) = run_interpreter(ir, &scenario.state, &mut after);   // stores go to `after`
    let mem = scenario.mem.changes_to(&after);                              // bytes whose value changed
    match trap {
        None => Outcome::Stepped { state, mem },
        Some((signal, addr)) => Outcome::Fault { fault: Fault { signal, code: 0, addr }, state, mem },
    }
}
```

A failure message looks like

```
48 01 03  add [rbx], rax  {rbx = 0x20001040}
seed 0x5eed index 3 variant 7
CF: 1 != 0
mem[0x20001047]: 0x80 != 0x7f
```

and `(seed, code, index, variant)` reproduces the case exactly, on any machine.

`rep` string instructions: `runner.run` executes one iteration (see below). A lifter that models
the whole repetition compares against
`runner.run_until_rip_leaves(&scenario.state, &scenario.mem, 64)`; the generator keeps the count at
15 or less.

## Native executor

```rust
let mut runner = NativeRunner::new()?;                       // forks the execution child (0.7 ms)
let outcome = runner.run(&state, &memory)?;                  // exactly one single-step
let (outcome, steps) = runner.run_until_rip_leaves(&state, &memory, max_steps)?;
```

`Err` always means the harness failed, never the instruction. What the instruction did is the
`Outcome`:

- `Stepped { state, mem }`: it completed. `state` is the full `CpuState` after it (RIP included,
  so branches, calls and returns are observable); `mem` lists the bytes of writable regions whose
  value changed, sorted by address, as `MemChange { addr, old, new }`.
- `Fault { fault, state, mem }`: it raised an exception. `fault.signal` is `Segv`, `Bus`, `Fpe`,
  `Ill`, `Trap` or `Sys`; `fault.addr` is the inaccessible address for page faults and `None`
  for faults that carry none (general protection: non-canonical address, misaligned `movaps`,
  privileged instruction); `fault.code` is the kernel's `si_code`. `state` and `mem` are the
  state and the changes at the fault. Page, protection, divide and invalid-opcode faults are
  precise: the state is the initial state and nothing has changed, except for the iterations a
  `rep` instruction completed before faulting. Two cases do change state: a trap such as `int3`
  leaves RIP past the instruction, and an unmasked SIMD exception sets its MXCSR status flag.
- `StepLimit { .. }`: only from `run_until_rip_leaves`, when RIP still equals the initial RIP after
  `max_steps` steps (`jmp $`, or a `rep` with a larger count).

`Outcome::mismatch(&other, ignore_flags)` compares two outcomes and describes every difference
(outcome kind, fault signal and address, registers, single flags, changed bytes), or returns
`None`. `CpuState::diff` does the same for states alone.

### State

`CpuState` is plain data (`Clone`, `PartialEq`, `Default` = all zero with default MXCSR and x87
control word):

| Field | Content |
| --- | --- |
| `gpr[16]` | RAX, RCX, RDX, RBX, RSP, RBP, RSI, RDI, R8..R15 (hardware numbers; constants in `state::gpr`) |
| `rip` | |
| `rflags` | CF, PF, AF, ZF, SF, OF and DF at their RFLAGS positions (`state::flag`). No other bit is installed or reported |
| `xmm[16]`, `ymm_hi[16]` | `u128` each, bit 0 = bit 0 of the register; `ymm_hi` is bits 128..=255 |
| `mxcsr` | all bits; reserved bits are rejected (`Error::BadState`) |
| `fs_base`, `gs_base` | must be below `0x7FFF_FFFF_F000` to be installed; `wrfsbase` results are reported whatever they are |
| `x87` | control, status and abridged tag word, `ST(0)..ST(7)` as 10 bytes each (FXSAVE layout). `x87.mm(k)` reads MMX register `k` |

### Memory

A `Memory` is a set of non-overlapping regions, each a whole number of 4 KiB pages at a fixed
address with a permission (`Perm::R`, `Rw`, `Rx`, `Rwx`). A region may be anywhere in
`0x1_0000 .. 0x7FFF_FFFF_F000` except the harness page at `0x6000_0000_0000`; the regions of one
run may total 64 MiB. **Everything else is unmapped in the child**: its whole inherited address
space (program, heap, stacks, libraries, vDSO) is removed after the fork, so an access outside the
regions always faults, at address zero or in the kernel half alike. The child's `/proc/<pid>/maps`
is exactly the regions plus the harness page (`NativeRunner::child_maps`, checked by a test).

`Layout::default()` is the layout the generator uses and a convenient one for hand-written tests:

| Region | Address | Size | Permission | Use |
| --- | --- | --- | --- | --- |
| code | `0x1000_0000` | 1 page | read + execute | filled with `int3`; the instruction sits at `layout.rip()` = `0x1000_0800` |
| data | `0x2000_0000` | 4 pages | read + write | memory operands are steered into the middle half (`+0x1000 .. +0x3000`) |
| stack | `0x3000_0000` | 2 pages | read + write | RSP starts at `layout.rsp()` = `0x3000_1000` |

`layout.memory(&bytes)` builds these three regions with the instruction in place. All three are
below 2 GiB so that `[disp32]`, 32-bit addressing and RIP-relative addressing can all reach the
data region; the generator requires that of any custom layout.

The runner keeps the regions mapped between runs: when the addresses, sizes and permissions are
the same as in the previous run (the normal case), a run only copies the bytes in. Changing the
layout costs a few system calls per region.

### Mechanism, and why

One forked child per runner, driven with ptrace: `PTRACE_SETREGS` and `PTRACE_SETREGSET`
(`NT_X86_XSTATE`, the XSAVE image: x87, MXCSR, XMM, upper YMM halves) install the state, one
`PTRACE_SINGLESTEP` executes, `PTRACE_GETREGS` / `GETREGSET` read the state back. The regions are
`MAP_SHARED` mappings of one memfd that the parent also maps, so memory goes in and out without
system calls. A fault is a signal-delivery stop that the parent observes and never delivers, so
the child survives it: one child serves the whole lifetime of the runner (a test checks that
105,000 runs, 1,600 of them faulting, use one child).

The alternative, executing in the test process itself (trap flag plus a SIGTRAP handler), avoids
two context switches per run and would be several times faster, but it cannot unmap the test
process, so an access to an arbitrary address may hit real memory instead of faulting, and a wild
store corrupts the test. For an oracle, exactness wins. That alternative was not built or measured.

### `rep` and single-stepping

The trap flag fires after each iteration of a `rep`-prefixed string instruction, with RIP still at
the instruction. `run` therefore executes **one iteration** (RCX decremented once, one element
moved); with RCX = 0 it executes none and RIP moves on. `run_until_rip_leaves` repeats the step
while RIP is unchanged, which runs the instruction to completion and reports the number of steps.

### Safety

The child executes arbitrary bytes. What contains it:

- A seccomp filter turns every system call that is not issued from the harness page into a `Sys`
  fault (`SECCOMP_RET_TRAP`): `syscall`, `int 0x80` and `sysenter` are all covered, and nothing is
  executed. `run` refuses a state whose RIP is inside the harness page, and a single step that
  jumps there only moves RIP.
- The child has no memory but the test's regions, shares nothing writable with the parent except
  those regions, and is killed when the runner is dropped, when its tracing thread dies
  (`PTRACE_O_EXITKILL`) and when a stop takes longer than 5 seconds (`Error::Timeout`). After a
  harness error the runner starts a fresh child on the next run.
- Privileged and I/O instructions fault (`Segv`, no address) like any other general protection
  fault.

The generator additionally **refuses** these classes (`generate::refusal`, `Refusal`), because
executing them is unsafe or their result is not a function of the state and memory:

| Class | Instructions |
| --- | --- |
| `SystemCall` | `syscall`, `sysenter`, `int n`, `int1`, `into`, `vmcall` / `vmmcall` / `vmfunc`, `tdcall`, `seamcall` (in this VM `vmcall` completes and returns the hypervisor's answer) |
| `Privileged` | everything iced marks privileged (`hlt`, `cli`, `sti`, `mov cr/dr`, `rdmsr`, `wrmsr`, `lgdt`, `invlpg`, `sysret`, `swapgs`, `xsetbv`, ...) and all VMX, SVM, SGX, SMX, TDX instructions |
| `InputOutput` | `in`, `out`, `ins*`, `outs*` |
| `Segment` | `mov` to or from a segment register, `push` / `pop fs` / `gs`, `lss` / `lfs` / `lgs`, far `call` / `jmp`, `retf`, `iret*` |
| `HostDependent` | `rdtsc`, `rdtscp`, `rdrand`, `rdseed`, `cpuid`, `xgetbv`, `rdpid`, `rdpmc`, `sgdt`, `sidt`, `sldt`, `str`, `smsw`, `lar`, `lsl`, `verr`, `verw`, `monitor` / `mwait`, protection keys, shadow-stack, TSX, key locker and user-wait instructions |
| `StateImage` | `fxsave`, `fxrstor`, `xsave*`, `xrstor*`, `fnstenv` / `fstenv`, `fldenv`, `fnsave` / `fsave`, `frstor` |

`int3` and `ud0` / `ud1` / `ud2` are generated: they are deterministic faults (`Trap`, `Ill`).

### Requirements

x86-64 Linux with ptrace of own children, seccomp filters and memfd available (containers that
forbid ptrace give `Error::Spawn`). If the C library registers restartable sequences (glibc 2.35
and later), Linux 5.13 or later is needed to unregister them in the child. A runner must stay on
the thread that created it (it is not `Send`); use one runner per test. Several runners on
several threads are fine.

On any other host, or with the crate feature `no-native` (which exists to test this),
`NativeRunner::new` returns `Error::Unsupported` and `skip_without_native!()` prints
`skipped: native execution needs an x86-64 Linux host` and returns from the test.

### IA-32 execution

`NativeRunner::new_ia32()` uses flat compatibility-mode segments in the same ptrace child.
The harness keeps its original long-mode selectors for memory management, and the syscall
filter rejects IA-32 syscalls. Test regions are below 4 GiB. The first eight GPR and vector
slots carry active machine state, `rip` holds EIP, and the runner requires zero FS/GS bases.
The `no-native` feature keeps both modes unavailable.

## Instruction generator

```rust
let generator = Generator::new(Layout::default(), seed);
let instance = generator.instance(Code::Add_rm64_r64, index)?;   // bytes, decoded form, constraints
let scenario = generator.scenario(&instance, variant);           // CpuState + Memory
```

Both calls are pure functions of `(seed, layout, code, index)` and `(.., variant)`: no order or
history dependence, the same on every machine.

An `Instance` has `bytes` (to be placed at `layout.rip()`), `instruction` (the bytes decoded there,
so branch targets and RIP-relative addresses are absolute), `constraints` and `mem_targets`. Its
`Display` prints `48 01 03  add [rbx], rax  {rbx = 0x20001040}`.

**Forms.** `generator.form_count(code)` is the number of structurally different forms; indices
`0..form_count` visit each once and higher indices cycle with new operands:

- a register-or-memory operand alternates between the register form and the memory form;
- memory operands cycle through `[base]`, `[base+disp8]`, `[base+disp32]`, `[base+index*scale]`,
  the same with `disp8` and `disp32`, `[index*scale+disp32]`, `[rip+disp32]` and `[disp32]`;
  gathers through the four forms a vector index allows;
- string instructions cycle through no prefix, `rep` / `repe`, `repne`.

Independently of the index: registers are uniform over their class (all sixteen, the twenty byte
registers including AH..BH and SPL..DIL); half the base registers are RSP, RBP, R12 or R13 (the
SIB and displacement special cases); one memory operand in eight uses the base as index too, one
in eight uses 32-bit addressing (`[ebx+ecx*4]`, `[eip+disp]`), one in eight an FS or GS override;
lockable instructions with a memory destination get `lock` one time in three. Immediates and
displacements are biased to edge values (0, 1, -1, the sign boundaries of their width, shift
counts around the operand widths). Near branch targets are near the instruction or anywhere a
`rel32` reaches.

**Constraints.** A memory operand must land in the data region, so the registers it uses cannot
be random. `Instance::constraints` states the conditions; `scenario` applies them:

| Constraint | Meaning |
| --- | --- |
| `Gpr { reg, mask, value }` | `gpr[reg] & mask == value`. All ones for a 64-bit address register; the low 32 bits under 32-bit addressing; the high bits for a register that must be small (a `rep` count: 0..=15; the bit offset of `bt* [mem], reg`: within ±2^15 bits) |
| `Xmm` / `YmmHi { reg, value }` | the index vector of a gather: every lane is a small element offset |
| `FsBase` / `GsBase` | the segment base under an override |

Address arithmetic is solved from the encoded bytes: an index register gets a random value and
the base compensates (wrapping); `[rax+rax*2]` and `[index*scale+disp]` divide; RIP-relative,
`[disp32]` and `moffs` forms carry the address in the instruction. `enter` and `leave` get RBP
pointed into the data region. `push` / `pop` / `call` through an RSP-based operand get RSP itself
pointed into the data region. Combinations that cannot be satisfied (`bt [rax], rax`: one register
as address and as small offset) are never produced.

**Scenarios.** `values::random_state` plus the constraints:

- general registers: edge patterns, small numbers, or random bits of random width; one register
  in eight copies another;
- status flags random, DF set one time in eight;
- XMM and upper YMM lanes interesting as `f32`, as `f64` (±0, ±1, halves, subnormals, infinities,
  quiet and signalling NaNs with payloads, values around 2^31, 2^32, 2^63 and the `f32` range), as
  integers of one width, or random bits;
- MXCSR is the ABI default `0x1F80` (premise P2); `generator.vary_mxcsr(true)` also varies the
  rounding mode, DAZ, FTZ and the sticky flags, never the exception masks;
- x87: half the time an empty stack whose registers hold MMX-style values, otherwise eight valid
  doubles with a random top of stack;
- RSP in the middle of the stack region (aligned, 8 off, sometimes odd); FS and GS base random;
- data and stack regions filled with random bytes; half the time the memory operand holds values
  chosen for its element type.

A few families get help reaching the paths random data misses: `div` / `idiv` mostly get a high
half that is the zero or sign extension of the low half (otherwise half the runs are `#DE`);
`cmpxchg*` succeed half the time; `cmps` / `scas` get equal runs half the time; indirect branches
and returns get a canonical destination 15 times in 16; `ldmxcsr` and `wrfsbase` / `wrgsbase`
mostly get valid operands; `enter` mostly gets a frame that fits the stack region. With this,
98.4% of the sweep's runs complete; the faults that remain are deliberate (misaligned SSE
operands one time in eight, non-canonical branch targets, divide errors, `ud*`, `int3`).

**Which codes.** `host_codes()` is every `Code` that is a 64-bit instruction, not refused,
executable with the host's CPU features (`cpu::host_has`, from CPUID) and generatable;
`host_codes_by_mnemonic()` groups it and `codes_of(mnemonic)` looks one mnemonic up.
`excluded_codes()` gives the reason for each of the others, `classify(code)` for one. On the
development host (Haswell: AVX2, BMI1/2, FMA, F16C, LZCNT, POPCNT, MOVBE, AES, PCLMULQDQ; no
AVX-512, ADX or SHA) that is **1,876 codes in 877 mnemonics** (legacy and VEX encodings), with
3,060 excluded: 2,450 for a missing CPU feature, 240 not valid in 64-bit mode, 281 refused, 6
pseudo-instructions, and 83 the generator cannot produce:

- near branches with a 16-bit operand size (`66 E9`, `66 C3`, ...; 47 codes): Intel processors
  ignore the prefix, AMD processors truncate RIP, and iced decodes them as the 64-bit codes;
- reserved-NOP encodings (27) and `ud0` without ModRM, which iced only decodes on request;
- the `wait`-prefixed x87 forms (`fstcw`, `finit`, ...; 8): two instructions (`wait` + `fnstcw`).

`endbr64` / `endbr32` are included on every host: without CET they are NOPs, and compilers emit
them. The feature table is conservative: an extension it does not know counts as absent.
EVEX (AVX-512), XOP and 3DNow! encodings are not generated on any host.

## Flags

`flags::effects(&instruction)` gives iced's sets as RFLAGS masks: `read`, `written`, `cleared`,
`set`, `undefined`, and `modified()`. They describe the instruction form: a shift by `cl` is listed
as writing flags although a zero count leaves them alone.

`flags::undefined_after(&instruction, &state_before)` is the set a comparison must ignore: iced's
undefined set, refined by the operand values where the SDM makes it depend on them:

| Instruction | Count (masked to 5 bits, 6 for 64-bit operands) | Undefined |
| --- | --- | --- |
| `shl` / `sal` / `shr` / `sar` | 0 | nothing (no flag is touched) |
| | 1 | AF |
| | above 1 | AF, OF; also CF for `shl` / `shr` when the count is at least the operand width (8- and 16-bit operands) |
| `rol` / `ror` / `rcl` / `rcr` | 0 or 1 | nothing |
| | above 1 | OF |
| `shld` / `shrd` | 0 | nothing |
| | 1 | AF |
| | above 1 | AF, OF |
| | above the operand width (16-bit operands) | all six, and the destination |

Everything else is iced's static set, for example `mul` / `imul`: SF, ZF, AF, PF; `div` /
`idiv`: all six; `and` / `or` / `xor` / `test`: AF; `bt*`: OF, SF, AF, PF; `bsf` / `bsr`: all but
ZF; `tzcnt` / `lzcnt`: OF, SF, PF, AF.

### Checked against the CPU

The sweep (1.24 million completed runs for the report below, Haswell) asserts for every run that
flags outside iced's modified set do not change, that cleared flags read 0 and set flags read 1,
and that a zero shift or rotate count changes no flag. **No violation was observed**: iced's
unmodified, cleared and set sets hold on this CPU for all 1,876 codes.

Two places where iced and the SDM differ, both about `rcl` / `rcr` on 8- and 16-bit operands by an
immediate (iced reduces the count modulo 9 or 17 first; the SDM's rule is on the masked count):

- masked count not zero but a multiple of 9 (or 17), e.g. `rcl al, 9`: iced lists no flag as
  modified; the SDM leaves OF undefined. Observed: no flag changed in any of 371 such runs.
  `undefined_after` returns OF.
- masked count congruent to 1 but not 1, e.g. `rcl al, 10`: iced lists OF as written (defined);
  the SDM leaves it undefined. `undefined_after` returns OF.

Likewise iced lists CF as written for `shl` / `shr` with a count at or above the operand width,
where the SDM leaves it undefined; `undefined_after` returns CF. In all three cases the function
follows the SDM, which is the larger set.

What this CPU does with undefined flags, for information (do not model it; other processors
differ). Reproduce with
`cargo test -p fd-testkit --test generator -- --ignored undefined_flag_report --nocapture`.

| Instructions | Observed |
| --- | --- |
| `and`, `or`, `xor`, `test` | AF = 0 |
| `andn`, `blsi`, `blsmsk`, `blsr`, `bzhi` | AF = 0, PF = 0 |
| `bextr` | AF = 0, PF = 0, SF = 0 |
| `bsf`, `bsr` | AF, CF, OF, SF = 0; PF varies |
| `bt`, `btc`, `btr`, `bts` | AF, OF, PF, SF unchanged |
| `div`, `idiv` | all six unchanged |
| `mul`, `imul` | AF = 0, ZF = 0; PF and SF vary |
| `lzcnt`, `tzcnt` | AF, OF, PF, SF = 0 |
| `shl`, `sal`, `shr` | AF = 0; OF varies; CF varies when the count reaches the operand width |
| `sar` | AF = 0, OF = 0 |
| `rol`, `ror`, `rcl`, `rcr` | OF varies, and is not the one-bit formula applied to the result (it matched in 51% to 71% of the runs) |
| `shld`, `shrd` | AF = 0; OF varies; with a count above the operand width everything varies |

Undefined **results** are not covered by the flags API; a comparison has to skip them itself:
the destination of `bsf` / `bsr` when the source is zero (ZF = 1 afterwards; Intel leaves it
undefined, AMD documents it as unchanged; observed here: the whole 64-bit register is unchanged
at every operand size, so the 32-bit form does not zero bits 32..=63 in that case), and the
destination of 16-bit `shld` / `shrd` with a count above 16.

## Corpus, fixtures, oracle, PRNG

- `corpus::corpus_dir()` is `Some(dir)` when `FD_CORPUS` names a directory
  (`export FD_CORPUS=/path/to/corpus`; the corpus is not in the repository).
  `skip_without_corpus!()` evaluates to that directory or prints
  `skipped: FD_CORPUS is not set` and returns from the test. `corpus::binaries(&dir)` lists the
  binaries directly under `small/`, `bin/` and `big/` as `CorpusBinary { path, name, tier, target }`,
  sorted by tier then name, with `target` (`ElfX64`, `PeX64`, `MachoArm64`) read from the file
  header; sources, PDBs and subdirectories are skipped. `binaries_for(&dir, target, &tiers)`
  filters. `Tier::Big` holds the large inputs: a test that uses them needs much more time and memory.
- `cc::compile_c(source, &flags)` compiles one C translation unit with the host `cc` into
  `target/fd-testkit/cc/<hash of source and flags>/out` and returns the path; the second request
  for the same source and flags returns the cached file. `cc::cc_available()` tells whether to
  skip. `cc::scratch_dir()` is `target/fd-testkit/`, the place for anything a test writes.
- `oracle::disasm_file(path, start, end)` runs `objdump -d -M intel` on a virtual address range of
  an x86-64 ELF or PE file and `oracle::disasm_bytes(&bytes, va)` on raw code; both return
  `Vec<DisasmLine { addr, bytes, text }>`, one per instruction. `oracle::objdump_available()`
  tells whether to skip.
- `rng::Rng` is xoshiro256** seeded through SplitMix64: `Rng::new(seed)`,
  `Rng::stream(seed, n)` for independent per-case streams, `next_u64`, `below`, `range`,
  `range_i64`, `chance`, `pick`, `fill`. No `rand` dependency.

## Performance

Measured on the development host (6-core Haswell VM, kernel 6.12 with page-table isolation), dev
profile, with
`cargo test -p fd-testkit --test generator -- --ignored throughput --nocapture`
(release gives the same numbers: the time is in the kernel):

| | Rate |
| --- | --- |
| `runner.run` alone (three regions, 28 KiB) | 35,000 to 47,000 executions/s (about 21 to 28 µs each) |
| instance + scenario + run, all host codes | 26,000 to 29,000 executions/s |
| instance + scenario only | 123,000 per second |

Of the 21 µs of one run, about 11.5 µs is the single step itself (resume, two context switches,
stop notification), 8 µs the five ptrace calls that move the state, and 1.6 µs copying and
comparing memory. The regular sweep (105,200 runs) takes 4.2 s.

## Self-tests

`cargo test -p fd-testkit` (about 5 s) runs, without any lifter:

- `tests/native_exec.rs`: 36 tests with hand-derived expectations: `add`, `adc`, `mul`, `imul`,
  `div` / `idiv` with `#DE`, `shl` by 0 / 1 / n, `cmpxchg` (also locked on memory), `movzx` /
  `movsx` / `movsxd`, `push` / `pop` / `call` / `ret` (also to a non-canonical address), `enter` /
  `leave`, `jcc` / `jrcxz` / `loop`, `cmov` / `setcc`, `rep movsb` (one step, to completion, step
  cap, both directions, fault in the middle), `movaps` misalignment, `addsd` with rounding modes
  and sticky flags, an unmasked SIMD exception, `cvttsd2si` of NaN, `pshufd`, VEX-128 zeroing the
  upper YMM half, `vzeroupper`, page faults with their address, `int3`, `ud2`, `hlt`, blocked
  system calls, FS / GS bases, `pushfq` / `popfq`, `bsf` / `bt` / `popcnt` / `tzcnt`, x87 and MMX
  state, changing layouts, self-modifying code, the child's address space, determinism across
  runs, children and runners, several runners on several threads.
- `tests/generator.rs`: the sweep over every host code (each instance decodes back to its code,
  satisfies its constraints, executes without a harness error, faults only in the allowed ways,
  never page-faults except `enter` with a huge frame, respects iced's flag sets); table
  consistency; determinism of generation; form coverage; independence of native results from
  execution history and re-forks.
- `tests/fixtures.rs`: corpus enumeration (needs `FD_CORPUS`), `compile_c` caching, objdump
  against iced on a compiled function and on generated instances, and three C functions (an
  integer hash loop, an array sum, a dot product) compiled at `-O0`, `-O2` and `-O3` and
  single-stepped from entry to return: the results equal the values computed in Rust (the `-O3`
  code is vectorised: `paddq`, `pcmpgtd`, `punpck*`, `mulpd`, ...).

Longer runs, behind `--ignored`:

```sh
cargo test -p fd-testkit --test generator -- --ignored deep_sweep --nocapture            # FD_SWEEP_VARIANTS=40
cargo test -p fd-testkit --test generator -- --ignored undefined_flag_report --nocapture
cargo test -p fd-testkit --test generator -- --ignored throughput --nocapture
cargo test -p fd-testkit --features no-native                                            # the skip path
FD_CORPUS=... cargo test -p fd-testkit --test fixtures -- --ignored corpus_instruction_coverage --nocapture
```

The last one disassembles every x86-64 corpus binary of the `small` and `bin` tiers with objdump,
decodes each instruction with iced and classifies its code. Result on the corpus (17 binaries,
2.2 million instructions, up to 497 distinct codes per binary): iced and objdump agree on every
instruction length, and every instruction is one the generator produces instances of, except the
single `hlt` in each ELF `_start`. So V1 can cover everything a lifter meets in the corpus.

## Known limits

- **Only changed bytes are visible.** A store of the value already present is not reported, and
  reads never are. Compare `Memory::changes_to` of the model's memory with the native `mem`:
  both then mean "bytes whose value changed".
- **Results that depend on addresses** (`call` pushes `rip + len`, RIP-relative operands,
  alignment faults) are exact but tied to the layout; lift at `layout.rip()`.
- **Processor-specific results**: undefined flags and destinations (above); `rcpps`, `rcpss`,
  `rsqrtps`, `rsqrtss` and their VEX forms (approximations that differ between vendors); the x87
  transcendental instructions. A bit-exact comparison of those is a comparison with this CPU.
- **Non-canonical branch targets**: this (Intel) processor faults on the branch (`Segv`, no
  address, RIP unchanged). AMD processors are documented to fault at the target instead; not
  checked, there is no AMD host.
- **MXCSR is state**: the sticky exception flags an SSE instruction sets are reported. A lifter
  that does not model them clears them on both sides before comparing
  (`outcome.state_mut().mxcsr &= !0x3F`), or drops the whole register from a state diff
  (`a.diff(&b).ignoring(|loc| loc == Loc::Mxcsr)`).
- **Flags outside the seven modelled ones** are fixed: IF = 1, bit 1 = 1, all others 0 at every
  run. `pushfq` stores `modelled flags | 0x202` (the harness clears the TF its single step puts in
  the image). `popfq` cannot be observed setting TF, AC, NT or ID.
- **Segment selectors are not modelled** and segment loads are refused; FS and GS bases are
  modelled.
- **x87**: the last-instruction pointers and opcode (FIP, FDP, FOP) are installed as zero and not
  reported, which is why the state-image instructions are refused.
- **AVX-512, AMX, PKRU** state is put in its initial configuration before every run and not
  reported.
- **Single-step artefacts**: `int1` is reported as `Trap`; a blocked system call is a `Sys` fault
  whose state has RCX and R11 clobbered by `syscall`.
- **The harness page** is readable and executable in the child: a read of
  `0x6000_0000_0000..+0x1000` succeeds where a model would fault.
- **The timeout path** is tested on a child that never stops, not on a real hung step: no
  instruction is known to hang a single step.
- **Generator**: one memory operand form per instance; no segment overrides on string
  instructions; no redundant prefixes; `lock` only where it is valid; gathers with 64-bit
  addressing only; operands that would need two incompatible constraints are skipped.

## A future AArch64 oracle

Nothing here executes AArch64 (the Mach-O arm64 target of M4), and this machine has no emulator.
The design carries over: `Memory`, `Layout`, the PRNG and the corpus helpers are ISA-neutral,
and the runner's contract (state and memory in, state and changed bytes out, faults as
outcomes) is what an AArch64 runner should offer too. What it would need:

- an executor: on an AArch64 Linux host the same ptrace design works (`PTRACE_SINGLESTEP`,
  `PTRACE_GETREGSET` / `SETREGSET` with `NT_PRSTATUS` for X0..X30, SP, PC and PSTATE's NZCV,
  `NT_PRFPREG` for V0..V31, FPCR and FPSR, `NT_ARM_TLS` for TPIDR_EL0), plus the same unmapping and
  seccomp filter. On an x86-64 host it means an emulator (QEMU user mode behind its gdb stub, or
  Unicorn), whose own bugs then become oracle bugs; results should be spot-checked on hardware;
- a state type: `CpuState` is x86-specific; an `Arm64State` with the registers above;
- a generator: iced is x86-only. AArch64 encodings are fixed-width and regular enough to build
  from a field table per instruction class and to validate by decoding back, as done here;
- flag knowledge is simpler: NZCV has no undefined cases.
