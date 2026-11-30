# Contributing

How to build and test fast-decomp, how the test corpus is obtained, and how the routine checks
run. Read [ARCHITECTURE.md](ARCHITECTURE.md) first: it gives the crates, the contracts between
them, the premises and the performance rules every change follows; each stage's page under
[internals/](internals/) is the description its code follows.

## Build and test

```sh
cargo build --release                         # target/release/fast-decomp
cargo test --workspace                        # all tests that need no corpus
cargo fmt --all --check
cargo clippy --workspace --all-targets -- -D warnings
```

The toolchain is pinned by `rust-toolchain.toml` (Rust 1.100 with clippy and rustfmt). The tests
need, besides Rust:

- a C compiler as `cc` and `c++` (gcc or clang): small programs are compiled from the sources in
  `crates/*/tests/` and decompiled; the C helpers of `fd_prelude.h` are compiled and run;
- `objdump` (GNU binutils), used as an independent disassembler in some tests;
- for the tests that execute instructions natively (validity check V1): x86-64 Linux with
  `ptrace` of the process's own children, seccomp and `memfd` (they skip with a message
  elsewhere, [internals/TESTKIT.md](internals/TESTKIT.md#requirements)).

Tests that need a tool or the corpus print `skipped: ...` and pass when it is missing, so
`cargo test --workspace` passes on a fresh clone. The PE and Mach-O fixtures the tests need are
committed (under 100 KB each, with their source and build command); the ELF fixtures are built by
the tests with the host `cc` into `target/fd-testkit/`.

### Test tiers

| Tier | What | How to run |
| --- | --- | --- |
| unit and integration tests | every rule and edge case of each crate, on hand-written IR, generated programs and the committed fixtures; the V1 check of every instruction form against the CPU; property tests of the simplifier, structuring and emitter on random programs | `cargo test --workspace` (a few minutes) |
| corpus tests | the checked pipeline on the corpus binaries (zero internal errors, zero verification failures), output identical for 1, 2 and 6 threads, the session's texts identical to an export, the projects of the DWARF of SQLite and Lua, MSVC shapes in OpenTTD | `FD_CORPUS=/path/to/corpus cargo test --workspace` |
| deep sweeps | the same property tests with 10 to 100 times more inputs | `cargo test --release -p CRATE --test NAME -- --ignored` (each test file says how; several minutes to an hour on all cores) |
| routine check | `selfcheck` on every function of every corpus binary | `scripts/selfcheck_all.sh` (below) |
| determinism check | whole exports of the MSVC inputs and Godot at `--jobs 6` and `--jobs 2`, every file | `scripts/determinism.sh` (below) |

Run the memory-hungry tiers with a memory cap if the machine is shared: a bug that allocates
without bound should fail alone, not take the machine down. On Linux with systemd:
`systemd-run --user --scope -q -p MemoryMax=3G -p MemorySwapMax=0 cargo test ...`. Cargo can run
every test binary that way through a runner in `.cargo/config.toml`
(`[target.x86_64-unknown-linux-gnu] runner = "..."`).

## The corpus

The corpus is a directory of real binaries the corpus tests, `selfcheck_all.sh` and
`status.py` read through `FD_CORPUS`. **None of it is distributed with the repository**: the
binaries are built from public sources or downloaded from the projects' releases, as below.

```
$FD_CORPUS/
  small/   m-gcc-O2 m-gcc-O0 m-gcc-O2-stripped m-clang-O2 m-pe-O2.exe m-macho-arm64-O2
           cpp-gcc-O2 cpp-macho-arm64-O2  pdb/m-pe-O2.pdb
  bin/     sqlite-gcc-O2 sqlite-gcc-O0 sqlite-gcc-O3 sqlite-gcc-Os sqlite-gcc-O2-stripped
           sqlite-gcc-O2-distro sqlite-clang-O2 sqlite-pe-O2.exe sqlite-macho-arm64-O2
           lua-gcc-O2 lua-pe-O2.exe lua-macho-arm64-O2 minigzip-gcc-O2
           pdb/sqlite-pe-O2.pdb pdb/lua-pe-O2.pdb
           sqlite-gcc-i386-O2 lua-gcc-i386-O2 minigzip-gcc-i386-O2     (optional i386 ELF)
           sqlite-pe32-O2.exe lua-pe32-O2.exe minigzip-pe32-O2.exe     (optional Windows PE32)
           sqlite-clang-i386-O2 lua-clang-i386-O2 minigzip-clang-i386-O2 (optional Clang i386 ELF)
  big/     godot-win64.exe openttd-msvc.exe ninja-msvc-nortti.exe   (optional: node bun zig)
  msvc/    openttd-14.1/ openrct2-0.5.7/ gzdoom-4.7.1/ sumatrapdf-3.6.1/ obs-studio-33.0.3/
           (optional: MSVC releases with their PDBs, for ground truth)
  src-msvc/  the sources of msvc/ at the releases' tags                (optional)
```

With `FD_CORPUS` set, the standard tests expect the original `small/` and `bin/` files. The IA-32
builds, `big/`, `msvc/` and `src-msvc/` are optional (their files are used when present, and the tests that need them print
`skipped: ...` otherwise; no test reads `msvc/` yet).
Measured: with `small/` and `bin/` rebuilt by the script below (gcc and zig) and an empty
`big/`, `cargo test --workspace` passed apart from `fd-image`'s `corpus_big`, which required a
binary in `big/` and now skips instead.

### `small/` and `bin/`: built from source

`scripts/corpus/build.sh [--zig ZIG] [OUT]` downloads the sources (SQLite 3.54.1 amalgamation
from sqlite.org, Lua 5.4.7 from the `v5.4.7` tag of github.com/lua/lua, zlib 1.3.1 from its
GitHub release), checks their SHA-256, and builds into `OUT` (default `./corpus`). The test
programs `m.c` and `cpp.cpp` (written for this project) and SQLite's three-line driver are in
`scripts/corpus/`. The commands, all with `-O2` unless the name says otherwise:

| Files | Compiler | Command |
| --- | --- | --- |
| `small/m-gcc-O2`, `m-gcc-O0` | host gcc | `gcc -O2 -o m-gcc-O2 m.c` |
| `small/m-gcc-O2-stripped` | | `strip` of `m-gcc-O2` |
| `small/cpp-gcc-O2` | host g++ | `g++ -O2 -o cpp-gcc-O2 cpp.cpp` |
| `bin/sqlite-gcc-O0`, `-O2`, `-O3`, `-Os` | host gcc | `gcc -O2 -c sqlite3.c && gcc -O2 -o sqlite-gcc-O2 main.c sqlite3.o` |
| `bin/sqlite-gcc-O2-stripped` | | `strip` of `sqlite-gcc-O2` |
| `bin/sqlite-gcc-O2-distro` | host gcc | `gcc -O2 -fstack-protector-strong -fcf-protection -fno-omit-frame-pointer -D_FORTIFY_SOURCE=2 -o sqlite-gcc-O2-distro sqlite3.c shell.c -lm` (the SQLite shell) |
| `bin/lua-gcc-O2` | host gcc | `gcc -O2 -DLUA_USE_POSIX -o lua-gcc-O2 <every .c but ltests.c and onelua.c> -lm` |
| `bin/minigzip-gcc-O2` | host gcc | `gcc -O2 -D_LARGEFILE64_SOURCE=1 -DZ_HAVE_UNISTD_H -I. -o minigzip-gcc-O2 test/minigzip.c <the 15 library .c files>` |
| `small/m-clang-O2`, `bin/sqlite-clang-O2` | zig 0.17.1 (clang) | `zig cc -target x86_64-linux-gnu -O2 ...`, then `strip --strip-debug` |
| `small/m-pe-O2.exe`, `bin/sqlite-pe-O2.exe`, `bin/lua-pe-O2.exe` (and their `.pdb`) | zig 0.17.1 (mingw) | `zig cc -target x86_64-windows-gnu -O2 ...` |
| `*-macho-arm64-O2` | zig 0.17.1 | `zig cc -target aarch64-macos -O2 -g0 ...` |

The zig builds run when `--zig` names a zig executable. The script compares what it built with
the SHA-256 of the files the tests were written against (`scripts/corpus/SHA256SUMS`). With gcc
14.2.0 (Debian 14.2.0-19) and zig 0.17.1, every gcc-built file and the Mach-O files came out
byte-identical, except `sqlite-gcc-O2-distro` (the same functions at the same addresses, string
constants placed differently); the zig-built ELF and PE files differ in build identifiers, time
stamps and PDB identifiers. With another compiler version the code differs, and tests that check
a specific address in a corpus binary can fail: they were written against these builds.

One more input of a test, `small/exp-m-macho-arm64-O2/`, is open-decomp's export of the Mach-O
test program (its imports and exports, used as an independent reading of the format); without
it, that test is skipped.

### IA-32 builds in `bin/`

The IA-32 tier builds the same SQLite, Lua, and zlib source archives at `-O2`. The ELF
builds are PIE and require GCC's 32-bit libc headers and linker support. With Zig 0.17.1,
the same invocation also builds PE32 executables with the MinGW CRT. The existing corpus
files keep their names, so both widths can share one directory.

```sh
export FD_CORPUS=/path/to/corpus
bash scripts/corpus/build.sh --ia32 --zig /path/to/zig "$FD_CORPUS"
cargo build --release -p fd-cli --locked
bash scripts/selfcheck_all.sh --tiers bin --arch x86
cargo test --locked -p fd-pipeline --test corpus selfcheck_passes_on_the_ia32_corpus
```

Omit `--zig` for ELF32 alone. `--ia32` builds only the supplemental files and can be run
against an existing corpus or a fresh directory. The CLI selects the ISA and ABI from each
image. Use the default `--arch all` when checking both widths in `bin/`.

For additional i386 compiler coverage, run `bash scripts/corpus/build.sh --ia32-clang --zig
/path/to/zig "$FD_CORPUS"`. It builds the same source archives with Zig's Clang, targeting
`x86-linux-gnu.2.28`. The three linked ELF files retain function symbols and can share `bin/`
with the GCC and PE32 files. This mode also needs GNU `objcopy`. Add `--ia32` to build both sets
in one invocation.

### `big/`: release downloads

| File | Source (downloads checked on 2026-11-23) | SHA-256 of the file |
| --- | --- | --- |
| `godot-win64.exe` | Godot 4.3, `Godot_v4.3-stable_win64.exe` from `Godot_v4.3-stable_win64.exe.zip` of github.com/godotengine/godot/releases/tag/4.3-stable (zip SHA-256 `8f2c75b734bd956027ae3ca92c41f78b5d5a255dacc0f20e4e3c523c545ad410`) | `b554ba80fb2ad8f1817bc21242ac8adbb9e41f806c49ad5cc73603db71fee32f` |
| `openttd-msvc.exe` | OpenTTD 14.1, `openttd-14.1-windows-win64/openttd.exe` of the official Windows 64-bit release, `https://cdn.openttd.org/openttd-releases/14.1/openttd-14.1-windows-win64.zip` (zip SHA-256 `3db67e93afbf6cb46db0c1f0ec364fb28abb12ee867202b2c86775cf6a9eebf0`) | `d8ef27fb59b57a4a0de4829d7a985b44e879679d886ee804acded9b95fd23434` |
| `ninja-msvc-nortti.exe` | ninja 1.12.1, `ninja.exe` of `ninja-win.zip` from github.com/ninja-build/ninja/releases/tag/v1.12.1 (zip SHA-256 `f550fec705b6d6ff58f2db3c374c2277a37691678d6aba463adcbb129108467a`) | `68865c3276d449d746cea5065fdec2baf755d7813e161ab04205b0907b2629b8` |
| `node`, `bun`, `zig` (optional) | any release of node (v24.22.2 measured), bun (1.3.11) and zig (0.17.1) for Linux x86-64: large inputs for scale | |

OpenTTD is the main MSVC-compiled input (no PDB is used); ninja is the only real binary built
without RTTI (`/GR-`).

### `msvc/` and `src-msvc/`: MSVC releases with their PDBs and sources

Six executables of five official releases, each with the PDB of exactly that build and the source
at the release's tag: ground truth (names, sizes, prototypes, source lines, the library each
function came from) for measuring the output on MSVC-built C++. What each one is, measured, and
what fast-decomp does with it: [MSVC-GROUND-TRUTH.md](MSVC-GROUND-TRUTH.md).
`scripts/corpus/fetch_msvc.py [--only NAME,...] [--no-source] [OUT]` (OUT defaults to
`$FD_CORPUS`) downloads every file from the project's release (zip members by HTTP range
requests, so only the member's bytes are fetched), checks its SHA-256 and each PDB against its
executable's CodeView record (GUID and age), clones the source at the tag (shallow, with
submodules) and checks the tag's commit, and writes a `README` and `input.json` into each
`msvc/NAME/`. It is idempotent; measured from an empty directory: 40 s, 1.2 GB (479 MB of
executables and PDBs, 661 MB of sources). It needs `git` and, for GZDoom's PDB (a 7z archive),
`7z` or the Python module `py7zr`.

| Directory | Files (SHA-256) | Source (downloads checked on 2026-11-28) | Tag |
| --- | --- | --- | --- |
| `openttd-14.1/` | `openttd.exe` (`d8ef27fb…5fd23434`, the file of `big/openttd-msvc.exe`), `openttd.pdb` (`b8b1c6d1…33ed2dfd`) | the release zip on `cdn.openttd.org`; the PDB from OpenTTD's symbol server, `symbols.openttd.org/openttd.pdb/8D2E8E50715B4CD590135D99E9EB71091/openttd.pdb` | `14.1` of github.com/OpenTTD/OpenTTD |
| `openrct2-0.5.7/` | `openrct2.exe` (`b3499bdb…294a853a`), `openrct2-win.pdb` (`7fd90a46…3d6998c0`) | `OpenRCT2-v0.5.7-windows-symbols-x64.zip` of the GitHub release | `v0.5.7` of github.com/OpenRCT2/OpenRCT2 |
| `gzdoom-4.7.1/` | `gzdoom.exe` (`da5d7958…986a4a85`), `gzdoomrd.pdb` (`780f0385…70acc02c`) | `gzdoom-4-7-1-Windows-64bit.zip` and `gzdoom-pdb-64bit.7z` of the GitHub release | `g4.7.1` of github.com/ZDoom/gzdoom |
| `sumatrapdf-3.6.1/` | `SumatraPDF-3.6.1-64.exe` (`719f689b…6070c3d0`), `SumatraPDF.pdb` (`3b3f6290…815ecf41`) | `SumatraPDF-3.6.1-64.zip` and `SumatraPDF-3.6.1-64.pdb.zip` linked from the release page (`files.sumatrapdfreader.org/software/sumatrapdf/rel/3.6.1/`) | `3.6.1rel` of github.com/sumatrapdfreader/sumatrapdf |
| `obs-studio-33.0.3/` | `obs64.exe` (`800924d5…013a359b`), `obs64.pdb` (`09221edd…8713afef`), `obs-browser-page.exe` (`84d17ae7…893bfeaf`), `obs-browser-page.pdb` (`21d8040a…68816f03`) | `OBS-Studio-33.0.3-Windows-x64.zip` and `…-x64-PDBs.zip` of the GitHub release | `33.0.3` of github.com/obsproject/obs-studio |

The full SHA-256 of each file is in the script and in each directory's `README`. The
executables are never run: they are read as data, and so is everything downloaded.

## The routine check and the status page

After a change that may affect output, run the full check and regenerate the status tables:

```sh
export FD_CORPUS=/path/to/corpus
cargo build --release
scripts/selfcheck_all.sh                         # every function of every corpus binary
python3 scripts/status.py --write docs/STATUS.md \
    $FD_CORPUS/small/m-gcc-O2 $FD_CORPUS/small/m-pe-O2.exe $FD_CORPUS/small/cpp-gcc-O2 \
    $FD_CORPUS/bin/sqlite-gcc-O2 $FD_CORPUS/bin/sqlite-clang-O2 $FD_CORPUS/bin/sqlite-pe-O2.exe \
    $FD_CORPUS/bin/lua-gcc-O2 $FD_CORPUS/bin/lua-pe-O2.exe $FD_CORPUS/bin/minigzip-gcc-O2 \
    $FD_CORPUS/big/godot-win64.exe $FD_CORPUS/big/node $FD_CORPUS/big/openttd-msvc.exe
```

`selfcheck_all.sh` prints one `PASS`/`FAIL` line per binary and a last `PASS all` or `FAIL all`
line (exit status 1 on a failure). When the corpus has `msvc/`, its six executables are checked
too, without their PDBs (`--no-debug`, as a stripped game would be). It takes about 35 minutes on 6
cores shared with other jobs with `big/` and `msvc/` (`msvc/` about 5 minutes of it), under a minute with
`--tiers "small bin"`, and `--quick` samples the two largest inputs. Memory caps are given by
command prefixes: `FD_WRAP` for `small/` and `bin/`, `FD_WRAP_BIG` for `big/` and `msvc/`, for
example `FD_WRAP_BIG="systemd-run --user --scope -q -p MemoryMax=6G"`; `status.py` takes
`--capped` and `--heavy` likewise. Both default to running the binary directly.

`status.py` rewrites the generated part of [STATUS.md](STATUS.md) (between the
`status:begin`/`status:end` markers); the rest of that page is written by hand. Timings depend
on the machine: compare runs made on the same one.

### The routine check

The check is the project's main defence against wrong output: unit tests cover the rules,
`selfcheck` covers the combinations real compilers produce. Samples are not enough (eight
failing functions out of 242,000 once went unseen through several changes checked on samples of
20,000), so the full run is the one that counts. A failure names the function and its first
diagnostic; `fast-decomp decompile BIN --address ADDR --verify` reproduces it on that function.

### The determinism check

An export is byte-identical for any number of threads ([internals/PIPELINE.md](internals/PIPELINE.md),
"Determinism"). The corpus tests check it on small binaries; the defects found so far showed only
on large ones (a few function files of Godot; one line of OpenRCT2's `diagnostics.tsv`), so after
a change to the pipeline's passes run, besides the routine check:

```sh
FD_WRAP="systemd-run --user --scope -q -p MemoryMax=6G" scripts/determinism.sh --with-pdb
```

It exports each input with `--jobs 6` and `--jobs 2` and compares the two directories file by
file, every file (function texts, `index.tsv`, `diagnostics.tsv`, `structs.tsv`, the data
files, `types.h`): one `SAME`/`DIFFERENT` line per input, under a `DIFFERENT` line the files and
the first lines of their difference, and a last `SAME all` or `DIFFERENT all` (exit status 1).
Without arguments the inputs are the executables of `msvc/` without their PDBs (`--with-pdb`:
also with them) and `big/godot-win64.exe`; other inputs can be named, and `--jobs "A B"` picks
the thread counts. About 5 minutes on 6 cores with `--with-pdb` (Godot under 2 minutes of it;
`big/node` and `big/bun`, named as inputs, about 75 and 120 s each).
The two exports of one input are on disk at the same time (Godot: about 1.8 GB).

## Other scripts

| Script | What |
| --- | --- |
| `scripts/check_links.py` | every relative link of the Markdown files and every `docs/` path cited in code resolves |
| `scripts/check_docs.py` | runs the shell blocks of the README and the guide, checks the outputs they show and parses their JSON |
| `scripts/determinism.sh [INPUT...]` | exports at two thread counts compared file by file ([above](#the-determinism-check)) |
| `scripts/export_diff.sh OLD NEW WORKDIR FILE...` | exports with two builds and compares them file by file (for changes that must not change the output) |
| `scripts/serve_bench.py`, `scripts/serve_identity.py` | the session's latencies, and its texts against an export |
| `scripts/noise.py`, `scripts/sig.py`, `scripts/types_check.py`, `scripts/project_truth.py`, `scripts/class_layouts.py`, `scripts/class_params.py` | quality measurements against the sources or debug information of the corpus (each script's header says what it measures) |
| `scripts/pdb_truth.py`, `scripts/pdb_lines.py`, `scripts/libsig_survey.py` (on `scripts/msvcpe.py`) | ground truth of an MSVC binary from its PDB: every function with size, names, prototype, source lines and library class; addresses to source lines; how much runtime code is shared between executables ([MSVC-GROUND-TRUTH.md](MSVC-GROUND-TRUTH.md)) |
| `scripts/sampler/` | a sampling profiler for when `perf` is not available ([internals/PERF.md](internals/PERF.md)) |

## Conventions

- Validity first: whatever a stage produces must be true of the input; what it does not
  understand is represented explicitly (an unknown effect, an unresolved jump, a diagnostic),
  never dropped or guessed. Heuristics are allowed only where marked `likely` in the output.
- No panic on input: no `unwrap`, unchecked indexing or overflow on anything derived from the file
  being analysed; test with truncated and corrupted inputs.
- Deterministic: no output may depend on hash-map iteration order, thread scheduling, pointer
  values or time.
- Fast by construction: the [performance rules](ARCHITECTURE.md#performance-rules); measure with
  `fast-decomp bench` before and after.
- Every rule has a test; a stage documents its data model, algorithm and limits in its page under
  [internals/](internals/).
- Dependencies: pure Rust, permissive license, pinned in the root `Cargo.toml`, justified in the
  commit that adds one; list it in [THIRD-PARTY-NOTICES.md](THIRD-PARTY-NOTICES.md).
