# Linked IA-32 fixtures

Build these fixtures with GNU GCC and binutils, Python 3, and the pinned Rust toolchain's `rust-lld`. They require no 32-bit runtime or Windows SDK. Set `CC` or `LLD` to select a different compiler or linker.

```sh
cargo build -p fd-cli --locked
work=$(mktemp -d)
bash scripts/fixtures/ia32/build.sh "$work/probes"
bash scripts/fixtures/ia32/check.sh target/debug/fast-decomp "$work/probes" "$work/results"
```

`check.sh` accepts a baseline `fast-decomp` as its fourth argument and compares the ELF64 exports. It captures function disassembly, lifted and analyzed IR, and verified pseudocode. It also runs whole-image selfchecks, compares exports from one and two jobs, and applies an asserted pointer and three-argument project signature.

| Fixture | Behavior to check |
| --- | --- |
| `elf32-O0`, `elf32-O2` | `fold` computes `*p + 3*x + y`. The three stack arguments start at entry ESP + 4, + 8, and + 12. The process exits with status 15 on Linux with IA-32 execution support. |
| `elf32-pic.so` | `pic_fold` reads imported data through the GOT and calls through an EBX-relative PLT stub. `readelf -Wr` and `objdump -d -j .plt` show the relocation and stub. |
| `pe32-stdcall.exe` | `add_std` returns 15 and executes `ret 8`. `caller` then reads 99 from `[esp]` and returns 114. `objdump -d` shows the cleanup and subsequent stack load. |
| `elf64-O2` | The same `fold` behavior under System V AMD64. This binary provides a comparison with the unchanged CLI. |
| `pe32-callback-restore.exe` | Distinguishes an uncertain ESI pop after an indirect callback, an independent ESI write, and an exact EBP-relative ESI restore. `fd-pipeline/tests/ia32_callback_restore.rs` checks all three. |
| `pe32-custom-registers.exe` | Direct calls pass proven EAX/ESI/EDI inputs outside the ABI slots. The linked controls distinguish forwarding, saved registers, overwritten scratch stores, actual spill reloads, and a recursive edge without a snapshot. `fd-pipeline/tests/ia32_custom_registers.rs` checks the presentation and known caller values. |

## Clang Microsoft-ABI fixture

The freestanding C fixture uses the Microsoft x86 ABI through Clang. It needs neither a Windows
SDK nor a C runtime. Use Zig 0.17.1 and run from the repository root:

```sh
zig=/path/to/zig
work=$(mktemp -d)
"$zig" cc -target x86-windows-msvc -O2 -g0 -ffreestanding -fno-stack-protector \
    -c scripts/fixtures/ia32/msabi-fixture.c -o "$work/msabi-fixture.obj"
"$zig" lld-link /machine:x86 /entry:entry /subsystem:console /nodefaultlib /safeseh:no \
    /timestamp:0 "/out:$work/msabi-fixture.exe" "/map:$work/msabi-fixture.map" "$work/msabi-fixture.obj"
objdump -d -M intel "$work/msabi-fixture.exe"
target/debug/fast-decomp selfcheck "$work/msabi-fixture.exe" --seeds 32 --no-debug --no-project
```

Compare `cdecl_pair` and `fold_pair` for both return words. Compare `stdcall_store` and
`fastcall_mix` for their respective 8-byte and 4-byte cleanup, then check that `mixed_calls`
passes the stack and register arguments and reloads `*dest` after the calls.
