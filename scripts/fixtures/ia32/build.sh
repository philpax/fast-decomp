#!/usr/bin/env bash
# Usage: build.sh OUT
# GNU GCC/binutils, Python 3, and the Rust toolchain's LLD; no target runtime.
set -euo pipefail
if [[ $# != 1 ]]; then
    echo "usage: $0 OUT" >&2
    exit 2
fi
src=$(cd -- "$(dirname -- "$0")" && pwd)
mkdir -p -- "$1"
out=$(cd -- "$1" && pwd)
work=$(mktemp -d)
trap 'rm -rf -- "$work"' EXIT
export LC_ALL=C
cc=${CC:-gcc}
lld=${LLD:-$(rustc --print target-libdir)/../bin/rust-lld}

# No system headers, CRT, libc, debug paths, or build IDs.
cflags=(-ffreestanding -fno-stack-protector -fno-ident -fcf-protection=none)
for bits in 32 64; do
    if [[ $bits == 32 ]]; then
        emulation=elf_i386
        opts=(0 2)
    else
        emulation=elf_x86_64
        opts=(2)
    fi
    "$cc" -m"$bits" -c "$src/start.S" -o "$work/start.o"
    for opt in "${opts[@]}"; do
        "$cc" -m"$bits" "-O$opt" "${cflags[@]}" -fno-pic -fno-pie \
            -c "$src/fold.c" -o "$work/fold.o"
        ld -m "$emulation" --build-id=none -o "$out/elf$bits-O$opt" "$work/start.o" "$work/fold.o"
    done
done

# Link a real ET_DYN with a DT_NEEDED on a locally built provider. Classic PLT and REL.
for name in pic provider; do
    "$cc" -m32 -O2 "${cflags[@]}" -fPIC -fplt -c "$src/$name.c" -o "$work/$name.o"
done
# Use relative .so paths so linker wrappers don't add the build path to RUNPATH.
(
    cd -- "$work"
    ld -m elf_i386 --build-id=none -shared -soname libfixture-provider.so \
        -o libfixture-provider.so provider.o
    ld -m elf_i386 --build-id=none -shared --hash-style=both -z defs -rpath '$ORIGIN' \
        -o elf32-pic.so pic.o ./libfixture-provider.so
)
cp -- "$work/elf32-pic.so" "$work/libfixture-provider.so" "$out/"

# The assembler resolves the local call. Wrap relocation-free .text in one COFF
# section, since a host GNU toolchain need not support emitting i386 COFF.
wrap_coff_text() {
    local fixture=$1 exports=$2
    as --32 "$src/$fixture.s" -o "$work/$fixture.o"
    objdump -r -j .text "$work/$fixture.o" > "$work/relocs"
    if grep -q '^RELOCATION RECORDS FOR' "$work/relocs"; then
        echo "$fixture.s: cannot wrap .text containing relocations in COFF" >&2
        exit 1
    fi
    objcopy -O binary -j .text "$work/$fixture.o" "$work/text.bin"
    nm -P --defined-only "$work/$fixture.o" > "$work/symbols"
    python3 - "$work" "$fixture" "$exports" <<'PY'
from pathlib import Path
from struct import pack
from sys import argv

work = Path(argv[1])
code = (work / 'text.bin').read_bytes()
symbols = []
for line in (work / 'symbols').read_text().splitlines():
    name, kind, offset, *_ = line.split()
    if kind == 'T':
        assert len(name) <= 8
        # Function defined in section 1, external, no auxiliary entries.
        symbols.append(pack('<8sIhHBB', name.encode('ascii'), int(offset, 16), 1, 0x20, 2, 0))
assert len(symbols) == int(argv[3])
# One section; zero timestamp; its header is immediately followed by .text.
header = pack('<HHIIIHH', 0x14c, 1, 0, 60 + len(code), len(symbols), 0, 0)
section = pack('<8sIIIIIIHHI', b'.text', 0, 0, len(code), 60, 0, 0, 0, 0, 0x60500020)
(work / (argv[2] + '.obj')).write_bytes(header + section + code + b''.join(symbols) + pack('<I', 4))
PY
}

wrap_coff_text stdcall 2
"$lld" -flavor link /machine:x86 /subsystem:console /entry:caller /export:caller /export:add_std \
    /safeseh:no /timestamp:0 /noimplib "/out:$out/pe32-stdcall.exe" "$work/stdcall.obj"

wrap_coff_text callback_restore 3
"$lld" -flavor link /machine:x86 /subsystem:console /entry:caller /export:caller /export:changed \
    /export:framed /safeseh:no /timestamp:0 /noimplib "/out:$out/pe32-callback-restore.exe" "$work/callback_restore.obj"

wrap_coff_text custom_registers 11
"$lld" -flavor link /machine:x86 /subsystem:console /entry:wrapone \
    /export:regpair /export:wrapone /export:wraptwo /export:triplet /export:tripuse \
    /export:mix /export:mixwrap /export:opaque /export:scratch /export:spill /export:recur \
    /safeseh:no /timestamp:0 /noimplib "/out:$out/pe32-custom-registers.exe" "$work/custom_registers.obj"
