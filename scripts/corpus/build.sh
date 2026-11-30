#!/bin/bash
# usage: scripts/corpus/build.sh [--src DIR] [--zig ZIG] [--ia32] [--ia32-clang] [OUT]
#
# Builds the test corpus (docs/CONTRIBUTING.md, "The corpus") into OUT (default: ./corpus of the
# checkout), the directory FD_CORPUS then names:
#
#   OUT/small/  m-gcc-O2, m-gcc-O0, m-gcc-O2-stripped, cpp-gcc-O2           (host gcc/g++)
#   OUT/bin/    sqlite-gcc-O2, -O0, -O3, -Os, -O2-stripped, -O2-distro,
#               lua-gcc-O2, minigzip-gcc-O2                                 (host gcc)
#
# and, with --zig ZIG (a zig 0.17 executable, used as a cross C compiler), the clang-built ELF,
# PE (mingw CRT, with their PDB files) and Mach-O arm64 files: small/m-clang-O2, m-pe-O2.exe,
# m-macho-arm64-O2, cpp-macho-arm64-O2, small/pdb/m-pe-O2.pdb, bin/sqlite-clang-O2,
# sqlite-pe-O2.exe, sqlite-macho-arm64-O2, lua-pe-O2.exe, lua-macho-arm64-O2, bin/pdb/*.pdb.
# With --ia32, build the supplementary bin/ tier: SQLite, Lua and minigzip as i386 ELF
# (GCC with 32-bit libc development files) and, with --zig, i386 Windows PE. The existing
# corpus names and files are untouched. --ia32-clang requires --zig and adds the three Clang
# i386 ELF builds without building the GCC or Windows variants unless --ia32 is also passed.
# The files under big/ are release downloads, not builds (docs/CONTRIBUTING.md lists them): the
# script creates the directory empty.
#
# Sources: the SQLite 3.54.1 amalgamation, Lua 5.4.7 (the v5.4.7 tag of github.com/lua/lua) and
# zlib 1.3.1, as archives in DIR (--src) or downloaded into OUT/src; each archive is checked
# against its SHA-256 below. m.c, cpp.cpp and sqlite-main.c are in this directory.
#
# At the end every file is compared with the SHA-256 of the file the tests were written against
# (SHA256SUMS). Measured with gcc 14.2.0 (Debian 14.2.0-19) and zig 0.17.1: every gcc-built file
# and the Mach-O files are byte-identical, except sqlite-gcc-O2-distro (the same functions at the
# same addresses, string constants placed differently); the zig-built ELF and PE files differ
# (build identifiers, time stamps, PDB identifiers). Other compiler versions give other code, and
# tests that name addresses in such files may then fail.
set -euo pipefail

here=$(cd "$(dirname "$0")" && pwd)
root=$(cd "$here/../.." && pwd)
src=
zig=
ia32=0
ia32_clang=0
out=$root/corpus
while [ $# -gt 0 ]; do
    case $1 in
        --src) src=$2; shift ;;
        --zig) zig=$2; shift ;;
        --ia32) ia32=1 ;;
        --ia32-clang) ia32_clang=1 ;;
        -h|--help) sed -n '2,/^set -euo pipefail/{ /^set -euo pipefail/d; s/^# \{0,1\}//; p; }' "$0"; exit 0 ;;
        -*) echo "build.sh: unknown option $1" >&2; exit 2 ;;
        *) out=$1 ;;
    esac
    shift
done
if (( ia32_clang )) && [ -z "$zig" ]; then
    echo "build.sh: --ia32-clang requires --zig" >&2
    exit 2
fi
mkdir -p "$out/bin"
if (( ! ia32 && ! ia32_clang )); then
    mkdir -p "$out/small/pdb" "$out/bin/pdb" "$out/big"
fi
out=$(cd "$out" && pwd)
work=$(mktemp -d "${TMPDIR:-/tmp}/fd-corpus.XXXXXX")
trap 'rm -rf "$work"' EXIT

# name, URL, SHA-256
archives=(
    "sqlite-amalgamation-3540100.zip https://sqlite.org/2026/sqlite-amalgamation-3540100.zip 0a9c8e34352dad46006aa82836d5383bff9dc6bc9ce5a60553c05aa30e6ad1f9"
    "lua-5.4.7.tar.gz https://github.com/lua/lua/archive/refs/tags/v5.4.7.tar.gz 5c39111b3fc4c1c9e56671008955a1730f54a15b95e1f1bd0752b868b929d8e3"
    "zlib-1.3.1.tar.gz https://github.com/madler/zlib/releases/download/v1.3.1/zlib-1.3.1.tar.gz 9a93b2b7dfdac77ceba5a558a580e74667dd6fede4585b91eefb60f03b72df23"
)
src=${src:-$out/src}
mkdir -p "$src"
src=$(cd "$src" && pwd)
for entry in "${archives[@]}"; do
    read -r name url sum <<<"$entry"
    if [ ! -f "$src/$name" ]; then
        echo "downloading $url"
        curl -fsSL -o "$src/$name" "$url"
    fi
    echo "$sum  $src/$name" | sha256sum -c --quiet - || { echo "build.sh: $src/$name: wrong SHA-256" >&2; exit 1; }
done

cd "$work"
unzip -q "$src/sqlite-amalgamation-3540100.zip"
tar xzf "$src/lua-5.4.7.tar.gz"
tar xzf "$src/zlib-1.3.1.tar.gz"
cp "$here/m.c" "$here/cpp.cpp" .
cp "$here/sqlite-main.c" sqlite-amalgamation-3540100/main.c

# The file names compiled are part of the output (symbol tables): build in place, short names.
step() { echo "building $1"; }

build_lua() (
    cd lua-5.4.7
    library=$1
    shift
    files=()
    for file in ./*.c; do
        case $file in
            ./ltests.c|./onelua.c) ;;
            *) files+=("$file") ;;
        esac
    done
    "$@" "${files[@]}" ${library:+"$library"}
)

build_minigzip() (
    cd zlib-1.3.1
    "$@" -D_LARGEFILE64_SOURCE=1 -DZ_HAVE_UNISTD_H -I. test/minigzip.c \
        adler32.c compress.c crc32.c deflate.c gzclose.c gzlib.c gzread.c gzwrite.c infback.c \
        inffast.c inflate.c inftrees.c trees.c uncompr.c zutil.c
)

if (( ia32 )); then
    elf32=(gcc -m32 -O2 -fPIE -pie -Wl,--build-id=sha1)
    step "i386 ELF binaries"
    (
        cd sqlite-amalgamation-3540100
        "${elf32[@]}" -o "$out/bin/sqlite-gcc-i386-O2" main.c sqlite3.c
    )
    build_lua -lm "${elf32[@]}" -DLUA_USE_POSIX -o "$out/bin/lua-gcc-i386-O2"
    build_minigzip "${elf32[@]}" -o "$out/bin/minigzip-gcc-i386-O2"
    if [ -n "$zig" ]; then
        pe32=("$zig" cc -target x86-windows-gnu -O2 -g0)
        step "i386 Windows PE binaries"
        (
            cd sqlite-amalgamation-3540100
            "${pe32[@]}" -o "$out/bin/sqlite-pe32-O2.exe" main.c sqlite3.c
        )
        build_lua "" "${pe32[@]}" -o "$out/bin/lua-pe32-O2.exe"
        build_minigzip "${pe32[@]}" -o "$out/bin/minigzip-pe32-O2.exe"
    fi
fi

if (( ia32_clang )); then
    (
        export LC_ALL=C SOURCE_DATE_EPOCH=0
        clang32=("$zig" cc -target x86-linux-gnu.2.28 -O2 -g0 -fPIE -pie -Wl,--build-id=sha1)
        step "Clang i386 ELF binaries"
        (
            cd sqlite-amalgamation-3540100
            "${clang32[@]}" -o "$out/bin/sqlite-clang-i386-O2" main.c sqlite3.c
        )
        build_lua -lm "${clang32[@]}" -DLUA_USE_POSIX -o "$out/bin/lua-clang-i386-O2"
        # Keep public APIs, such as uncompress, for source comparison.
        build_minigzip "${clang32[@]}" -Wl,--no-gc-sections -o "$out/bin/minigzip-clang-i386-O2"
        for binary in "$out"/bin/{sqlite,lua,minigzip}-clang-i386-O2; do
            # Zig's bundled CRT debug sections include paths. Keep the function symbols.
            objcopy --strip-debug --remove-section=.note.gnu.build-id "$binary"
        done
    )
fi
if (( ia32 || ia32_clang )); then
    exit 0
fi

step small
gcc -O2 -o "$out/small/m-gcc-O2" m.c
gcc -O0 -o "$out/small/m-gcc-O0" m.c
cp "$out/small/m-gcc-O2" "$out/small/m-gcc-O2-stripped"
strip "$out/small/m-gcc-O2-stripped"
g++ -O2 -o "$out/small/cpp-gcc-O2" cpp.cpp

step "sqlite (4 optimisation levels and the distribution flags; a few minutes)"
(
    cd sqlite-amalgamation-3540100
    for level in O0 O2 O3 Os; do
        gcc -"$level" -c -o sqlite3.o sqlite3.c
        gcc -"$level" -o "$out/bin/sqlite-gcc-$level" main.c sqlite3.o
    done
    cp "$out/bin/sqlite-gcc-O2" "$out/bin/sqlite-gcc-O2-stripped"
    strip "$out/bin/sqlite-gcc-O2-stripped"
    # The shell (shell.c) with the flags distributions build with: canaries, endbr64, frame
    # pointers, _FORTIFY_SOURCE's checked calls.
    gcc -O2 -fstack-protector-strong -fcf-protection -fno-omit-frame-pointer -D_FORTIFY_SOURCE=2 \
        -o "$out/bin/sqlite-gcc-O2-distro" sqlite3.c shell.c -lm
)

step lua
build_lua -lm gcc -O2 -DLUA_USE_POSIX -o "$out/bin/lua-gcc-O2"

step minigzip
build_minigzip gcc -O2 -o "$out/bin/minigzip-gcc-O2"

if [ -n "$zig" ]; then
    step "zig builds (clang ELF, PE with PDB, Mach-O arm64)"
    "$zig" cc -target x86_64-linux-gnu -O2 -o "$out/small/m-clang-O2" m.c
    strip --strip-debug "$out/small/m-clang-O2"
    "$zig" cc -target x86_64-windows-gnu -O2 -o m-pe-O2.exe m.c
    mv m-pe-O2.exe "$out/small/" && mv m-pe-O2.pdb "$out/small/pdb/"
    "$zig" cc -target aarch64-macos -O2 -g0 -o "$out/small/m-macho-arm64-O2" m.c
    "$zig" c++ -target aarch64-macos -O2 -g0 -o "$out/small/cpp-macho-arm64-O2" cpp.cpp
    (
        cd sqlite-amalgamation-3540100
        "$zig" cc -target x86_64-linux-gnu -O2 -g0 -o "$out/bin/sqlite-clang-O2" main.c sqlite3.c
        strip --strip-debug "$out/bin/sqlite-clang-O2"
        "$zig" cc -target x86_64-windows-gnu -O2 -o sqlite-pe-O2.exe main.c sqlite3.c
        mv sqlite-pe-O2.exe "$out/bin/" && mv sqlite-pe-O2.pdb "$out/bin/pdb/"
        "$zig" cc -target aarch64-macos -O2 -g0 -o "$out/bin/sqlite-macho-arm64-O2" main.c sqlite3.c
    )
    build_lua "" "$zig" cc -target x86_64-windows-gnu -O2 -o lua-pe-O2.exe
    mv lua-5.4.7/lua-pe-O2.exe "$out/bin/" && mv lua-5.4.7/lua-pe-O2.pdb "$out/bin/pdb/"
    build_lua "" "$zig" cc -target aarch64-macos -O2 -g0 -DLUA_USE_POSIX -o "$out/bin/lua-macho-arm64-O2"
fi

echo
echo "compared with the files the tests were written against:"
cd "$out"
while read -r sum file; do
    if [ ! -f "$file" ]; then
        printf '  %-32s not built\n' "$file"
    elif [ "$(sha256sum <"$file" | cut -d' ' -f1)" = "$sum" ]; then
        printf '  %-32s identical\n' "$file"
    else
        printf '  %-32s differs\n' "$file"
    fi
done <"$here/SHA256SUMS"
