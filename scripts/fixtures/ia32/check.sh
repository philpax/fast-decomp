#!/usr/bin/env bash
# Usage: check.sh FAST_DECOMP PROBES NEW_RESULTS_DIR [BASELINE_FAST_DECOMP]
set -euo pipefail
if [[ $# != 3 && $# != 4 ]]; then
    echo "usage: $0 FAST_DECOMP PROBES NEW_RESULTS_DIR [BASELINE_FAST_DECOMP]" >&2
    exit 2
fi
fd=$1 probes=$2 results=$3 baseline=${4:-}
mkdir -- "$results"
export LC_ALL=C

capture_function() {
    local input=$1 name=$2 selector=$3 value=$4
    "$fd" disasm "$input" "$selector" "$value" --no-project > "$results/$name.asm"
    "$fd" ir "$input" "$selector" "$value" --stage lifted --addresses --no-project > "$results/$name.ir"
    "$fd" ir "$input" "$selector" "$value" --stage analyzed --addresses --no-project > "$results/$name.analyzed.ir"
    "$fd" decompile "$input" "$selector" "$value" --verify --no-project > "$results/$name.c"
}

for name in elf64-O2 elf32-O0 elf32-O2 elf32-pic.so pe32-stdcall.exe; do
    echo "checking $name"
    input=$probes/$name
    "$fd" info "$input" --jobs 1 > "$results/$name.info"
    grep -E '^functions +[1-9][0-9]* ' "$results/$name.info"
    "$fd" functions "$input" --jobs 1 --no-project > "$results/$name.functions"
    case $name in
        elf32-pic.so)
            grep -E '^imports +2 from 1 ' "$results/$name.info"
            capture_function "$input" "$name.pic_fold" --function pic_fold
            grep -F 'fixture_step(' "$results/$name.pic_fold.c"
            grep -F 'fixture_bias' "$results/$name.pic_fold.c"
            ;;
        pe32-stdcall.exe)
            capture_function "$input" "$name.caller" --address 0x401000
            capture_function "$input" "$name.add_std" --address 0x401012
            grep -F 'return add_std(7, 8) + 99;' "$results/$name.caller.c"
            grep -F 'callee pops 8 stack bytes' "$results/$name.add_std.c"
            ;;
        elf32-*)
            capture_function "$input" "$name.fold" --function fold
            grep -F 'a0@stack+0x4, i32 a1@stack+0x8, i32 a2@stack+0xc' "$results/$name.fold.c"
            ;;
        elf64-*)
            capture_function "$input" "$name.fold" --function fold
            ;;
    esac
    "$fd" selfcheck "$input" --jobs 2 --no-project | tee "$results/$name.selfcheck"
    for jobs in 1 2; do
        export_dir=$results/$name.jobs-$jobs
        "$fd" export "$input" --out "$export_dir" --verify --jobs "$jobs" --no-project
        if grep -E $'\t(graph-mismatch|internal)\t' "$export_dir/diagnostics.tsv"; then
            echo "$name: unexpected internal diagnostic" >&2
            exit 1
        fi
    done
    diff -ru "$results/$name.jobs-1" "$results/$name.jobs-2"
    if [[ $name == elf64-O2 && -n $baseline ]]; then
        "$baseline" export "$input" --out "$results/$name.baseline" --verify --jobs 1 --no-project
        diff -ru "$results/$name.baseline" "$results/$name.jobs-1"
    fi
done

input=$probes/elf32-O2
addr=$(nm -P --defined-only "$input" | awk '$1 == "fold" && $2 == "T" {print "0x" $3}')
[[ -n $addr ]]
sig='uint32_t fold(const uint32_t *p, uint32_t x, uint32_t y)'
project=$results/project
"$fd" project init "$input" --dir "$project"
"$fd" annotate "$input" func "$addr" --project "$project" --sig "$sig"
"$fd" decompile "$input" --address "$addr" --project "$project" --verify > "$results/project-fold.c"
grep -F "signature (project): $sig" "$results/project-fold.c"
grep -F "$sig" "$results/project-fold.c" | grep -v 'signature (project):'
