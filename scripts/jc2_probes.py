#!/usr/bin/env python3
"""Capture exact Just Cause 2 decompilations for the validation cases in docs/JC2-IA32-VALIDATION.md."""

import argparse
import json
from pathlib import Path
import subprocess
import sys


CASES = {
    "stack": (
        0x005239A0, 0x00642110, 0x00ABF6C0, 0x00AC0450, 0x00AC1420,
        0x00AC4BD0, 0x0049BF40, 0x00C31310, 0x00AC1960, 0x0040AA70,
    ),
    "registers": (0x00AAA120, 0x00AAA1C0, 0x00AAA280, 0x00BB00D0, 0x00BD7520, 0x00C09F90),
    "aligned-frame": (0x00831AC0, 0x00996290, 0x009C4610),
    "x87-return": (0x004CC000, 0x004AF520, 0x00B05CC0),
    "two-level-switch": (0x00972400, 0x00609E40, 0x009F77E0),
    "plain-switch": (0x004DBE80, 0x00583100, 0x008F4F70),
    "exception-frame": (0x00740840, 0x00487DF0, 0x00478EA0, 0x00AC0670),
}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("binary", type=Path)
    parser.add_argument("out", type=Path, help="directory for JSON captures and a TSV summary")
    parser.add_argument("--fd", type=Path, default=Path("target/debug/fast-decomp"))
    parser.add_argument("--jobs", type=int, default=4)
    args = parser.parse_args()

    cases = [(group, f"0x{address:08x}") for group, addresses in CASES.items() for address in addresses]
    requests = [{"id": "info", "op": "info"}] + [
        {"id": address, "op": "decompile", "address": address, "addresses": True, "max_bytes": 2_000_000}
        for _, address in cases
    ]
    args.out.mkdir(parents=True, exist_ok=True)
    with (args.out / "serve.stderr.log").open("w") as log:
        run = subprocess.run(
            [str(args.fd.resolve()), "serve", str(args.binary.resolve()), "--no-project", "--no-debug",
             "--jobs", str(args.jobs)],
            input="".join(json.dumps(request) + "\n" for request in requests),
            stdout=subprocess.PIPE,
            stderr=log,
            text=True,
            check=True,
        )
    replies = {row["id"]: row for row in map(json.loads, run.stdout.splitlines())}
    for key, row in replies.items():
        (args.out / f"{key}.json").write_text(json.dumps(row, indent=2) + "\n")
    info = replies["info"]["result"]
    if info["abi"] != "windows-x86":
        sys.exit(f"expected Windows x86, got {info['abi']}")

    with (args.out / "summary.tsv").open("w") as out:
        print("category\trequested\tentry\tstate\tstack_warnings\tunlifted\ttruncated", file=out)
        for group, address in cases:
            reply = replies[address]
            if not reply["ok"]:
                print(group, address, "-", reply["error"]["code"], "-", "-", "-", sep="\t", file=out)
                continue
            result = reply["result"]
            codes = [item["code"] for item in result["diagnostics"]]
            print(group, address, f"{int(result['address'], 16):#010x}", result["state"],
                  codes.count("UnprovenStack"), codes.count("UnliftedInstruction"), result["truncated"],
                  sep="\t", file=out)
    print(f"Captured {len(cases)} Just Cause 2 probes in {args.out}")


if __name__ == "__main__":
    main()
