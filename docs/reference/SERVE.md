# The resident session: `serve` and `mcp`

An agent reverse-engineering a binary works in a loop for hours: read a function, look at its
callers, search strings, record a name or a type, read again. `fast-decomp serve BINARY` keeps one
process for that loop: it analyses the whole program once (the work of an export) and then answers
requests from memory, in milliseconds. `fast-decomp mcp BINARY` offers the same operations as
Model Context Protocol tools. Code: `crates/fd-pipeline/src/resident.rs` (the session),
`invalidate.rs` (what a project change invalidates), `annotate.rs` (validation shared with the
command line), `run.rs` (`run_kept`); `crates/fd-cli/src/serve.rs` (protocol and operations),
`mcp.rs`, `search.rs`.

```sh
fast-decomp serve game.exe [--project DIR] [--jobs N]     # JSON lines on stdin/stdout, logs on stderr
fast-decomp mcp game.exe [--project DIR] [--jobs N]       # MCP over stdio, tools only
```

## 1. The identity guarantee

**For every function, the text the session prints is the text a full export writes for it, byte
for byte, for the same project state** — at start, and after any sequence of annotations (made
through the session, by one-shot `annotate`, or by editing `annotations.jsonl` and `types.h`
directly). A one-shot `decompile` used to print a local approximation (no callers' demand, no
class flow, no structures shared with other functions, no anchors from elsewhere); the session
never does. Tests:

- `fd-pipeline/tests/resident.rs`: every function of the C and C++ fixtures and (with
  `FD_CORPUS`) of `small/*` (x86-64), `bin/sqlite-gcc-O2`, `sqlite-pe-O2.exe`, `lua-gcc-O2`
  against a `MemorySink` export; then a script of annotations of every kind (a name, a structure
  in `types.h`, a `sig` using it, a field record, function and line comments, a caller's name and
  parameter, a global's name and `struct *` type, a retraction, `types.h` edited behind the
  session's back, a rename, every property retracted, `types.h` emptied) on the project fixture,
  `cpp-gcc-O2`, `sqlite-gcc-O2-stripped`, `lua-gcc-O2` and `sqlite-pe-O2.exe`: after each step,
  every function against a fresh export with the changed project, no text changed that no rule
  invalidated, and `changes_since` reports exactly the texts that changed.
- `fd-cli/tests/serve.rs`: the same through the wire protocol against the files of `fast-decomp
  export` (fixture and corpus), with annotations through the session, by hand and by one-shot
  commands.
- The large binaries: section 6.

## 2. What is resident, what is recomputed

A function's exported text is a function of the function's own code and of what the whole
program decided for it. The full run (`Session::run_kept`, the export's own code with a sink that
keeps only each text's hash) keeps those decisions, `run::Kept`:

| Kept per function | Why | Godot |
| --- | --- | --- |
| the `Summary` (and the tail cycles' last rounds) | what its callees look like to it | 23 MB |
| the second pass's demand and class-flow values | return and kind demand, the class flow | small (15,000 functions) |
| the virtual calls' argument slots | arguments from the implementations | small |
| the anchor record of its first run and, when it differs, of its last text run (`project::AnchorRecord`: views with tags and fields, parameter and result views, loads of constant addresses, merges) | the project's anchors are solved again from them | 46 MB |
| the project pass's tags, the merge's tag → component map | which texts print a project structure | ~10 MB |
| its text's hash, the token it last changed in | `changes_since` | 2 MB |

plus what the session already held (the image, the program, the name table, the class model, the
data index, the virtual call index). Texts are not kept (about 1 GB on Godot). **Printing a
function** (`Resident::render`) runs its pipeline again (lift, optimize, analysis, types,
structure, emit) with those inputs, on a reused worker: 1 ms median on Godot, then adds the
virtual callers' header lines, as the export's sink does. The first run is the export's code:
nothing a full run does not compute is computed (one code path for the anchors: the worker
builds the `AnchorRecord` and `anchor_views` reads only that).

**A project change** (`Resident::set_project`) rebinds the project and recomputes only what
depends on what changed (`invalidate::diff` of the records, fingerprints of the types):

| Change | Recomputed | Texts marked |
| --- | --- | --- |
| a function's or global's `name` | the name table (from a kept copy of the image's own names: the demangling is not redone), the class types (slot names) | the functions whose names changed (numbering included: `_2` suffixes), their callers, the users of their address, the virtual calls through their slots and the other functions of those slots, the methods their virtual calls reach, their funclets and parents; a global's users |
| a `comment`, a `line` comment, a parameter's or frame object's `name` | nothing | that function |
| a `sig`, a parameter's `type`, a global's `type`, a field record, `types.h` | the class types (project fields of classes), the anchors of every function and the project pass's tags, from the kept anchor records, bottom-up over the kept schedule (0.16 s on Godot) | every function whose anchor key changed: the callees' anchors it sees, which structure each of its views prints as (with that structure's fingerprint: its leaves, offsets, spelled types, enumerators), the project pass's tags, the project's field names of its views' classes; and every function whose own records name a type whose fingerprint changed |
| a Windows x86 `sig` changes its explicit convention | no new machine facts | the discovered callers, whose call comments may change |

Nothing of it changes discovery, a summary, the IR, the class model, the data index or the second
pass's inputs (PROJECT.md section 9): those stay. The marked functions are confirmed lazily:
`changes_since` prints them again and compares hashes, so it answers exactly the texts that
changed. A text found changed that no rule marked is counted (`Resident::missed`) and reported on
standard error; the tests require none.

**External edits**: before each request the session compares the modification time and length of
`project.toml`, `annotations.jsonl` and `types.h` with what it last read; when they differ it
reads the project again and applies the change as above.

## 3. The protocol (`serve`)

One JSON object per line on standard input; one JSON object per line on standard output, in the
order of the requests; nothing else on standard output (logs and progress on standard error).

```
{"id": 7, "op": "decompile", "function": "Control::get_minimum_size"}
{"id": 7, "ok": true, "token": 3, "result": {...}}
{"id": 8, "ok": false, "token": 3, "error": {"code": "not-found", "message": "...", "exit": 2, "candidates": [...]}}
```

- `id`: any JSON value, echoed (`null` when the line was not readable).
- `op`: the operation; the other keys are its parameters (an unknown key is refused with the
  closest known one).
- `token`: the session's change counter (it grows by one per project change). Keep the token
  of your reads; `changes_since` with it lists the texts to read again.
- Errors: `code` is stable, `exit` is the command line's exit code for the same failure (2: bad
  request or input, 1: the operation found a problem). Codes: `bad-request` (not JSON, not an
  object, no `op`, a line over 16 MiB, not UTF-8), `unknown-op`, `bad-param`, `not-found`,
  `ambiguous` (with `candidates`), `no-project`, `project-exists`, `project` (the project does not
  read or is another binary's), `refused` (declarations that do not read), `io`, `internal` (a
  panic, caught: reported for that request, the session goes on). Refused records are not an
  error: `annotate` answers each record's result, as `annotate --json` does.
- Limits: listings page with `limit` (default 100, at most 5,000) and `cursor` (the answer's
  `next`, `null` on the last page; `total` counts every row); texts come in windows of `max_bytes`
  (default 60,000, at most 2,000,000) from `offset` (the answer's `next_offset`; `truncated`);
  `depth` at most 8; a `batch` at most 64 requests.

Operations (`{"op": "help"}` prints this table with every parameter):

| Operation | Parameters | Result |
| --- | --- | --- |
| `info` | | binary, format, ABI, functions, project, token, time to open, resident memory, limits |
| `help` | | every operation and parameter |
| `functions` | `name` (substring of any name form), `regex`, `source` (source file), `class`, `flag`, paging | `functions`: rows of `functions --json` plus `callers` (count) |
| `decompile` | `function` (any name form, or `0x…`) or `address`; `addresses`, `facts` (default true), `max_bytes`, `offset` | the fields of `decompile --json` (signature with locations and status, callees, callers, strings, globals, classes, project notes, diagnostics), `text`, `changed_in` |
| `disasm` | `function`/`address`, window | `text` |
| `xrefs` | one of `address`, `function`, `string`, `class`, `global` (name or address); paging | rows `direction function name address kind widths target` (`xrefs`) |
| `strings` | `grep` (substring, ASCII case ignored) or `regex`, `referenced`; paging | rows of `strings.tsv` with the functions using each |
| `globals`, `classes`, `vtables` | `name` / `name` / `class`; paging | rows of `globals.tsv`, `classes.tsv`, `vtables.tsv` (PE32: RTTI evidence rows from [`vtables`](CLI.md#vtables)) |
| `class` | `name` or `id` | the `class` page |
| `callers`, `callees` | `function`/`address`, `depth` (default 1), `limit` | breadth first: `address name depth kind from` |
| `common_refs` | `refs`: 2 to 8 of `{"function"}`, `{"address"}`, `{"string"}`, `{"global"}`, `{"class"}` | the functions referencing all of them |
| `annotate` | `record` (an `annotations.jsonl` object), `records` (validated together), or `types` (C declarations); `dry_run` | `result` (as `annotate --json`) or `added`; `token`; `ms` |
| `project_init`, `project_check`, `project_status` | | as the commands (`check`, `status` as their `--json`) |
| `changes_since` | `token`, paging | `functions` whose text changed after `token`, with `changed_in` |
| `batch` | `requests` | `responses`, in order |

Listings that are tab-separated files on the command line (`xrefs`, `strings`, `globals`,
`classes`, `vtables`) are rows of objects with the files' column names (`-` is `null`), from the
same code. The PE32 `vtables` query also mirrors its CLI columns: `slot_prefix` and `bases` are
strings containing JSON arrays, and paging is by address point. Name and string searches use
texts built once (`search.rs`: every name form
lower-cased, again after a change of names; every string's text) and `str::find`; regular
expressions are `regex-lite`'s (linear time: a long-lived process takes patterns from agents).

## 4. MCP (`mcp`)

JSON-RPC 2.0 over standard input and output, one message per line, tools only
(modelcontextprotocol.io). Both eras of the protocol:

- **Per request** (revision 2026-07-28): a request whose `_meta` holds
  `io.modelcontextprotocol/protocolVersion` is served by that revision: `server/discover`
  (supported versions, capabilities `{"tools": {}}`, instructions), results with `resultType:
  "complete"` and `_meta` server info; an unsupported version answers `-32022` with `supported`
  and `requested`; a modern request without `clientCapabilities` answers `-32602`.
- **Handshake** (2024-11-05 to 2025-11-25): `initialize` answers the requested version when it is
  one of those, else the latest; `notifications/initialized` and other notifications get no
  answer; `ping` answers `{}`.

`tools/list` lists every operation but `help` and `batch` (the protocol has its own), with the
operation's description and its parameters as a JSON schema (`additionalProperties: false`,
`required`), `readOnlyHint` for every tool but `annotate` and `project_init`. `tools/call` runs the
same handler as `serve`: the content is the text first when the answer has one (C, disassembly,
a class page), then the rest of the answer as JSON with the `token`; `structuredContent` is the
whole answer. An operation's error is a tool error (`isError: true`, its code and message as
text: the model can correct it); an unknown tool, a missing `name` or non-object `arguments` are
protocol errors (`-32602`), an unknown method `-32601`, unreadable JSON `-32700`. Tested by a
scripted client (`fd-cli/tests/serve.rs`, `mcp_conformance_of_both_eras`); no SDK.

Choices made for agents (where the protocol left it to taste): flat requests (`op` and parameters
side by side) rather than a nested `params` object; addresses as hex strings in and out, numbers
accepted; a function named by any of its names or by any address inside it, with `candidates`
when a name is not found or ambiguous; unknown parameters refused with the closest name instead
of ignored; a text window with `next_offset` rather than a silent cut; `facts: false` for the
text alone; every answer carrying the token so that refreshing after an annotation is one call;
`annotate` answering how long it took; tool texts with the C first and JSON second.

## 5. One-shot commands

`decompile` and `export --name` print the export's text by analysing the whole program first
(`Resident::with_session`) when the image has at most 25,000 functions (about a second) or
`--exact` is given; otherwise, or with `--local`, the function with its callees, and the header
says so (` * text: local (this function and its callees only): ...`). `decompile --json` has
`exact`. A connection to a running session through a socket was not built: stale sockets, two
sessions and permissions would need more care than the gain is worth while `serve` is a pipe the
agent holds anyway.

**No cache file.** Persisting the full run's results would skip the function phase of the next
start (about 19 of Godot's 21 s), but not discovery, the names, the statics and the class model
(about 2.5 s), and it would need a stable serialization of summaries, anchor records and the
second pass's inputs, keyed and checked against the binary, the tool and the project. The cold
start is within its budget without it; it was not built.

## 6. Measured

(`scripts/serve_bench.py FAST_DECOMP BINARY --project DIR --jobs 6 --long N`, release build,
6-core VM, the only work running; Godot and node with a 6 GB memory cap.)

The machine was otherwise idle except where said; one-shot commands for comparison:
Godot `decompile` 2.5 s, `xrefs --string` 11.4 s, `annotate` 1.5 s, a full `bench` 21.4 s.

| | SQLite (`sqlite-gcc-O2`) | OpenTTD | node | Godot |
| --- | ---: | ---: | ---: | ---: |
| functions | 1,646 | 112,712 | 104,144 | 137,813 |
| cold start (until the first answer) | 0.34 s | 3.9 s | 13.4 s | 21.1 s |
| resident memory after opening | 27 MB | 203 MB | 625 MB | 703–757 MB (peak during the run 1,185 MB) |
| `decompile` (text), median / p99 | 0.49 / 5.2 ms | 0.53 / 2.7 ms | 13.7 / 23.5 ms | 1.17 / 8.9 ms |
| `decompile` with facts | 0.49 ms | 0.71 ms | 13.1 ms | 1.44 ms |
| `disasm` | 0.13 ms | 0.10 ms | 0.20 ms | 0.18 ms |
| `xrefs` of a function / of an address | 0.25 / 0.13 ms | 6.3 / 0.47 ms | 25.5 / 12.4 ms | 8.8 / 0.91 ms |
| `functions` by name (median; the first after a change builds the index: max) | 0.59 ms | 3.9 (28) ms | 35 (104) ms | 14.2 (48) ms |
| `strings` grep / `xrefs` string | 0.31 / 0.30 ms | 0.87 / 0.98 ms | 20.8 / 23.1 ms | 7.1 / 11.4 ms (first: 68 ms) |
| `callers` depth 2, `classes`, `info` | 0.05, 0.05, 0.08 ms | 0.09, 0.49, 0.13 ms | 0.12, 1.2, 0.13 ms | 0.08, 3.0, 0.15 ms |
| `common_refs` of two functions | 0.22 ms | 11.7 ms | 22.5 ms | 15.4 ms |
| `annotate` a name → its text read again | 3.7 ms | 25 ms | 222 ms | 208 ms |
| a comment | 2.3 ms | 9.8 ms | 53 ms | 57 ms |
| a structure in `types.h` | 3.4 ms | 50 ms | 122 ms | 162 ms |
| a `sig` with that structure | 2.9 ms (47 texts changed, confirmed in 86 ms) | 61 ms (21 texts, 8 ms) | 180 ms (3 texts, 22 ms) | 199 ms (283 texts, 220 ms) |
| long mixed run (reads, searches, an annotation every 50 requests): resident memory | 3,000: 71 → 72 MB | 20,000: 211 → 218 MB; reads only, 30,000: 213 → 221 MB | 10,000: 741 → 791 MB | 60,000: 736 → 820 MB before freed memory was returned after project changes; 40,000 after: 798 → 806 MB (flat from 10,000 on) |

Budgets on Godot: resident memory ≤ 1.5 GB (0.7–0.86 GB), cold start ≤ 25 s (21 s), `decompile`
≤ 50 ms median (1.2 ms), queries ≤ 20 ms (`xrefs`, `strings`, `functions`, `class`: 3 to 14 ms
median; a first name or string search after opening or after a change of names builds its index:
up to 70 ms), a name or comment ≤ 300 ms (208, 57 ms), a type anchor ≤ 2 s (0.2 s): reached.
Where the time goes: printing a function is its pipeline from the image (lift to emit) plus
building the data view (`Session::view`, about 1 ms on Godot); a name rebuilds the name table
from the kept image names (about 110 ms on Godot: the class model's and the strings' names are
assigned again) and validating it builds a candidate table; a type change solves the anchors of
every function again from the records (about 150 ms).

**node is the weak case**: its 181,314 symbols make the data view 10–14 ms to build
(`Image::symbols` decodes every symbol), and every `decompile` and some `xrefs` build one. Keeping
one view for the session needs the session to own both the image and a view that borrows it
(a self-referential structure the workspace's rules on `unsafe` exclude) or a cheaper
`View::of` (a change in `fd-data`/`fd-image`): not done.

**Identity on the large binaries** (`scripts/serve_identity.py`, through the protocol against
the files of `fast-decomp export`, release build): all 112,712 functions of OpenTTD after a name,
a structure, a `sig` using it and a comment recorded through the session: 0 differ; a
deterministic sample of 20,000 functions of Godot after the same annotations: 0 differ; 20,000 of
node: 0 differ.

## 7. Limits

- One client per process; requests are answered in order (a request is not cancelled by a newer
  one).
- The session keeps the project's state in the project directory only; two writers (two sessions,
  or a session and an agent's editor) are each other's external edits: a record written while a
  request is being answered is seen at the next request.
- Texts printed with `addresses` or under `--verify` are not tracked for `changes_since`.
- The invalidation rules for names are conservative (callers, slot families); a name change on a
  method of a large hierarchy marks many texts, which `changes_since` then prints again to know.
- A `types.h` change marks every function printing a structure whose fingerprint changed, even
  when the printed members did not.
