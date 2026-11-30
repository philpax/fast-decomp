//! `AGENTS.md`: what `project init` writes into a project for the agent (or person) who opens it
//! with no other context: the format and the commands, with examples from this binary (real
//! addresses and names). Every command line of its `sh` blocks is executed in order by a test,
//! and every line of its `json` blocks reads as a record.

use std::fmt::Write as _;

use fd_pipeline::{FuncId, FuncOptions, Session, TextOptions, Va};

/// A recovered field: (offset, bits, 0 an integer, 1 a pointer, 2 a pointer to the same
/// structure).
type ExampleField = (u32, u16, u8);

/// What the examples are made of: a function of this binary that takes a structure.
struct Example {
    entry: Va,
    /// Its name as printed now (`sub_14d0`).
    name: String,
    /// The printed declaration line.
    signature: String,
    /// The position (1-based) of the parameter that points to a recovered structure, and that
    /// structure's fields: (offset, bits, pointer).
    param: Option<(usize, Vec<ExampleField>)>,
    /// An instruction address that carries a statement.
    line: Option<Va>,
    /// A global it uses.
    global: Option<u64>,
    /// Its number of callers.
    callers: usize,
}

/// The fields of the structure declared as `struct s_..` that a parameter points to, from the
/// function's text (the same text an agent reads).
/// Each field: (offset, bits, 0 an integer, 1 a pointer, 2 a pointer to the same structure).
fn struct_param(text: &str, signature: &str) -> Option<(usize, Vec<ExampleField>)> {
    let params = signature.split_once('(')?.1.rsplit_once(')')?.0;
    let (index, tag) = params.split(", ").enumerate().find_map(|(k, p)| {
        let tag = p.strip_prefix("struct ")?.split_whitespace().next()?;
        tag.starts_with("s_").then(|| (k + 1, tag.to_string()))
    })?;
    let start = text.find(&format!("struct {tag} {{"))?;
    let body = &text[start..];
    let end = body.find("\n}")?;
    let mut fields = Vec::new();
    for line in body[..end].lines() {
        let Some(at) = line.find("f0x") else { continue };
        let name: String =
            line[at..].chars().take_while(|c| c.is_ascii_alphanumeric() || *c == '_').collect();
        let Some((off, bits)) = name.strip_prefix("f0x").and_then(|r| r.split_once('_')) else { continue };
        let (Ok(off), Ok(bits)) = (u32::from_str_radix(off, 16), bits.parse::<u16>()) else { continue };
        let kind = if line.contains(&format!("struct {tag} * */")) {
            2
        } else if line.contains(" * */") || line.contains("pointer") {
            1
        } else {
            0
        };
        fields.push((off, bits, kind));
    }
    (fields.len() >= 2).then_some((index, fields))
}

fn find_example(session: &Session) -> Option<Example> {
    let program = session.program();
    let names = session.names();
    let mut candidates: Vec<(usize, FuncId)> = session
        .functions()
        .filter(|f| (12..=400).contains(&f.size))
        .filter(|f| program.function(f.id).thunk_import().is_none())
        .map(|f| (program.callers(f.id).len(), f.id))
        .collect();
    // Unnamed functions with callers first (renaming one shows in its callers), then by address.
    candidates.sort_by_key(|&(callers, id)| {
        (names.function_name(id).source.is_some(), std::cmp::Reverse(callers.min(8)), id)
    });
    let mut fallback = None;
    let mut worker = session.new_worker();
    let options = FuncOptions { text: TextOptions { addresses: true }, ..FuncOptions::default() };
    for &(callers, id) in candidates.iter().take(40) {
        let output = session.decompile_one(id, &mut worker, &options);
        let text = output.text;
        let mut lines = text.lines();
        if lines.find(|l| l.starts_with("// 0x")).is_none() {
            continue;
        }
        let Some(signature) = lines.find(|l| !l.starts_with("//")).map(|l| l.trim().to_string()) else {
            continue;
        };
        let line = text
            .lines()
            .skip_while(|l| !l.starts_with('{'))
            .filter(|l| {
                l.trim_start().starts_with(|c: char| c.is_ascii_alphabetic() || c == '*')
                    && l.contains(" // 0x")
            })
            .find_map(|l| l.rsplit_once(" // 0x").and_then(|(_, h)| u64::from_str_radix(h.trim(), 16).ok()))
            .map(Va);
        let global = output
            .data_uses
            .iter()
            .find(|u| {
                names.string_literal(Va(u.va)).is_none()
                    && program.function_at(Va(u.va)).is_none()
                    && session.image().section_at(u.va).is_some_and(|s| {
                        matches!(s.kind, fd_pipeline::SectionKind::Data | fd_pipeline::SectionKind::Bss)
                    })
                    && names.data(Va(u.va)).is_none()
            })
            .map(|u| u.va);
        let example = Example {
            entry: program.function(id).entry(),
            name: names.function(id).to_string(),
            param: struct_param(text, &signature),
            signature,
            line,
            global,
            callers,
        };
        if example.param.is_some() && example.line.is_some() {
            return Some(example);
        }
        if fallback.is_none() && example.line.is_some() {
            fallback = Some(example);
        }
    }
    fallback
}

/// The C type and a name of a recovered field in the example structure `st`.
fn example_field(st: &str, (_, bits, kind): (u32, u16, u8), first: bool) -> (String, &'static str) {
    let ty = match (bits, kind) {
        (64, 2) => format!("struct {st} *"),
        (64, 1) => "void *".to_string(),
        (8, _) => "uint8_t".to_string(),
        (16, _) => "int16_t".to_string(),
        (32, _) => "int32_t".to_string(),
        _ => "uint64_t".to_string(),
    };
    let name = match (kind, first) {
        (2, _) => "next",
        (1, true) => "data",
        (1, false) => "link",
        (_, true) => "count",
        (_, false) => "value",
    };
    (ty, name)
}

/// A simple C type at the start of a printed declaration (`int32_t f(...)`), else `int64_t`.
fn result_type(signature: &str) -> &'static str {
    const SIMPLE: &[&str] = &[
        "void", "bool", "float", "double", "int8_t", "int16_t", "int32_t", "int64_t", "uint8_t", "uint16_t",
        "uint32_t", "uint64_t",
    ];
    let first = signature.split_whitespace().next().unwrap_or("");
    SIMPLE.iter().copied().find(|t| *t == first).unwrap_or("int64_t")
}

/// The text of `AGENTS.md` for the project of `file` that `session` shows.
/// The example requests of a session on this binary (`jsonl`: one request per line, run in
/// order by a test, each answering `ok`).
fn session_examples(example: Option<&Example>) -> String {
    let (entry, name) = example.map_or((Va(0x1000), "sub_1000".to_string()), |e| (e.entry, e.name.clone()));
    let part: String = name.chars().take(6).collect();
    let (_, fields) = example.and_then(|e| e.param.clone()).unwrap_or((1, vec![(0, 32, 0), (8, 64, 0)]));
    let ret = example.map_or("int64_t", |e| result_type(&e.signature));
    let member = |(off, bits, _): (u32, u16, u8), name: &str| {
        format!("{} {name} @ {off:#x};", if bits == 32 { "uint32_t" } else { "uint64_t" })
    };
    let first = member(fields.first().copied().unwrap_or((0, 32, 0)), "first");
    let mut out = String::new();
    let lines = [
        r#"{"id":1,"op":"info"}"#.to_string(),
        format!(r#"{{"id":2,"op":"functions","name":"{part}","limit":5}}"#),
        format!(r#"{{"id":3,"op":"decompile","address":"{entry}"}}"#),
        format!(r#"{{"id":4,"op":"callers","address":"{entry}","depth":2}}"#),
        format!(r#"{{"id":5,"op":"xrefs","function":"{entry}"}}"#),
        r#"{"id":6,"op":"strings","grep":"e","limit":5}"#.to_string(),
        format!(
            r#"{{"id":7,"op":"annotate","record":{{"func":"{entry}","name":"session_item","note":"why you think so"}}}}"#
        ),
        format!(r#"{{"id":8,"op":"annotate","types":"struct SessionItem {{ {first} }};"}}"#),
        format!(
            r#"{{"id":9,"op":"annotate","record":{{"func":"{entry}","sig":"{ret} session_item(struct SessionItem *item)"}}}}"#
        ),
        r#"{"id":10,"op":"changes_since","token":0}"#.to_string(),
        r#"{"id":11,"op":"decompile","function":"session_item"}"#.to_string(),
        r#"{"id":12,"op":"batch","requests":[{"op":"project_status"},{"op":"project_check"}]}"#.to_string(),
    ];
    for line in lines {
        out.push_str(&line);
        out.push('\n');
    }
    out
}

pub(crate) fn generate(session: &Session, file: &str) -> String {
    let bin =
        std::path::Path::new(file).file_name().map_or(file.to_string(), |n| n.to_string_lossy().into_owned());
    let mut s = String::new();
    let meta = session.project().map(|b| b.project.meta.clone());
    let (size, sha) = meta.as_ref().map_or((0, String::new()), |m| (m.size, m.sha256.clone()));
    let example = find_example(session);
    let requests = session_examples(example.as_ref());
    let _ = write!(
        s,
        "# The fast-decomp project of `{bin}`

This directory is the **project** of `{bin}` ({size} bytes, SHA-256 `{sha}`): what is known
about the binary (names, signatures, types, comments) as plain text that survives re-runs, can be
diffed and committed, and shows in every output of `fast-decomp`. Every command that reads
`{bin}` picks the project up (`{bin}.fdproj/` next to it; `--project DIR` names another one,
`--no-project` ignores it). Run the commands below in the directory that holds `{bin}`.

What a record says is an **assertion**: it names and types what the code does, it never changes
what the code does. The text stays exact whatever the records say: a member access the project's
structure does not describe exactly prints raw (`*(uint32_u *)((char *)p + 0x14)`), a wrong
name makes the output misnamed, never wrong. Facts the tool derives itself are `proven` or
`likely`; yours are `asserted`, and the headers say which is which.

## Work in a session

For more than a few commands, **start a session** and keep it running: `fast-decomp serve {bin}`
analyses the whole program once (seconds to a few tens of seconds on a game) and then answers
each request in milliseconds, from memory. Its decompiled text is exactly what a full `export`
writes with the current project, before and after your annotations; a one-shot `decompile` of a
large binary prints a local approximation and says so in its header. The session reads one JSON
request per line on standard input and answers one JSON line each on standard output:

```
{{\"id\": 1, \"op\": \"decompile\", \"function\": \"main\"}}
{{\"id\": 1, \"ok\": true, \"token\": 0, \"result\": {{\"address\": ..., \"signature\": ..., \"text\": ...}}}}
```

`{{\"op\": \"help\"}}` lists every operation and its parameters; errors are
`{{\"ok\": false, \"error\": {{\"code\", \"message\"}}}}` and the session goes on. Every answer
carries a `token`: after annotating, `changes_since` with the token of your last reads lists the
functions whose text changed (re-read those). `fast-decomp mcp {bin}` serves the same operations
as MCP tools. Records written through the session go to the same `annotations.jsonl` (and
`types.h`) as the commands below; you can also edit those files yourself: the session notices.
Example requests on this binary (each answers `\"ok\": true`, in this order):

```jsonl
{requests}```

## The loop

1. Read a function: `fast-decomp decompile {bin} --address ADDR` prints C; `--json` prints the
   text with its facts (names by source, the signature with each parameter's location and
   status, callers, callees, strings, globals, class roles, the project's notes).
2. Record what you concluded with `fast-decomp annotate`: it validates against the binary before
   writing (the address is a function, the C reads against `types.h`, the name is free), so a
   refused record changes nothing and the error says what to fix.
3. Read again: names and types show in that function, in its callers, in every function that
   shares a structure you typed, in `functions`, `xrefs`, exports.
4. `fast-decomp project check {bin}` lists every record that does not apply, with file and line.

Record what you are sure of, and say why in `--note`: the next reader (often you, hours later)
needs the evidence, not only the conclusion.

## Files

| File | What | Written by |
| --- | --- | --- |
| `project.toml` | the binary's file name, size, SHA-256, a quick hash, the format | `project init` (do not edit) |
| `annotations.jsonl` | the records, one JSON object per line | `annotate`, or you: append lines |
| `types.h` | your C types | `annotate {bin} types --decl ...`, or you: edit freely |
| `AGENTS.md` | this file | `project init` |

## Records (`annotations.jsonl`)

One JSON object per line, about one subject: a function, an instruction, a global, a parameter or
stack object of a function, a member of a structure. Addresses are hexadecimal strings. **The
last record for a key wins**: to change something, append a new record; never edit or reorder
earlier lines. To retract, append the record again with `\"delete\": true` (its values are
ignored; a subject with `delete` alone retracts everything about it). A line that does not read
is reported and skipped; the others still apply. `by` and `note` are free text kept with the
record (who, and the evidence); `fp` and `size` are the tool's (a fingerprint of the function, so
that the project can follow the binary to a new build later): leave them out when writing by hand.
`project compact` rewrites the file with one line per subject.
"
    );
    let (entry, name) =
        example.as_ref().map_or((Va(0x1000), "sub_1000".to_string()), |e| (e.entry, e.name.clone()));
    let new_name = "process_item";
    let line = example.as_ref().and_then(|e| e.line).unwrap_or(entry);
    let st = "Item";
    let param = example.as_ref().and_then(|e| e.param.clone());
    let (pindex, fields) = param.clone().unwrap_or((1, vec![(0, 32, 0), (8, 64, 2)]));
    let field_a = fields.first().copied().unwrap_or((0, 32, 0));
    let field_b = fields.get(1).copied().unwrap_or((8, 64, 2));
    let (ta, na) = example_field(st, field_a, true);
    let (tb, nb) = example_field(st, field_b, false);
    let member = |t: &str, n: &str| if t.ends_with('*') { format!("{t}{n}") } else { format!("{t} {n}") };
    let (ma, mb) = (member(&ta, na), member(&tb, nb));
    let ret = example.as_ref().map_or("int64_t", |e| result_type(&e.signature));
    // The declaration example of `types.h`, its comments in one column.
    let c_lines = [
        format!("struct {st} @size(0x40) {{"),
        format!("    {ma} @ {:#x};", field_a.0),
        format!("    {mb} @ {:#x};", field_b.0),
        "    char name[16];".to_string(),
    ];
    let width = c_lines.iter().map(String::len).max().unwrap_or(0) + 2;
    let pad = |k: usize| format!("{:<width$}", c_lines[k]);
    let (c_head, c_a, c_c) = (pad(0), pad(1), pad(3));
    let c_b = &c_lines[2];
    let pname = "item";
    let _ = writeln!(s, "Examples on this binary (`{name}` at `{entry}`):\n\n```json");
    let _ = writeln!(s, "{{\"func\":\"{entry}\",\"name\":\"{new_name}\",\"note\":\"why you think so\"}}");
    let _ = writeln!(s, "{{\"func\":\"{entry}\",\"comment\":\"what it does, in a sentence or two\"}}");
    let _ =
        writeln!(s, "{{\"line\":\"{line}\",\"comment\":\"prints above the statement of this instruction\"}}");
    let _ = writeln!(s, "{{\"local\":{{\"func\":\"{entry}\",\"param\":{pindex}}},\"name\":\"{pname}\"}}");
    let _ = writeln!(s, "{{\"local\":{{\"func\":\"{entry}\",\"frame\":\"-0x18\"}},\"name\":\"buffer\"}}");
    let _ = writeln!(
        s,
        "{{\"field\":{{\"struct\":\"{st}\",\"offset\":\"{:#x}\"}},\"name\":\"{na}\",\"type\":\"{ta}\"}}",
        field_a.0,
    );
    let _ = writeln!(s, "{{\"func\":\"{entry}\",\"sig\":\"{ret} {new_name}(struct {st} *{pname})\"}}");
    if let Some(g) = example.as_ref().and_then(|e| e.global) {
        let _ = writeln!(s, "{{\"global\":\"{g:#x}\",\"name\":\"g_settings\",\"type\":\"int32_t\"}}");
    }
    let _ = writeln!(s, "{{\"func\":\"{entry}\",\"name\":\"{new_name}\",\"delete\":true}}");
    let _ = writeln!(s, "```\n");
    let _ = write!(
        s,
        "| Subject | Properties | Notes |
| --- | --- | --- |
| `\"func\": \"0x…\"` (a function's entry) | `name`, `sig`, `comment` | a name may be C++-qualified (`Player::take_damage`); the C text spells it `Player__take_damage`. A `sig` is a C prototype: its parameters bind in order to the ABI's argument registers and stack slots, its types and names print; it does not rename the function (give `name` too) |
| `\"line\": \"0x…\"` (an instruction) | `comment` | printed above the statement that carries the instruction's address (`decompile --addresses` shows them); when none does, in the header |
| `\"global\": \"0x…\"` | `name`, `type`, `comment` | the name is used wherever the address prints (`&g_count`), in `globals.h` and `xrefs` |
| `\"local\": {{\"func\": \"0x…\", \"param\": N}}` | `name`, `type` | parameter N is `aN` in the text; a `sig` names parameters itself (it wins) |
| `\"local\": {{\"func\": \"0x…\", \"frame\": \"-0x18\"}}` | `name` | the stack object the text calls `local_18` (offset from the stack pointer at entry) |
| `\"field\": {{\"struct\": \"S\", \"offset\": \"0x10\"}}` | `name` and `type`, `comment` | one member of structure `S` without editing `types.h` (both describe one structure; a member at the same place is replaced) |

Analysis assertions (`noreturn`, function starts, jump-table bounds) would change what the code
is taken to do: they are not supported yet and are refused.

## Types (`types.h`)

C declarations (structures, unions, enums, typedefs, function-pointer types), read by
fast-decomp (not by a C compiler: no preprocessor, nothing else needed), with two additions for
what a reverse engineer knows:

```c
{c_head}/* @size: the structure's size, when known */
{c_a}/* @ offset: the member is exactly there */
{c_b}
{c_c}/* without @: C's layout, after the previous member */
}};
enum Flags @flags {{ VISIBLE = 1, ACTIVE = 2, DIRTY = 4 }};   /* @flags: values print as VISIBLE | DIRTY */
typedef struct {st} {st};
```

The built-in names are C's (`int`, `unsigned long`...), `<stdint.h>`'s (`int32_t`...), `size_t`,
`bool`, and Windows' integer names (`BYTE`, `WORD`, `DWORD`, `QWORD`, `BOOL`, `LONG`, `UINT`...);
declare any other (`typedef void *HANDLE;`).
`long` is {} bytes on this binary's ABI.

**A structure takes effect where a value is anchored to it**: a `sig` parameter or result of type
`struct {st} *`, a parameter record, a global's type, a member of type `struct {st} *` of another
anchored structure, or a C++ class of the class model with the same name (`fast-decomp classes
{bin}` lists them; the class's fields are named by your members). The structure the analysis
recovered for that value (`struct s_<hex>_<n>` in the text) *is* then `struct {st}`, in every
function that shares it: your members name its accesses (`p->{na}`), the accesses you did not
describe keep their `f0x<offset>_<bits>` names, and an access that overlaps a member without
being it prints raw. Do not write `s_<hex>` names in records: they are the analysis's and may
change.

## Commands

```sh
fast-decomp decompile {bin} --address {entry}
fast-decomp decompile {bin} --address {entry} --json
fast-decomp annotate {bin} func {entry} --name {new_name} --note \"why you think so\"
fast-decomp annotate {bin} types --decl \"struct {st} {{ {ma} @ {:#x}; {mb} @ {:#x}; }};\"
fast-decomp annotate {bin} func {entry} --sig \"{ret} {new_name}(struct {st} *{pname})\"
fast-decomp annotate {bin} field {st} {:#x} --name flags --type uint32_t --dry-run
fast-decomp annotate {bin} line {line} --comment \"the interesting part starts here\"
fast-decomp annotate {bin} param {entry} {pindex} --name {pname}
fast-decomp decompile {bin} --function {new_name}
fast-decomp project check {bin}
fast-decomp project status {bin}
",
        fd_pipeline::abi_of(session.image()).long_bits() / 8,
        field_a.0,
        field_b.0,
        field_b.0 + 8,
    );
    let _ = write!(
        s,
        "fast-decomp annotate {bin} --batch new.jsonl --dry-run
fast-decomp annotate {bin} func {entry} --name {new_name} --delete
fast-decomp project compact {bin}
fast-decomp functions {bin} --name {}
fast-decomp xrefs {bin} --address {entry}
```

- `annotate` writes one record (`func`, `global`, `line`, `field STRUCT OFFSET`, `param FUNC N`,
  `frame FUNC OFFSET`), or appends declarations to `types.h` (`types --decl`). It refuses what
  does not validate, and says why: an address that is no function entry (and which function
  holds it), a name another function or global already has (and a free one), C that does not
  read (where), a type `types.h` does not declare (and the closest name). `--dry-run` checks
  without writing; `--json` reports each record as an object.
- `annotate {bin} --batch FILE` takes many records in one call (one per line, the format above;
  `-` reads standard input): the valid ones are written, each line gets its result. After
  reading fifty functions, record fifty names in one call: each call loads the binary once.
- `project check` exits with 1 when a record is an error; `--json` for a list to work through.
- `project status` counts what is named by the project, by the binary, and still unnamed.
- `functions {bin} --name TEXT`, `xrefs`, `strings`, `classes`, `export` all show the project.
  `export` writes the project's types into `types.h` and marks project names `user` in `index.tsv`.
- `decompile --json` fields: `address`, `name`, `c_name`, `name_source` (`user` for yours),
  `replaces`, `signature` (`text`, `source`, `params` with `name`, `location`, `status`:
  `asserted`, `proven` or `likely`; `result`), `callees`, `callers`, `strings`, `globals`,
  `classes`, `project` (`comment`, `line_comments`, `notes`: what could not apply), `diagnostics`,
  `text`.

## Things to know

- Keys are addresses (and structure names with offsets), never display names: renaming never
  breaks a record.
- The C text needs unique identifiers: a name is spelled as one (`A::b` → `A__b`) and must be
  free; `annotate` says which name has it. Parameter and stack names must not hide a global's.
- The session's texts and `export`'s apply your structure everywhere the program shares it. A
  one-shot `decompile` prints the same text on binaries of up to 25,000 functions (or with
  `--exact`, after analysing the whole program); on larger ones it prints the function with its
  callees only (`--local`), which shows your structure only where its own code or its callees
  connect the value to an anchor, and its header says so.
- Facts printed `/* likely */` or listed on a `// likely:` line are the analysis's guesses: a good
  place to look for things to confirm and record.
",
        new_name,
    );
    if let Some(e) = &example {
        let _ = write!(
            s,
            "\n(The examples use `{}` at `{}`, {} caller{}, printed as `{}`.)\n",
            e.name,
            e.entry,
            e.callers,
            if e.callers == 1 { "" } else { "s" },
            e.signature
        );
    }
    s
}
