//! `fast-decomp serve` and `fast-decomp mcp` through their wire protocols, as a client speaks
//! them (docs/reference/SERVE.md): every operation, malformed input, the identity of every function's
//! text with the files `export` writes (before and after annotations made through the session
//! and behind its back), and the MCP conformance of both protocol eras.

use std::io::{BufRead, BufReader, Write};
use std::path::{Path, PathBuf};
use std::process::{Child, ChildStdin, ChildStdout, Command, Stdio};

use fd_pipeline::fd_project::json::{self as pjson, Json};

#[allow(dead_code)]
#[path = "../../fd-image/tests/support/synth.rs"]
mod synth;

/// A running `fast-decomp serve` or `mcp`.
struct Client {
    child: Child,
    input: ChildStdin,
    output: BufReader<ChildStdout>,
}

impl Client {
    fn start(dir: &Path, args: &[&str]) -> Client {
        let mut child = Command::new(env!("CARGO_BIN_EXE_fast-decomp"))
            .current_dir(dir)
            .args(args)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::null())
            .spawn()
            .expect("start fast-decomp");
        let input = child.stdin.take().expect("stdin");
        let output = BufReader::new(child.stdout.take().expect("stdout"));
        Client { child, input, output }
    }

    /// Sends one line; reads one line back (every line of standard output must be JSON).
    fn send(&mut self, line: &str) -> Json {
        writeln!(self.input, "{line}").expect("write a request");
        self.input.flush().expect("flush");
        self.read()
    }

    fn read(&mut self) -> Json {
        let mut reply = String::new();
        self.output.read_line(&mut reply).expect("read a response");
        assert!(reply.ends_with('\n') && !reply[..reply.len() - 1].contains('\n'), "one line: {reply:?}");
        pjson::parse(&reply).unwrap_or_else(|e| panic!("not JSON ({e:?}): {reply}"))
    }

    /// A request that must succeed: its result.
    #[track_caller]
    fn ok(&mut self, request: &str) -> Json {
        let reply = self.send(request);
        assert_eq!(reply.get("ok"), Some(&Json::Bool(true)), "{request} -> {}", show(&reply));
        reply.get("result").cloned().expect("a result")
    }

    fn finish(mut self) {
        drop(self.input);
        let status = self.child.wait().expect("wait");
        assert!(status.success(), "the session ended with {status:?}");
    }
}

fn show(v: &Json) -> String {
    let mut s = String::new();
    pjson::write(&mut s, v);
    s
}

fn str_of<'a>(v: &'a Json, key: &str) -> &'a str {
    v.get(key).and_then(Json::as_str).unwrap_or_else(|| panic!("no string `{key}` in {}", show(v)))
}

fn scratch(name: &str) -> PathBuf {
    let dir = fd_testkit::cc::scratch_dir().join("fd-cli-serve").join(name);
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).expect("scratch dir");
    dir
}

fn project_fixture(dir: &Path) -> Option<PathBuf> {
    if !fd_testkit::cc::cc_available() {
        eprintln!("skipped: no host cc");
        return None;
    }
    let built =
        fd_testkit::cc::compile_c(include_str!("project_fixture.c"), &["-O2"]).expect("compile the fixture");
    let out = dir.join("prog");
    std::fs::copy(built, &out).expect("copy");
    Some(out)
}

fn run(dir: &Path, args: &[&str]) -> String {
    let out =
        Command::new(env!("CARGO_BIN_EXE_fast-decomp")).current_dir(dir).args(args).output().expect("run");
    assert!(out.status.success(), "{args:?}: {}", String::from_utf8_lossy(&out.stderr));
    String::from_utf8(out.stdout).expect("UTF-8")
}

#[test]
fn info_reports_the_windows_x86_abi() {
    let dir = scratch("windows-x86-abi");
    let image = include_bytes!("../../fd-pipeline/tests/fixtures/pe32-callback-restore.exe");
    std::fs::write(dir.join("probe.exe"), image).expect("write the PE32 fixture");
    let mut client = Client::start(&dir, &["serve", "probe.exe", "--no-project", "--jobs", "1"]);
    let info = client.ok(r#"{"op":"info"}"#);
    assert_eq!(str_of(&info, "abi"), "windows-x86");
    client.finish();
}

#[test]
fn win32_convention_labels_follow_evidence_and_project_changes_without_changing_calls() {
    fn convention<'a>(result: &'a Json, callee: Option<&str>) -> Option<&'a Json> {
        let record = if let Some(name) = callee {
            let Some(Json::Array(callees)) = result.get("callees") else { panic!("expected callees") };
            callees.iter().find(|c| c.get("name").and_then(Json::as_str) == Some(name)).expect(name)
        } else {
            result.get("signature").expect("signature")
        };
        record.get("convention")
    }

    let dir = scratch("win32-conventions");
    std::fs::write(dir.join("probe.exe"), include_bytes!("fixtures/pe32-project-conventions.exe")).unwrap();
    run(&dir, &["project", "init", "probe.exe"]);
    let mut c = Client::start(&dir, &["serve", "probe.exe", "--jobs", "2"]);
    let caller = r#"{"op":"decompile","function":"call_entries"}"#;
    let before = c.ok(caller);
    let text = str_of(&before, "text");
    for (name, keyword, purge, expr) in [
        ("c_entry", "__cdecl", 0, "c_entry(31, 11)"),
        ("s_entry", "__stdcall", 8, "s_entry(37, 13)"),
        ("f_entry", "__fastcall", 4, "f_entry(v1, 23, 43)"),
    ] {
        let sig = c.ok(&format!(r#"{{"op":"decompile","function":"{name}"}}"#));
        for label in [convention(&sig, None), convention(&before, Some(name))] {
            let label = label.expect(name);
            assert_eq!(str_of(label, "name"), keyword);
            assert_eq!(str_of(label, "status"), "likely");
            assert_eq!(label.get("proven_purge").and_then(Json::as_u64), Some(purge));
        }
        assert!(
            text.contains(&format!("{expr} /* {keyword} (likely; {purge}-byte callee purge proven) */;")),
            "{text}"
        );
    }
    for (name, expr) in [
        ("t_entry", "t_entry(v1, 41, 17);"),
        ("zero_entry", "zero_entry();"),
        ("custom_entry", "custom_entry(29, /*in eax*/ 47);"),
    ] {
        let sig = c.ok(&format!(r#"{{"op":"decompile","function":"{name}"}}"#));
        assert_eq!(convention(&sig, None), None, "{}", show(&sig));
        assert_eq!(convention(&before, Some(name)), None, "{text}");
        assert!(text.contains(expr), "{text}");
    }
    let unproven = r#"{"op":"decompile","function":"call_unknown"}"#;
    let unknown_before = c.ok(unproven);
    let unknown = c.ok(r#"{"op":"decompile","function":"unknown_entry"}"#);
    assert_eq!(convention(&unknown, None), None, "{}", show(&unknown));
    assert_eq!(convention(&unknown_before, Some("unknown_entry")), None);
    assert!(str_of(&unknown_before, "text").contains("unknown_entry(17, 11, a1) /* stack effect unknown */"));

    let token = c.ok(r#"{"op":"info"}"#).get("token").and_then(Json::as_u64).expect("token");
    // Deliberately contradict the known cleanup of s_entry; for unknown_entry the cleanup remains
    // unknown even though the new declaration appears to prescribe it.
    c.ok(&format!(
        concat!(
            r#"{{"op":"annotate","records":["#,
            r#"{{"func":"0x401009","sig":"int __cdecl s_entry(int lhs, int rhs)"}},"#,
            r#"{{"func":"0x401014","sig":"int __thiscall t_entry(int *obj, int mask, int bias)"}},"#,
            r#"{{"func":"{}","sig":"int __fastcall unknown_entry(int a, int b, void *target)"}}]}}"#,
        ),
        str_of(&unknown, "address")
    ));
    let changes = c.ok(&format!(r#"{{"op":"changes_since","token":{token}}}"#));
    let Some(Json::Array(changed)) = changes.get("functions") else { panic!("expected changed functions") };
    for caller in [&before, &unknown_before] {
        assert!(
            changed.iter().any(|f| str_of(f, "address") == str_of(caller, "address")),
            "{}",
            show(&changes)
        );
    }
    let after = c.ok(caller);
    for (name, keyword) in [("s_entry", "__cdecl"), ("t_entry", "__thiscall")] {
        let label = convention(&after, Some(name)).expect(name);
        assert_eq!(str_of(label, "name"), keyword);
        assert_eq!(str_of(label, "status"), "asserted");
        assert!(label.get("proven_purge").is_none());
    }
    assert_eq!(
        str_of(&after, "text")
            .replace(" /* __cdecl (asserted) */", " /* __stdcall (likely; 8-byte callee purge proven) */")
            .replace(" /* __thiscall (asserted) */", ""),
        text
    );
    let unknown_after = c.ok(unproven);
    assert_eq!(
        str_of(&unknown_after, "text").replace(" /* __fastcall (asserted) */", ""),
        str_of(&unknown_before, "text")
    );
    let label = convention(&unknown_after, Some("unknown_entry")).expect("unknown_entry");
    assert_eq!(str_of(label, "status"), "asserted");
    assert!(label.get("proven_purge").is_none());
    c.finish();
}

#[test]
fn pe32_vtables_reports_only_validated_prefixes_and_pmds() {
    use synth::{Bytes, PE32_BASE, Pe, PeSection, SCN_CODE, SCN_DATA, SCN_RDATA};

    const TEXT: u32 = PE32_BASE + 0x1000;
    const RDATA: u32 = PE32_BASE + 0x2000;
    const DATA: u32 = PE32_BASE + 0x3000;
    const COL: u32 = RDATA + 0x20;
    let mut r = Bytes(vec![0; 0x100]);
    for (at, words) in [
        (0, &[COL, TEXT, TEXT + 1][..]),
        (0x20, &[0, 0x24, (-8i32) as u32, DATA, RDATA + 0x50]),
        (0x50, &[0, 2, 2, RDATA + 0x60]),
        (0x60, &[RDATA + 0x70, RDATA + 0x90]),
        (0x70, &[DATA, 1, 0, u32::MAX, 0, 0]),
        (0x90, &[DATA + 0x20, 0, 0, 4, 8, 0x10]),
        (0xb0, &[COL + 1, TEXT]),      // misaligned locator
        (0xc0, &[RDATA + 0xf0, TEXT]), // truncated locator
        (0xd1, &[COL, TEXT]),          // misaligned table
        (0xf0, &[0, 0, 0, DATA]),
    ] {
        for (i, &v) in words.iter().enumerate() {
            r.put_u32(at + 4 * i, v);
        }
    }
    let mut d = Bytes(vec![0; 0x48]);
    d.put(8, b".?AVDerived@@\0");
    d.put(0x28, b".?AVBase@@\0");
    d.put_u32(0x40, COL);
    d.put_u32(0x44, TEXT); // writable table
    let mut pe = Pe::new32(vec![
        // TEXT is the PE entry; TEXT + 1 is in its first instruction, not a function.
        PeSection::new(".text", 0x1000, SCN_CODE, vec![0xb8, 0x90, 0x90, 0x90, 0x90, 0xc3]),
        PeSection::new(".rdata", 0x2000, SCN_RDATA, r.0),
        PeSection::new(".data", 0x3000, SCN_DATA, d.0),
    ]);
    pe.entry_rva = 0x1000;
    let dir = scratch("pe32-vtables");
    std::fs::write(dir.join("probe.exe"), pe.build()).unwrap();
    let args = ["vtables", "probe.exe", "--no-project", "--jobs", "1"];
    let cli = run(&dir, &args);
    let mut lines = cli.lines();
    let header = lines.next().unwrap();
    let row = lines.next().unwrap();
    assert_eq!(lines.next(), None, "no malformed tables: {cli}");
    let fields = header.split('\t').zip(row.split('\t')).collect::<Vec<_>>();
    let field = |key| fields.iter().find(|&&(k, _)| k == key).unwrap().1;
    assert_eq!(field("table"), "0x402004");
    assert_eq!(field("class"), "Derived");
    assert_eq!(field("evidence"), "msvc-pe32");
    assert_eq!(field("locator"), "0x402020");
    assert_eq!(field("subobject_offset"), "36");
    assert_eq!(field("cd_offset"), "-8");
    assert_eq!(
        field("slot_prefix"),
        r#"[{"target":"0x401000","function":"0x401000"},{"target":"0x401001","function":null}]"#
    );
    let Json::Array(bases) = pjson::parse(field("bases")).unwrap() else { panic!("expected bases") };
    assert_eq!(bases.len(), 2);
    assert_eq!(bases[0].get("static_offset").and_then(Json::as_u64), Some(0));
    assert_eq!(str_of(&bases[1], "type_descriptor"), "0x403020");
    assert_eq!(str_of(&bases[1], "class_raw"), ".?AVBase@@");
    for (key, value) in [("mdisp", 0), ("pdisp", 4), ("vdisp", 8)] {
        assert_eq!(bases[1].get(key).and_then(Json::as_u64), Some(value));
    }
    assert_eq!(bases[1].get("static_offset"), Some(&Json::Null));

    let mut client = Client::start(&dir, &["serve", "probe.exe", "--no-project", "--jobs", "1"]);
    let result = client.ok(r#"{"op":"vtables","class":"DERIVED","limit":1}"#);
    let Some(Json::Array(rows)) = result.get("vtables") else { panic!("no vtables") };
    assert_eq!(result.get("total").and_then(Json::as_u64), Some(1));
    assert_eq!(result.get("next"), Some(&Json::Null));
    assert_eq!(rows.len(), 1);
    for (key, value) in fields {
        assert_eq!(str_of(&rows[0], key), value, "{key}");
    }
    let classes = client.ok(r#"{"op":"classes"}"#);
    assert_eq!(classes.get("total").and_then(Json::as_u64), Some(0));
    client.finish();

    let mut args = args.to_vec();
    args.push("--no-class-metadata");
    assert_eq!(run(&dir, &args).trim_end(), header);
}

/// The text of every function through the session, against the files of a fresh export of
/// the same binary and project.
fn assert_session_equals_export(dir: &Path, client: &mut Client, binary: &str, label: &str) -> usize {
    let export = dir.join(format!("export-{label}"));
    let _ = std::fs::remove_dir_all(&export);
    run(dir, &["export", binary, "--out", export.to_str().expect("path")]);
    let index = std::fs::read_to_string(export.join("index.tsv")).expect("index.tsv");
    let mut count = 0;
    let rows: Vec<Vec<&str>> = index.lines().skip(1).map(|l| l.split('\t').collect()).collect();
    for chunk in rows.chunks(64) {
        let requests: Vec<String> = chunk
            .iter()
            .map(|r| {
                format!(r#"{{"op":"decompile","address":"{}","facts":false,"max_bytes":2000000}}"#, r[0])
            })
            .collect();
        let result = client.ok(&format!(r#"{{"op":"batch","requests":[{}]}}"#, requests.join(",")));
        let Some(Json::Array(responses)) = result.get("responses") else { panic!("no responses") };
        for (row, response) in chunk.iter().zip(responses) {
            let result = response.get("result").unwrap_or_else(|| panic!("{}", show(response)));
            assert_eq!(result.get("truncated"), Some(&Json::Bool(false)));
            let expected = std::fs::read_to_string(export.join(row[4])).expect("a function file");
            assert!(str_of(result, "text") == expected, "{label}: {} differs from {}", row[0], row[4]);
            count += 1;
        }
    }
    let _ = std::fs::remove_dir_all(&export);
    count
}

#[test]
fn every_operation_answers_and_errors_are_structured() {
    let dir = scratch("ops");
    let Some(_) = project_fixture(&dir) else { return };
    let mut c = Client::start(&dir, &["serve", "prog", "--jobs", "2"]);
    let info = c.ok(r#"{"id":"a","op":"info"}"#);
    assert!(info.get("functions").and_then(Json::as_u64).is_some_and(|n| n > 10));
    let help = c.ok(r#"{"op":"help"}"#);
    let Some(Json::Array(ops)) = help.get("ops") else { panic!("no ops") };
    assert!(ops.len() >= 20);
    // The id comes back as it was sent, whatever its type.
    for id in [r#"7"#, r#""x""#, r#"{"k":[1,2]}"#, "null"] {
        let reply = c.send(&format!(r#"{{"id":{id},"op":"info"}}"#));
        assert_eq!(show(reply.get("id").expect("id")), id.replace(' ', ""));
    }
    let listing = c.ok(r#"{"op":"functions","name":"list_","limit":2}"#);
    let Some(Json::Array(rows)) = listing.get("functions") else { panic!() };
    assert_eq!(rows.len(), 2, "{}", show(&listing));
    let next = str_of(&listing, "next").to_string();
    let page2 = c.ok(&format!(r#"{{"op":"functions","name":"list_","limit":2,"cursor":"{next}"}}"#));
    assert_ne!(show(&page2), show(&listing));
    let regex = c.ok(r#"{"op":"functions","regex":"^list_(sum|count)$"}"#);
    assert!(regex.get("total").and_then(Json::as_u64).is_some_and(|n| n >= 1), "{}", show(&regex));
    let text = c.ok(r#"{"op":"decompile","function":"list_sum"}"#);
    assert!(str_of(&text, "text").contains("list_sum"));
    assert!(text.get("signature").is_some() && text.get("callers").is_some());
    let addr = str_of(&text, "address").to_string();
    let window = c.ok(&format!(r#"{{"op":"decompile","address":"{addr}","max_bytes":256}}"#));
    assert_eq!(window.get("truncated"), Some(&Json::Bool(true)));
    let off = window.get("next_offset").and_then(Json::as_u64).expect("next_offset");
    let rest = c.ok(&format!(
        r#"{{"op":"decompile","address":"{addr}","max_bytes":2000000,"offset":{off},"facts":false}}"#
    ));
    assert_eq!(format!("{}{}", str_of(&window, "text"), str_of(&rest, "text")), str_of(&text, "text"));
    c.ok(&format!(r#"{{"op":"disasm","function":"{addr}"}}"#));
    c.ok(r#"{"op":"xrefs","function":"list_sum"}"#);
    c.ok(r#"{"op":"strings","grep":"%d"}"#);
    c.ok(r#"{"op":"strings","regex":"[a-z]+ %d","referenced":true}"#);
    c.ok(r#"{"op":"globals"}"#);
    c.ok(r#"{"op":"classes"}"#);
    c.ok(r#"{"op":"vtables"}"#);
    let callers = c.ok(r#"{"op":"callers","function":"list_sum","depth":3}"#);
    assert!(callers.get("callers").is_some());
    c.ok(r#"{"op":"callees","function":"main","depth":2,"limit":5}"#);
    c.ok(r#"{"op":"common_refs","refs":[{"function":"list_sum"},{"function":"list_count"}]}"#);
    // No project yet: annotate says how to make one.
    let reply = c.send(r#"{"op":"annotate","record":{"func":"0x0","name":"x"}}"#);
    assert_eq!(str_of(reply.get("error").expect("error"), "code"), "no-project");
    c.ok(r#"{"op":"project_init"}"#);
    c.ok(r#"{"op":"project_status"}"#);
    c.ok(r#"{"op":"project_check"}"#);
    // Errors: structured, with stable codes; the session goes on.
    for (request, code) in [
        ("not json", "bad-request"),
        ("[1,2]", "bad-request"),
        (r#"{"op":42}"#, "bad-request"),
        (r#"{"op":"decompil"}"#, "unknown-op"),
        (r#"{"op":"decompile","fnction":"main"}"#, "bad-param"),
        (r#"{"op":"decompile","function":"no_such_function_anywhere"}"#, "not-found"),
        (r#"{"op":"decompile","address":"0x1"}"#, "not-found"),
        (r#"{"op":"decompile"}"#, "bad-param"),
        (r#"{"op":"functions","limit":"many"}"#, "bad-param"),
        (r#"{"op":"functions","regex":"("}"#, "bad-param"),
        (r#"{"op":"changes_since"}"#, "bad-param"),
        (r#"{"op":"changes_since","token":99}"#, "bad-param"),
        (r#"{"op":"batch","requests":[{"op":"batch","requests":[]}]}"#, "ok"),
        (r#"{"op":"common_refs","refs":[{"function":"main"}]}"#, "bad-param"),
        (r#"{"op":"class","name":"NoSuchClass"}"#, "not-found"),
    ] {
        let reply = c.send(request);
        if code == "ok" {
            assert_eq!(reply.get("ok"), Some(&Json::Bool(true)), "{request}");
            continue;
        }
        let error = reply.get("error").unwrap_or_else(|| panic!("{request} -> {}", show(&reply)));
        assert_eq!(str_of(error, "code"), code, "{request} -> {}", show(&reply));
        assert!(!str_of(error, "message").is_empty());
        assert!(reply.get("token").is_some());
    }
    // An overlong request and a request that is not UTF-8 are answered, and the session goes on.
    c.input.write_all(&[b'{', 0xff, 0xfe, b'}', b'\n']).expect("write");
    let reply = c.read();
    assert_eq!(str_of(reply.get("error").expect("error"), "code"), "bad-request");
    c.ok(r#"{"op":"info"}"#);
    c.finish();
}

#[test]
fn annotations_through_the_session_and_behind_its_back() {
    let dir = scratch("annotate");
    let Some(_) = project_fixture(&dir) else { return };
    run(&dir, &["project", "init", "prog"]);
    let mut c = Client::start(&dir, &["serve", "prog", "--jobs", "2"]);
    let n = assert_session_equals_export(&dir, &mut c, "prog", "start");
    assert!(n > 10);
    let text = c.ok(r#"{"op":"decompile","function":"list_sum"}"#);
    let addr = str_of(&text, "address").to_string();
    let token0 = c.ok(r#"{"op":"info"}"#).get("token").and_then(Json::as_u64).expect("token");
    // A name, a structure and a signature using it, a comment: through the session.
    let reply = c.ok(&format!(
        r#"{{"op":"annotate","records":[{{"func":"{addr}","name":"sum_keys"}},{{"func":"{addr}","comment":"adds the keys"}}]}}"#
    ));
    assert_eq!(
        reply.get("result").and_then(|r| r.get("written")).and_then(Json::as_u64),
        Some(2),
        "{}",
        show(&reply)
    );
    c.ok(r#"{"op":"annotate","types":"struct Node { int32_t key; int32_t flags; struct Node *next; };"}"#);
    c.ok(&format!(
        r#"{{"op":"annotate","record":{{"func":"{addr}","sig":"int32_t sum_keys(struct Node *head)"}}}}"#
    ));
    // A refused record: the reason, the closest key.
    let refused = c.ok(&format!(r#"{{"op":"annotate","record":{{"func":"{addr}","nmae":"x"}}}}"#));
    let result = refused.get("result").expect("result");
    assert_eq!(result.get("refused").and_then(Json::as_u64), Some(1), "{}", show(&refused));
    let changed = c.ok(&format!(r#"{{"op":"changes_since","token":{token0}}}"#));
    let Some(Json::Array(list)) = changed.get("functions") else { panic!() };
    assert!(list.iter().any(|f| str_of(f, "address") == addr), "{}", show(&changed));
    let text = c.ok(r#"{"op":"decompile","function":"sum_keys"}"#);
    assert!(str_of(&text, "text").contains("sum_keys(struct Node *head)"), "{}", str_of(&text, "text"));
    assert!(str_of(&text, "text").contains("head->next"), "{}", str_of(&text, "text"));
    assert_session_equals_export(&dir, &mut c, "prog", "annotated");
    // Behind the session's back: an agent edits types.h and appends a record with its own tools.
    let proj = dir.join("prog.fdproj");
    let types = std::fs::read_to_string(proj.join("types.h")).expect("types.h");
    std::fs::write(proj.join("types.h"), types.replace("int32_t key;", "int32_t value;")).expect("write");
    let mut file =
        std::fs::OpenOptions::new().append(true).open(proj.join("annotations.jsonl")).expect("open");
    writeln!(file, r#"{{"func":"{addr}","comment":"edited by hand"}}"#).expect("append");
    drop(file);
    let text = c.ok(r#"{"op":"decompile","function":"sum_keys"}"#);
    assert!(
        str_of(&text, "text").contains("head->value") && str_of(&text, "text").contains("edited by hand")
    );
    assert_session_equals_export(&dir, &mut c, "prog", "edited");
    // A one-shot command and the session share the project directory.
    run(&dir, &["annotate", "prog", "func", &addr, "--name", "sum_values"]);
    let text = c.ok(&format!(r#"{{"op":"decompile","address":"{addr}"}}"#));
    assert_eq!(str_of(&text, "name"), "sum_values");
    assert_session_equals_export(&dir, &mut c, "prog", "one-shot");
    c.finish();
}

#[test]
fn session_texts_equal_the_export_files_on_the_corpus() {
    let Ok(corpus) = std::env::var("FD_CORPUS") else {
        eprintln!("skipped: FD_CORPUS is not set");
        return;
    };
    for name in [
        "small/m-gcc-O2",
        "small/m-pe-O2.exe",
        "small/cpp-gcc-O2",
        "bin/sqlite-gcc-O2",
        "bin/sqlite-pe-O2.exe",
        "bin/lua-gcc-O2",
    ] {
        let dir = scratch(&name.replace('/', "-"));
        let file = Path::new(name).file_name().expect("name").to_string_lossy().into_owned();
        std::fs::copy(Path::new(&corpus).join(name), dir.join(&file)).expect("copy");
        let mut c = Client::start(&dir, &["serve", &file]);
        let n = assert_session_equals_export(&dir, &mut c, &file, "corpus");
        eprintln!("{name}: {n} functions identical through the protocol");
        c.finish();
    }
}

// ---- MCP ----

fn rpc(c: &mut Client, id: u64, method: &str, params: &str) -> Json {
    c.send(&format!(r#"{{"jsonrpc":"2.0","id":{id},"method":"{method}","params":{params}}}"#))
}

#[track_caller]
fn rpc_result(c: &mut Client, id: u64, method: &str, params: &str) -> Json {
    let reply = rpc(c, id, method, params);
    assert_eq!(reply.get("jsonrpc").and_then(Json::as_str), Some("2.0"));
    assert_eq!(reply.get("id").and_then(Json::as_u64), Some(id), "{}", show(&reply));
    reply.get("result").cloned().unwrap_or_else(|| panic!("{method}: {}", show(&reply)))
}

#[track_caller]
fn rpc_error(c: &mut Client, id: u64, method: &str, params: &str) -> i64 {
    let reply = rpc(c, id, method, params);
    let error = reply.get("error").unwrap_or_else(|| panic!("{method}: {}", show(&reply)));
    error.get("code").and_then(Json::as_i64).expect("an error code")
}

const META: &str = r#""_meta":{"io.modelcontextprotocol/protocolVersion":"2026-07-28","io.modelcontextprotocol/clientCapabilities":{},"io.modelcontextprotocol/clientInfo":{"name":"test","version":"1"}}"#;

#[test]
fn mcp_conformance_of_both_eras() {
    let dir = scratch("mcp");
    let Some(_) = project_fixture(&dir) else { return };
    // The handshake era.
    let mut c = Client::start(&dir, &["mcp", "prog", "--jobs", "2"]);
    for (requested, answered) in
        [("2025-11-25", "2025-11-25"), ("2025-06-18", "2025-06-18"), ("2099-01-01", "2025-11-25")]
    {
        let init = rpc_result(
            &mut c,
            1,
            "initialize",
            &format!(
                r#"{{"protocolVersion":"{requested}","capabilities":{{}},"clientInfo":{{"name":"t","version":"1"}}}}"#
            ),
        );
        assert_eq!(str_of(&init, "protocolVersion"), answered);
        assert!(init.get("capabilities").and_then(|c| c.get("tools")).is_some());
        assert_eq!(str_of(init.get("serverInfo").expect("serverInfo"), "name"), "fast-decomp");
        assert!(!str_of(&init, "instructions").is_empty());
    }
    // A notification gets no answer: the next line answers the ping.
    writeln!(c.input, r#"{{"jsonrpc":"2.0","method":"notifications/initialized"}}"#).expect("write");
    rpc_result(&mut c, 2, "ping", "{}");
    let list = rpc_result(&mut c, 3, "tools/list", "{}");
    let Some(Json::Array(tools)) = list.get("tools") else { panic!() };
    let names: Vec<&str> = tools.iter().map(|t| str_of(t, "name")).collect();
    for tool in
        ["decompile", "functions", "xrefs", "strings", "annotate", "changes_since", "callers", "common_refs"]
    {
        assert!(names.contains(&tool), "{tool} is no tool: {names:?}");
    }
    for t in tools {
        let schema = t.get("inputSchema").expect("inputSchema");
        assert_eq!(str_of(schema, "type"), "object");
        assert!(!str_of(t, "description").is_empty());
        let name = str_of(t, "name");
        assert!(name.len() <= 128 && name.chars().all(|c| c.is_ascii_alphanumeric() || "_-.".contains(c)));
    }
    let call =
        rpc_result(&mut c, 4, "tools/call", r#"{"name":"decompile","arguments":{"function":"list_sum"}}"#);
    assert_eq!(call.get("isError"), Some(&Json::Bool(false)));
    let Some(Json::Array(content)) = call.get("content") else { panic!() };
    assert!(str_of(&content[0], "text").contains("list_sum"));
    assert!(call.get("structuredContent").and_then(|s| s.get("signature")).is_some());
    // A tool error the model can correct; protocol errors for what it cannot.
    let call =
        rpc_result(&mut c, 5, "tools/call", r#"{"name":"decompile","arguments":{"function":"nope_nope"}}"#);
    assert_eq!(call.get("isError"), Some(&Json::Bool(true)));
    assert_eq!(rpc_error(&mut c, 6, "tools/call", r#"{"name":"no_such_tool","arguments":{}}"#), -32602);
    assert_eq!(rpc_error(&mut c, 7, "tools/call", r#"{"arguments":{}}"#), -32602);
    assert_eq!(rpc_error(&mut c, 8, "resources/list", "{}"), -32601);
    let reply = c.send("{not json");
    assert_eq!(reply.get("error").and_then(|e| e.get("code")).and_then(Json::as_i64), Some(-32700));
    let reply = c.send(r#"{"id":9,"method":"ping"}"#);
    assert_eq!(reply.get("error").and_then(|e| e.get("code")).and_then(Json::as_i64), Some(-32600));
    // The per-request era: discover, versions in _meta, resultType.
    let discover = rpc_result(&mut c, 10, "server/discover", &format!("{{{META}}}"));
    assert_eq!(str_of(&discover, "resultType"), "complete");
    let Some(Json::Array(versions)) = discover.get("supportedVersions") else { panic!() };
    assert!(versions.iter().any(|v| v.as_str() == Some("2026-07-28")));
    assert!(discover.get("capabilities").and_then(|c| c.get("tools")).is_some());
    let call = rpc_result(
        &mut c,
        11,
        "tools/call",
        &format!(r#"{{"name":"functions","arguments":{{"name":"list"}},{META}}}"#),
    );
    assert_eq!(str_of(&call, "resultType"), "complete");
    assert!(call.get("_meta").and_then(|m| m.get("io.modelcontextprotocol/serverInfo")).is_some());
    let bad_version = r#"{"_meta":{"io.modelcontextprotocol/protocolVersion":"1900-01-01","io.modelcontextprotocol/clientCapabilities":{}}}"#;
    let reply = rpc(&mut c, 12, "tools/list", bad_version);
    let error = reply.get("error").expect("error");
    assert_eq!(error.get("code").and_then(Json::as_i64), Some(-32022));
    assert!(error.get("data").and_then(|d| d.get("supported")).is_some());
    let no_caps = r#"{"_meta":{"io.modelcontextprotocol/protocolVersion":"2026-07-28"}}"#;
    assert_eq!(rpc_error(&mut c, 13, "tools/list", no_caps), -32602);
    c.finish();
}

#[test]
fn one_shot_commands_print_the_export_text_or_say_they_do_not() {
    let dir = scratch("one-shot");
    let Some(_) = project_fixture(&dir) else { return };
    run(&dir, &["project", "init", "prog"]);
    let addr = {
        let mut c = Client::start(&dir, &["serve", "prog"]);
        let text = c.ok(r#"{"op":"decompile","function":"list_sum"}"#);
        let addr = str_of(&text, "address").to_string();
        c.ok(
            r#"{"op":"annotate","types":"struct Node { int32_t key; int32_t flags; struct Node *next; };"}"#,
        );
        c.ok(&format!(
            r#"{{"op":"annotate","record":{{"func":"{addr}","sig":"int32_t list_sum(struct Node *head)"}}}}"#
        ));
        c.finish();
        addr
    };
    let full = dir.join("full");
    run(&dir, &["export", "prog", "--out", full.to_str().expect("path")]);
    let index = std::fs::read_to_string(full.join("index.tsv")).expect("index");
    for row in index.lines().skip(1).map(|l| l.split('\t').collect::<Vec<_>>()) {
        let expected = std::fs::read_to_string(full.join(row[4])).expect("file");
        // Small images: exact by default, and with --exact.
        assert_eq!(run(&dir, &["decompile", "prog", "--address", row[0]]), expected, "{}", row[0]);
        assert_eq!(run(&dir, &["decompile", "prog", "--address", row[0], "--exact"]), expected);
        let local = run(&dir, &["decompile", "prog", "--address", row[0], "--local"]);
        assert!(local.contains(" * text: local (this function and its callees only)"), "{local}");
    }
    let json = run(&dir, &["decompile", "prog", "--address", &addr, "--json"]);
    assert!(json.contains("\"exact\": true"), "{json}");
    // export --name: the selection's files are the full export's.
    let part = dir.join("part");
    run(&dir, &["export", "prog", "--out", part.to_str().expect("path"), "--name", "list_"]);
    let mut compared = 0;
    for row in index.lines().skip(1).map(|l| l.split('\t').collect::<Vec<_>>()) {
        if let Ok(text) = std::fs::read_to_string(part.join(row[4])) {
            assert_eq!(text, std::fs::read_to_string(full.join(row[4])).expect("file"), "{}", row[4]);
            compared += 1;
        }
    }
    assert!(compared >= 2, "{compared} files of the selection");
    let local = dir.join("local");
    run(&dir, &["export", "prog", "--out", local.to_str().expect("path"), "--name", "list_", "--local"]);
    let listed = std::fs::read_to_string(local.join("index.tsv")).expect("index");
    let first = listed.lines().nth(1).expect("a row").split('\t').nth(4).expect("file").to_string();
    assert!(std::fs::read_to_string(local.join(first)).expect("file").contains(" * text: local"));
}

#[test]
fn listings_agree_with_the_command_line() {
    let dir = scratch("listings");
    let Some(_) = project_fixture(&dir) else { return };
    let mut c = Client::start(&dir, &["serve", "prog"]);
    for grep in ["%", "node", "e", "zzzz"] {
        let cli = run(&dir, &["strings", "prog", "--grep", grep]);
        let session = c.ok(&format!(r#"{{"op":"strings","grep":"{grep}","limit":5000}}"#));
        assert_eq!(
            session.get("total").and_then(Json::as_u64),
            Some(cli.lines().count() as u64 - 1),
            "{grep}"
        );
        let Some(Json::Array(rows)) = session.get("strings") else { panic!() };
        for (row, line) in rows.iter().zip(cli.lines().skip(1)) {
            assert_eq!(str_of(row, "address"), line.split('\t').next().unwrap_or(""));
            assert_eq!(str_of(row, "text"), line.split('\t').nth(5).unwrap_or(""));
        }
        let cli = run(&dir, &["xrefs", "prog", "--string", grep]);
        let session = c.ok(&format!(r#"{{"op":"xrefs","string":"{grep}","limit":5000}}"#));
        assert_eq!(
            session.get("total").and_then(Json::as_u64),
            Some(cli.lines().count() as u64 - 1),
            "{grep}"
        );
    }
    for name in ["list", "LIST_S", "main", "nothing_like_it"] {
        let cli = run(&dir, &["functions", "prog", "--name", name]);
        let session = c.ok(&format!(r#"{{"op":"functions","name":"{name}","limit":5000}}"#));
        assert_eq!(
            session.get("total").and_then(Json::as_u64),
            Some(cli.lines().count() as u64 - 1),
            "{name}"
        );
    }
    c.finish();
}

/// The `jsonl` block of AGENTS.md: each request, in order, through a session on a fresh project.
fn run_agents_session(dir: &Path, binary: &str) {
    run(dir, &["project", "init", binary]);
    let agents =
        std::fs::read_to_string(dir.join(format!("{binary}.fdproj")).join("AGENTS.md")).expect("AGENTS.md");
    let block = agents.split("```jsonl\n").nth(1).and_then(|b| b.split("```").next()).expect("a jsonl block");
    let mut c = Client::start(dir, &["serve", binary]);
    let mut count = 0;
    for line in block.lines().filter(|l| !l.trim().is_empty()) {
        let result = c.ok(line);
        if let Some(Json::Array(responses)) = result.get("responses") {
            for r in responses {
                assert_eq!(r.get("ok"), Some(&Json::Bool(true)), "{line} -> {}", show(r));
            }
        }
        if let Some(r) = result.get("result") {
            assert_eq!(r.get("refused").and_then(Json::as_u64), Some(0), "{line} -> {}", show(&result));
        }
        count += 1;
    }
    assert!(count >= 10, "{count} requests in AGENTS.md");
    let text = c.ok(r#"{"op":"decompile","function":"session_item"}"#);
    assert!(str_of(&text, "text").contains("struct SessionItem *item"), "{}", str_of(&text, "text"));
    c.finish();
}

#[test]
fn every_request_of_agents_md_runs() {
    let dir = scratch("agents");
    let Some(_) = project_fixture(&dir) else { return };
    run_agents_session(&dir, "prog");
}

#[test]
fn every_request_of_agents_md_runs_on_the_corpus() {
    let Ok(corpus) = std::env::var("FD_CORPUS") else {
        eprintln!("skipped: FD_CORPUS is not set");
        return;
    };
    for (bin, name) in [
        ("small/cpp-gcc-O2", "cpp"),
        ("bin/sqlite-gcc-O2-stripped", "sqlite"),
        ("bin/sqlite-pe-O2.exe", "sqlite.exe"),
    ] {
        let dir = scratch(&format!("agents-{name}"));
        std::fs::copy(Path::new(&corpus).join(bin), dir.join(name)).expect("copy");
        run_agents_session(&dir, name);
    }
}
