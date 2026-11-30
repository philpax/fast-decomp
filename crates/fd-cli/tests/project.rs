//! The project (docs/reference/PROJECT.md) through the command line, as an agent uses it: every command
//! of the generated AGENTS.md runs; the read-annotate-read loop shows names, signatures,
//! structures and comments where they belong (in the function, its callers, the functions that
//! share a structure); retraction, check, compaction and export are stable; adversarial
//! projects never make a checker fail; fingerprints survive relinking.

use std::path::{Path, PathBuf};
use std::process::{Command, Output};

use fd_pipeline::fd_project;

fn fast_decomp_in(dir: &Path, args: &[&str]) -> Output {
    Command::new(env!("CARGO_BIN_EXE_fast-decomp"))
        .current_dir(dir)
        .args(args)
        .output()
        .expect("run fast-decomp")
}

#[track_caller]
fn ok_in(dir: &Path, args: &[&str]) -> String {
    let output = fast_decomp_in(dir, args);
    assert!(
        output.status.success(),
        "{args:?} failed with {:?}:\n{}\n{}",
        output.status.code(),
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
    String::from_utf8(output.stdout).expect("UTF-8 output")
}

fn scratch(name: &str) -> PathBuf {
    let dir = fd_testkit::cc::scratch_dir().join("fd-cli-project").join(name);
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).expect("scratch dir");
    dir
}

/// The fixture compiled `-O2` and stripped, copied into `dir` as `prog`.
fn stripped_fixture(dir: &Path) -> Option<PathBuf> {
    if !fd_testkit::cc::cc_available() {
        eprintln!("skipped: no host cc");
        return None;
    }
    let built =
        fd_testkit::cc::compile_c(include_str!("project_fixture.c"), &["-O2"]).expect("compile the fixture");
    let out = dir.join("prog");
    let status = Command::new("strip").arg("-o").arg(&out).arg(&built).status();
    if !status.is_ok_and(|s| s.success()) {
        eprintln!("skipped: no strip");
        return None;
    }
    Some(out)
}

/// Splits a command line of AGENTS.md into words (double quotes group, `\"` escapes).
fn words(line: &str) -> Vec<String> {
    let mut out = Vec::new();
    let mut cur = String::new();
    let mut quoted = false;
    let mut chars = line.chars().peekable();
    let mut any = false;
    while let Some(c) = chars.next() {
        match c {
            '\\' if quoted && chars.peek() == Some(&'"') => {
                cur.push('"');
                chars.next();
            }
            '"' => {
                quoted = !quoted;
                any = true;
            }
            ' ' if !quoted => {
                if any || !cur.is_empty() {
                    out.push(std::mem::take(&mut cur));
                    any = false;
                }
            }
            c => cur.push(c),
        }
    }
    if any || !cur.is_empty() {
        out.push(cur);
    }
    out
}

/// The lines of the fenced blocks of `lang` in a markdown text.
fn blocks<'a>(text: &'a str, lang: &str) -> Vec<&'a str> {
    let mut out = Vec::new();
    let mut inside = false;
    for line in text.lines() {
        if line.starts_with("```") {
            inside = !inside && line.trim_start_matches('`') == lang;
            continue;
        }
        if inside {
            out.push(line);
        }
    }
    out
}

/// Runs every example of the AGENTS.md that `project init` writes for `binary` (in `dir`).
fn run_agents_md(dir: &Path, binary: &str) {
    ok_in(dir, &["project", "init", binary]);
    let agents =
        std::fs::read_to_string(dir.join(format!("{binary}.fdproj")).join("AGENTS.md")).expect("AGENTS.md");
    let records = blocks(&agents, "json");
    assert!(records.len() >= 8, "{agents}");
    for line in &records {
        fd_project::record::parse_line(line).unwrap_or_else(|e| panic!("{line}: {e:?}"));
    }
    // The `types.h` example reads without a finding.
    let header = blocks(&agents, "c").join("\n");
    let meta = fd_project::Meta {
        format: fd_project::FORMAT,
        binary: binary.into(),
        size: 0,
        sha256: "00".repeat(32),
        quick_hash: "0".repeat(16),
        created_by: "test".into(),
    };
    let abi = fd_project::ctype::Abi::SysV;
    let p = fd_project::Project::from_texts(dir.to_path_buf(), meta, abi, &header, "");
    assert!(p.problems.is_empty() && p.types.records.len() == 1, "{header}\n{:?}", p.problems);
    // `--batch new.jsonl` reads the records the text shows.
    std::fs::write(dir.join("new.jsonl"), records.join("\n")).expect("new.jsonl");
    let commands: Vec<&str> =
        blocks(&agents, "sh").into_iter().filter(|l| l.starts_with("fast-decomp ")).collect();
    assert!(commands.len() >= 15, "{agents}");
    for line in commands {
        let args = words(line);
        let refs: Vec<&str> = args[1..].iter().map(String::as_str).collect();
        ok_in(dir, &refs);
    }
}

#[test]
fn every_command_of_agents_md_runs() {
    let dir = scratch("agents");
    if stripped_fixture(&dir).is_none() {
        return;
    }
    run_agents_md(&dir, "prog");
}

#[test]
fn every_command_of_agents_md_runs_on_the_corpus() {
    let Ok(corpus) = std::env::var("FD_CORPUS") else {
        eprintln!("skipped: FD_CORPUS is not set");
        return;
    };
    for (bin, name) in [("small/cpp-gcc-O2", "cpp"), ("bin/sqlite-gcc-O2-stripped", "sqlite")] {
        let dir = scratch(&format!("agents-{name}"));
        std::fs::copy(Path::new(&corpus).join(bin), dir.join(name)).expect("copy the binary");
        run_agents_md(&dir, name);
    }
}

/// The address and printed name of the example function of AGENTS.md (it takes a structure).
fn example(dir: &Path, binary: &str) -> (String, String) {
    let agents =
        std::fs::read_to_string(dir.join(format!("{binary}.fdproj")).join("AGENTS.md")).expect("AGENTS.md");
    let line = agents.lines().find(|l| l.starts_with("(The examples use")).expect("the example line");
    let mut parts = line.split('`');
    let name = parts.nth(1).expect("name").to_string();
    let address = parts.nth(1).expect("address").to_string();
    (address, name)
}

/// Every file of an export, by relative path.
fn export_files(dir: &Path) -> Vec<(String, Vec<u8>)> {
    let mut out = Vec::new();
    let mut stack = vec![dir.to_path_buf()];
    while let Some(d) = stack.pop() {
        for e in std::fs::read_dir(&d).expect("read the export").flatten() {
            let p = e.path();
            if p.is_dir() {
                stack.push(p);
            } else {
                let rel = p.strip_prefix(dir).expect("inside").to_string_lossy().into_owned();
                out.push((rel, std::fs::read(&p).expect("read")));
            }
        }
    }
    out.sort();
    out
}

/// The loop an agent runs, on `binary` in `dir`; `strict`: the fixture, where the callers and
/// the functions sharing the structure are known.
fn agent_loop(dir: &Path, binary: &str, strict: bool) {
    ok_in(dir, &["project", "init", binary]);
    let (address, old) = example(dir, binary);
    // Read.
    let json = ok_in(dir, &["decompile", binary, "--address", &address, "--json"]);
    assert!(json.contains("\"signature\"") && json.contains("\"callers\""), "{json}");
    let caller = json
        .split("\"callers\": [")
        .nth(1)
        .and_then(|rest| rest.split("\"address\": \"").nth(1))
        .map(|a| a.split('"').next().unwrap_or("").to_string());
    // The structure the analysis recovered for its parameter: its two first fields.
    let text = ok_in(dir, &["decompile", binary, "--address", &address]);
    let fields: Vec<(u32, u32)> = text
        .lines()
        .filter_map(|l| {
            let at = l.find("f0x")?;
            let name: String =
                l[at + 3..].chars().take_while(|c| c.is_ascii_alphanumeric() || *c == '_').collect();
            let (off, bits) = name.split_once('_')?;
            Some((u32::from_str_radix(off, 16).ok()?, bits.parse().ok()?))
        })
        .filter(|f| f.1 == 32 || f.1 == 64)
        .collect();
    assert!(!fields.is_empty(), "no recovered field in\n{text}");
    let (off, bits) = fields[0];
    let ty = if bits == 32 { "int32_t" } else { "uint64_t" };
    // Record: a name, a type, a signature using it, a member by field record, a comment.
    ok_in(
        dir,
        &["annotate", binary, "func", &address, "--name", "walk_items", "--note", "loops over the items"],
    );
    ok_in(
        dir,
        &["annotate", binary, "types", "--decl", &format!("struct Item {{ {ty} first @ {off:#x}; }};")],
    );
    let sig = if text.contains(&format!("void {old}(")) {
        "void walk_items(struct Item *item)".to_string()
    } else {
        "int64_t walk_items(struct Item *item)".to_string()
    };
    ok_in(dir, &["annotate", binary, "func", &address, "--sig", &sig]);
    ok_in(dir, &["annotate", binary, "func", &address, "--comment", "the walk"]);
    let second = fields.iter().find(|f| f.0 != off && f.0 + f.1 / 8 <= off || f.0 >= off + bits / 8);
    if let Some(&(o2, b2)) = second {
        let t2 = if b2 == 32 { "uint32_t" } else { "uint64_t" };
        ok_in(
            dir,
            &["annotate", binary, "field", "Item", &format!("{o2:#x}"), "--name", "second", "--type", t2],
        );
    }
    // A name that is taken (an import's) is refused, with what has it and a free one.
    let listing = ok_in(dir, &["functions", binary]);
    if let Some(import) =
        listing.lines().find(|l| l.contains("import-thunk")).and_then(|l| l.split('\t').nth(3))
    {
        let refused = fast_decomp_in(dir, &["annotate", binary, "func", &address, "--name", import]);
        let said = String::from_utf8_lossy(&refused.stdout);
        assert_eq!(refused.status.code(), Some(1), "{said}");
        assert!(said.contains("already the name") && said.contains("is free"), "{said}");
    }
    // Read again: the function, its caller.
    let text = ok_in(dir, &["decompile", binary, "--function", "walk_items"]);
    assert!(text.contains("walk_items(struct Item *item)"), "{text}");
    assert!(text.contains("->first"), "{text}");
    assert!(text.contains("comment (project): the walk"), "{text}");
    assert!(text.contains("asserted (project): name, signature"), "{text}");
    if let Some(caller) = &caller {
        let text = ok_in(dir, &["decompile", binary, "--address", caller]);
        assert!(text.contains("walk_items("), "{text}");
    }
    let json = ok_in(dir, &["decompile", binary, "--function", "walk_items", "--json"]);
    assert!(
        json.contains("\"name_source\": \"user\"") && json.contains("\"status\": \"asserted\""),
        "{json}"
    );
    // Retract the comment; check; compact.
    ok_in(dir, &["annotate", binary, "func", &address, "--comment", "x", "--delete"]);
    let check = ok_in(dir, &["project", "check", binary, "--json"]);
    assert!(check.contains("\"ok\": true"), "{check}");
    ok_in(dir, &["project", "compact", binary]);
    let compacted = std::fs::read_to_string(dir.join(format!("{binary}.fdproj")).join("annotations.jsonl"))
        .expect("read");
    assert!(!compacted.contains("the walk") && compacted.contains("walk_items"), "{compacted}");
    ok_in(dir, &["project", "compact", binary]);
    let again = std::fs::read_to_string(dir.join(format!("{binary}.fdproj")).join("annotations.jsonl"))
        .expect("read");
    assert_eq!(compacted, again, "compaction is byte-stable");
    // Export, twice (1 and 4 threads): identical; the project's type in types.h, the name in index.tsv.
    let a = dir.join("export-a");
    let b = dir.join("export-b");
    ok_in(dir, &["export", binary, "--out", a.to_str().expect("path"), "--jobs", "1"]);
    ok_in(dir, &["export", binary, "--out", b.to_str().expect("path"), "--jobs", "4"]);
    let (fa, fb) = (export_files(&a), export_files(&b));
    assert_eq!(fa.len(), fb.len());
    for (x, y) in fa.iter().zip(&fb) {
        assert!(x == y, "{} differs between 1 and 4 threads", x.0);
    }
    let types = std::fs::read_to_string(a.join("types.h")).expect("types.h");
    assert!(types.contains("struct Item { /* user"), "{types}");
    let index = std::fs::read_to_string(a.join("index.tsv")).expect("index.tsv");
    assert!(index.lines().any(|l| l.contains("\twalk_items\t") && l.contains("\tuser\t")), "{index}");
    if strict {
        // The functions that share the list print it as the project's structure, by the whole
        // program's merge (list_count has no record of its own).
        let all: String = fa.iter().map(|f| String::from_utf8_lossy(&f.1).into_owned()).collect();
        let sharing = fa
            .iter()
            .filter(|f| f.0.starts_with("functions"))
            .filter(|f| String::from_utf8_lossy(&f.1).contains("struct Item *"))
            .count();
        assert!(sharing >= 3, "{sharing} functions print struct Item\n{all}");
    }
}

#[test]
fn the_agent_loop_on_the_fixture() {
    let dir = scratch("loop");
    if stripped_fixture(&dir).is_none() {
        return;
    }
    agent_loop(&dir, "prog", true);
}

#[test]
fn win32_project_signatures_through_cli() {
    use fd_project::json::{Json, parse};

    let dir = scratch("win32-conventions");
    let binary = "conventions.exe";
    std::fs::write(dir.join(binary), include_bytes!("fixtures/pe32-project-conventions.exe"))
        .expect("copy the linked PE32 fixture");
    ok_in(&dir, &["project", "init", binary]);
    let stack = &[("lhs", "stack+0x4"), ("rhs", "stack+0x8")][..];
    let cases = [
        ("0x401000", "__cdecl", "int __cdecl c_entry(int lhs, int rhs)", stack, "return lhs - rhs;"),
        ("0x401009", "__stdcall", "int __stdcall s_entry(int lhs, int rhs)", stack, "return lhs - rhs;"),
        (
            "0x401014",
            "__thiscall",
            "int __thiscall t_entry(int *receiver, int mask, int bias)",
            &[("receiver", "ecx"), ("mask", "stack+0x4"), ("bias", "stack+0x8")][..],
            "return (*(uint32_u *)receiver ^ mask) + bias;",
        ),
        (
            "0x401021",
            "__fastcall",
            "int __fastcall f_entry(int *base, int delta, int bias)",
            &[("base", "ecx"), ("delta", "edx"), ("bias", "stack+0x4")][..],
            "return *(uint32_u *)base - delta + bias;",
        ),
    ];
    for (address, convention, signature, locations, body) in cases {
        let cmd = ["decompile", binary, "--address", address];
        let before = ok_in(&dir, &cmd);
        assert!(!before.contains("(asserted)"), "{before}");
        ok_in(&dir, &["annotate", binary, "func", address, "--sig", signature]);
        let after = ok_in(&dir, &cmd);
        assert!(after.contains(&format!("signature (project): {signature}")), "{after}");
        assert!(after.contains(&format!("/* {convention} (asserted) */")), "{after}");
        assert!(after.contains(body), "{after}");
        for prefix in [" *   signature:", " *   summary:"] {
            assert_eq!(
                before.lines().find(|line| line.starts_with(prefix)).expect(prefix),
                after.lines().find(|line| line.starts_with(prefix)).expect(prefix),
                "{after}"
            );
        }

        let json = ok_in(&dir, &["decompile", binary, "--address", address, "--json"]);
        let doc = parse(&json).expect("decompile JSON");
        let sig = doc.get("signature").expect("signature");
        assert_eq!(sig.get("source").and_then(Json::as_str), Some("project"));
        let label = sig.get("convention").expect("convention");
        assert_eq!(label.get("name").and_then(Json::as_str), Some(convention));
        assert_eq!(label.get("status").and_then(Json::as_str), Some("asserted"));
        assert!(label.get("proven_purge").is_none());
        let Some(Json::Array(params)) = sig.get("params") else { panic!("expected parameter list: {json}") };
        let placed: Vec<_> = params
            .iter()
            .map(|p| {
                assert_eq!(p.get("status").and_then(Json::as_str), Some("asserted"));
                (
                    p.get("name").and_then(Json::as_str).unwrap(),
                    p.get("location").and_then(Json::as_str).unwrap(),
                )
            })
            .collect();
        assert_eq!(placed, locations, "{json}");
    }
    let check = ok_in(&dir, &["project", "check", binary, "--json"]);
    assert!(check.contains("\"ok\": true") && !check.contains("sig-unplaced"), "{check}");
    // Legacy variadic stdcall declarations still bind as cdecl with an explicit finding.
    let variadic = "int __stdcall c_entry(int lhs, int rhs, ...)";
    ok_in(&dir, &["annotate", binary, "func", "0x401000", "--sig", variadic]);
    let check = ok_in(&dir, &["project", "check", binary, "--json"]);
    assert!(check.contains("\"ok\": true") && check.contains("sig-convention"), "{check}");
    let text = ok_in(&dir, &["decompile", binary, "--address", "0x401000"]);
    assert!(text.contains(variadic) && text.contains("`__cdecl` argument placement"), "{text}");
}

#[test]
fn win32_types_decl_pack_round_trips_through_the_project() {
    let dir = scratch("win32-pack");
    let binary = "pack.exe";
    std::fs::write(dir.join(binary), include_bytes!("fixtures/pe32-project-conventions.exe"))
        .expect("copy the linked PE32 fixture");
    ok_in(&dir, &["project", "init", binary]);
    let project = dir.join("pack.exe.fdproj");
    let header = project.join(fd_project::TYPES_FILE);
    let original = std::fs::read(&header).unwrap();
    let push = "#pragma pack(push,1)\nstruct Pair @size(5) { uint8_t tag; uint32_t value; };";
    let dry = ok_in(&dir, &["annotate", binary, "types", "--decl", push, "--dry-run"]);
    assert!(dry.contains("would add struct Pair"), "{dry}");
    assert_eq!(std::fs::read(&header).unwrap(), original);
    ok_in(&dir, &["annotate", binary, "types", "--decl", push]);

    // The second append reparses the first and sees its open packing scope.
    let resume = "struct Bundle { uint8_t tag; struct Pair pairs[2]; };\n\
                  #pragma pack(pop)\n\
                  struct Restored { uint8_t tag; uint32_t value; };";
    let added = ok_in(&dir, &["annotate", binary, "types", "--decl", resume]);
    assert!(added.contains("added struct Bundle, struct Restored"), "{added}");
    let loaded = fd_project::Project::load(&project, fd_project::ctype::Abi::Win32).unwrap();
    assert!(loaded.problems.is_empty(), "{:?}", loaded.problems);
    let store = &loaded.types;
    let bundle = store.record_by_name("Bundle").unwrap();
    let leaves = fd_project::ctype::layout::leaves(store, bundle);
    assert!(leaves.iter().any(|l| l.path == "pairs[1].value" && l.offset == 7 && l.bits == 32));
    let check = ok_in(&dir, &["project", "check", binary, "--json"]);
    assert!(check.contains("\"ok\": true"), "{check}");

    let valid = std::fs::read(&header).unwrap();
    for (directive, message) in [("pop", "no matching push"), ("push, saved, 4", "unsupported")] {
        let invalid = format!("\n#pragma pack({directive})\nstruct NotAdded {{ char tag; }};");
        let result = fast_decomp_in(&dir, &["annotate", binary, "types", "--decl", &invalid]);
        let stderr = String::from_utf8_lossy(&result.stderr);
        assert_eq!(result.status.code(), Some(1), "{stderr}");
        assert!(stderr.contains("types (line 2 of --decl)") && stderr.contains(message), "{stderr}");
        assert_eq!(std::fs::read(&header).unwrap(), valid);
    }

    ok_in(&dir, &["export", binary, "--out", "out", "--jobs", "2"]);
    let rendered = std::fs::read_to_string(dir.join("out/types.h")).unwrap();
    for (tag, size) in [("Pair", 5), ("Bundle", 11), ("Restored", 8)] {
        assert!(rendered.contains(&format!("_Static_assert(sizeof(struct {tag}) == {size},")), "{rendered}");
    }
}

#[test]
fn the_agent_loop_on_the_corpus() {
    let Ok(corpus) = std::env::var("FD_CORPUS") else {
        eprintln!("skipped: FD_CORPUS is not set");
        return;
    };
    for (bin, name) in [("small/cpp-gcc-O2", "cpp"), ("bin/sqlite-gcc-O2-stripped", "sqlite")] {
        let dir = scratch(&format!("loop-{name}"));
        std::fs::copy(Path::new(&corpus).join(bin), dir.join(name)).expect("copy the binary");
        agent_loop(&dir, name, false);
    }
}

/// A small deterministic generator (xorshift).
struct Rng(u64);

impl Rng {
    fn next(&mut self) -> u64 {
        self.0 ^= self.0 << 13;
        self.0 ^= self.0 >> 7;
        self.0 ^= self.0 << 17;
        self.0
    }

    fn below(&mut self, n: u64) -> u64 {
        self.next() % n.max(1)
    }

    fn pick<'a>(&mut self, items: &[&'a str]) -> &'a str {
        items[self.below(items.len() as u64) as usize]
    }
}

#[test]
fn adversarial_projects_never_break_the_text() {
    let dir = scratch("adversarial");
    let Some(binary) = stripped_fixture(&dir) else { return };
    let binary = binary.to_str().expect("path").to_string();
    // Function entries and instruction addresses of the binary.
    let listing = ok_in(&dir, &["functions", &binary, "--no-project"]);
    let entries: Vec<u64> = listing
        .lines()
        .skip(1)
        .filter_map(|l| u64::from_str_radix(l.split('\t').next()?.trim_start_matches("0x"), 16).ok())
        .collect();
    assert!(entries.len() > 10);
    let types = [
        "int32_t",
        "uint8_t",
        "double",
        "float",
        "struct A *",
        "struct B *",
        "struct A",
        "const char *",
        "void (*)(int)",
        "enum E",
        "struct A **",
        "int64_t",
        "bool",
        "long double",
        "struct Missing *",
    ];
    let names =
        ["v1", "a2", "rdi", "printf", "main", "dup", "dup", "x_y", "local_18", "int", "this", "fine_name"];
    for seed in 1..=6u64 {
        let mut rng = Rng(0x9e37_79b9_7f4a_7c15 ^ seed.wrapping_mul(0x1234_5678_9abc_def1));
        let project = dir.join(format!("p{seed}"));
        let _ = std::fs::remove_dir_all(&project);
        ok_in(&dir, &["project", "init", &binary, "--dir", project.to_str().expect("path")]);
        // Structures with absurd and conflicting layouts.
        let header = format!(
            "struct A @size({:#x}) {{ int32_t a @ {:#x}; double b; struct B *next @ 0x10; char c[{}]; }};\n\
             struct B {{ uint8_t x @ 0x1; struct A *back @ {:#x}; uint64_t big @ 0xfffffff0; }};\n\
             enum E @flags {{ E1 = 1, E2 = 2, E3 = 0x8000000000000000 }};\n\
             struct R {{ struct R r; }};\n\
             struct B @size(4) {{ int32_t again; }};\n",
            rng.below(0x40) + 8,
            rng.below(16),
            rng.below(300),
            rng.below(0x40),
        );
        std::fs::write(project.join("types.h"), header).expect("types.h");
        let mut lines = String::new();
        for _ in 0..400 {
            let f = entries[rng.below(entries.len() as u64) as usize];
            let line = match rng.below(9) {
                0 => format!("{{\"func\":\"{f:#x}\",\"name\":\"{}\"}}", rng.pick(&names)),
                1 => {
                    let n = rng.below(9);
                    let params: Vec<String> = (0..n).map(|k| format!("{} p{k}", rng.pick(&types))).collect();
                    format!(
                        "{{\"func\":\"{f:#x}\",\"sig\":\"{} f({})\"}}",
                        rng.pick(&types),
                        params.join(", ")
                    )
                }
                2 => format!("{{\"line\":\"{:#x}\",\"comment\":\"c {}\"}}", f + rng.below(64), rng.next()),
                3 => format!(
                    "{{\"global\":\"{:#x}\",\"name\":\"{}\",\"type\":\"{}\"}}",
                    rng.next() % 0x6000,
                    rng.pick(&names),
                    rng.pick(&types)
                ),
                4 => format!(
                    "{{\"field\":{{\"struct\":\"{}\",\"offset\":\"{:#x}\"}},\"name\":\"m{}\",\"type\":\"{}\"}}",
                    rng.pick(&["A", "B", "C", "R"]),
                    rng.below(0x80),
                    rng.below(20),
                    rng.pick(&types)
                ),
                5 => format!(
                    "{{\"local\":{{\"func\":\"{f:#x}\",\"param\":{}}},\"name\":\"{}\",\"type\":\"{}\"}}",
                    rng.below(8) + 1,
                    rng.pick(&names),
                    rng.pick(&types)
                ),
                6 => format!(
                    "{{\"local\":{{\"func\":\"{f:#x}\",\"frame\":\"-{:#x}\"}},\"name\":\"{}\"}}",
                    rng.below(0x80),
                    rng.pick(&names)
                ),
                7 => format!("{{\"func\":\"{f:#x}\",\"delete\":true}}"),
                _ => {
                    let junk = [
                        "{",
                        "{\"func\":",
                        "[]",
                        "{\"func\":\"0x\"}",
                        "{\"noreturn\":true,\"func\":\"0x10\"}",
                        "\u{0}",
                        "{\"func\":\"0xffffffffffffffffff\",\"name\":\"x\"}",
                    ];
                    rng.pick(&junk).to_string()
                }
            };
            lines.push_str(&line);
            lines.push('\n');
        }
        std::fs::write(project.join("annotations.jsonl"), lines).expect("annotations");
        // The checkers on every function with the project applied: nothing fails.
        let output = fast_decomp_in(
            &dir,
            &["selfcheck", &binary, "--project", project.to_str().expect("path"), "--jobs", "2"],
        );
        let text = String::from_utf8_lossy(&output.stdout);
        assert!(
            output.status.success() && text.contains("PASS"),
            "seed {seed}:\n{text}\n{}",
            String::from_utf8_lossy(&output.stderr)
        );
        // `check` locates every problem.
        let check = fast_decomp_in(
            &dir,
            &["project", "check", &binary, "--project", project.to_str().expect("path"), "--json"],
        );
        let report = String::from_utf8_lossy(&check.stdout);
        assert_eq!(check.status.code(), Some(1), "{report}");
        assert!(report.contains("\"line\": ") && report.contains("\"code\": "), "{report}");
    }
}

#[test]
fn fingerprints_survive_relinking() {
    if !fd_testkit::cc::cc_available() {
        eprintln!("skipped: no host cc");
        return;
    }
    let dir = scratch("relink");
    let a = "int helper(int x) { return x * 7 + 3; }\nint table[4] = {1, 2, 3, 4};\nint walk(int *p, int n) { int s = 0; for (int i = 0; i < n; i++) s += p[i] * table[i & 3]; return s; }\n";
    let b = "int helper(int x);\nint walk(int *p, int n);\nint other(int y) { return helper(y) + 1; }\nint main(int c, char **v) { int arr[3] = {c, c, c}; return walk(arr, 3) + other(c) + (int)(long)v; }\n";
    std::fs::write(dir.join("a.c"), a).expect("a.c");
    std::fs::write(dir.join("b.c"), b).expect("b.c");
    for (out, order) in [("ab", ["a.c", "b.c"]), ("ba", ["b.c", "a.c"])] {
        let status = Command::new("cc")
            .current_dir(&dir)
            .args(["-O2", "-fno-inline", "-o", out, order[0], order[1]])
            .status()
            .expect("cc");
        assert!(status.success());
    }
    let mut prints: Vec<std::collections::BTreeMap<String, (String, u64, u64)>> = Vec::new();
    for out in ["ab", "ba"] {
        let session = fd_pipeline::open(dir.join(out), &fd_pipeline::Options::default()).expect("open");
        let mut map = std::collections::BTreeMap::new();
        for f in session.functions() {
            let (fp, size) = fd_pipeline::fingerprint(session.image(), session.program(), f.id);
            map.insert(f.name.to_string(), (fp, size, f.entry.0));
        }
        prints.push(map);
    }
    let mut moved = 0;
    for name in ["helper", "walk", "other", "main"] {
        let (x, y) = (&prints[0][name], &prints[1][name]);
        assert_eq!((&x.0, x.1), (&y.0, y.1), "{name}: the same code, the same fingerprint");
        if x.2 != y.2 {
            moved += 1;
        }
    }
    assert!(moved >= 2, "the link orders moved the functions");
    assert_ne!(prints[0]["helper"].0, prints[0]["walk"].0);
}
