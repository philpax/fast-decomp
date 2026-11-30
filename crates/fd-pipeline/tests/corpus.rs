//! With `FD_CORPUS`: the checked pipeline over the corpus binaries listed below (zero
//! internal errors, zero verification failures), and the whole output compared for 1, 2 and 6
//! threads.

use std::path::Path;

use fd_pipeline::{FuncOptions, MemorySink, Options, RunOptions, Session, VerifyOptions};
use fd_testkit::corpus::{self, CorpusBinary, Target, Tier};

const BINARIES: &[&str] = &[
    "sqlite-gcc-O2",
    "sqlite-clang-O2",
    "sqlite-pe-O2.exe",
    "lua-gcc-O2",
    "lua-pe-O2.exe",
    "minigzip-gcc-O2",
];

fn open(path: &Path, jobs: usize) -> Session {
    fd_pipeline::open(path, &Options { jobs, ..Options::default() })
        .unwrap_or_else(|e| panic!("{}: {e}", path.display()))
}

#[test]
fn selfcheck_passes_on_the_corpus() {
    let dir = fd_testkit::skip_without_corpus!();
    let mut files: Vec<_> = corpus::binaries(&dir)
        .into_iter()
        .filter(|b| matches!(b.target, Target::ElfX64 | Target::PeX64))
        .filter(|b| b.tier == Tier::Small || (b.tier == Tier::Bin && BINARIES.contains(&b.name.as_str())))
        .collect();
    files.sort_by(|a, b| a.name.cmp(&b.name));
    assert!(files.len() >= BINARIES.len() + 5, "corpus incomplete: {} binaries", files.len());
    selfcheck(&files);
}

#[test]
fn selfcheck_passes_on_the_ia32_corpus() {
    let dir = fd_testkit::skip_without_corpus!();
    let files: Vec<_> = corpus::binaries(&dir)
        .into_iter()
        .filter(|b| b.tier == Tier::Bin && matches!(b.target, Target::ElfX86 | Target::PeX86))
        .collect();
    if files.is_empty() {
        eprintln!("skipped: no IA-32 bin/ corpus (see scripts/corpus/build.sh --ia32)");
        return;
    }
    selfcheck(&files);
}

fn selfcheck(files: &[CorpusBinary]) {
    let options = RunOptions {
        func: FuncOptions {
            verify: Some(VerifyOptions { equiv_runs: 2, ..VerifyOptions::default() }),
            ..Default::default()
        },
        ..RunOptions::default()
    };
    let mut failures = Vec::new();
    for binary in files {
        let session = open(&binary.path, 0);
        let stats = session.run(&options, &mut fd_pipeline::NullSink::default()).expect("run");
        eprintln!(
            "{}: {} functions, {} instructions, {} verify failures, {} internal errors",
            binary.name,
            stats.functions,
            stats.machine_insts,
            stats.verify_failures(),
            stats.internal_errors()
        );
        assert_eq!(stats.summaries_missing, 0);
        if stats.verify_failures() + stats.internal_errors() > 0 {
            failures.push(binary.name.clone());
        }
    }
    assert!(
        failures.is_empty(),
        "failures in {failures:?} (run `fast-decomp selfcheck` on them for details)"
    );
}

#[test]
fn corpus_output_is_identical_for_1_2_and_6_threads() {
    let dir = fd_testkit::skip_without_corpus!();
    for name in ["bin/sqlite-gcc-O2", "bin/sqlite-pe-O2.exe", "small/m-pe-O2.exe"] {
        let path = dir.join(name);
        let mut reference: Option<String> = None;
        for jobs in [1, 2, 6] {
            let session = open(&path, jobs);
            let mut sink = MemorySink::default();
            let stats = session.run(&RunOptions::default(), &mut sink).expect("run");
            assert_eq!(stats.internal_errors(), 0, "{name}");
            let text = sink.concatenated();
            match &reference {
                None => reference = Some(text),
                Some(first) => assert!(*first == text, "{name}: output with {jobs} threads differs"),
            }
        }
    }
}

/// The source comparisons in docs/IA32-VALIDATION.md protect the printed interface. The
/// verifier alone can compare two versions that both leave out the same part of the interface.
fn check_ia32_text(dir: &Path, binary: &str, name: &str, check: impl Fn(&str, &str)) {
    let path = dir.join("bin").join(binary);
    if !path.is_file() {
        eprintln!("skipped: {binary} missing (see scripts/corpus/build.sh --ia32)");
        return;
    }
    let session = fd_pipeline::open(&path, &Options { jobs: 2, no_debug: true, ..Options::default() })
        .unwrap_or_else(|e| panic!("{}: {e}", path.display()));
    assert_eq!(session.image().arch(), fd_pipeline::Arch::X86);
    let id = session.select(fd_pipeline::Selector::Name(name)).expect("the corpus symbol");
    let options = FuncOptions { verify: Some(VerifyOptions::default()), ..FuncOptions::default() };
    let mut worker = session.new_worker();
    let local = session.decompile_one(id, &mut worker, &options);
    assert_eq!(local.state, fd_pipeline::State::Ok, "{}", local.text);
    check("local", local.text.split_once("\n */\n").expect("function body").1);

    let mut sink = MemorySink::default();
    let stats = session.run(&RunOptions::default(), &mut sink).expect("export");
    assert_eq!(stats.internal_errors(), 0, "{binary}");
    let text = sink.text(id).expect("exported function");
    check("export", text.split_once("\n */\n").expect("function body").1);
}

#[test]
fn ia32_corpus_returns_keep_both_register_words() {
    let dir = fd_testkit::skip_without_corpus!();
    for (binary, name) in
        [("sqlite-gcc-i386-O2", "sqlite3_last_insert_rowid"), ("lua-gcc-i386-O2", "lua_tointegerx")]
    {
        check_ia32_text(&dir, binary, name, |mode, body| {
            let mut count = 0;
            for line in body.lines().map(str::trim).filter(|line| line.starts_with("return ")) {
                count += 1;
                assert!(
                    line.contains("/*eax*/") && line.contains("/*edx*/"),
                    "{name} ({mode}) lost part of the result: {line}\n{body}"
                );
            }
            assert!(count > 0, "{name} ({mode}) lost all returns\n{body}");
        });
    }
}

#[test]
fn ia32_corpus_addressed_argument_is_bound_to_the_caller_input() {
    let dir = fd_testkit::skip_without_corpus!();
    check_ia32_text(&dir, "minigzip-gcc-i386-O2", "uncompress", |mode, body| {
        let args = body
            .lines()
            .find_map(|line| line.split_once(" uncompress(").and_then(|(_, args)| args.strip_suffix(')')))
            .expect("the printed declaration");
        let params: Vec<_> = args.split(',').collect();
        assert_eq!(params.len(), 4, "uncompress ({mode}) lost its fourth parameter\n{body}");
        let fourth = params[3].split_whitespace().last().expect("the fourth parameter");
        assert!(
            body.contains(&format!("&{fourth}")) || body.contains(&format!("= {fourth};")),
            "uncompress ({mode}) lost the fourth parameter's value\n{body}"
        );
    });
}

/// `sqlite3SubqueryColumnTypes`: two paths set the column's affinity to BLOB, through the tests
/// `(m & 1) != 0` and `(m & 2) != 0`; both jump to the block that stores 65. Un-threading once
/// sent each of the two edges to the other test, an endless cycle, and printed the block under
/// `// not reached from the entry:` with every check passing (random states never get past
/// the function's first tests).
#[test]
fn sqlite3_subquery_column_types_reaches_its_blob_affinity() {
    let dir = fd_testkit::skip_without_corpus!();
    let session = open(&dir.join("bin/sqlite-gcc-O2"), 2);
    let id = session.select(fd_pipeline::Selector::Name("sqlite3SubqueryColumnTypes")).expect("select");
    let mut worker = session.new_worker();
    let options = FuncOptions { verify: Some(VerifyOptions::default()), ..FuncOptions::default() };
    let out = session.decompile_one(id, &mut worker, &options);
    let text = out.text;
    assert_eq!(out.state, fd_pipeline::State::Ok, "{text}");
    assert!(!text.contains("not reached from the entry"), "{text}");
    assert!(out.stats.unthread.changed(), "un-threading no longer changes the function: {text}");
    // The store of the BLOB affinity (`pCol->affinity = SQLITE_AFF_BLOB`) is in the body.
    let body = text.split_once("\n */\n").map_or("", |(_, body)| body);
    assert!(body.contains("= 65;"), "{text}");
}
