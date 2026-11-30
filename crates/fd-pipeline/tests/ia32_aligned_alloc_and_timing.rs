//! PE32 call shapes from the allocator and timing helpers, isolated in a linked fixture.

use fd_ir::RegSet;
use fd_pipeline::{FuncOptions, Options, Selector, State, VerifyOptions};
use fd_x86::regs::RSI;

fn check_imports(trusted: bool) {
    let (variant, crt, kernel) = if trusted {
        ("trusted", "MSVCR80.dll", "KERNEL32.dll")
    } else {
        ("foreign", "foreign-crt.dll", "foreign-kernel.dll")
    };
    let path =
        format!("{}/tests/fixtures/pe32-aligned-alloc-and-timing-{variant}.exe", env!("CARGO_MANIFEST_DIR"));
    let session = fd_pipeline::open(path, &Options { jobs: 1, ..Options::default() }).expect("open PE32");
    let options = FuncOptions { verify: Some(VerifyOptions::default()), ..FuncOptions::default() };
    let mut worker = session.new_worker();
    let saved = RegSet::from_regs(&[RSI]);
    for (name, library, sites) in [
        ("aligned_alloc_leaf", crt, &[(14, "_aligned_malloc")][..]),
        ("timing_leaf", kernel, &[(7, "QueryPerformanceFrequency"), (18, "QueryPerformanceCounter")]),
    ] {
        let id = session.select(Selector::Name(name)).expect(name);
        let entry = session.program().function(id).entry();
        let result = session.decompile_one(id, &mut worker, &options);
        let text = &result.text;
        assert_eq!(result.state, State::Ok, "{text}");
        for &(offset, export) in sites {
            let site = entry.checked_add(offset).unwrap();
            let index = session.program().import_at(site).expect("import at the call instruction");
            let import = session.image().import_by_index(index).expect("image import");
            assert_eq!((import.library, import.name), (library, export));
            let unknown = result
                .diagnostics
                .iter()
                .any(|d| d.va == Some(site) && d.message == "callee stack cleanup is unknown");
            assert_eq!(unknown, !trusted, "{text}");
        }
        assert_eq!(result.summary.balanced, trusted, "{text}");
        assert_eq!(result.summary.stack_cleanup, trusted.then_some(4), "{text}");
        if trusted {
            assert_eq!(result.summary.stack_bytes, 4, "{text}");
            assert_eq!(result.summary.preserved(saved), saved, "{text}");
            let args = |call| {
                let (_, after_name) = text.split_once(call).expect("import call");
                after_name.split_once(");").expect("call statement").0.split(", ").collect::<Vec<_>>()
            };
            if library == crt {
                let alloc = args("_aligned_malloc(");
                assert_eq!(alloc.len(), 2, "{text}");
                assert_eq!(alloc[1], "16", "{text}");
            } else {
                let frequency = args("QueryPerformanceFrequency(");
                assert_eq!(frequency.len(), 1, "{text}");
                assert_eq!(args("QueryPerformanceCounter("), frequency, "{text}");
            }
            assert!(!text.contains("__unset"), "{text}");
        }
    }

    if trusted {
        let id = session.select(Selector::Name("alloc_and_time")).expect("direct caller");
        let result = session.decompile_one(id, &mut worker, &options);
        let text = &result.text;
        assert_eq!(result.state, State::Ok, "{text}");
        assert!(result.summary.balanced, "{text}");
        assert_eq!(result.summary.stack_cleanup, Some(0), "{text}");
        assert_eq!(result.summary.stack_bytes, 8, "{text}");
        assert_eq!(result.summary.preserved(saved), saved, "{text}");
    }
}

#[test]
fn ia32_aligned_alloc_and_timing_imports_prove_leaf_and_caller_stack_summaries() {
    check_imports(true);
}

#[test]
fn ia32_aligned_alloc_and_timing_exports_from_wrong_dlls_leave_cleanup_unknown() {
    check_imports(false);
}
