//! Win32 calls resume with the caller's stack only when the imported callee's cleanup is known.

use fd_pipeline::{FuncOptions, Options, Selector, State, VerifyOptions};

fn check_import_cleanup(fixture: &str, library: &str, known: bool) {
    let path = format!("{}/tests/fixtures/{fixture}.exe", env!("CARGO_MANIFEST_DIR"));
    let session = fd_pipeline::open(path, &Options { jobs: 1, ..Options::default() }).expect("open PE32");
    let options = FuncOptions { verify: Some(VerifyOptions::default()), ..FuncOptions::default() };
    let mut worker = session.new_worker();
    for (name, import_name) in [("slot_free", "free"), ("thunk_malloc", "malloc")] {
        let id = session.select(Selector::Name(name)).expect(name);
        // The first instruction in each caller is a four-byte push.
        let site = session.program().function(id).entry().checked_add(4).unwrap();
        let index = session.program().import_at(site).expect("call import identity");
        let import = session.image().import_by_index(index).expect("image import");
        assert_eq!((import.library, import.name), (library, import_name));

        let result = session.decompile_one(id, &mut worker, &options);
        assert_eq!(result.state, State::Ok, "{}", result.text);
        let unknown = result
            .diagnostics
            .iter()
            .any(|d| d.va == Some(site) && d.message == "callee stack cleanup is unknown");
        assert_eq!(unknown, !known, "{}", result.text);
        assert_eq!(result.summary.balanced, known, "{}", result.text);
        if known {
            // The caller reads its second incoming word only after the call returns.
            assert_eq!(result.summary.stack_bytes, 8, "{}", result.text);
        }
    }
}

#[test]
fn ia32_ucrt_heap_slot_and_thunk_resume_on_the_callers_stack() {
    check_import_cleanup("pe32-import-cleanup-ucrt", "api-ms-win-crt-heap-l1-1-0.dll", true);
}

#[test]
fn ia32_same_names_in_an_untrusted_dll_do_not_set_stack_cleanup() {
    check_import_cleanup("pe32-import-cleanup-untrusted", "untrusted.dll", false);
}

#[test]
fn ia32_msvcr80_heap_slot_and_thunk_resume_on_the_callers_stack() {
    check_import_cleanup("pe32-import-moving-esp", "MSVCR80.dll", true);
}

#[test]
fn ia32_winapi_purges_keep_moving_esp_reads_and_arguments_distinct() {
    let path = concat!(env!("CARGO_MANIFEST_DIR"), "/tests/fixtures/pe32-import-moving-esp.exe");
    let session = fd_pipeline::open(path, &Options { jobs: 1, ..Options::default() }).expect("open PE32");
    let options = FuncOptions { verify: Some(VerifyOptions::default()), ..FuncOptions::default() };
    let id = session.select(Selector::Name("event_frame")).expect("event_frame");
    let mut worker = session.new_worker();
    let result = session.decompile_one(id, &mut worker, &options);
    let text = &result.text;
    assert_eq!(result.state, State::Ok, "{text}");
    assert!(result.summary.balanced, "{text}");
    assert_eq!(result.summary.stack_bytes, 4, "{text}");
    assert!(!text.contains("stack effect unknown"), "{text}");
    assert!(!text.contains("__unset"), "{text}");

    let args = |name| {
        let (_, after_name) = text.split_once(name).expect("import name in body");
        after_name.split_once(");").expect("call statement").0.split(", ").collect::<Vec<_>>()
    };
    let init = args("InitializeSecurityDescriptor(");
    assert_eq!(init.len(), 2, "{text}");
    assert_eq!(init[1], "1", "{text}");
    assert_eq!(args("SetSecurityDescriptorDacl("), [init[0], "1", "0", "0"], "{text}");
    let event = args("CreateEventA(");
    assert_eq!(event.len(), 4, "{text}");
    assert_ne!(event[0], init[0], "{text}");
    assert_eq!(&event[1..3], ["1", "0"], "{text}");
    assert!(text.contains(&format!("{} = (void *)a1;", event[3])), "{text}");
}

#[test]
fn ia32_critical_sections_balance_and_preserve_a_prepared_unread_purge_word() {
    let path = concat!(env!("CARGO_MANIFEST_DIR"), "/tests/fixtures/pe32-import-moving-esp.exe");
    let session = fd_pipeline::open(path, &Options { jobs: 1, ..Options::default() }).expect("open PE32");
    let options = FuncOptions { verify: Some(VerifyOptions::default()), ..FuncOptions::default() };
    let mut worker = session.new_worker();
    let target = session.select(Selector::Name("critical_section_target")).expect("target");
    let entry = session.program().function(target).entry();
    for (offset, name) in [(4, "EnterCriticalSection"), (14, "LeaveCriticalSection")] {
        let site = entry.checked_add(offset).unwrap();
        let index = session.program().import_at(site).expect("import at the call instruction");
        let import = session.image().import_by_index(index).expect("image import");
        assert_eq!((import.library, import.name), ("KERNEL32.dll", name));
    }

    let callee = session.decompile_one(target, &mut worker, &options);
    let text = &callee.text;
    assert_eq!(callee.state, State::Ok, "{text}");
    assert!(callee.summary.balanced, "{text}");
    assert_eq!(callee.summary.stack_cleanup, Some(12), "{text}");
    assert_eq!(callee.summary.stack_bytes, 8, "{text}");
    assert_eq!(callee.summary.params.stack_slots, 2, "{text}");
    let import_arg = |name| {
        let (_, args) = text.split_once(name).expect("import call");
        args.split_once(");").expect("void call statement").0
    };
    let arg = import_arg("EnterCriticalSection(");
    assert!(!arg.contains(',') && !arg.contains("__unset"), "{text}");
    assert_eq!(import_arg("LeaveCriticalSection("), arg, "{text}");

    let caller = session.select(Selector::Name("critical_section_caller")).expect("caller");
    let caller = session.decompile_one(caller, &mut worker, &options);
    let text = &caller.text;
    assert_eq!(caller.state, State::Ok, "{text}");
    assert!(caller.summary.balanced, "{text}");
    assert_eq!(caller.summary.stack_cleanup, Some(0), "{text}");
    assert!(!text.contains("stack effect unknown"), "{text}");
    let (_, args) = text.split_once("critical_section_target(").expect("direct call");
    let args = args.split_once(')').expect("argument list").0.split(", ").collect::<Vec<_>>();
    assert_eq!(args.len(), 3, "{text}");
    assert_eq!(&args[1..], ["19", "77"], "{text}");
}
