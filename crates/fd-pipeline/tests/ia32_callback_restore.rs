//! Linked PE32 caller → worker → indirect callback, made by scripts/fixtures/ia32/build.sh.

use fd_pipeline::{FuncOptions, Options, Selector, State, VerifyOptions};

#[test]
fn ia32_callback_restore_distinguishes_uncertain_and_changed_esi() {
    let path = concat!(env!("CARGO_MANIFEST_DIR"), "/tests/fixtures/pe32-callback-restore.exe");
    let session = fd_pipeline::open(path, &Options { jobs: 2, ..Options::default() }).expect("open PE32");
    let options = FuncOptions { verify: Some(VerifyOptions::default()), ..FuncOptions::default() };
    let decompile = |name| {
        let id = session.select(Selector::Name(name)).expect(name);
        let mut worker = session.new_worker();
        let result = session.decompile_one(id, &mut worker, &options);
        assert_eq!(result.state, State::Ok, "{}", result.text);
        assert!(result.text.contains("callee stack cleanup is unknown"), "{}", result.text);
        result.text.to_owned()
    };

    let uncertain = decompile("caller");
    assert!(uncertain.contains("a1, /*in esi*/ a2 + 1, /*out esi*/"), "{uncertain}");
    assert!(
        uncertain.contains("callee-saved outputs (esi) depend on unknown call stack cleanup"),
        "{uncertain}"
    );

    let changed = decompile("changed");
    assert!(changed.contains("/*out esi*/"), "{changed}");
    assert!(!changed.contains("/*in esi*/"), "{changed}");
    assert!(!changed.contains("callee-saved output"), "{changed}");

    let framed = decompile("framed");
    assert!(!framed.contains("/*out esi*/"), "{framed}");
    assert!(!framed.contains("/*in esi*/"), "{framed}");
    assert!(!framed.contains("callee-saved output"), "{framed}");
    assert!(framed.contains("a2 + 1"), "{framed}");
}
