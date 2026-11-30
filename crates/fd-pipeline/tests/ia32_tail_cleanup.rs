//! Linked IA-32 tail exits publish cleanup only from a balanced transfer to proven code.

#![cfg(target_os = "linux")]

use std::process::Command;

use fd_pipeline::{FuncOptions, Options, Selector, State, VerifyOptions};
use fd_testkit::cc::{cc_available, compile_c};

#[test]
fn ia32_tail_cleanup_reaches_callers_only_when_proven() {
    if !cc_available()
        || !Command::new("ld")
            .arg("-V")
            .output()
            .is_ok_and(|o| o.status.success() && String::from_utf8_lossy(&o.stdout).contains("elf_i386"))
    {
        eprintln!("skipped: needs a host C compiler and an elf_i386 linker");
        return;
    }
    let image = compile_c(
        include_str!("fixtures/ia32_tail_cleanup.s"),
        &["-m32", "-x", "assembler", "-shared", "-nostdlib", "-Wl,-Bsymbolic"],
    )
    .expect("link the IA-32 fixture");
    let session = fd_pipeline::open(image, &Options::default()).expect("open");
    let options = FuncOptions { verify: Some(VerifyOptions::default()), ..FuncOptions::default() };
    let mut worker = session.new_worker();
    for (name, cleanup) in [
        ("cdecl_wrapper", Some(0)),
        ("cdecl_caller", Some(0)),
        ("stdcall_wrapper", Some(8)),
        ("agreeing_exits", Some(8)),
        ("stdcall_caller", Some(0)),
        ("conflicting_exits", None),
        ("unbalanced_tail", None),
        ("indirect_tail", None),
        ("cycle_a", None),
        ("cycle_b", None),
    ] {
        let id = session.select(Selector::Name(name)).expect(name);
        let result = session.decompile_one(id, &mut worker, &options);
        assert_eq!(result.state, State::Ok, "{name}: {}", result.text);
        assert_eq!(result.summary.stack_cleanup, cleanup, "{name}: {}", result.text);
        if cleanup.is_some() {
            assert!(result.summary.balanced, "{name}: {}", result.text);
        }
    }
}
