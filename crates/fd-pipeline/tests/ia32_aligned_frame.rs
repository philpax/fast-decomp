//! Linked dual-base IA-32 frames: separate entry and aligned locals, without guessing aliases.

#![cfg(all(target_os = "linux", target_arch = "x86_64"))]

use std::process::Command;

use fd_pipeline::{FuncOptions, IrStage, Options, Selector, State, TextOptions, VerifyOptions};
use fd_testkit::cc::{cc_available, compile_c};

#[test]
fn ia32_aligned_leaf_recovery_keeps_unproven_memory() {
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
        include_str!("fixtures/ia32_aligned_frame.s"),
        &["-m32", "-x", "assembler", "-static", "-nostdlib", "-no-pie", "-Wl,--build-id=none"],
    )
    .expect("link the IA-32 fixture");
    match Command::new(&image).status() {
        Ok(status) => assert!(status.success(), "native aligned-frame oracle: {status}"),
        Err(err) if err.raw_os_error() == Some(8) => eprintln!("native oracle skipped: no IA-32 execution"),
        Err(err) => panic!("run native aligned-frame oracle: {err}"),
    }

    let session = fd_pipeline::open(image, &Options { jobs: 1, ..Options::default() }).expect("open");
    let options = FuncOptions { verify: Some(VerifyOptions::default()), ..FuncOptions::default() };
    let mut worker = session.new_worker();
    for (name, loads, stores) in [
        ("aligned_leaf", 1, 0), // Only the incoming word, no copied return address or saved EBP.
        ("aligned_clobber", 2, 0), // Reload through replaced EBP, not the original aligned local.
        ("aligned_escape", 4, 4), // The aligned address is stored through an incoming pointer.
        ("aligned_indexed", 4, 4), // The indexed load may reach either of the aligned stores.
        ("aligned_overlap", 1, 2), // Entry and aligned storage can alias at some entry alignments.
        ("aligned_effects", 7, 7), // FS and GS effects, the cookie and the indirect call stay.
    ] {
        let id = session.select(Selector::Name(name)).expect(name);
        let mut ir = String::new();
        session.ir_text(id, IrStage::Analyzed, TextOptions::default(), &mut worker, &mut ir).expect(name);
        assert_eq!(ir.matches(" = load ").count(), loads, "{name}: {ir}");
        assert_eq!(ir.matches("\n  store ").count(), stores, "{name}: {ir}");
        let result = session.decompile_one(id, &mut worker, &options);
        assert_eq!(result.state, State::Ok, "{name}: {}", result.text);
        assert_eq!(result.summary.stack_cleanup, Some(4), "{name}: {}", result.text);
        match name {
            "aligned_leaf" => {
                assert!(result.text.contains("return a1 + 19;"), "{}", result.text);
                assert!(!result.text.contains("ret_addr"), "{}", result.text);
                assert!(!ir.contains("entryreg ebp"), "{ir}");
            }
            "aligned_clobber" => assert!(result.text.contains("(a1 - 4)"), "{}", result.text),
            "aligned_effects" => {
                for effect in ["entryreg fs_base", "entryreg gs_base", " = xor ", " = call "] {
                    assert!(ir.contains(effect), "missing {effect}: {ir}");
                }
                assert!(result.text.contains("callee stack cleanup is unknown"), "{}", result.text);
            }
            _ => {}
        }
    }
}
