//! A linked IA-32 fixture with a frame-pointer merge across an unknown initialization call.

#![cfg(all(target_os = "linux", target_arch = "x86_64"))]

use std::io::ErrorKind;
use std::process::Command;

use fd_pipeline::{FuncOptions, Options, Selector, State, VerifyOptions};
use fd_testkit::cc::{CompileError, compile_c};

#[test]
fn ia32_first_stack_read_witness_binds_linked_callers_push() {
    let image = match compile_c(
        include_str!("fixtures/ia32_first_stack_witness.s"),
        &["-m32", "-x", "assembler", "-shared", "-nostdlib", "-Wl,-Bsymbolic"],
    ) {
        Ok(image) => image,
        Err(CompileError::NoCompiler(err)) if err.kind() == ErrorKind::NotFound => {
            eprintln!("skipped: needs a host C compiler");
            return;
        }
        Err(CompileError::Failed(message)) if message.contains("unrecognised emulation mode: elf_i386") => {
            eprintln!("skipped: needs an elf_i386 linker");
            return;
        }
        Err(err) => panic!("link the IA-32 fixture: {err}"),
    };
    let session = fd_pipeline::open(image, &Options { jobs: 1, ..Options::default() }).expect("open");
    let options = FuncOptions { verify: Some(VerifyOptions::default()), ..FuncOptions::default() };
    let mut worker = session.new_worker();
    let callee = session.select(Selector::Name("witness_word")).expect("callee");
    let callee = session.decompile_one(callee, &mut worker, &options);
    assert_eq!(callee.state, State::Ok, "{}", callee.text);
    assert!(callee.summary.params.first_stack_witness, "{}", callee.text);
    assert_eq!(callee.summary.stack_cleanup, None, "{}", callee.text);
    assert!(callee.text.contains("parameters likely"), "{}", callee.text);

    let caller = session.select(Selector::Name("call_witness")).expect("caller");
    let caller = session.decompile_one(caller, &mut worker, &options);
    assert_eq!(caller.state, State::Ok, "{}", caller.text);
    assert!(caller.text.contains("callee stack cleanup is unknown"), "{}", caller.text);
    assert!(caller.text.contains("witness_word(120,"), "{}", caller.text);
    // Compile the emitted caller against an independent description of the fast path only.
    let oracle = "static uint32_t witness_word(uint32_t word, uint32_t object, uint32_t saved_ebp) {\n\
                    return object == 1 && saved_ebp == 0x34 ? word : 0;\n\
                  }\n";
    let driver = "\nint main(void) { return call_witness(1) != (0x78 ^ 1); }\n";
    let unit = [fd_emit::PRELUDE_IA32, oracle, caller.text, driver].concat();
    let executable =
        compile_c(&unit, &["-std=gnu11", "-O2"]).unwrap_or_else(|err| panic!("{err}\n{}", caller.text));
    let status = Command::new(executable).status().expect("run the printed caller");
    assert!(status.success(), "fixture caller exited with {status}\n{}", caller.text);
}
