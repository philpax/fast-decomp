//! The pipelined machine summary lets a later call use both pre-pushed words.

#![cfg(target_os = "linux")]

use std::io::ErrorKind;

use fd_pipeline::{FuncOptions, Options, Selector, State, VerifyOptions};
use fd_testkit::cc::{CompileError, compile_c};

#[test]
fn ia32_prepush_keeps_operands_for_the_consumer_not_the_getter() {
    let image = match compile_c(
        include_str!("fixtures/ia32_prepush.s"),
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
    let id = session.select(Selector::Name("prepush_caller")).expect("the caller");
    let mut worker = session.new_worker();
    let options = FuncOptions { verify: Some(VerifyOptions::default()), ..FuncOptions::default() };
    let output = session.decompile_one(id, &mut worker, &options);
    assert_eq!(output.state, State::Ok, "{}", output.text);
    let getter = output.text.find("prepush_getter()").expect(output.text);
    let consumer = output.text.find("prepush_consume(17, 42)").expect(output.text);
    assert!(getter < consumer, "{}", output.text);
}
