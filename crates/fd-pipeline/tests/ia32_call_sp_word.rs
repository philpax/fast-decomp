//! Execute the emitted caller, but supply the known callee as a C oracle.

#![cfg(all(target_os = "linux", target_arch = "x86_64"))]

use std::io::ErrorKind;
use std::process::Command;

use fd_core::DiagCode;
use fd_pipeline::{FuncOptions, Options, Selector, State, VerifyOptions};
use fd_testkit::cc::{CompileError, compile_c};

const CALLEE: &str = r#"
static uint32_t sum;
static uint32_t read_top_word(uint32_t word) { sum += word; return word; }
"#;
const DRIVER: &str = r#"
#include <sys/mman.h>

int main(void) {
    // The emitted addresses wrap at 32 bits even though this test runs on a 64-bit host.
    uint32_t *scratch = mmap(0, 4096, PROT_READ | PROT_WRITE,
                             MAP_PRIVATE | MAP_ANONYMOUS | MAP_32BIT, -1, 0);
    if (scratch == MAP_FAILED) return 1;
    if (call_sp_word(scratch + 4, scratch + 3) != 47 || sum != 23 + 47) return 2;
    if (scratch[3] != 23 || scratch[2] != 47) return 3;
    sum = 0;
    if (call_sp_word(scratch + 4, scratch + 9) != 31 || sum != 17 + 31) return 4;
    if (scratch[3] != 17 || scratch[2] != 31 || scratch[9] != 23 || scratch[8] != 47) return 5;
    return 0;
}
"#;

#[test]
fn ia32_call_sp_word_uses_the_overwrite_and_does_not_infer_unknown_reads() {
    let image = match compile_c(
        include_str!("fixtures/ia32_call_sp_word.s"),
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
    let known = session.select(Selector::Name("call_sp_word")).expect("the known caller");
    let known = session.decompile_one(known, &mut worker, &options);
    assert_eq!(known.state, State::Ok, "{}", known.text);
    assert_eq!(known.text.matches("read_top_word(").count(), 2, "{}", known.text);
    assert!(!known.text.contains("__unset("), "{}", known.text);

    let unit = [fd_emit::PRELUDE_IA32, CALLEE, known.text, DRIVER].concat();
    let executable = compile_c(&unit, &["-std=gnu11", "-O2", "-fwrapv", "-fno-strict-aliasing"])
        .unwrap_or_else(|err| panic!("{err}\n{}", known.text));
    let output = Command::new(executable).output().expect("run the printed caller");
    assert!(output.status.success(), "printed caller exited with {}:\n{}", output.status, known.text);

    let unknown = session.select(Selector::Name("call_sp_unknown")).expect("the indirect caller");
    let unknown = session.decompile_one(unknown, &mut worker, &options);
    assert_eq!(unknown.state, State::Ok, "{}", unknown.text);
    assert!(unknown.diagnostics.iter().any(|d| d.code == DiagCode::UnprovenStack), "{}", unknown.text);
    assert!(unknown.text.contains("() /* stack effect unknown */"), "{}", unknown.text);
}
