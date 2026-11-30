//! A linked IA-32 caller must pass the same incoming word to both calls and keep the
//! first result live in ESI across the second call. Compile only the emitted caller, so
//! decompilation of the callee cannot mask a failure at the call site.

#![cfg(all(target_os = "linux", target_arch = "x86_64"))]

use std::io::ErrorKind;
use std::process::Command;

use fd_pipeline::{FuncOptions, Options, Selector, State, VerifyOptions};
use fd_testkit::cc::{CompileError, compile_c};

const CALLEE_ORACLE: &str = r#"
#include <string.h>

static uint32_t rewrite_incoming_word(void *slot, uint32_t mask) {
    uint32_t before;
    memcpy(&before, slot, sizeof before);
    uint32_t after = before ^ mask;
    memcpy(slot, &after, sizeof after);
    return before;
}
"#;

const DRIVER: &str = r#"
#include <inttypes.h>
#include <stdio.h>

int main(void) {
    const uint32_t values[] = {0, 1, 0x7fffffff, 0x80000000, 0xaaaaaaaa, UINT32_MAX};
    for (size_t i = 0; i < sizeof values / sizeof *values; ++i) {
        for (size_t j = 0; j < sizeof values / sizeof *values; ++j) {
            uint32_t mask = values[i], word = values[j];
            uint32_t expected = word + (word ^ mask);
            uint32_t actual = addressed_incoming_word(mask, word);
            if (actual != expected) {
                fprintf(stderr, "mask=%08" PRIx32 " word=%08" PRIx32 ": expected %08" PRIx32
                        ", got %08" PRIx32 "\n", mask, word, expected, actual);
                return 1;
            }
        }
    }
    return 0;
}
"#;

#[test]
fn ia32_addressed_incoming_word_aliases_across_calls() {
    // Link directly to the fixture's callee, without needing a 32-bit libc or runtime.
    let image = match compile_c(
        include_str!("fixtures/ia32_incoming_word.s"),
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
    let id = session.select(Selector::Name("addressed_incoming_word")).expect("the fixture caller");
    let options = FuncOptions { verify: Some(VerifyOptions::default()), ..FuncOptions::default() };
    let mut worker = session.new_worker();
    let result = session.decompile_one(id, &mut worker, &options);
    assert_eq!(result.state, State::Ok, "{}", result.text);

    let unit = [fd_emit::PRELUDE_IA32, CALLEE_ORACLE, result.text, DRIVER].concat();
    let executable = compile_c(&unit, &["-std=gnu11", "-O2", "-fwrapv", "-fno-strict-aliasing"])
        .unwrap_or_else(|err| panic!("{err}\n{}", result.text));
    let output = Command::new(executable).output().expect("run the printed caller");
    assert!(
        output.status.success(),
        "printed caller exited with {}:\n{}\n{}",
        output.status,
        String::from_utf8_lossy(&output.stderr),
        result.text,
    );
}
