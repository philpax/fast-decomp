//! Linked source contracts that differ even when their IA-32 storage flow is the same.

#![cfg(all(target_os = "linux", target_arch = "x86_64"))]

use std::io::ErrorKind;
use std::process::Command;

use fd_pipeline::{FuncOptions, MemorySink, Options, RunOptions, Selector, State, VerifyOptions};
use fd_testkit::cc::{CompileError, compile_c};

#[test]
fn ia32_written_stack_pointer_preserves_eax_without_claiming_sret() {
    let image = match compile_c(
        include_str!("fixtures/ia32_written_stack_pointer.c"),
        &["-m32", "-mno-sse", "-mno-sse2", "-shared", "-nostdlib", "-O2", "-Wl,-Bsymbolic"],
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
    let session = fd_pipeline::open(image, &Options { jobs: 2, ..Options::default() }).expect("open");
    let options = FuncOptions { verify: Some(VerifyOptions::default()), ..FuncOptions::default() };
    let mut worker = session.new_worker();
    let eax = session.abi().int_results.first().copied();
    let mut inspect = |name| {
        let id = session.select(Selector::Name(name)).expect(name);
        let result = session.decompile_one(id, &mut worker, &options);
        assert_eq!(result.state, State::Ok, "{}", result.text);
        (result.summary, result.text.to_owned())
    };
    let note = "storage flow: writes through the pointer in the first stack argument and returns that pointer in EAX";
    let check = |name: &str, summary: fd_analysis::interface::Summary, text: &str| {
        assert!(text.contains(note), "{name}:\n{text}");
        assert_eq!(summary.result.reg, eax, "{text}");
        assert_eq!(summary.result.bits, 32, "{text}");
        assert!(text.contains("[parameters proven; result likely]"), "{text}");
        assert!(!text.contains("return;") && !text.contains("sret"), "{text}");
    };
    let (aggregate, aggregate_text) = inspect("aggregate_result");
    check("aggregate_result", aggregate, &aggregate_text);
    let (buffer, buffer_text) = inspect("explicit_buffer");
    check("explicit_buffer", buffer, &buffer_text);
    assert_eq!(aggregate.result, buffer.result);
    assert_eq!(aggregate.params, buffer.params);
    assert_eq!(aggregate.stack_cleanup, buffer.stack_cleanup);

    for name in ["in_place_buffer", "written_on_both_paths", "buffer_across_call"] {
        let (summary, text) = inspect(name);
        check(name, summary, &text);
    }
    for name in [
        "unwritten_path",
        "return_offset",
        "write_to_other",
        "return_other_on_one_path",
        "return_replaced_slot",
    ] {
        let (_, text) = inspect(name);
        assert!(!text.contains(note), "{name}:\n{text}");
    }

    // Exact return demand sees the only caller ignore EAX, but must keep the observed output.
    let mut sink = MemorySink::default();
    let stats = session.run(&RunOptions { func: options, ..RunOptions::default() }, &mut sink).expect("run");
    assert_eq!(stats.verify_failures(), 0);
    assert_eq!(stats.internal_errors(), 0);
    let private = session.select(Selector::Name("buffer_without_eax_demand")).expect("private callee");
    let private = sink.text(private).expect("private callee text");
    assert!(private.contains(note) && !private.contains("return;"), "{private}");

    // The emitted bodies still write their words to the passed address and return it.
    let driver = "\nstatic uint32_t first[3], second[3], third;\n\
                  int main(void) {\n\
                      if ((uintptr_t)aggregate_result((void *)first) != (uintptr_t)first) return 1;\n\
                      if ((uintptr_t)explicit_buffer((void *)second) != (uintptr_t)second) return 2;\n\
                      if ((uintptr_t)buffer_without_eax_demand(&third) != (uintptr_t)&third) return 3;\n\
                      return first[0] != 3 || first[1] != 5 || first[2] != 7\n\
                          || second[0] != 3 || second[1] != 5 || second[2] != 7 || third != 3;\n\
                  }\n";
    let unit = [fd_emit::PRELUDE_IA32, &aggregate_text, &buffer_text, private, driver].concat();
    let executable = compile_c(&unit, &["-std=gnu11", "-O2", "-fno-pie", "-no-pie"])
        .unwrap_or_else(|err| panic!("{err}\n{unit}"));
    let status = Command::new(executable).status().expect("run the emitted fixture functions");
    assert!(status.success(), "{status}\n{unit}");
}
