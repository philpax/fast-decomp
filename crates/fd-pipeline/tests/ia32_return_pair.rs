//! Linked IA-32 functions with local pair evidence, forwarded pairs and a high word known
//! only from a caller's use. The printed pair code is also compiled and run on the host.

#![cfg(target_os = "linux")]

use std::process::Command;

use fd_pipeline::{FuncOptions, MemorySink, Options, RunOptions, Selector, State, VerifyOptions};
use fd_testkit::cc::compile_c;

#[test]
fn ia32_returns_preserve_and_project_both_words() {
    if !Command::new("ld")
        .arg("-V")
        .output()
        .is_ok_and(|o| o.status.success() && String::from_utf8_lossy(&o.stdout).contains("elf_i386"))
        || !fd_testkit::cc::cc_available()
    {
        eprintln!("skipped: needs a host C compiler and an elf_i386 linker");
        return;
    }
    let image = compile_c(
        include_str!("fixtures/ia32_return_pair.s"),
        &["-m32", "-x", "assembler", "-shared", "-nostdlib", "-Wl,-Bsymbolic"],
    )
    .expect("link the IA-32 fixture");
    let session = fd_pipeline::open(image, &Options { jobs: 2, ..Options::default() }).expect("open");
    let options = FuncOptions { verify: Some(VerifyOptions::default()), ..FuncOptions::default() };
    let id = |name| session.select(Selector::Name(name)).expect(name);
    let local = |name| {
        let mut worker = session.new_worker();
        let result = session.decompile_one(id(name), &mut worker, &options);
        assert_eq!(result.state, State::Ok, "{}", result.text);
        result.text.to_owned()
    };
    let pair = |text: &str, name| {
        assert!(text.contains(&format!("__regs_t {name}(")), "{text}");
    };
    let pack = |text: &str| {
        assert!(text.contains("return __regs(/*eax*/ ") && text.contains(", /*edx*/ "), "{text}");
    };
    let project_both = |text: &str, callee| {
        assert!(text.contains(&format!("__unpack_regs({callee}(")), "{text}");
        assert!(!text.contains("/*out edx*/"), "{text}");
    };
    let scalar = |text: &str, name| {
        assert!(text.contains(&format!("uint32_t {name}(")), "{text}");
    };

    let load = local("load_words");
    pair(&load, "load_words");
    pack(&load);
    let mut worker = session.new_worker();
    let result = session.decompile_one(id("load_words"), &mut worker, &options);
    let json = fd_pipeline::decompile_json(&session, &result);
    assert!(json.split_whitespace().collect::<String>().contains(r#""locations":["eax","edx"]"#));
    let forward = local("forward_words");
    pair(&forward, "forward_words");
    pack(&forward);
    project_both(&forward, "load_words");
    let tail = local("tail_words");
    pair(&tail, "tail_words");
    assert!(tail.contains("return load_words("), "{tail}");
    let high = local("use_high_word");
    assert!(high.contains("/*out edx*/"), "{high}");
    scalar(&local("constant_words"), "constant_words");
    scalar(&local("scratch_high_word"), "scratch_high_word");

    let mut sink = MemorySink::default();
    let stats = session.run(&RunOptions { func: options, ..RunOptions::default() }, &mut sink).expect("run");
    assert_eq!(stats.verify_failures(), 0);
    let text = |name| sink.text(id(name)).expect(name);
    pair(text("load_words"), "load_words");
    pack(text("load_words"));
    pair(text("forward_words"), "forward_words");
    project_both(text("use_both_words"), "forward_words");
    assert!(text("use_low_word").contains(".reg[0]"), "{}", text("use_low_word"));
    pair(text("constant_words"), "constant_words");
    pair(text("forward_constant_words"), "forward_constant_words");
    project_both(text("forward_constant_words"), "constant_words");
    assert!(text("use_high_word").contains(".reg[1]"), "{}", text("use_high_word"));
    pair(text("other_forward_words"), "other_forward_words");
    project_both(text("other_forward_words"), "constant_words");
    assert!(text("use_low_of_other").contains(".reg[0]"), "{}", text("use_low_of_other"));
    scalar(text("scratch_high_word"), "scratch_high_word");

    let mut unit = fd_emit::PRELUDE_IA32.to_owned();
    for name in [
        "load_words",
        "forward_words",
        "tail_words",
        "use_both_words",
        "use_low_word",
        "constant_words",
        "forward_constant_words",
        "use_high_word",
        "other_forward_words",
        "use_low_of_other",
        "scratch_high_word",
    ] {
        unit.push_str(text(name));
    }
    unit.push_str(
        "\nint main(void) {\n\
        __regs_t a = load_words(1, 1), b = forward_words(0, 0x80000000), c = tail_words(9, 10);\n\
        return (a.reg[0] != 1 || a.reg[1] != 1 || b.reg[0] != 0 || b.reg[1] != 0x80000000\n\
                || c.reg[0] != 9 || c.reg[1] != 10 || use_both_words() != 12\n\
                || use_low_word() != 8 || use_high_word() != 0x80000000 || use_low_of_other() != 8\n\
                || scratch_high_word(123) != 19);\n\
        }\n",
    );
    let executable = compile_c(&unit, &["-std=gnu11", "-O2"]).unwrap_or_else(|e| panic!("{e}\n{unit}"));
    assert!(Command::new(executable).status().expect("run the printed code").success());
}
