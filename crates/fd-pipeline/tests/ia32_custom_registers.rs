//! Linked PE32 code with no convention declarations. The assembly and the independent C
//! callees below specify the values the callers must pass.

use fd_ir::RegSet;
use fd_pipeline::{FuncOptions, Options, Selector, State, VerifyOptions};

#[test]
fn ia32_custom_registers_require_positive_use_and_preserve_called_values() {
    let path = concat!(env!("CARGO_MANIFEST_DIR"), "/tests/fixtures/pe32-custom-registers.exe");
    let session = fd_pipeline::open(path, &Options { jobs: 1, ..Options::default() }).expect("open PE32");
    let options = FuncOptions { verify: Some(VerifyOptions::default()), ..FuncOptions::default() };
    let regs = |names: &[&str]| {
        names.iter().fold(RegSet::EMPTY, |mut out, name| {
            out.insert(session.isa().reg_by_name(name).expect(name));
            out
        })
    };
    let decompile = |name| {
        let id = session.select(Selector::Name(name)).expect(name);
        let mut worker = session.new_worker();
        let output = session.decompile_one(id, &mut worker, &options);
        assert_eq!(output.state, State::Ok, "{}", output.text);
        (output.summary, output.text.to_owned())
    };
    let params = |summary: fd_pipeline::Summary| summary.params.registers(session.abi());

    let (summary, text) = decompile("regpair");
    assert_eq!(summary.reads, regs(&["esi", "edi"]));
    assert_eq!(params(summary), summary.reads);
    assert_eq!(summary.params.stack_slots, 0);
    assert!(text.contains("regpair(/*in esi*/ uint32_t a1, /*in edi*/ uint32_t a2)"), "{text}");

    let (one, wrapone) = decompile("wrapone");
    let (two, wraptwo) = decompile("wraptwo");
    for (summary, text, constant) in [(one, &wrapone, 17), (two, &wraptwo, 29)] {
        assert!(summary.reads.is_empty());
        assert!(params(summary).is_empty());
        assert_eq!(summary.params.stack_slots, 1);
        assert!(text.contains(&format!("regpair(/*in esi*/ a1, /*in edi*/ {constant})")), "{text}");
    }

    let (summary, text) = decompile("triplet");
    assert_eq!(summary.reads, regs(&["eax", "esi", "edi"]));
    assert_eq!(params(summary), summary.reads);
    assert!(text.contains("a0@eax, i32 a1@esi, i32 a2@edi"), "{text}");
    let (_, tripuse) = decompile("tripuse");
    assert!(tripuse.contains("triplet(/*in eax*/ 11, /*in esi*/ 13, /*in edi*/ 19)"), "{tripuse}");

    let (summary, text) = decompile("mix");
    assert_eq!(summary.reads, regs(&["eax", "ecx"]));
    assert_eq!(params(summary), summary.reads);
    assert!(text.contains("a0@ecx, i32 a1@stack+0x4, i32 a2@eax"), "{text}");
    let (summary, mixwrap) = decompile("mixwrap");
    assert_eq!(params(summary), regs(&["eax"]));
    assert!(mixwrap.contains("mix(23, 31, /*in eax*/ a1)"), "{mixwrap}");

    // Both conservative reads survive, but the overwritten store and the uncertain
    // saved-register restore do not prove an input. An actual reload that feeds the result does.
    for (name, register) in [("opaque", "esi"), ("scratch", "edi")] {
        let (summary, text) = decompile(name);
        assert!(regs(&[register]).is_subset(&summary.reads), "{text}");
        assert!(params(summary).is_empty(), "{text}");
        assert!(text.contains("callee stack cleanup is unknown"), "{text}");
        assert!(!text.contains("/*in "), "{text}");
    }
    let (summary, text) = decompile("spill");
    assert_eq!(params(summary), regs(&["edi"]), "{text}");

    let (_, text) = decompile("recur");
    assert!(text.contains("recur(__unset(esi))"), "{text}");

    #[cfg(all(target_os = "linux", target_arch = "x86_64"))]
    check_called_values([&wrapone, &wraptwo, &tripuse, &mixwrap]);
}

#[cfg(all(target_os = "linux", target_arch = "x86_64"))]
fn check_called_values(callers: [&str; 4]) {
    use fd_testkit::cc::{CompileError, compile_c};

    let callees = r#"
static uint32_t observed;
static void regpair(uint32_t esi, uint32_t edi) { observed = (esi + 1) + 2 * (edi + 1); }
static void triplet(uint32_t eax, uint32_t esi, uint32_t edi) { observed = eax ? esi + 2 * edi : 0; }
static void mix(uint32_t ecx, uint32_t stack, uint32_t eax) { observed = eax + ecx + stack; }
"#;
    let driver = r#"
int main(void) {
    wrapone(10); if (observed != 47) return 1;
    wraptwo(10); if (observed != 71) return 2;
    tripuse();   if (observed != 51) return 3;
    mixwrap(7); if (observed != 61) return 4;
    return 0;
}
"#;
    let unit =
        [fd_emit::PRELUDE_IA32, callees, callers[0], callers[1], callers[2], callers[3], driver].concat();
    let executable = match compile_c(&unit, &["-std=gnu11", "-O2"]) {
        Ok(executable) => executable,
        Err(CompileError::NoCompiler(err)) if err.kind() == std::io::ErrorKind::NotFound => {
            eprintln!("skipped native comparison: needs a host C compiler");
            return;
        }
        Err(err) => panic!("{err}\n{unit}"),
    };
    let status = std::process::Command::new(executable).status().expect("run the printed fixture callers");
    assert!(status.success(), "fixture caller failed: {status}\n{unit}");
}
