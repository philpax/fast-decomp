//! The unnamed PE32 comparison gets a call contract only when its mismatch cannot return.

use fd_image::Image;
use fd_pipeline::{FuncOptions, IrStage, Options, Selector, Session, State, TextOptions, VerifyOptions};

const FIXTURE: &[u8] = include_bytes!("fixtures/pe32-cookie-check.exe");

fn open(bytes: Vec<u8>) -> Session {
    let image = Image::parse(bytes).expect("PE32 fixture");
    let cookie = image.security_cookie().expect("load-config cookie");
    assert_eq!(image.read_u32(cookie), Some(0x1234_5678));
    Session::from_image(image, &Options { jobs: 1, ..Options::default() }, Default::default())
        .expect("open fixture")
}

fn check_caller(session: &Session, name: &str, recognised: bool) {
    let id = session.select(Selector::Name(name)).expect(name);
    // In each frame-based caller the first 12 bytes set up EBP and the three live GPRs.
    let site = session.program().function(id).entry().checked_add(12).unwrap();
    let mut worker = session.new_worker();
    let mut ir = String::new();
    let text = TextOptions { addresses: true };
    session.ir_text(id, IrStage::Lifted, text, &mut worker, &mut ir).expect("lift caller");
    let call = ir.lines().find(|line| line.contains(" = call ")).expect("lifted call");
    assert_eq!(call.contains("[ecx, esp] -> {}"), recognised, "{ir}");
    assert!(!call.contains("noreturn"), "{ir}");

    let options = FuncOptions { verify: Some(VerifyOptions::default()), text };
    let result = session.decompile_one(id, &mut worker, &options);
    let text = result.text;
    assert_eq!(result.state, State::Ok, "{text}");
    let unknown = result
        .diagnostics
        .iter()
        .any(|d| d.va == Some(site) && d.message == "callee stack cleanup is unknown");
    assert_eq!(unknown, !recognised, "{text}");
    if recognised {
        let call = text.lines().find(|line| line.starts_with("    sub_")).expect("emitted call");
        assert!(call.contains("(v3);"), "{text}");
        assert!(!text.contains("P9") && !text.contains("__unset"), "{text}");
        assert!(result.summary.balanced, "{text}");
        assert_eq!(result.summary.stack_bytes, 16, "{text}");
        // Values in EAX, ECX, and EDX survive; [esp + 20] still reads argument four.
        assert!(text.contains("return v4 + v3 + v2 + v1;"), "{text}");
    }
}

#[test]
fn ia32_static_cookie_check_contract_requires_the_exact_passing_body_and_nonreturning_failure() {
    let session = open(FIXTURE.to_vec());
    check_caller(&session, "checked", true);
    for name in ["wrong_cookie", "returns_on_failure", "changes_on_pass"] {
        check_caller(&session, name, false);
    }
}

#[test]
fn ia32_static_cookie_failure_refuses_termination_imports_from_an_untrusted_library() {
    let mut bytes = FIXTURE.to_vec();
    let dll = b"KERNEL32.dll\0";
    let at = bytes.windows(dll.len()).position(|name| name == dll).expect("fixture import DLL");
    bytes[at..at + dll.len()].copy_from_slice(b"UNTRUSTD.dll\0");
    check_caller(&open(bytes), "checked", false);
}
