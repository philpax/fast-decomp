//! A pushed receiver does not identify a register-indirect target or its stack cleanup.

#[allow(dead_code)]
#[path = "../../fd-image/tests/support/synth.rs"]
mod synth;

use fd_pipeline::{FuncOptions, Options, Selector, Session, State, Va, VerifyOptions};
use synth::{PE32_BASE, Pe, PeSection, SCN_CODE};

#[test]
fn ia32_stack_receiver_labels_the_slot_only_when_the_top_word_matches() {
    const ENTRY_RVA: u32 = 0x1000;
    const ENTRY: u64 = (PE32_BASE + ENTRY_RVA) as u64;
    for (preparation, matches) in [
        (&[0x50][..], true),                       // push eax
        (&[0x52][..], false),                      // push edx
        (&[0x50, 0x88, 0x54, 0x24, 1][..], false), // push eax; mov [esp+1], dl
    ] {
        #[rustfmt::skip]
        let mut code = vec![
            0x8b, 0x41, 0x44, // mov eax, [ecx+0x44]  ; receiver
            0x8b, 0x08,       // mov ecx, [eax]       ; vptr
            0x6a, 0x16,       // push 0x16
        ];
        code.extend_from_slice(preparation);
        #[rustfmt::skip]
        code.extend_from_slice(&[
            0x8b, 0x41, 0x34, // mov eax, [ecx+0x34]
            0xff, 0xd0,       // call eax             ; target and purge unknown
            0xc3,             // ret
        ]);
        let call = Va(ENTRY + code.len() as u64 - 3);
        let mut pe = Pe::new32(vec![PeSection::new(".text", ENTRY_RVA, SCN_CODE, code)]);
        pe.entry_rva = ENTRY_RVA;
        let image = fd_image::Image::parse(pe.build()).expect("PE32 fixture");
        let session =
            Session::from_image(image, &Options { jobs: 1, ..Options::default() }, Default::default())
                .expect("open fixture");
        let id = session.select(Selector::Address(Va(ENTRY))).expect("fixture entry");
        assert_eq!(session.program().function(id).call_sites().collect::<Vec<_>>(), [(call, None)]);
        let options = FuncOptions { verify: Some(VerifyOptions::default()), ..FuncOptions::default() };
        let mut worker = session.new_worker();
        let result = session.decompile_one(id, &mut worker, &options);
        assert_eq!(result.state, State::Ok, "{}", result.text);
        assert_eq!(result.summary.stack_cleanup, None, "{}", result.text);
        assert!(
            result
                .diagnostics
                .iter()
                .any(|d| d.va == Some(call) && d.message == "callee stack cleanup is unknown")
        );
        assert!(result.text.contains("/* stack effect unknown */"), "{}", result.text);
        assert_eq!(
            result.text.contains("/* vtable slot +0x34; receiver at [esp] */"),
            matches,
            "{}",
            result.text
        );
        assert!(!result.text.contains("virtual call, resolved"), "{}", result.text);
    }
}
