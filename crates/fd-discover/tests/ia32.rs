//! Discovery on linked IA-32 images, with byte-level CFG and table expectations.

mod support;

use fd_core::{BlockEnd, EntryEncoding, Va};
use fd_discover::{Source, Thunk};
use fd_image::{Arch, HintSource, Image, Pe32CxxCatch};
use iced_x86::code_asm::*;
use support::{
    DATA, RODATA, Setup, TEXT, asm32, check_graphs, ends, graph_at, mini_elf32, run_entries, run_setup,
};

#[test]
fn ia32_cfg_with_call_next_and_stack_frame() {
    let code = [
        0x55, // push ebp
        0x89, 0xe5, // mov ebp,esp
        0x8b, 0x45, 0x08, // mov eax,[ebp+8]
        0x40, // inc eax (not a REX prefix)
        0xe8, 0, 0, 0, 0,    // call next (get PC)
        0x59, // pop ecx
        0x75, 0x02, // jne +2
        0xc9, 0xc3, // leave; ret
        0xc9, 0xc2, 0x08, 0x00, // leave; ret 8
    ];
    let image = mini_elf32(&code, &[], &[], TEXT);
    assert_eq!(image.arch(), Arch::X86);
    let program = run_entries(&image, &[]);
    let graph = graph_at(&program, TEXT);
    assert_eq!(
        ends(&graph),
        [(TEXT, BlockEnd::CondJump), (TEXT + 15, BlockEnd::Return), (TEXT + 17, BlockEnd::Return)]
    );
    assert_eq!(program.functions().len(), 1);
    assert_eq!(program.functions().next().unwrap().call_sites().collect::<Vec<_>>(), [(Va(TEXT + 7), None)]);
    assert!(check_graphs(&image, &program).contains(&(TEXT + 7)));
}

#[test]
fn ia32_operand_size_override_keeps_unsupported_transfers_unknown() {
    for bytes in [
        &[0x66, 0xe8, 0x01, 0x00, 0xc3, 0xc3][..], // call rel16
        &[0x66, 0xff, 0xd0, 0xc3],                 // call ax
        &[0x66, 0xc3],                             // ret (16-bit)
    ] {
        let image = mini_elf32(bytes, &[], &[], TEXT);
        let program = run_entries(&image, &[]);
        let graph = graph_at(&program, TEXT);
        assert_eq!(ends(&graph), [(TEXT, BlockEnd::Unknown)]);
        assert_eq!(program.functions().next().unwrap().call_sites().len(), 0);
    }
}

#[test]
fn ia32_call_cleanup_unknown_does_not_cut_fallthrough() {
    let code = [
        0x6a, 0x07, // push 7
        0xe8, 1, 0, 0, 0,    // call callee (pops 4)
        0xc3, // separate entry, reached with the caller's stack after cleanup
        0xc2, 4, 0, // callee: ret 4
    ];
    let image = mini_elf32(&code, &[], &[], TEXT);
    let program = run_entries(&image, &[TEXT + 7]);
    assert_eq!(ends(&graph_at(&program, TEXT)), [(TEXT, BlockEnd::FallOut { target: Va(TEXT + 7) })]);
    assert_eq!(ends(&graph_at(&program, TEXT + 8)), [(TEXT + 8, BlockEnd::Return)]);
    assert_eq!(program.stats().exits_depth_unknown, 1);
}

#[test]
fn ia32_call_next_is_not_a_noreturn_call() {
    let image = mini_elf32(&[0xe8, 0, 0, 0, 0, 0x58, 0xc3], &[], &[], TEXT);
    let program = run_entries(&image, &[TEXT + 5]);
    assert_eq!(ends(&graph_at(&program, TEXT)), [(TEXT, BlockEnd::FallOut { target: Va(TEXT + 5) })]);
    assert_eq!(program.stats().exits_on_frame, 1);
}

#[test]
fn ia32_readonly_absolute_slot_and_pointer_scan() {
    let mut code = [0xcc; 0x21];
    code[..7].copy_from_slice(&[0xff, 0x15, 0, 0, 0x50, 0, 0xc3]); // call [RODATA]; ret
    code[0x10] = 0xc3;
    code[0x20] = 0xc3;
    let slots = dwords(&[TEXT + 0x10, TEXT + 0x20]);
    let image = mini_elf32(&code, &slots, &[], TEXT);
    let program = run_setup(&image, Setup { gaps: false, ..Setup::default() });
    let caller = program.function(program.function_at(Va(TEXT)).unwrap());
    assert_eq!(caller.call_sites().collect::<Vec<_>>(), [(Va(TEXT), Some(Va(TEXT + 0x10)))]);
    assert_eq!(program.function(program.function_at(Va(TEXT + 0x20)).unwrap()).source(), Source::Pointer);
}

#[test]
fn ia32_pe32_absolute_import_jumps_and_hotpatch() {
    let mut code = [0xcc; 0x44];
    // A Win64 fact about EDX would incorrectly cut the first call before its continuation.
    code[..13].copy_from_slice(&[0x40, 0xba, 1, 0, 0, 0, 0xff, 0x15, 0x50, 0x20, 0x40, 0, 0xc3]);
    code[0x20..0x2a].copy_from_slice(&[0xf3, 0x0f, 0x1e, 0xfb, 0xff, 0x25, 0x54, 0x20, 0x40, 0]);
    code[0x30..0x36].copy_from_slice(&[0xe8, 0xeb, 0xff, 0xff, 0xff, 0xc3]); // call ENDBR32 thunk
    code[0x40..].copy_from_slice(&[0x8b, 0xff, 0x40, 0xc3]); // mov edi,edi; inc eax; ret
    let image = Image::parse(pe32_import_file(&code)).expect("PE32 loads");
    let program = run_setup(&image, Setup { entries: &[TEXT + 0x30], ..Setup::default() });
    let import_at = |offset| {
        let index = program.import_at(Va(TEXT + offset)).unwrap();
        image.imports().nth(index as usize).unwrap().name
    };
    assert_eq!(ends(&graph_at(&program, TEXT)), [(TEXT, BlockEnd::Return)]);
    assert_eq!(import_at(6), "RaiseException");
    assert_eq!(import_at(0x24), "ExitProcess");
    assert_eq!(import_at(0x30), "ExitProcess");
    assert_eq!(ends(&graph_at(&program, TEXT + 0x30)), [(TEXT + 0x30, BlockEnd::NoReturnCall)]);
    let thunk = program.function(program.function_at(Va(TEXT + 0x20)).unwrap());
    assert_eq!(thunk.thunk_import(), program.import_at(Va(TEXT + 0x24)));
    check_graphs(&image, &program);
    assert!(program.function_at(Va(TEXT + 0x40)).is_some());
    assert!(program.function_at(Va(TEXT + 0x42)).is_none());
}

#[test]
fn ia32_elf32_pic_plt_import() {
    use std::{fs, process::Command};

    let supported = |tool: &str, flag: &str, needed: &str| {
        Command::new(tool).arg(flag).output().is_ok_and(|out| {
            String::from_utf8_lossy(&out.stdout).contains(needed)
                || String::from_utf8_lossy(&out.stderr).contains(needed)
        })
    };
    if !supported("as", "--version", "GNU assembler") || !supported("ld", "-V", "elf_i386") {
        eprintln!("skipped: needs GNU binutils with elf_i386 support");
        return;
    }
    let dir = std::env::temp_dir().join(format!("fd-discover-pic32-{}", std::process::id()));
    fs::create_dir_all(&dir).unwrap();
    let src = concat!(env!("CARGO_MANIFEST_DIR"), "/tests/fixtures/pic32.s");
    for (tool, args) in [
        ("as", &["--32", src, "-o", "pic32.o"][..]),
        ("ld", &["-m", "elf_i386", "-shared", "pic32.o", "-o", "pic32.so"][..]),
    ] {
        let out = Command::new(tool).args(args).current_dir(&dir).output().unwrap();
        assert!(out.status.success(), "{tool}: {}", String::from_utf8_lossy(&out.stderr));
    }
    let image = Image::parse(fs::read(dir.join("pic32.so")).unwrap()).unwrap();
    fs::remove_dir_all(dir).unwrap();
    let (stub, import) = image.import_stubs().next().expect("ELF32 PLT stub");
    assert_eq!(import.name, "external32");
    assert!(image.bytes_from(stub).unwrap().starts_with(&[0xff, 0xa3])); // jmp [ebx+disp32]
    let program = run_setup(&image, Setup { gaps: false, pointers: false, ..Setup::default() });
    let thunk = program.function(program.function_at(Va(stub)).unwrap());
    let index = thunk.thunk_import().expect("discovery recognized PIC PLT entry transfer");
    assert_eq!(program.import_at(Va(stub)), Some(index));
    assert_eq!(ends(&graph_at(&program, stub)), [(stub, BlockEnd::TailCall { target: None })]);
    let caller = program.functions().find(|f| f.name() == Some("probe32")).unwrap();
    let calls: Vec<_> = caller.call_sites().collect();
    assert_eq!(calls.len(), 2);
    assert_eq!(calls[0].1, None); // call next
    assert_eq!(calls[1].1, Some(Va(stub)));
    assert_eq!(program.import_at(calls[1].0), Some(index));
    check_graphs(&image, &program);
}

const THIS_ADJUST_TARGET: u64 = TEXT + 0x20;

fn pe32_this_adjust_image(body: &[u8], target_body: &[u8]) -> Image {
    let mut code = body.to_vec();
    code.resize((THIS_ADJUST_TARGET - TEXT) as usize, 0xcc);
    code.extend_from_slice(target_body);
    Image::parse(pe32_import_file(&code)).unwrap()
}

#[test]
fn ia32_pe32_this_adjust_thunk_preserves_tail_transfer() {
    for (body, delta) in [
        (&[0x83, 0xe9, 0x24, 0xe9, 0x18, 0, 0, 0][..], -0x24), // sub ecx,0x24; jmp rel32
        (&[0x81, 0xe9, 0x9c, 0, 0, 0, 0xe9, 0x15, 0, 0, 0], -0x9c), // sub ecx,0x9c; jmp rel32
        (&[0x83, 0xc1, 0x24, 0xeb, 0x1b], 0x24),               // add ecx,0x24; jmp rel8
        (&[0x83, 0xc1, 0xdc, 0xeb, 0x1b], -0x24),              // add ecx,-0x24 (sign-extended imm8)
        (&[0x83, 0xe9, 0xdc, 0xeb, 0x1b], 0x24),               // sub ecx,-0x24 (sign-extended imm8)
        (&[0x81, 0xe9, 0, 0, 0, 0x80, 0xeb, 0x18], i32::MIN),  // sub ecx,0x80000000 (wraps in 32 bits)
    ] {
        let target = Va(THIS_ADJUST_TARGET);
        let image = pe32_this_adjust_image(body, &[0xc2, 4, 0]); // target: ret 4
        let program = run_entries(&image, &[target.0]);
        let id = program.function_at(Va(TEXT)).unwrap();
        let function = program.function(id);
        assert_eq!(function.thunk(), Some(Thunk::ThisAdjust { target, delta }), "{body:02x?}");
        assert_eq!(function.code_size(), body.len() as u64);
        assert_eq!(ends(&graph_at(&program, TEXT)), [(TEXT, BlockEnd::TailCall { target: Some(target) })]);
        let [edge] = program.callees(id) else { panic!("expected one call-graph edge") };
        assert!(edge.is_tail());
        assert_eq!(edge.function(), program.function_at(target).unwrap());
        assert_eq!(ends(&graph_at(&program, target.0)), [(target.0, BlockEnd::Return)]);
        check_graphs(&image, &program);
    }
}

#[test]
fn ia32_pe32_this_adjust_thunk_rejects_other_bodies() {
    for (label, body) in [
        ("partial CX", &[0x66, 0x83, 0xe9, 0x24, 0xeb, 0x1a][..]),
        ("wrong register", &[0x83, 0xea, 0x24, 0xeb, 0x1b]), // sub edx,0x24
        ("register delta", &[0x29, 0xc1, 0xeb, 0x1c]),       // sub ecx,eax
        ("extra instruction", &[0x40, 0x83, 0xe9, 0x24, 0xeb, 0x1a]), // inc eax; sub ecx,0x24
        ("conditional", &[0x83, 0xe9, 0x24, 0x75, 0x1b, 0xc3]), // sub ecx,0x24; jne target; ret
        ("multiple blocks", &[0xeb, 1, 0xcc, 0x83, 0xe9, 0x24, 0xeb, 0x18]),
        ("indirect", &[0x83, 0xe9, 0x24, 0xff, 0xe0]), // sub ecx,0x24; jmp eax
    ] {
        let image = pe32_this_adjust_image(body, &[0xc3]);
        let program = run_entries(&image, &[THIS_ADJUST_TARGET]);
        let function = program.function(program.function_at(Va(TEXT)).unwrap());
        assert_eq!(function.thunk(), None, "{label}");
        check_graphs(&image, &program);
    }
}

#[test]
fn ia32_pe32_this_adjust_thunk_requires_resolved_code_target() {
    let target = Va(THIS_ADJUST_TARGET);
    let image = pe32_this_adjust_image(&[0x83, 0xe9, 0x24, 0xeb, 0x1b], &[0x0f]); // truncated opcode at target
    let program = run_entries(&image, &[target.0]);
    let id = program.function_at(Va(TEXT)).unwrap();
    assert!(program.function_at(target).is_none());
    assert_eq!(ends(&graph_at(&program, TEXT)), [(TEXT, BlockEnd::TailCall { target: Some(target) })]);
    assert!(program.callees(id).is_empty());
    assert_eq!(program.function(id).thunk(), None);

    let image = pe32_this_adjust_image(&[0x83, 0xe9, 0x24, 0xe9, 0x48, 0x10, 0, 0], &[]); // jmp .idata IAT
    let program = run_entries(&image, &[]);
    assert_eq!(ends(&graph_at(&program, TEXT)), [(TEXT, BlockEnd::Unknown)]);
    assert_eq!(program.function(program.function_at(Va(TEXT)).unwrap()).thunk(), None);
}

/// A PE32 with a real i386 optional header and two adjacent four-byte IAT slots in `.idata`.
fn pe32_import_file(code: &[u8]) -> Vec<u8> {
    let mut file = vec![0; 0x500];
    let put = |file: &mut [u8], at, value: u32| file[at..at + 4].copy_from_slice(&value.to_le_bytes());
    let short = |file: &mut [u8], at, value: u16| file[at..at + 2].copy_from_slice(&value.to_le_bytes());
    file[..2].copy_from_slice(b"MZ");
    put(&mut file, 0x3c, 0x40);
    file[0x40..0x44].copy_from_slice(b"PE\0\0");
    short(&mut file, 0x44, 0x14c); // i386
    short(&mut file, 0x46, 2); // sections
    short(&mut file, 0x54, 224); // optional-header size
    short(&mut file, 0x56, 0x102); // executable, 32-bit
    let optional = 0x58;
    short(&mut file, optional, 0x10b);
    for (off, val) in [
        (16, 0x1000),
        (20, 0x1000),
        (24, 0x2000),
        (28, 0x400000),
        (32, 0x1000),
        (36, 0x200),
        (56, 0x3000),
        (60, 0x200),
        (92, 16),
        (104, 0x2000),
        (108, 40),
    ] {
        put(&mut file, optional + off, val);
    }
    for (index, (name, va, len, file_off, flags)) in [
        (b".text\0\0\0", 0x1000, code.len() as u32, 0x200, 0x6000_0020),
        (b".idata\0\0", 0x2000, 0x100, 0x400, 0xc000_0040),
    ]
    .into_iter()
    .enumerate()
    {
        let sh = optional + 224 + 40 * index;
        file[sh..sh + 8].copy_from_slice(name);
        for (off, val) in [(8, len), (12, va), (16, len), (20, file_off), (36, flags)] {
            put(&mut file, sh + off, val);
        }
    }
    file[0x200..0x200 + code.len()].copy_from_slice(code);
    for (at, value) in [
        (0x400, 0x2040),
        (0x40c, 0x2060),
        (0x410, 0x2050),
        (0x440, 0x2070),
        (0x444, 0x2088),
        (0x450, 0x2070),
        (0x454, 0x2088),
    ] {
        put(&mut file, at, value);
    }
    file[0x460..0x46d].copy_from_slice(b"kernel32.dll\0");
    file[0x472..0x481].copy_from_slice(b"RaiseException\0");
    file[0x48a..0x496].copy_from_slice(b"ExitProcess\0");
    file
}

const EH_ACTION: u64 = TEXT + 0x40;
const EH_DTOR: u64 = TEXT + 0x58;

fn put32(bytes: &mut [u8], at: usize, value: u32) {
    bytes[at..at + 4].copy_from_slice(&value.to_le_bytes());
}

fn pe32_cxx_unwind_file(with_cookie: bool) -> Vec<u8> {
    let mut code = [0xcc; 0x100];
    let place = |code: &mut [u8], at, bytes: &[u8]| code[at..at + bytes.len()].copy_from_slice(bytes);
    let rel = |code: &mut [u8], at, dst, opcode| {
        code[at] = opcode;
        put32(code, at + 1, (dst as u32).wrapping_sub(at as u32 + 5));
    };
    place(&mut code, 0, &[0x6a, 0xff, 0x68, 0x70, 0x10, 0x40, 0, 0x64, 0xa1, 0, 0, 0, 0, 0x50]);
    let linked = if with_cookie {
        place(
            &mut code,
            14,
            &[
                0x83, 0xec, 0x08, 0x56, // sub esp,8; push esi
                0xa1, 0xe0, 0x20, 0x40, 0, 0x33, 0xc4, 0x50, // push cookie ^ esp
                0x8d, 0x44, 0x24, 0x10, 0x64, 0xa3, 0, 0, 0, 0, // lea eax,[esp+16]; mov fs:[0],eax
            ],
        );
        place(&mut code, 36, &[0x83, 0xc4, 4, 0x5e, 0x83, 0xc4, 8]);
        43
    } else {
        place(&mut code, 14, &[0x64, 0x89, 0x25, 0, 0, 0, 0]); // mov fs:[0],esp
        21
    };
    place(&mut code, linked, &[0x58, 0x64, 0xa3, 0, 0, 0, 0, 0x83, 0xc4, 8, 0xc3]); // restore FS and return
    place(&mut code, 0x40, &[0x8d, 0x4d, 0xec]); // lea ecx,[ebp-20]
    rel(&mut code, 0x43, 0x58, 0xe9);
    place(&mut code, 0x58, &[0x8b, 0x01, 0xc3]); // mov eax,[ecx]; ret
    let handler_tail = if with_cookie {
        place(&mut code, 0x70, &[0x8b, 0x54, 0x24, 8, 0x8d, 0x42, 0xfc, 0x8b, 0x4a, 0xf8, 0x33, 0xc8]);
        rel(&mut code, 0x7c, 0xa0, 0xe8);
        place(&mut code, 0xa0, &[0x3b, 0x0d, 0xe0, 0x20, 0x40, 0, 0x75, 2, 0xf3, 0xc3, 0xcc]);
        0x81
    } else {
        0x70
    };
    place(&mut code, handler_tail, &[0xb8, 0, 0x30, 0x40, 0]); // mov eax,FuncInfo
    rel(&mut code, handler_tail + 5, 0x90, 0xe9);
    place(&mut code, 0x90, &[0xff, 0x25, 0x50, 0x20, 0x40, 0]); // jmp [FH3 IAT slot]

    let mut file = pe32_import_file(&code);
    file.resize(0x700, 0);
    file[0x46] = 3;
    put32(&mut file, 0x58 + 56, 0x4000);
    place(&mut file, 0x460, b"MSVCR80.dll\0");
    place(&mut file, 0x472, b"__CxxFrameHandler3\0");
    if with_cookie {
        put32(&mut file, 0x58 + 96 + 10 * 8, 0x20a0); // load configuration
        put32(&mut file, 0x58 + 96 + 10 * 8 + 4, 64);
        put32(&mut file, 0x4a0, 64);
        put32(&mut file, 0x4a0 + 60, 0x4020e0);
    }
    let rdata = 0x58 + 224 + 80;
    place(&mut file, rdata, b".rdata\0\0");
    for (field, value) in [(8, 0x100), (12, 0x3000), (16, 0x100), (20, 0x600), (36, 0x4000_0040)] {
        put32(&mut file, rdata + field, value);
    }
    for (at, value) in [
        (0x600, 0x1993_0522),
        (0x604, 2),
        (0x608, 0x403040), // FuncInfo
        (0x640, u32::MAX),
        (0x644, EH_ACTION as u32),
        (0x648, 0),
        (0x64c, 0), // unwind map
    ] {
        put32(&mut file, at, value);
    }
    file
}

#[test]
fn ia32_pe32_fh3_unwind_action_tail_target_is_a_strong_entry() {
    for with_cookie in [false, true] {
        let image = Image::parse(pe32_cxx_unwind_file(with_cookie)).unwrap();
        let hints: Vec<_> = image.function_hints().iter().map(|h| (h.start, h.source)).collect();
        assert_eq!(hints, [(EH_ACTION, HintSource::Pe32CxxUnwind), (EH_DTOR, HintSource::Pe32CxxUnwind)]);
        assert!(image.funclets().is_empty());
        let program = run_setup(&image, Setup { gaps: false, pointers: false, ..Setup::default() });
        for entry in [EH_ACTION, EH_DTOR] {
            let f = program.function(program.function_at(Va(entry)).expect("exact EH evidence"));
            assert!(f.is_strong());
            assert_eq!(f.source(), Source::UnwindHint);
        }
        assert_eq!(
            ends(&graph_at(&program, EH_ACTION)),
            [(EH_ACTION, BlockEnd::TailCall { target: Some(Va(EH_DTOR)) })]
        );
        assert_eq!(ends(&graph_at(&program, EH_DTOR)), [(EH_DTOR, BlockEnd::Return)]);
        check_graphs(&image, &program);
    }
}

#[test]
fn ia32_pe32_fh3_refuses_malformed_metadata_and_false_anchors() {
    for (label, at, value) in [
        ("untrusted DLL with the exact import name", 0x460, u32::from_le_bytes(*b"fake")),
        ("jump to an unrelated import slot", 0x292, 0x402054),
        ("jump not rooted in registration", 0x203, 0x401090),
        ("FS store to the wrong stack slot", 0x21d, 0x00a3_6408),
        ("GS check compares against another word", 0x2a2, 0x4020e4),
        ("wrong FuncInfo magic", 0x600, 0x1993_0523),
        ("excessive unwind count", 0x604, 4097),
        ("unwind map in writable data", 0x608, 0x4020e0),
        ("unwind map extends past its mapping", 0x608, 0x4030fc),
        ("try count without a map", 0x60c, 1),
        ("cycle after an otherwise valid action", 0x648, 1),
        ("non-code action after an otherwise valid action", 0x64c, 0x403080),
        ("non-code jump target", 0x244, 0x403080 - (0x401043 + 5)),
        ("action does not set ECX from EBP", 0x240, u32::from_le_bytes([0x8d, 0x55, 0xec, 0xe9])),
    ] {
        let mut file = pe32_cxx_unwind_file(true);
        put32(&mut file, at, value);
        let image = Image::parse(file).unwrap();
        assert!(image.function_hints().is_empty(), "{label}");
        let program = run_setup(
            &image,
            Setup { entries: &[EH_ACTION], gaps: false, pointers: false, ..Setup::default() },
        );
        assert!(program.function_at(Va(EH_DTOR)).is_none(), "{label}");
    }
}

fn pe32_cxx_catch_file() -> Vec<u8> {
    let mut file = pe32_cxx_unwind_file(true);
    put32(&mut file, 0x58 + 224 + 8, 0x140); // executable virtual tail after the raw .text bytes
    let prologue = [
        0x55, 0x8b, 0xec, // push ebp; mov ebp,esp
        0x6a, 0xff, 0x68, 0x70, 0x10, 0x40, 0, 0x64, 0xa1, 0, 0, 0, 0, 0x50, // record
        0x83, 0xec, 8, 0x53, 0x56, 0x57, // locals and saves
        0xa1, 0xe0, 0x20, 0x40, 0, 0x33, 0xc5, 0x50, // push cookie ^ ebp
        0x8d, 0x45, 0xf4, 0x64, 0xa3, 0, 0, 0, 0, // lea eax,[ebp-12]; mov fs:[0],eax
        0x8b, 0x45, 0xf4, 0x64, 0xa3, 0, 0, 0, 0, // restore FS
        0x83, 0xc4, 4, 0x5f, 0x5e, 0x5b, 0xc9, 0xc3, // discard cookie, restore registers and return
    ];
    file[0x200..0x200 + prologue.len()].copy_from_slice(&prologue);
    file[0x260..0x265].copy_from_slice(&[0x31, 0xc0, 0x90, 0x90, 0xc3]); // catch targets share a tail
    file[0x276] = 0x0c; // EDX points at the registration (EBP-12)
    file[0x279] = 0xe8; // the GS wrapper checks the cookie at EBP-36
    for (at, value) in [
        (0x604, 4),
        (0x60c, 2),
        (0x610, 0x403060),
        (0x668, 1),
        (0x66c, 1),
        (0x670, 0x4030e0), // try 0..=0, catch high 1
        (0x674, 2),
        (0x678, 2),
        (0x67c, 3),
        (0x680, 1),
        (0x684, 0x4030f0), // try 2..=2, catch high 3
        (0x6ec, (TEXT + 0x60) as u32),
        (0x6f0, 0x40),                 // StdDotDot
        (0x6fc, (TEXT + 0x64) as u32), // final word of the mapping (16-byte HandlerType)
    ] {
        put32(&mut file, at, value);
    }
    file
}

#[test]
fn ia32_pe32_fh3_catches_are_parent_evidence_not_discovery_seeds() {
    let mut file = pe32_cxx_catch_file();
    // Two exact registrations may share the same metadata, but neither owns the other's entry.
    file.copy_within(0x200..0x23c, 0x2b0);
    let image = Image::parse(file).unwrap();
    for parent in [TEXT, TEXT + 0xb0] {
        assert_eq!(
            image.pe32_cxx_catches(parent),
            [
                Pe32CxxCatch { parent, target: TEXT + 0x60, try_low: 0, try_high: 0, catch_high: 1 },
                Pe32CxxCatch { parent, target: TEXT + 0x64, try_low: 2, try_high: 2, catch_high: 3 },
            ]
        );
    }
    assert!(image.pe32_cxx_catches(TEXT + 3).is_empty());
    assert!(image.pe32_cxx_catches(TEXT + 0x60).is_empty());
    assert!(image.function_hints().is_empty());
    assert!(image.funclets().is_empty());
    let program = run_setup(&image, Setup { gaps: false, pointers: false, ..Setup::default() });
    for target in [TEXT + 0x60, TEXT + 0x64] {
        assert!(program.function_at(Va(target)).is_none());
    }
    check_graphs(&image, &program);
}

#[test]
fn ia32_pe32_fh3_catches_reject_bad_registrations_and_incomplete_maps() {
    for (label, at, value) in [
        ("wrong DLL", 0x460, u32::from_le_bytes(*b"fake")),
        ("wrong IAT slot", 0x292, 0x402054),
        ("wrong handler wrapper", 0x206, 0x401090),
        ("no canonical parent prologue", 0x200, u32::from_le_bytes([0x90, 0x8b, 0xec, 0x6a])),
        ("wrong cookie", 0x218, 0x4020e4),
        ("wrong EBP slot", 0x21e, u32::from_le_bytes([0x50, 0x8d, 0x45, 0xf8])),
        ("wrong FS store", 0x224, 4),
        ("wrong FuncInfo magic", 0x600, 0x1993_0523),
        ("overlarge try count", 0x60c, 4097),
        ("missing try table", 0x610, 0),
        ("misaligned try table", 0x610, 0x403061),
        ("try table in writable data", 0x610, 0x402050),
        ("try table crosses the mapping", 0x610, 0x4030f0),
        ("unsupported IP map", 0x614, 1),
        ("invalid unwind state", 0x658, 3),
        ("inverted second try range", 0x674, 3),
        ("second catch high out of bounds", 0x67c, 4),
        ("second try ends in catch state", 0x678, 3),
        ("zero catches in second try", 0x680, 0),
        ("overlarge second catch count", 0x680, 4097),
        ("second catch map not read-only data", 0x684, 0x401050),
        ("second catch map crosses the mapping", 0x684, 0x4030f4),
        ("unsupported catch adjectives", 0x6f0, 0x80),
        ("typed catch not in supported subset", 0x6f4, 0x403040),
        ("catch-all must not have a frame slot", 0x6f8, 8),
        ("second catch target is not code", 0x6fc, 0x403084),
        ("second catch target is not file-backed", 0x6fc, 0x401120),
    ] {
        let mut file = pe32_cxx_catch_file();
        put32(&mut file, at, value);
        let image = Image::parse(file).unwrap();
        assert!(image.pe32_cxx_catches(TEXT).is_empty(), "{label}");
    }
}

fn dwords(words: &[u64]) -> Vec<u8> {
    words.iter().flat_map(|&va| (va as u32).to_le_bytes()).collect()
}

#[test]
fn ia32_guarded_absolute_dword_jump_table() {
    let (text, at) = asm32(|a| {
        let (mut dispatch, mut c0, mut c1, mut default) =
            (a.create_label(), a.create_label(), a.create_label(), a.create_label());
        a.cmp(eax, 1)?;
        a.ja(default)?;
        a.set_label(&mut dispatch)?;
        a.jmp(dword_ptr(eax * 4 + RODATA))?;
        a.set_label(&mut c0)?;
        a.inc(eax)?;
        a.ret()?;
        a.set_label(&mut c1)?;
        a.dec(eax)?;
        a.ret()?;
        a.set_label(&mut default)?;
        a.ret()?;
        Ok(vec![dispatch, c0, c1])
    });
    let rodata = dwords(&[at[1], at[2], 0xdead_beef]);
    assert_dword_switch(&text, &rodata, at[0], &at[1..]);
    // Every entry has to be file-backed, read-only, and valid as a code target.
    assert_unresolved(&mini_elf32(&text, &rodata[..4], &[], TEXT));
    assert_unresolved(&mini_elf32(&text, &dwords(&[at[1], DATA]), &[], TEXT));
}

#[test]
fn ia32_register_loaded_absolute_table_with_constant_base() {
    let (text, at) = asm32(|a| {
        let (mut join, mut load, mut c0, mut c1, mut default) =
            (a.create_label(), a.create_label(), a.create_label(), a.create_label(), a.create_label());
        a.mov(ebx, 0xffff_ff00u32)?;
        a.add(ebx, RODATA as u32 + 0x100)?; // wraps at 32 bits to RODATA
        a.test(edx, edx)?;
        a.je(join)?;
        a.nop()?;
        a.set_label(&mut join)?;
        a.cmp(eax, 1)?;
        a.ja(default)?;
        a.set_label(&mut load)?;
        a.mov(ecx, dword_ptr(ebx + eax * 4))?;
        a.jmp(ecx)?;
        a.set_label(&mut c0)?;
        a.inc(eax)?;
        a.ret()?;
        a.set_label(&mut c1)?;
        a.dec(eax)?;
        a.ret()?;
        a.set_label(&mut default)?;
        a.ret()?;
        Ok(vec![load, c0, c1])
    });
    assert_dword_switch(&text, &dwords(&at[1..]), at[0], &at[1..]);
}

#[test]
fn ia32_table_reproof_rejects_a_new_predecessor_that_bypasses_the_guard() {
    let (text, at) = asm32(|a| {
        let (mut dispatch, mut reenter, mut default) = (a.create_label(), a.create_label(), a.create_label());
        a.cmp(eax, 1)?;
        a.ja(default)?;
        a.set_label(&mut dispatch)?;
        a.jmp(dword_ptr(eax * 4 + RODATA))?;
        a.set_label(&mut reenter)?;
        a.mov(eax, edx)?;
        a.jmp(dispatch)?; // a switch target now returns with an unbounded EAX
        a.set_label(&mut default)?;
        a.ret()?;
        Ok(vec![reenter, default])
    });
    assert_unresolved(&mini_elf32(&text, &dwords(&at), &[], TEXT));
}

fn assert_dword_switch(text: &[u8], rodata: &[u8], load: u64, targets: &[u64]) {
    let image = mini_elf32(text, rodata, &[], TEXT);
    let program = run_entries(&image, &[]);
    let graph = graph_at(&program, TEXT);
    let table = graph
        .blocks()
        .iter()
        .find_map(|block| match block.end_kind {
            BlockEnd::Switch { table } => Some(table),
            _ => None,
        })
        .expect("bounded absolute switch");
    assert_eq!(graph.table(table).table_va, Va(RODATA));
    assert_eq!(graph.table(table).entry, EntryEncoding::absolute(4));
    assert_eq!(graph.table(table).load_va, Va(load));
    assert!(graph.table(table).bound_proven);
    assert_eq!(graph.table_targets(table), targets.iter().copied().map(Va).collect::<Vec<_>>());
    check_graphs(&image, &program);
}

fn assert_unresolved(image: &Image) {
    let program = run_entries(image, &[]);
    let graph = graph_at(&program, TEXT);
    assert!(graph.blocks().iter().any(|block| block.end_kind == BlockEnd::IndirectJump));
    assert!(!graph.blocks().iter().any(|block| matches!(block.end_kind, BlockEnd::Switch { .. })));
}

#[test]
fn ia32_ambiguous_tables_remain_unresolved() {
    let build = |guard: bool, narrow: bool, writable: bool, mask: bool, pcthunk: bool| {
        asm32(|a| {
            let mut cases = [a.create_label(), a.create_label(), a.create_label()];
            let (mut default, mut thunk) = (a.create_label(), a.create_label());
            if pcthunk {
                a.mov(ebx, RODATA as u32)?;
                a.call(thunk)?;
            }
            if guard {
                if narrow {
                    a.cmp(al, 2)?;
                } else {
                    a.cmp(eax, 2)?;
                }
                a.ja(default)?;
            } else if mask {
                a.and(eax, 3)?;
            }
            if pcthunk {
                a.jmp(dword_ptr(ebx + eax * 4))?;
            } else {
                a.jmp(dword_ptr(eax * 4 + if writable { DATA } else { RODATA }))?;
            }
            for (i, c) in cases.iter_mut().enumerate() {
                a.set_label(c)?;
                a.mov(eax, i as u32)?;
                a.ret()?;
            }
            a.set_label(&mut default)?;
            a.ret()?;
            a.set_label(&mut thunk)?;
            a.mov(ebx, dword_ptr(esp))?;
            a.ret()?;
            Ok(cases.to_vec())
        })
    };
    for (guard, narrow, writable, mask, pcthunk) in [
        (false, false, false, false, false), // no bound, although 3 plausible entries
        (true, true, false, false, false),   // AL bound is not an EAX bound
        (true, false, true, false, false),   // writable table
        (false, false, false, true, false),  // mask permits reading a missing fourth entry
        (true, false, false, false, true),   // PC thunk changes EBX, despite the usual ABI rules
    ] {
        let (text, at) = build(guard, narrow, writable, mask, pcthunk);
        let slots = dwords(&at);
        let image = if writable {
            mini_elf32(&text, &[], &slots, TEXT)
        } else {
            mini_elf32(&text, &slots, &[], TEXT)
        };
        assert_unresolved(&image);
    }
}

#[test]
fn ia32_guarded_pic_relative_dword_jump_table() {
    // The local part of Lua's `correctgraylist` dispatch: call/pop + GOT delta,
    // selector normalized by LEA, unsigned guard, dword offset and add of the GOT base.
    // The fixture keeps the base in a register instead of reloading it from the stack.
    let base = RODATA + 0x100;
    let (text, at) = asm32(|a| {
        let (mut pc, mut load, mut c0, mut c1, mut default) =
            (a.create_label(), a.create_label(), a.create_label(), a.create_label(), a.create_label());
        a.call(pc)?;
        a.set_label(&mut pc)?;
        a.pop(edi)?;
        a.add(edi, (base - (TEXT + 5)) as u32)?;
        a.movzx(ebx, byte_ptr(edx + 4))?;
        a.lea(ecx, ptr(ebx - 5))?;
        a.cmp(ecx, 1)?;
        a.ja(default)?;
        a.set_label(&mut load)?;
        a.mov(ecx, dword_ptr(edi + ecx * 4 - 0x100))?;
        a.add(ecx, edi)?;
        a.jmp(ecx)?;
        a.set_label(&mut c0)?;
        a.inc(eax)?;
        a.ret()?;
        a.set_label(&mut c1)?;
        a.dec(eax)?;
        a.ret()?;
        a.set_label(&mut default)?;
        a.ret()?;
        Ok(vec![pc, load, c0, c1])
    });
    assert_eq!(at[0], TEXT + 5);
    let targets = &at[2..];
    let slots = relative_dwords(targets, base);
    for image in [mini_elf32(&text, &slots, &[], TEXT), mini_elf32_dynamic(&text, &slots, &[30, 8, 0, 0])] {
        let program = run_setup(
            &image,
            Setup { pointers: false, gaps: false, unproven_tables: false, ..Setup::default() },
        );
        let graph = graph_at(&program, TEXT);
        let table = graph
            .blocks()
            .iter()
            .find_map(|block| match block.end_kind {
                BlockEnd::Switch { table } => Some(table),
                _ => None,
            })
            .expect("bounded IA-32 PIC switch");
        assert_eq!(graph.table(table).table_va, Va(RODATA));
        assert_eq!(graph.table(table).entry, EntryEncoding::relative(4, Va(base)));
        assert_eq!(graph.table(table).load_va, Va(at[1]));
        assert!(graph.table(table).bound_proven);
        assert_eq!(graph.table_targets(table), targets.iter().copied().map(Va).collect::<Vec<_>>());
        check_graphs(&image, &program);
    }

    // Do not shorten a proven extent or accept a target in data.
    assert_unresolved(&mini_elf32(&text, &slots[..4], &[], TEXT));
    assert_unresolved(&mini_elf32(&text, &relative_dwords(&[targets[0], DATA], base), &[0; 4], TEXT));
    // Even an apparently read-only table may be patched before execution under DT_TEXTREL
    // or DF_TEXTREL. Unknown relocation kinds don't have pointer records in Image.
    assert_unresolved(&mini_elf32_dynamic(&text, &slots, &[22, 0, 0, 0]));
    assert_unresolved(&mini_elf32_dynamic(&text, &slots, &[30, 4, 0, 0]));
    let unterminated = mini_elf32_dynamic(&text, &slots, &[30, 8]);
    assert_eq!(unterminated.warnings(), []);
    assert_unresolved(&unterminated);
}

fn mini_elf32_dynamic(text: &[u8], rodata: &[u8], entries: &[u64]) -> Image {
    let dynamic = dwords(entries);
    let mut file = mini_elf32(text, rodata, &dynamic, TEXT).data().to_vec();
    let data_ph = 52 + 32 * 2;
    let dynamic_ph = data_ph + 32;
    file.copy_within(data_ph..dynamic_ph, dynamic_ph);
    file[dynamic_ph..dynamic_ph + 4].copy_from_slice(&2u32.to_le_bytes()); // PT_DYNAMIC at the same VA
    file[44..46].copy_from_slice(&4u16.to_le_bytes()); // e_phnum
    file[16..18].copy_from_slice(&3u16.to_le_bytes()); // ET_DYN
    Image::parse(file).expect("ELF32 with PT_DYNAMIC loads")
}

fn relative_dwords(targets: &[u64], base: u64) -> Vec<u8> {
    dwords(&targets.iter().map(|&target| target.wrapping_sub(base)).collect::<Vec<_>>())
}

#[test]
fn ia32_relative_tables_reject_ambiguous_bounds_bases_and_bytes() {
    enum Rejection {
        NoGuard,
        NarrowGuard,
        WrappingTarget,
        ClobberedBase,
        WritableTable,
        AliasingStore,
        BypassedCall,
    }
    use Rejection::*;
    for reason in
        [NoGuard, NarrowGuard, WrappingTarget, ClobberedBase, WritableTable, AliasingStore, BypassedCall]
    {
        let table = if matches!(reason, WritableTable) { DATA } else { RODATA };
        let base = if matches!(reason, WrappingTarget) { 0xffff_ff00 } else { table + 0x100 };
        let (text, cases) = asm32(|a| {
            let (mut pc, mut c0, mut c1, mut default) =
                (a.create_label(), a.create_label(), a.create_label(), a.create_label());
            if matches!(reason, BypassedCall) {
                a.test(edx, edx)?;
                a.je(pc)?; // This edge did not push the next IP.
                a.call(pc)?;
                a.set_label(&mut pc)?;
                a.pop(edi)?;
                a.add(edi, (base - (TEXT + 9)) as u32)?;
            } else {
                a.mov(edi, base as u32)?;
            }
            if matches!(reason, AliasingStore) {
                a.sub(esp, 4)?;
                a.mov(dword_ptr(esp), edi)?;
                a.mov(dword_ptr(edx), esi)?; // EDX can name the very slot holding the base.
                a.mov(edi, dword_ptr(esp))?;
                a.add(esp, 4)?;
            }
            if !matches!(reason, NoGuard) {
                if matches!(reason, NarrowGuard) {
                    a.cmp(al, 1)?;
                } else {
                    a.cmp(eax, 1)?;
                }
                a.ja(default)?;
            }
            a.mov(ecx, dword_ptr(edi + eax * 4 + table.wrapping_sub(base) as i32))?;
            if matches!(reason, ClobberedBase) {
                a.mov(edi, edx)?;
            }
            a.add(ecx, edi)?;
            a.jmp(ecx)?;
            a.set_label(&mut c0)?;
            a.inc(eax)?;
            a.ret()?;
            a.set_label(&mut c1)?;
            a.dec(eax)?;
            a.ret()?;
            a.set_label(&mut default)?;
            a.ret()?;
            let mut labels = vec![c0, c1];
            if matches!(reason, BypassedCall) {
                labels.push(pc);
            }
            Ok(labels)
        });
        if matches!(reason, BypassedCall) {
            assert_eq!(cases[2], TEXT + 9);
        }
        let slots = relative_dwords(&cases[..2], base);
        let image = if matches!(reason, WritableTable) {
            mini_elf32(&text, &[], &slots, TEXT)
        } else {
            mini_elf32(&text, &slots, &[], TEXT)
        };
        assert_unresolved(&image);
    }
}

#[test]
fn ia32_relative_table_load_must_be_in_dispatch_block() {
    let base = RODATA + 0x100;
    let (text, cases) = asm32(|a| {
        let (mut load, mut dispatch, mut c0, mut c1, mut default) =
            (a.create_label(), a.create_label(), a.create_label(), a.create_label(), a.create_label());
        a.mov(edi, base as u32)?;
        a.cmp(eax, 1)?;
        a.ja(default)?;
        a.jmp(load)?;
        a.set_label(&mut dispatch)?;
        a.add(ecx, edi)?;
        a.jmp(ecx)?;
        a.set_label(&mut c0)?;
        a.inc(eax)?;
        a.ret()?;
        a.set_label(&mut c1)?;
        a.dec(eax)?;
        a.ret()?;
        a.set_label(&mut default)?;
        a.ret()?;
        // The load has a higher address than the dispatch, but is in another block and
        // the lifter could not capture its index operand at the switch.
        a.set_label(&mut load)?;
        a.mov(ecx, dword_ptr(edi + eax * 4 - 0x100))?;
        a.jmp(dispatch)?;
        Ok(vec![c0, c1])
    });
    assert_unresolved(&mini_elf32(&text, &relative_dwords(&cases, base), &[], TEXT));
}
