//! The PE32 byte-to-class dispatch and its selector in lifted IR.

mod support;

use fd_core::{DiagCode, EntryEncoding, Va};
use fd_image::Image;
use fd_x86::{CodeSlice, LiftOptions, LiftScratch, Mode, WIN32};
use iced_x86::code_asm::*;
use support::{Setup, TEXT, asm32, check_graphs, graph_at, run_setup};

#[test]
fn pe32_bounded_byte_index_table_uses_the_selector_before_movzx() {
    let (text, [load, cases, default, entries, _, callee]) = byte_dispatch(true, false);
    let image = Image::parse(pe32(&text)).unwrap();
    let program = discover(&image);
    let graph = graph_at(&program, TEXT);
    let table = graph.tables().ids().next().expect("bounded two-level switch");
    assert!(graph.table(table).bound_proven);
    assert_eq!(graph.table(table).entry, EntryEncoding::absolute(4));
    assert_eq!(graph.table(table).table_va, Va(entries));
    assert_eq!(graph.table(table).load_va, Va(load));
    // The following, invalid dword belongs to no class in the selector table.
    assert_eq!(graph.table_targets(table), [Va(cases), Va(default), Va(cases), Va(default)]);
    assert_eq!(
        program.function(program.function_at(Va(TEXT)).unwrap()).call_sites().collect::<Vec<_>>(),
        [(Va(cases), Some(Va(callee)))]
    );
    assert!(program.function_at(Va(callee)).is_some());
    check_graphs(&image, &program);

    let mut lifted = fd_ir::Function::new(Mode::Ia32.isa());
    let mut scratch = LiftScratch::new();
    fd_x86::lift_mode(
        Mode::Ia32,
        &graph,
        &CodeSlice { base: Va(TEXT), bytes: &text },
        &WIN32,
        &LiftOptions::default(),
        &mut lifted,
        &mut scratch,
    );
    assert!(!scratch.diagnostics.iter().any(|d| d.code == DiagCode::UnresolvedIndirectJump));
    let switch = lifted
        .blocks()
        .filter_map(|block| lifted.terminator(block))
        .find(|&term| lifted.inst(term).op == fd_ir::Op::Switch)
        .expect("the recovered dispatch lifts as a switch");
    let selector = lifted.inst(lifted.args(switch)[0]);
    assert_eq!(selector.op, fd_ir::Op::GetReg); // not the zero-extended byte loaded into EAX
    assert_eq!(selector.aux(), u32::from(fd_x86::regs::RAX.0));
    let mut edges = lifted.succ_edges(switch);
    assert_eq!(edges.len(), 5);
    let default = lifted.edge(edges.next_back().unwrap()).target;
    assert_eq!(lifted.inst(lifted.terminator(default).unwrap()).op, fd_ir::Op::Unreachable);
}

#[test]
fn pe32_byte_index_table_requires_a_bound_and_immutable_complete_bytes() {
    let (text, _) = byte_dispatch(false, true);
    // Even 256 plausible dwords do not justify skipping the unbounded first level.
    assert_unresolved(pe32(&text));

    let (mut text, [_, cases, _, entries, indices, _]) = byte_dispatch(true, false);
    let mut file = pe32(&text);
    file[0x56] &= !1; // COFF characteristic RELOCS_STRIPPED
    assert_unresolved(file);
    let mut file = pe32(&text);
    file[0x58 + 224 + 39] |= 0x80; // writable .text
    assert_unresolved(file);
    let mut file = pe32(&text);
    let raw_size = 0x58 + 224 + 16;
    file[raw_size..raw_size + 4].copy_from_slice(&((indices - TEXT + 3) as u32).to_le_bytes());
    assert_unresolved(file); // the fourth selector byte is zero-fill, not file-backed

    let first = (indices - TEXT) as usize;
    text[first + 3] = 2;
    assert_unresolved(pe32(&text)); // now uses the invalid class-2 pointer

    let poison = (entries - TEXT) as usize + 8;
    text[poison..poison + 4].copy_from_slice(&(cases as u32).to_le_bytes());
    text[first..first + 4].copy_from_slice(&[0, 0, 2, 0]);
    assert_unresolved(pe32(&text)); // neither read nor mark the unused dword in the gap
}

#[test]
fn pe32_byte_index_table_cannot_cross_the_address_space_end() {
    let (mut text, [load, _, _, _, _, _]) = byte_dispatch(true, false);
    let start = 0xffff_fffeu32;
    let displacement = (load - TEXT) as usize + 3;
    text[displacement..displacement + 4].copy_from_slice(&start.to_le_bytes());
    let mut file = pe32(&text);
    append_section(&mut file, b".rdata\0\0", start - 0x400000, 0x4000_0040, &[1, 0]);
    let image = Image::parse(file.clone()).unwrap();
    assert!(matches!(image.bytes_at(u64::from(start), 2), fd_image::Bytes::Mapped([1, 0])));
    assert_unresolved(file);
}

#[test]
fn pe32_byte_index_table_cannot_continue_into_a_writable_mapping() {
    let (mut text, [load, _, _, _, _, _]) = byte_dispatch(true, false);
    let start = 0x4031feu32;
    let displacement = (load - TEXT) as usize + 3;
    text[displacement..displacement + 4].copy_from_slice(&start.to_le_bytes());
    let mut file = pe32(&text);
    let mut readonly = [0; 0x200];
    readonly[0x1fe] = 1;
    append_section(&mut file, b".rdata\0\0", 0x3000, 0x4000_0040, &readonly);
    append_section(&mut file, b".data\0\0\0", 0x3200, 0xc000_0040, &[1, 0]);
    // Image can read across file-contiguous mappings, but not all bytes are read-only.
    let image = Image::parse(file.clone()).unwrap();
    assert!(matches!(image.bytes_at(u64::from(start), 4), fd_image::Bytes::Mapped([1, 0, 1, 0])));
    assert_unresolved(file);
}

fn assert_unresolved(file: Vec<u8>) {
    let image = Image::parse(file).unwrap();
    let graph = graph_at(&discover(&image), TEXT);
    assert_eq!(graph.tables().len(), 0);
    assert!(graph.blocks().iter().any(|b| b.end_kind == fd_core::BlockEnd::IndirectJump));
}

fn discover(image: &Image) -> fd_discover::Program {
    run_setup(image, Setup { gaps: false, pointers: false, unproven_tables: false, ..Setup::default() })
}

fn byte_dispatch(guard: bool, wide: bool) -> (Vec<u8>, [u64; 6]) {
    const DISP: u64 = 0x7fff_0000;
    let classes = if wide { 256 } else { 3 };
    let (mut text, at) = asm32(|a| {
        let [mut load, mut cases, mut default, mut entries, mut indices, mut callee] =
            std::array::from_fn(|_| a.create_label());
        a.sub(eax, 20)?;
        if guard {
            a.cmp(eax, 3)?;
            a.ja(default)?;
        }
        a.set_label(&mut load)?;
        a.movzx(eax, byte_ptr(eax + DISP))?;
        a.jmp(dword_ptr(eax * 4 + DISP))?;
        a.set_label(&mut cases)?;
        a.call(callee)?;
        a.ret()?;
        a.set_label(&mut default)?;
        a.xor(eax, eax)?;
        a.ret()?;
        a.set_label(&mut entries)?;
        a.dd(&vec![0; classes])?;
        a.set_label(&mut indices)?;
        a.db(&[1, 0, 1, 0])?;
        a.set_label(&mut callee)?;
        a.mov(eax, 12)?;
        a.ret()?;
        Ok(vec![load, cases, default, entries, indices, callee])
    });
    let at @ [_, cases, default, entries, indices, _] = at.try_into().unwrap();
    let mut from = 0;
    for va in [indices, entries] {
        let offset = text.windows(4).skip(from).position(|w| w == (DISP as u32).to_le_bytes()).unwrap();
        let offset = offset + from;
        text[offset..offset + 4].copy_from_slice(&(va as u32).to_le_bytes());
        from = offset + 4;
    }
    let offset = (entries - TEXT) as usize;
    let targets =
        if wide { vec![cases as u32; classes] } else { vec![default as u32, cases as u32, 0xdead_beef] };
    for (out, va) in text[offset..].as_chunks_mut::<4>().0.iter_mut().zip(targets) {
        *out = va.to_le_bytes();
    }
    (text, at)
}

fn pe32(text: &[u8]) -> Vec<u8> {
    let mut file = vec![0; 0x200];
    let word = |file: &mut [u8], at, value: u16| file[at..at + 2].copy_from_slice(&value.to_le_bytes());
    let dword = |file: &mut [u8], at, value: u32| file[at..at + 4].copy_from_slice(&value.to_le_bytes());
    file[..2].copy_from_slice(b"MZ");
    dword(&mut file, 0x3c, 0x40);
    file[0x40..0x44].copy_from_slice(b"PE\0\0");
    for (at, val) in [(0x44, 0x14c), (0x54, 224), (0x56, 0x103), (0x58, 0x10b)] {
        word(&mut file, at, val);
    }
    for (at, val) in [
        (16, 0x1000),
        (20, 0x1000),
        (28, 0x400000),
        (32, 0x1000),
        (36, 0x200),
        (56, 0x2000),
        (60, 0x200),
        (92, 16),
    ] {
        dword(&mut file, 0x58 + at, val);
    }
    append_section(&mut file, b".text\0\0\0", 0x1000, 0x6000_0020, text);
    file
}

fn append_section(file: &mut Vec<u8>, name: &[u8; 8], rva: u32, flags: u32, bytes: &[u8]) {
    let section = 0x58 + 224 + 40 * usize::from(file[0x46]);
    file[0x46] += 1;
    file[section..section + 8].copy_from_slice(name);
    let len = bytes.len() as u32;
    let file_off = file.len().next_multiple_of(0x200);
    for (at, val) in [(8, len), (12, rva), (16, len), (20, file_off as u32), (36, flags)] {
        file[section + at..section + at + 4].copy_from_slice(&val.to_le_bytes());
    }
    file.resize(file_off, 0);
    file.extend_from_slice(bytes);
}
