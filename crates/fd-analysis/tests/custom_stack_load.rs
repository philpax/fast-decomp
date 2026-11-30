//! Presentation fixtures for slots that remain in memory after stack analysis.

use fd_analysis::interface::{
    Evidence, Interface, InterfaceContext, InterfaceScratch, Loc, Summary, analyze_interface,
};
use fd_analysis::stack::FrameInfo;
use fd_ir::{AbiDesc, IsaDesc, Op, parse, verify};
use fd_x86::regs::{RAX, RDI, RSI};
use fd_x86::{ISA, ISA32, SYSV, WIN32};

fn present(isa: &'static IsaDesc, abi: &AbiDesc, body: &str) -> (Summary, Interface) {
    let mut func = parse(&format!("func @0x1000 isa={} form=ssa {{\n{body}\n}}", isa.name), isa).unwrap();
    verify(&func).unwrap();
    // Exercise presentation on the memory form, not the stack pass's spill promotion.
    let mut summary = Summary::default();
    let mut interface = Interface::default();
    let stores = |func: &fd_ir::Function| {
        func.blocks().flat_map(|b| func.block_insts(b)).filter(|&i| func.op(i) == Op::Store).count()
    };
    let before = stores(&func);
    analyze_interface(
        &mut func,
        abi,
        &InterfaceContext::default(),
        &FrameInfo::default(),
        &mut summary,
        &mut interface,
        &mut InterfaceScratch::new(),
    );
    verify(&func).unwrap();
    assert_eq!(stores(&func), before, "presentation must not remove stores");
    (summary, interface)
}

const ENTRY: &str = "
  b0:
    v0:32 = entryreg esp
    v1:32 = entryreg eax
    v2:32 = entryreg esi
    v3:32 = entryreg edi
    v4:32 = entryreg ecx
    v5:32 = const 4
    v6:32 = sub v0, v5
    v7:32 = const 0xfffffffc
    v8:32 = add v0, v7
    v9:32 = mul v1, v5
    v10:32 = const 0x2000
    v11:32 = const 0
    v12:32 = add v0, v5
    store v6, v2
    store v6, v9
";
const OPAQUE_USE: &str = "
    v20:32 = load v8
    v21:32 = neg v20
    v22 = unknown unlifted mem=read [edx=v21, edi=v3] -> {}
    return [esp=v12]
";

#[test]
fn ia32_custom_stack_load_uses_only_the_reaching_store() {
    for (between, uses) in [
        ("", OPAQUE_USE),
        ("store v0, v2", OPAQUE_USE), // disjoint word at another offset of the same frame base
        ("", "v20:32 = load v6\nstore v10, v20\nreturn [esp=v12]"),
        ("", "v20:32 = load v6\nreturn [eax=v20, esp=v12]"),
    ] {
        let (summary, interface) = present(&ISA32, &WIN32, &format!("{ENTRY}{between}\n{uses}"));
        assert!(summary.reads.contains(RAX) && summary.reads.contains(RSI));
        assert_eq!(summary.params.custom_registers().collect::<Vec<_>>(), [RAX], "{between}\n{uses}");
        assert!(interface.params.iter().any(|p| p.loc == Loc::Reg(RAX) && p.evidence == Evidence::Proven));
    }
}

#[test]
fn ia32_custom_stack_load_rejects_dead_or_unproven_memory_edges() {
    for (name, between, uses) in [
        ("possible alias", "store v4, v11", OPAQUE_USE),
        ("partial overlap", "v15:32 = const 1\nv16:32 = add v8, v15\nstore v16, v11", OPAQUE_USE),
        ("different width", "v15:16 = const 0\nstore v8, v15", OPAQUE_USE),
        ("new full store", "store v8, v11", OPAQUE_USE),
        ("opaque memory write", "v15 = unknown unlifted mem=rw [] -> {}", OPAQUE_USE),
        ("opaque call", "v15 = call v10 direct=0x2000 [esp=v0] -> {}", OPAQUE_USE),
        ("merge", "v15:1 = icmp.eq v4, v11\nbranch v15, b1, b2\nb1:\njump b2\nb2:", OPAQUE_USE),
        ("dead load", "", "v20:32 = load v8\nv21:32 = neg v20\nreturn [esp=v12]"),
        (
            "guessed call argument",
            "",
            "v20:32 = load v8\nv21 = call v10 direct=0x2000 [ecx=v20, esp=v0] -> {}\nreturn [esp=v12]",
        ),
    ] {
        let (summary, _) = present(&ISA32, &WIN32, &format!("{ENTRY}{between}\n{uses}"));
        assert!(summary.reads.contains(RAX), "{name}: retain the conservative read");
        assert_eq!(summary.params.custom_registers().count(), 0, "{name}");
    }
}

#[test]
fn ia32_custom_stack_load_preserves_the_used_bits() {
    let (summary, _) = present(
        &ISA32,
        &WIN32,
        &format!(
            "{ENTRY}
    v15:64 = concat v9, v11
    store v8, v15
    v20:64 = load v8
    v21:32 = trunc v20
    v22 = unknown unlifted mem=read [edx=v21, edi=v3] -> {{}}
    return [esp=v12]"
        ),
    );
    assert!(summary.reads.contains(RAX) && summary.reads.contains(RDI));
    assert_eq!(summary.params.custom_registers().count(), 0);
}

#[test]
fn x64_stack_load_does_not_create_a_custom_input() {
    let (summary, _) = present(
        &ISA,
        &SYSV,
        "
  b0:
    v0:64 = entryreg rsp
    v1:64 = entryreg rax
    v2:64 = const 8
    v3:64 = sub v0, v2
    v4:64 = mul v1, v2
    store v3, v4
    v5:64 = load v3
    v6 = unknown unlifted mem=read [rdx=v5] -> {}
    v7:64 = add v0, v2
    return [rsp=v7]",
    );
    assert!(summary.reads.contains(RAX));
    assert!(summary.params.registers(&SYSV).is_empty());
}
