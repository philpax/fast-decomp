//! PE32 register-IAT identity belongs to the call site, not to the machine target operand.

use fd_core::{FuncGraph, FuncGraphBuilder, Va};
use fd_discover::Function;
use fd_ir::{MemEffect, Op};
use fd_pipeline::{FuncOptions, IrStage, Options, Selector, State, TextOptions, VerifyOptions};
use fd_x86::ISA32;
use fd_x86::regs::{RSI, ZF};

fn open_fixture(dll: &str) -> fd_pipeline::Session {
    let path = format!("{}/tests/fixtures/pe32-iat-register-{dll}.exe", env!("CARGO_MANIFEST_DIR"));
    fd_pipeline::open(path, &Options { jobs: 1, ..Options::default() }).expect("open linked PE32 fixture")
}

#[test]
fn exact_iat_load_names_a_register_call_without_making_it_direct() {
    for dll in ["MSVCR80", "untrusted"] {
        let session = open_fixture(dll);
        for (name, offset) in [("iat_branch", 11), ("iat_copy", 9)] {
            let id = session.select(Selector::Name(name)).expect(name);
            let function = session.program().function(id);
            let site = function.entry().checked_add(offset).unwrap();
            assert_eq!(function.call_sites().collect::<Vec<_>>(), [(site, None)]);
            assert!(!function.is_noreturn());
            let index = session.program().import_at(site).expect("import at the register call");
            let import = session.image().import_by_index(index).expect("image import");
            assert_eq!(import.library, format!("{dll}.dll"));
            assert_eq!(import.name, "_invalid_parameter_noinfo");
        }
        let branch = session.select(Selector::Name("iat_branch")).unwrap();
        let entry = session.program().function(branch).entry();
        let mut ir = String::new();
        session
            .ir_text(
                branch,
                IrStage::Lifted,
                TextOptions { addresses: true },
                &mut session.new_worker(),
                &mut ir,
            )
            .unwrap();
        let load = format!(" ; @{}", entry.checked_add(1).unwrap());
        assert!(ir.lines().any(|line| line.contains(" = load ") && line.ends_with(&load)), "{ir}");
        let call = format!(" ; @{}", entry.checked_add(11).unwrap());
        let target = ir
            .lines()
            .filter(|line| line.ends_with(&call))
            .find_map(|line| line.trim().split_once(":32 = getreg ebp ").map(|(value, _)| value))
            .expect("call target read from ebp");
        assert!(
            ir.lines().any(|line| line.ends_with(&call) && line.contains(&format!(" = call {target} "))),
            "{ir}"
        );
    }
}

#[test]
fn register_iat_proof_rejects_clobbers_alternate_entries_and_non_import_slots() {
    let session = open_fixture("MSVCR80");
    let program = session.program();
    for (name, offset) in [
        ("iat_partial", 7),
        ("iat_implicit", 8),
        ("iat_unknown_call", 12),
        ("iat_join", 9),
        ("iat_unknown_jump", 11),
        ("iat_non_iat", 5),
        ("iat_shared_load", 5),
        ("iat_overlap", 5),
    ] {
        let id = session.select(Selector::Name(name)).expect(name);
        let function = program.function(id);
        let site = function.entry().checked_add(offset).unwrap();
        if name == "iat_overlap" {
            assert!(function.overlaps_other());
        }
        // Discovery may make the shared call its own function; still require a real call site.
        let owner = program.function_at(site).map_or(function, |id| program.function(id));
        assert!(owner.call_sites().any(|call| call == (site, None)), "{name}: {site}");
        assert_eq!(program.import_at(site), None, "{name}: {site}");
    }
}

#[test]
fn vc8_invalid_parameter_noinfo_returns_with_zero_stack_arguments_and_cleanup() {
    for (dll, known) in [("MSVCR80", true), ("untrusted", false)] {
        let session = open_fixture(dll);
        let id = session.select(Selector::Name("iat_branch")).unwrap();
        let site = session.program().function(id).entry().checked_add(11).unwrap();
        let options = FuncOptions { verify: Some(VerifyOptions::default()), ..FuncOptions::default() };
        let mut worker = session.new_worker();
        let result = session.decompile_one(id, &mut worker, &options);
        let text = result.text;
        assert_eq!(result.state, State::Ok, "{text}");
        let unknown = result
            .diagnostics
            .iter()
            .any(|d| d.va == Some(site) && d.message == "callee stack cleanup is unknown");
        assert_eq!(unknown, !known, "{text}");
        assert_eq!(result.summary.balanced, known, "{text}");
        if known {
            assert_eq!(result.summary.stack_bytes, 4, "{text}");
            assert_eq!(result.summary.stack_cleanup, Some(0), "{text}");
            assert!(text.contains("_invalid_parameter_noinfo();"), "{text}");
        }
    }
}

fn assert_two_predecessors(function: Function<'_>, site: Va) {
    let mut graph = FuncGraph::new();
    function.graph(&mut FuncGraphBuilder::new(), &mut graph).unwrap();
    let join = graph.block_at(site).expect("join starts a block");
    let count = graph
        .blocks()
        .iter_enumerated()
        .filter(|(block, _)| graph.succs(*block).iter().any(|edge| edge.target == join))
        .count();
    assert_eq!(count, 2, "predecessors of {site}");
}

#[test]
fn exact_win32_import_preserves_ebp_through_two_joins() {
    for (dll, known) in [("MSVCR80", true), ("untrusted", false)] {
        let session = open_fixture(dll);
        let program = session.program();
        let id = session.select(Selector::Name("iat_preserved_joins")).unwrap();
        let function = program.function(id);
        let [first, second, third] = [11, 17, 19].map(|off| function.entry().checked_add(off).unwrap());
        assert_eq!(function.call_sites().collect::<Vec<_>>(), [(first, None), (second, None), (third, None)]);
        assert_two_predecessors(function, first.checked_add(2).unwrap());
        assert_two_predecessors(function, third);
        let import = program.import_at(first).expect("first call is resolved without preservation");
        assert_eq!(session.image().import_by_index(import).unwrap().name, "_invalid_parameter_noinfo");
        for site in [second, third] {
            assert_eq!(program.import_at(site), known.then_some(import), "{dll}: {site}");
        }
        if known {
            let without_contract =
                fd_discover::discover(session.image(), &fd_discover::Options::default()).unwrap();
            assert_eq!(without_contract.import_at(first), Some(import));
            assert_eq!(without_contract.import_at(second), None);
            assert_eq!(without_contract.import_at(third), None);
            let options = FuncOptions { verify: Some(VerifyOptions::default()), ..FuncOptions::default() };
            let mut worker = session.new_worker();
            let result = session.decompile_one(id, &mut worker, &options);
            assert_eq!(result.state, State::Ok, "{}", result.text);
            assert!(result.summary.balanced, "{}", result.text);
            assert_eq!(result.text.matches("_invalid_parameter_noinfo();").count(), 3, "{}", result.text);
        }
    }
}

#[test]
fn a_late_conflicting_iat_slot_invalidates_the_join() {
    let session = open_fixture("MSVCR80");
    assert!(session.image().imports().any(|import| import.name == "_other"));
    let program = session.program();
    let id = session.select(Selector::Name("iat_conflicting_import")).unwrap();
    let function = program.function(id);
    let site = function.entry().checked_add(19).unwrap();
    assert_two_predecessors(function, site);
    assert_eq!(function.call_sites().collect::<Vec<_>>(), [(site, None)]);
    assert_eq!(program.import_at(site), None);
}

#[test]
fn an_unknown_intervening_call_or_a_volatile_register_clears_the_fact() {
    let session = open_fixture("MSVCR80");
    let program = session.program();
    for (name, offsets) in
        [("iat_unknown_intervening_call", &[7, 13, 15][..]), ("iat_volatile_call", &[5, 7])]
    {
        let id = session.select(Selector::Name(name)).unwrap();
        let function = program.function(id);
        let calls: Vec<_> =
            offsets.iter().map(|&off| (function.entry().checked_add(off).unwrap(), None)).collect();
        assert_eq!(function.call_sites().collect::<Vec<_>>(), calls, "{name}");
        assert!(program.import_at(calls[0].0).is_some(), "{name}");
        if name == "iat_unknown_intervening_call" {
            assert_two_predecessors(function, calls[2].0);
        }
        for (site, _) in &calls[1..] {
            assert_eq!(program.import_at(*site), None, "{name}: {site}");
        }
    }
}

#[test]
fn vc8_registration_iat_survives_exact_cdecl_import_thunks() {
    for (dll, known) in [("MSVCR80", true), ("untrusted", false)] {
        let session = open_fixture(dll);
        let program = session.program();
        let id = session.select(Selector::Name("iat_registration")).unwrap();
        let function = program.function(id);
        let at = |off| function.entry().checked_add(off).unwrap();
        let calls = [
            (9, None, Some("_decode_pointer")),
            (20, Some(73), Some("_lock")),
            (30, None, known.then_some("_decode_pointer")),
            (34, None, known.then_some("_decode_pointer")),
            (46, None, Some("_encode_pointer")),
            (56, Some(79), Some("__dllonexit")),
            (62, None, known.then_some("_encode_pointer")),
            (65, None, known.then_some("_encode_pointer")),
        ];
        assert_eq!(
            function.call_sites().collect::<Vec<_>>(),
            calls.map(|(site, target, _)| (at(site), target.map(at)))
        );
        for (site, target, name) in calls {
            let index = program.import_at(at(site));
            let import = index.and_then(|i| session.image().import_by_index(i));
            assert_eq!(import.map(|i| i.name), name, "{dll}: {}", at(site));
            if let Some(import) = import {
                assert_eq!(import.library, format!("{dll}.dll"));
            }
            if let Some(target) = target {
                let thunk = program.function(program.function_at(at(target)).unwrap());
                assert_eq!(thunk.thunk_import(), index);
            }
        }

        let mut worker = session.new_worker();
        let mut text = String::new();
        session.ir_text(id, IrStage::Lifted, TextOptions::default(), &mut worker, &mut text).unwrap();
        let ir = fd_ir::parse(&text, &ISA32).unwrap_or_else(|e| panic!("{e}\n{text}"));
        fd_ir::verify(&ir).unwrap();
        let lifted_calls: Vec<_> =
            ir.blocks().flat_map(|b| ir.block_insts(b)).filter(|&i| ir.op(i) == Op::Call).collect();
        assert_eq!(lifted_calls.len(), calls.len());
        for (call, (_, target, _)) in lifted_calls.into_iter().zip(calls) {
            let site = ir.site(ir.inst(call).site());
            assert_eq!(site.target, target.map(at));
            assert_eq!(site.mem, MemEffect::ReadWrite);
            assert!(!site.noreturn && site.clobbers.contains(ZF));
            if target.is_none() {
                let operand = ir.args(call)[0];
                match ir.op(operand) {
                    Op::Load => {}
                    Op::GetReg => assert_eq!(ir.inst(operand).reg(), RSI),
                    op => panic!("register call operand was replaced with {op:?}"),
                }
            }
        }

        let options = FuncOptions { verify: Some(VerifyOptions::default()), ..FuncOptions::default() };
        let result = session.decompile_one(id, &mut worker, &options);
        assert_eq!(result.state, State::Ok, "{}", result.text);
        assert_eq!(result.summary.balanced, known, "{}", result.text);
        for (site, _, _) in calls {
            let unknown = result
                .diagnostics
                .iter()
                .any(|d| d.va == Some(at(site)) && d.message == "callee stack cleanup is unknown");
            assert_eq!(unknown, !known, "{dll}: {}", at(site));
        }
    }
}

#[test]
fn a_clobbering_import_tail_is_not_a_preserving_thunk() {
    let session = open_fixture("MSVCR80");
    let program = session.program();
    let id = session.select(Selector::Name("iat_clobbering_thunk_caller")).unwrap();
    let function = program.function(id);
    let [direct, indirect, target] = [9, 19, 27].map(|off| function.entry().checked_add(off).unwrap());
    assert_eq!(function.call_sites().collect::<Vec<_>>(), [(direct, Some(target)), (indirect, None)]);
    let thunk = program.function(program.function_at(target).unwrap());
    let index = thunk.thunk_import().expect("finalized import-tail classification");
    assert_eq!(program.import_at(direct), Some(index));
    assert_eq!(session.image().import_by_index(index).unwrap().name, "_lock");
    assert_eq!(program.import_at(indirect), None);
}
