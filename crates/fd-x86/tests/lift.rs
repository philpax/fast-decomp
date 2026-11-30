//! The lifter on whole graphs: block ends, calls, jump tables, flag liveness and fusion, string
//! loops, unknown effects, and graphs that disagree with the bytes.

mod common;

use std::cell::RefCell;

use fd_core::{BlockEnd, CallSite, DiagCode, EdgeKind, EntryEncoding, FuncGraph, FuncGraphBuilder, Va};
use fd_ir::{
    EventKind, Function, HashOracle, Interp, Memory, Op, RegId, RegSet, RegState, Trace, TrapKind, Ty,
    UndefReason, Value,
};
use fd_testkit::Rng;
use fd_testkit::iced_x86::{Decoder, DecoderOptions, Instruction};
use fd_x86::regs::*;
use fd_x86::{
    CallResolver, CallSpec, CodeSlice, ISA, ISA32, LiftOptions, LiftScratch, LiftStats, Mode, SYSV, SYSV32,
    WIN32, WIN64, lift, lift_mode, lift_with,
};

const BASE: u64 = 0x40_1000;

/// Concatenates instruction encodings, checking that each one disassembles to the text given
/// with it (so that a typo in the bytes cannot go unnoticed).
fn asm(parts: &[(&[u8], &str)]) -> Vec<u8> {
    let mut bytes = Vec::new();
    for (encoding, text) in parts {
        let ip = BASE + bytes.len() as u64;
        let mut ins = Instruction::default();
        Decoder::with_ip(64, encoding, ip, DecoderOptions::NONE).decode_out(&mut ins);
        assert_eq!(ins.len(), encoding.len(), "{text}");
        assert_eq!(fd_testkit::x86::format(&ins), *text, "at {ip:#x}");
        bytes.extend_from_slice(encoding);
    }
    bytes
}

struct Lifted {
    func: Function,
    scratch: LiftScratch,
    stats: LiftStats,
}

fn lift_graph(graph: &FuncGraph, bytes: &[u8]) -> Lifted {
    lift_graph_with(graph, bytes, &SYSV, &LiftOptions::default())
}

fn lift_graph_with(graph: &FuncGraph, bytes: &[u8], abi: &fd_ir::AbiDesc, options: &LiftOptions) -> Lifted {
    let mut func = Function::new(&ISA);
    let mut scratch = LiftScratch::new();
    let code = CodeSlice { base: Va(BASE), bytes };
    let stats = lift_with(graph, &code, abi, options, &mut func, &mut scratch);
    if let Err(violations) = fd_ir::verify(&func) {
        panic!(
            "{}\n{}",
            violations.iter().map(|v| v.to_string()).collect::<Vec<_>>().join("\n"),
            text(&func)
        );
    }
    Lifted { func, scratch, stats }
}

/// The canonical text of a function without the provenance comments.
fn text(func: &Function) -> String {
    let mut out = String::new();
    fd_ir::print_canonical(func, &mut out);
    out.lines()
        .map(|line| line.split(" ; @").next().unwrap_or(line).trim_end())
        .collect::<Vec<_>>()
        .join("\n")
}

/// The body of the canonical text: the lines between the header and the closing brace.
fn body(func: &Function) -> String {
    let text = text(func);
    let lines: Vec<&str> = text.lines().filter(|l| !l.starts_with("set ")).collect();
    lines[1..lines.len() - 1].join("\n")
}

fn run(func: &Function, regs: &RegState, memory: &mut Memory) -> (Trace, Vec<Value>) {
    let mut interp = Interp::new();
    let mut trace = Trace::new();
    interp.run(func, regs, memory, &mut HashOracle::new(7), 10_000, &mut trace);
    (trace, interp.regs().to_vec())
}

fn count(func: &Function, op: Op) -> usize {
    func.blocks().map(|b| func.block_insts(b).filter(|&i| func.op(i) == op).count()).sum()
}

/// `max(edi, esi)` as a diamond: the comparison is fused into the branch and no flag is written.
#[test]
fn compare_and_branch_is_one_comparison() {
    let bytes = asm(&[
        (&[0x39, 0xF7], "cmp edi, esi"),
        (&[0x7C, 0x05], "jl short 0x0000000000401009"),
        (&[0x89, 0xF8], "mov eax, edi"),
        (&[0xC3], "ret"),
        (&[0x90], "nop"),
        (&[0x90], "nop"),
        (&[0x89, 0xF0], "mov eax, esi"),
        (&[0xC3], "ret"),
    ]);
    let mut b = FuncGraphBuilder::new();
    let mut graph = FuncGraph::new();
    b.begin(Va(BASE));
    let head = b.block(Va(BASE), Va(BASE + 4), BlockEnd::CondJump);
    b.block(Va(BASE + 4), Va(BASE + 7), BlockEnd::Return);
    b.block(Va(BASE + 9), Va(BASE + 12), BlockEnd::Return);
    b.edge(head, EdgeKind::CondTaken, Va(BASE + 9));
    b.edge(head, EdgeKind::CondNotTaken, Va(BASE + 4));
    b.finish(&mut graph).unwrap();
    let lifted = lift_graph(&graph, &bytes);
    assert_eq!(
        body(&lifted.func),
        "b0:
  v0:64 = getreg rdi
  v1:32 = trunc v0
  v2:64 = getreg rsi
  v3:32 = trunc v2
  v4:1 = slt v1, v3
  branch v4, b2, b1
b1:
  v6:64 = getreg rdi
  v7:32 = trunc v6
  v8:64 = zext v7
  setreg rax, v8
  v10:64 = getreg rsp
  v11:64 = const 0x8
  v12:64 = add v10, v11
  setreg rsp, v12
  return [rax, rdx, xmm0, xmm1, rbx, rbp, r12, r13, r14, r15, rsp]
b2:
  v15:64 = getreg rsi
  v16:32 = trunc v15
  v17:64 = zext v16
  setreg rax, v17
  v19:64 = getreg rsp
  v20:64 = const 0x8
  v21:64 = add v19, v20
  setreg rsp, v21
  return [rax, rdx, xmm0, xmm1, rbx, rbp, r12, r13, r14, r15, rsp]"
    );
    assert_eq!(lifted.stats.machine_insts, 6);
    assert_eq!((lifted.stats.exact, lifted.stats.unknown), (6, 0));
    assert!(lifted.scratch.diagnostics.is_empty());

    // With every flag forced, the same block computes all six and tests SF != OF.
    let eager =
        lift_graph_with(&graph, &bytes, &SYSV, &LiftOptions { all_flags: true, ..LiftOptions::default() });
    assert_eq!(count(&eager.func, Op::SetReg), 6 + 2 + 2);
    for (a, b, expected) in [(3u64, 5u64, 5u64), (5, 3, 5), (0xFFFF_FFFF, 1, 1), (7, 7, 7)] {
        for func in [&lifted.func, &eager.func] {
            let mut regs = RegState::random(&ISA, 1);
            regs.set_u64(RDI, a);
            regs.set_u64(RSI, b | 0xABCD_0000_0000);
            regs.set_u64(RSP, 0x7000);
            let (trace, after) = run(func, &regs, &mut Memory::new(1));
            assert!(matches!(trace.end(), Some(EventKind::Return { .. })));
            assert_eq!(after[RAX.index()].low_u64(), expected, "max({a:#x}, {b:#x})");
            assert_eq!(after[RSP.index()].low_u64(), 0x7008);
        }
    }
}

/// Code bytes can come from any function of an address and a length, for instance a loaded
/// image's mapping lookup.
#[test]
fn code_from_a_closure() {
    let bytes = asm(&[(&[0x48, 0x89, 0xF8], "mov rax, rdi"), (&[0xC3], "ret")]);
    let mut b = FuncGraphBuilder::new();
    let mut graph = FuncGraph::new();
    b.begin(Va(BASE));
    b.block(Va(BASE), Va(BASE + 4), BlockEnd::Return);
    b.finish(&mut graph).unwrap();
    let source = |va: Va, len: usize| {
        let start = usize::try_from(va.0.checked_sub(BASE)?).ok()?;
        bytes.get(start..start.checked_add(len)?)
    };
    let mut func = Function::new(&fd_ir::test_isa::ISA);
    let mut scratch = LiftScratch::new();
    let stats = lift(&graph, &source, &SYSV, &mut func, &mut scratch);
    assert_eq!((stats.machine_insts, stats.exact, stats.ir_blocks), (2, 2, 1));
    assert_eq!(func.va, Va(BASE));
    assert!(std::ptr::eq(func.isa(), &ISA), "the function is reset to the x86-64 ISA");
    assert!(fd_ir::verify(&func).is_ok());
}

/// Flags read in another block are computed; flags nobody reads are not.
#[test]
fn flags_are_written_only_when_live() {
    let bytes = asm(&[
        (&[0x48, 0x01, 0xF7], "add rdi, rsi"),
        (&[0x48, 0x85, 0xD2], "test rdx, rdx"),
        (&[0x90], "nop"),
        (&[0x0F, 0x94, 0xC0], "sete al"),
        (&[0x73, 0x01], "jae short 0x000000000040100d"),
        (&[0x90], "nop"),
        (&[0xC3], "ret"),
    ]);
    let mut b = FuncGraphBuilder::new();
    let mut graph = FuncGraph::new();
    b.begin(Va(BASE));
    let first = b.block(Va(BASE), Va(BASE + 6), BlockEnd::Fallthrough);
    let second = b.block(Va(BASE + 6), Va(BASE + 12), BlockEnd::CondJump);
    let third = b.block(Va(BASE + 12), Va(BASE + 13), BlockEnd::Fallthrough);
    b.block(Va(BASE + 13), Va(BASE + 14), BlockEnd::Return);
    b.edge(first, EdgeKind::Fallthrough, Va(BASE + 6));
    b.edge(second, EdgeKind::CondTaken, Va(BASE + 13));
    b.edge(second, EdgeKind::CondNotTaken, Va(BASE + 12));
    b.edge(third, EdgeKind::Fallthrough, Va(BASE + 13));
    b.finish(&mut graph).unwrap();
    let lifted = lift_graph(&graph, &bytes);
    // `add` writes nothing (`test` overwrites all its flags); `test` writes ZF and CF, the two
    // flags the next block reads, and nothing else.
    assert_eq!(
        body(&lifted.func).lines().take_while(|l| *l != "b1:").collect::<Vec<_>>().join("\n"),
        "b0:
  v0:64 = getreg rdi
  v1:64 = getreg rsi
  v2:64 = add v0, v1
  setreg rdi, v2
  v4:64 = getreg rdx
  v5:64 = and v4, v4
  v6:1 = const 0x0
  setreg cf, v6
  v8:64 = const 0x0
  v9:1 = eq v5, v8
  setreg zf, v9
  jump b1"
    );
}

fn call_graph(noreturn: bool) -> (FuncGraph, Vec<u8>) {
    let bytes = asm(&[
        (&[0xBF, 0x2A, 0x00, 0x00, 0x00], "mov edi, 0x2a"),
        (&[0xE8, 0xF6, 0x0F, 0x00, 0x00], "call 0x0000000000402000"),
        (&[0xFF, 0xD0], "call rax"),
        (&[0xC3], "ret"),
    ]);
    let mut b = FuncGraphBuilder::new();
    let mut graph = FuncGraph::new();
    b.begin(Va(BASE));
    if noreturn {
        let block = b.block(Va(BASE), Va(BASE + 10), BlockEnd::NoReturnCall);
        b.call(block, CallSite { va: Va(BASE + 5), target: Some(Va(0x40_2000)), noreturn: true });
    } else {
        let block = b.block(Va(BASE), Va(BASE + 13), BlockEnd::Return);
        b.call(block, CallSite { va: Va(BASE + 5), target: Some(Va(0x40_2000)), noreturn: false });
        b.call(block, CallSite { va: Va(BASE + 10), target: None, noreturn: false });
    }
    b.finish(&mut graph).unwrap();
    (graph, bytes)
}

/// A call pushes nothing, reads the ABI's argument registers and clobbers its volatile ones.
#[test]
fn calls_follow_the_abi() {
    let (graph, bytes) = call_graph(false);
    let lifted = lift_graph(&graph, &bytes);
    assert_eq!(
        body(&lifted.func),
        "b0:
  v0:32 = const 0x2a
  v1:64 = zext v0
  setreg rdi, v1
  v3:64 = const 0x402000
  v4 = call v3 direct=0x402000 [rdi, rsi, rdx, rcx, r8, r9, xmm0, xmm1, xmm2, xmm3, xmm4, xmm5, xmm6, xmm7, rsp] -> s0 clobbers s1
  v5:64 = getreg rax
  v6 = call v5 [rdi, rsi, rdx, rcx, r8, r9, xmm0, xmm1, xmm2, xmm3, xmm4, xmm5, xmm6, xmm7, rsp] -> s0 clobbers s1
  v7:64 = getreg rsp
  v8:64 = const 0x8
  v9:64 = add v7, v8
  setreg rsp, v9
  return [rax, rdx, xmm0, xmm1, rbx, rbp, r12, r13, r14, r15, rsp]"
    );
    assert_eq!(count(&lifted.func, Op::Store), 0);
    let call = lifted.func.block_insts(lifted.func.entry()).find(|&i| lifted.func.op(i) == Op::Call).unwrap();
    let site = lifted.func.site(lifted.func.inst(call).site());
    // The callee writes its result registers and clobbers the rest of what the ABI lets it.
    assert_eq!((site.writes, site.clobbers), fd_x86::call_sets(&SYSV));
    assert!(site.writes.contains(RAX) && site.writes.contains(XMM1) && site.clobbers.contains(RCX));
    assert_eq!(site.writes.union(site.clobbers), SYSV.call_clobbers);
    assert!(!site.noreturn);

    // Windows: four argument positions, XMM6..15 preserved.
    let win = lift_graph_with(&graph, &bytes, &WIN64, &LiftOptions::default());
    let text = body(&win.func);
    assert!(
        text.contains("call v3 direct=0x402000 [rcx, rdx, r8, r9, xmm0, xmm1, xmm2, xmm3, rsp]"),
        "{text}"
    );
    assert!(
        text.contains("return [rax, xmm0, rbx, rbp, rsi, rdi, r12, r13, r14, r15, xmm6, xmm7,"),
        "{text}"
    );
}

#[test]
fn a_noreturn_call_ends_the_block() {
    let (graph, bytes) = call_graph(true);
    let lifted = lift_graph(&graph, &bytes[..10]);
    let text = body(&lifted.func);
    assert!(text.contains("call v3 direct=0x402000 noreturn"), "{text}");
    assert!(text.ends_with("unreachable"), "{text}");
    let (trace, _) = run(&lifted.func, &RegState::zeroed(&ISA), &mut Memory::new(1));
    assert!(matches!(trace.end(), Some(EventKind::NoReturn)));
}

/// A resolver that knows one callee and records every question.
struct OneCallee {
    callee: Va,
    reads: Vec<RegId>,
    writes: RegSet,
    clobbers: RegSet,
    noreturn: bool,
    asked: RefCell<Vec<(Va, Option<Va>, bool)>>,
}

impl OneCallee {
    fn new(callee: u64, reads: &[RegId], writes: &[RegId], clobbers: &[RegId]) -> OneCallee {
        OneCallee {
            callee: Va(callee),
            reads: reads.to_vec(),
            writes: RegSet::from_regs(writes),
            clobbers: RegSet::from_regs(clobbers),
            noreturn: false,
            asked: RefCell::new(Vec::new()),
        }
    }
}

impl CallResolver for OneCallee {
    fn resolve(&self, site: Va, target: Option<Va>, tail: bool) -> Option<CallSpec<'_>> {
        self.asked.borrow_mut().push((site, target, tail));
        let (reads, writes, clobbers, noreturn) = (&self.reads, self.writes, self.clobbers, self.noreturn);
        (target == Some(self.callee)).then_some(CallSpec {
            reads,
            writes,
            clobbers,
            noreturn,
            normal_return: None,
        })
    }
}

fn lift_resolved(graph: &FuncGraph, bytes: &[u8], resolver: &dyn CallResolver) -> Lifted {
    lift_graph_with(graph, bytes, &SYSV, &LiftOptions { resolver: Some(resolver), ..LiftOptions::default() })
}

/// The resolver is asked once per call with its address and static target; its answer replaces
/// the ABI's read list, write set and clobber set, and `None` keeps them.
#[test]
fn a_resolver_narrows_reads_and_writes() {
    let (graph, bytes) = call_graph(false);
    let resolver = OneCallee::new(0x40_2000, &[RDI, RDI], &[RAX], &[RDX, RSI]);
    let lifted = lift_resolved(&graph, &bytes, &resolver);
    let sites: Vec<_> = (lifted.func.blocks())
        .flat_map(|b| lifted.func.block_insts(b))
        .filter(|&i| lifted.func.op(i) == Op::Call)
        .map(|i| lifted.func.inst(i).site())
        .collect();
    assert_eq!(lifted.func.site_reads(sites[0]), [RDI, RSP]);
    let site = lifted.func.site(sites[0]);
    assert_eq!(site.writes, RegSet::from_regs(&[RAX]));
    assert_eq!(site.clobbers, RegSet::from_regs(&[RDX, RSI]).union(STATUS_FLAG_SET));
    // The other call has no static target: the ABI's defaults.
    let site = lifted.func.site(sites[1]);
    assert_eq!((site.writes, site.clobbers), fd_x86::call_sets(&SYSV));
    assert_eq!(lifted.func.site_reads(sites[1]).len(), 15);
    assert_eq!(
        *resolver.asked.borrow(),
        [(Va(BASE + 5), Some(Va(0x40_2000)), false), (Va(BASE + 10), None, false)]
    );
    // A register in both sets counts as written; the stack pointer is not listed twice.
    let resolver = OneCallee::new(0x40_2000, &[RSP, RDI], &[RAX, RCX], &[RCX]);
    let lifted = lift_resolved(&graph, &bytes, &resolver);
    let call = lifted.func.block_insts(lifted.func.entry()).find(|&i| lifted.func.op(i) == Op::Call).unwrap();
    let site = lifted.func.inst(call).site();
    assert_eq!(lifted.func.site_reads(site), [RDI, RSP]);
    assert_eq!(lifted.func.site(site).writes, RegSet::from_regs(&[RAX, RCX]));
    assert_eq!(lifted.func.site(site).clobbers, STATUS_FLAG_SET);
    // A callee the resolver says does not return.
    let mut resolver = OneCallee::new(0x40_2000, &[RDI], &[RAX], &[]);
    resolver.noreturn = true;
    let lifted = lift_resolved(&graph, &bytes, &resolver);
    assert!(body(&lifted.func).contains("call v3 direct=0x402000 noreturn [rdi, rsp]"));
    assert_eq!(count(&lifted.func, Op::Call), 1);
}

/// `mov ecx, 7; call f; mov [rbx], rcx; ret`: whether `rcx` survives the call is the callee's
/// business. By default it is clobbered; a resolver that leaves it out of both sets preserves it.
#[test]
fn a_resolver_preserves_caller_saved_registers() {
    let bytes = asm(&[
        (&[0xB9, 0x07, 0x00, 0x00, 0x00], "mov ecx, 7"),
        (&[0xE8, 0xF6, 0x0F, 0x00, 0x00], "call 0x0000000000402000"),
        (&[0x48, 0x89, 0x0B], "mov [rbx], rcx"),
        (&[0xC3], "ret"),
    ]);
    let mut b = FuncGraphBuilder::new();
    let mut graph = FuncGraph::new();
    b.begin(Va(BASE));
    let block = b.block(Va(BASE), Va(BASE + 14), BlockEnd::Return);
    b.call(block, CallSite { va: Va(BASE + 5), target: Some(Va(0x40_2000)), noreturn: false });
    b.finish(&mut graph).unwrap();
    let stored = |lifted: &Lifted| {
        let mut regs = RegState::zeroed(&ISA);
        regs.set_u64(RBX, 0x9000);
        let (trace, _) = run(&lifted.func, &regs, &mut Memory::new(1));
        let EventKind::Store { addr, value } = trace.events[1].kind else { panic!("{:?}", trace.events) };
        assert_eq!(addr, 0x9000);
        value.low_u64()
    };
    let default = lift_graph(&graph, &bytes);
    assert_eq!(stored(&default), HashOracle::clobber_value(7, RCX, Ty::I64).low_u64());
    let preserving = lift_resolved(&graph, &bytes, &OneCallee::new(0x40_2000, &[RDI], &[RAX], &[RDX]));
    assert_eq!(stored(&preserving), 7);
    let clobbering = lift_resolved(&graph, &bytes, &OneCallee::new(0x40_2000, &[RDI], &[RAX], &[RCX]));
    assert_eq!(stored(&clobbering), HashOracle::clobber_value(7, RCX, Ty::I64).low_u64());
}

/// Tail calls are asked too; their snapshot keeps the callee-saved registers.
#[test]
fn a_resolver_describes_tail_calls() {
    let bytes = asm(&[(&[0xE9, 0xFB, 0x0F, 0x00, 0x00], "jmp 0x0000000000402000")]);
    let mut b = FuncGraphBuilder::new();
    let mut graph = FuncGraph::new();
    b.begin(Va(BASE));
    b.block(Va(BASE), Va(BASE + 5), BlockEnd::TailCall { target: Some(Va(0x40_2000)) });
    b.finish(&mut graph).unwrap();
    let resolver = OneCallee::new(0x40_2000, &[RSI, RBX], &[], &[]);
    let text = body(&lift_resolved(&graph, &bytes, &resolver).func);
    assert!(text.contains("tailcall v0 direct=0x402000 [rsi, rbx, rbp, r12, r13, r14, r15, rsp]"), "{text}");
    assert_eq!(*resolver.asked.borrow(), [(Va(BASE), Some(Va(0x40_2000)), true)]);
}

/// `call $+5; pop rbx` is how position-independent code reads RIP: a push, not a call.
#[test]
fn call_to_the_next_instruction_is_a_push() {
    let bytes = asm(&[
        (&[0xE8, 0x00, 0x00, 0x00, 0x00], "call 0x0000000000401005"),
        (&[0x5B], "pop rbx"),
        (&[0xC3], "ret"),
    ]);
    let mut b = FuncGraphBuilder::new();
    let mut graph = FuncGraph::new();
    b.begin(Va(BASE));
    b.block(Va(BASE), Va(BASE + 7), BlockEnd::Return);
    b.finish(&mut graph).unwrap();
    let lifted = lift_graph(&graph, &bytes);
    assert_eq!(count(&lifted.func, Op::Call), 0);
    let mut regs = RegState::zeroed(&ISA);
    regs.set_u64(RSP, 0x8000);
    let (trace, after) = run(&lifted.func, &regs, &mut Memory::new(1));
    assert!(matches!(trace.end(), Some(EventKind::Return { .. })));
    assert_eq!(after[RBX.index()].low_u64(), BASE + 5);
    assert_eq!(after[RSP.index()].low_u64(), 0x8008);
}

/// A conditional jump to another function: a branch to a synthetic block holding the tail call.
#[test]
fn conditional_tail_call() {
    let bytes = asm(&[
        (&[0x85, 0xFF], "test edi, edi"),
        (&[0x0F, 0x84, 0xF8, 0x0F, 0x00, 0x00], "je 0x0000000000402000"),
        (&[0xC2, 0x10, 0x00], "ret 0x10"),
    ]);
    let mut b = FuncGraphBuilder::new();
    let mut graph = FuncGraph::new();
    b.begin(Va(BASE));
    let head = b.block(Va(BASE), Va(BASE + 8), BlockEnd::CondTailCall { target: Va(0x40_2000) });
    b.block(Va(BASE + 8), Va(BASE + 11), BlockEnd::Return);
    b.edge(head, EdgeKind::CondNotTaken, Va(BASE + 8));
    b.finish(&mut graph).unwrap();
    let lifted = lift_graph(&graph, &bytes);
    assert_eq!(
        body(&lifted.func),
        "b0:
  v0:64 = getreg rdi
  v1:32 = trunc v0
  v2:32 = and v1, v1
  v3:32 = const 0x0
  v4:1 = eq v2, v3
  branch v4, b2, b1
b1:
  v6:64 = getreg rsp
  v7:64 = const 0x18
  v8:64 = add v6, v7
  setreg rsp, v8
  return [rax, rdx, xmm0, xmm1, rbx, rbp, r12, r13, r14, r15, rsp]
b2:
  v11:64 = const 0x402000
  tailcall v11 direct=0x402000 [rdi, rsi, rdx, rcx, r8, r9, xmm0, xmm1, xmm2, xmm3, xmm4, xmm5, xmm6, xmm7, rbx, rbp, r12, r13, r14, r15, rsp]"
    );
}

/// The classic bounded jump table. The selector is the index register of the table load,
/// captured before the load overwrites it.
fn switch_code() -> Vec<u8> {
    asm(&[
        (&[0x83, 0xFF, 0x02], "cmp edi, 2"),
        (&[0x77, 0x18], "ja short 0x000000000040101d"),
        (&[0x89, 0xF8], "mov eax, edi"),
        (&[0x48, 0x8D, 0x15, 0xF2, 0x0F, 0x00, 0x00], "lea rdx, [rip+0xff2]"),
        (&[0x48, 0x63, 0x04, 0x82], "movsxd rax, [rdx+rax*4]"),
        (&[0x48, 0x01, 0xD0], "add rax, rdx"),
        (&[0xFF, 0xE0], "jmp rax"),
        (&[0xB8, 0x0A, 0x00, 0x00, 0x00], "mov eax, 0xa"),
        (&[0xC3], "ret"),
        (&[0x31, 0xC0], "xor eax, eax"),
        (&[0xC3], "ret"),
    ])
}

fn switch_graph(load_va: u64) -> FuncGraph {
    let mut b = FuncGraphBuilder::new();
    let mut graph = FuncGraph::new();
    b.begin(Va(BASE));
    let head = b.block(Va(BASE), Va(BASE + 5), BlockEnd::CondJump);
    let targets = [Va(BASE + 23), Va(BASE + 29), Va(BASE + 23)];
    let table = b.jump_table(Va(0x40_2000), EntryEncoding::relative(4, Va(0x40_2000)), Va(load_va), &targets);
    let dispatch = b.block(Va(BASE + 5), Va(BASE + 23), BlockEnd::Switch { table });
    b.block(Va(BASE + 23), Va(BASE + 29), BlockEnd::Return);
    b.block(Va(BASE + 29), Va(BASE + 32), BlockEnd::Return);
    b.edge(head, EdgeKind::CondTaken, Va(BASE + 29));
    b.edge(head, EdgeKind::CondNotTaken, Va(BASE + 5));
    for (i, target) in targets.into_iter().enumerate() {
        b.edge(dispatch, EdgeKind::SwitchCase(i as u32), target);
    }
    b.finish(&mut graph).unwrap();
    graph
}

#[test]
fn jump_table_becomes_a_switch() {
    let bytes = switch_code();
    let lifted = lift_graph(&switch_graph(BASE + 14), &bytes);
    let text = body(&lifted.func);
    assert!(text.contains("branch v3, b3, b1"), "{text}");
    // v7 is `zext(edi)`, the value of rax when the table entry is loaded.
    assert!(text.contains("  v7:64 = zext v6\n  setreg rax, v7"), "{text}");
    assert!(text.contains("switch v7, 0 => b2, 1 => b3, 2 => b2, default => b4"), "{text}");
    assert!(text.ends_with("b4:\n  unreachable"), "{text}");
    assert!(lifted.scratch.diagnostics.is_empty());
    for (selector, expected) in [(0u64, 10u64), (1, 0), (2, 10), (3, 0), (u64::from(u32::MAX), 0)] {
        let mut regs = RegState::random(&ISA, 3);
        regs.set_u64(RDI, selector | 0x77_0000_0000);
        let (trace, after) = run(&lifted.func, &regs, &mut Memory::new(1));
        assert!(matches!(trace.end(), Some(EventKind::Return { .. })));
        assert_eq!(after[RAX.index()].low_u64(), expected, "case {selector}");
    }
}

/// A table whose bound discovery did not prove: a selector beyond the entries goes somewhere
/// unknown, not nowhere.
#[test]
fn jump_table_without_a_proven_bound_keeps_an_unknown_default() {
    let bytes = switch_code();
    let mut b = FuncGraphBuilder::new();
    let mut graph = FuncGraph::new();
    b.begin(Va(BASE));
    let head = b.block(Va(BASE), Va(BASE + 5), BlockEnd::CondJump);
    let targets = [Va(BASE + 23), Va(BASE + 29), Va(BASE + 23)];
    let table =
        b.jump_table(Va(0x40_2000), EntryEncoding::relative(4, Va(0x40_2000)), Va(BASE + 14), &targets);
    b.bound_not_proven(table);
    let dispatch = b.block(Va(BASE + 5), Va(BASE + 23), BlockEnd::Switch { table });
    b.block(Va(BASE + 23), Va(BASE + 29), BlockEnd::Return);
    b.block(Va(BASE + 29), Va(BASE + 32), BlockEnd::Return);
    b.edge(head, EdgeKind::CondTaken, Va(BASE + 29));
    b.edge(head, EdgeKind::CondNotTaken, Va(BASE + 5));
    for (i, target) in targets.into_iter().enumerate() {
        b.edge(dispatch, EdgeKind::SwitchCase(i as u32), target);
    }
    b.finish(&mut graph).unwrap();
    let lifted = lift_graph(&graph, &bytes);
    let text = body(&lifted.func);
    assert!(text.contains("switch v7, 0 => b2, 1 => b3, 2 => b2, default => b4"), "{text}");
    let default = text.split("b4:\n").nth(1).expect("the default block");
    assert!(default.contains("ijump") && !default.contains("unreachable"), "{text}");
    assert!(lifted.scratch.diagnostics.is_empty());
}

/// Code that runs on into another function: the block's instructions, then a tail call of the
/// function at the next address. With a conditional jump in front, the not-taken edge is that
/// tail call.
#[test]
fn running_on_into_another_function() {
    let bytes = asm(&[
        (&[0x85, 0xFF], "test edi, edi"),
        (&[0x74, 0x02], "je short 0x0000000000401006"),
        (&[0xFF, 0xC0], "inc eax"),
        (&[0xFF, 0xC8], "dec eax"),
    ]);
    let mut b = FuncGraphBuilder::new();
    let mut graph = FuncGraph::new();
    b.begin(Va(BASE));
    // The function is `test; je +2` and `dec eax`; `inc eax` at BASE+4 and whatever follows
    // BASE+8 belong to other functions.
    let head = b.block(Va(BASE), Va(BASE + 4), BlockEnd::CondFallOut { target: Va(BASE + 4) });
    b.block(Va(BASE + 6), Va(BASE + 8), BlockEnd::FallOut { target: Va(BASE + 8) });
    b.edge(head, EdgeKind::CondTaken, Va(BASE + 6));
    b.finish(&mut graph).unwrap();
    let lifted = lift_graph(&graph, &bytes);
    let text = body(&lifted.func);
    assert!(lifted.scratch.diagnostics.is_empty(), "{:?}", lifted.scratch.diagnostics);
    assert!(text.contains("branch v4, b1, b2"), "{text}");
    // b1: `dec eax`, then on into the function at BASE+8. b2: on into the function at BASE+4.
    let b1 = text.split("b1:\n").nth(1).unwrap().split("b2:\n").next().unwrap();
    assert!(b1.contains("setreg rax") && b1.contains("direct=0x401008"), "{text}");
    let b2 = text.split("b2:\n").nth(1).unwrap();
    assert!(
        b2.contains("tailcall") && b2.contains("direct=0x401004") && !b2.contains("setreg rax"),
        "{text}"
    );
}

/// When the table load is not in the block, the selector cannot be named: the jump stays
/// unresolved and says so.
#[test]
fn jump_table_without_its_load_stays_an_indirect_jump() {
    let bytes = switch_code();
    let lifted = lift_graph(&switch_graph(BASE), &bytes);
    let text = body(&lifted.func);
    assert_eq!(count(&lifted.func, Op::Switch), 0);
    assert!(text.contains("ijump v"), "{text}");
    assert_eq!(lifted.scratch.diagnostics.len(), 1);
    assert_eq!(lifted.scratch.diagnostics[0].code, DiagCode::UnresolvedIndirectJump);
    assert_eq!(lifted.scratch.diagnostics[0].va, Some(Va(BASE + 21)));
}

/// `rep stosb` is a loop of three synthetic blocks; DF is read from its register.
#[test]
fn rep_stos_is_a_loop() {
    let bytes = asm(&[(&[0xF3, 0xAA], "rep stosb [rdi]"), (&[0xC3], "ret")]);
    let mut b = FuncGraphBuilder::new();
    let mut graph = FuncGraph::new();
    b.begin(Va(BASE));
    b.block(Va(BASE), Va(BASE + 3), BlockEnd::Return);
    b.finish(&mut graph).unwrap();
    let lifted = lift_graph(&graph, &bytes);
    assert_eq!(lifted.stats.ir_blocks, 4);
    for (backward, count) in [(false, 5u64), (true, 3), (false, 0)] {
        let mut regs = RegState::zeroed(&ISA);
        regs.set_u64(RDI, 0x9000);
        regs.set_u64(RCX, count);
        regs.set_u64(RAX, 0x1234_56AB);
        regs.set(DF, Value::from_bool(backward));
        let mut memory = Memory::new(9);
        let (trace, after) = run(&lifted.func, &regs, &mut memory);
        let stores: Vec<u64> = trace
            .events
            .iter()
            .filter_map(|e| match e.kind {
                EventKind::Store { addr, value } => {
                    assert_eq!(value.low_u64(), 0xAB);
                    Some(addr)
                }
                _ => None,
            })
            .collect();
        let expected: Vec<u64> = (0..count).map(|i| if backward { 0x9000 - i } else { 0x9000 + i }).collect();
        assert_eq!(stores, expected);
        assert_eq!(after[RCX.index()].low_u64(), 0);
        let end = if backward { 0x9000 - count } else { 0x9000 + count };
        assert_eq!(after[RDI.index()].low_u64(), end);
    }
}

/// An instruction without semantics becomes an `Unknown` bounded by what the decoder says it
/// touches: here x87 state and memory, and in particular not `rsp`.
#[test]
fn unlifted_instructions_are_bounded() {
    let bytes = asm(&[
        (&[0xDD, 0x07], "fld st, qword ptr [rdi]"),
        (&[0xD9, 0xFA], "fsqrt"),
        (&[0xDD, 0x1E], "fstp qword ptr [rsi], st"),
        (&[0x0F, 0x05], "syscall"),
        (&[0xC3], "ret"),
    ]);
    let mut b = FuncGraphBuilder::new();
    let mut graph = FuncGraph::new();
    b.begin(Va(BASE));
    b.block(Va(BASE), Va(BASE + 9), BlockEnd::Return);
    b.finish(&mut graph).unwrap();
    let lifted = lift_graph(&graph, &bytes);
    let x87 = "fpr0, fpr1, fpr2, fpr3, fpr4, fpr5, fpr6, fpr7, fpcw, fpsw, fptw";
    let text = body(&lifted.func);
    let lines: Vec<&str> = text.lines().collect();
    assert_eq!(lines[1], format!("  v0 = unknown unlifted mem=read [rdi, {x87}] -> s0"));
    assert_eq!(lines[2], format!("  v1 = unknown unlifted mem=none [{x87}] -> s0"));
    assert_eq!(lines[3], format!("  v2 = unknown unlifted mem=rw [rsi, {x87}] -> s0"));
    // A system call: the registers either kernel ABI passes arguments in.
    assert!(
        lines[4].starts_with("  v3 = unknown syscall mem=rw [rax, rdx, rsp, rsi, rdi, r8, r9, r10, "),
        "{text}"
    );
    let unknowns: Vec<_> = lifted
        .func
        .block_insts(lifted.func.entry())
        .filter(|&i| lifted.func.op(i) == Op::Unknown)
        .map(|i| lifted.func.site(lifted.func.inst(i).site()).writes)
        .collect();
    assert_eq!(unknowns[0], X87_ALL);
    assert!(unknowns[3].contains(RAX) && unknowns[3].contains(RCX) && unknowns[3].contains(R11));
    assert!(unknowns.iter().all(|writes| !writes.contains(RSP) && !writes.contains(RBX)));
    assert_eq!((lifted.stats.exact, lifted.stats.unknown), (1, 4));
    let codes: Vec<_> = lifted.scratch.diagnostics.iter().map(|d| (d.code, d.va)).collect();
    assert_eq!(codes.len(), 4);
    assert!(codes.iter().all(|c| c.0 == DiagCode::UnliftedInstruction));
    assert_eq!(codes[2].1, Some(Va(BASE + 4)));
    let names: Vec<String> = lifted.scratch.unlifted().iter().map(|(m, n)| format!("{m:?} {n}")).collect();
    assert_eq!(names, ["Fld 1", "Fsqrt 1", "Fstp 1", "Syscall 1"]);
}

/// Traps, and what `ud2` is when the graph does not end the block with it.
#[test]
fn traps() {
    for (encoding, text, kind) in [
        (&[0x0F, 0x0B][..], "ud2", TrapKind::InvalidOpcode),
        (&[0xCC], "int3", TrapKind::Breakpoint),
        (&[0xF4], "hlt", TrapKind::Halt),
        (&[0xCD, 0x29], "int 0x29", TrapKind::Abort),
    ] {
        let bytes = asm(&[(encoding, text)]);
        let mut b = FuncGraphBuilder::new();
        let mut graph = FuncGraph::new();
        b.begin(Va(BASE));
        b.block(Va(BASE), Va(BASE + bytes.len() as u64), BlockEnd::Trap);
        b.finish(&mut graph).unwrap();
        let lifted = lift_graph(&graph, &bytes);
        let (trace, _) = run(&lifted.func, &RegState::zeroed(&ISA), &mut Memory::new(1));
        assert_eq!(trace.end(), Some(&EventKind::Trap(kind)), "{text}");
    }
}

/// The graph is trusted, but a graph that contradicts the bytes must neither panic nor produce
/// IR that claims more than the bytes do.
#[test]
fn graphs_that_disagree_with_the_bytes() {
    let bytes = asm(&[
        (&[0x31, 0xC0], "xor eax, eax"),
        (&[0xC3], "ret"),
        (&[0xFF, 0xC0], "inc eax"),
        (&[0xC3], "ret"),
    ]);
    let build = |blocks: &[(u64, u64, BlockEnd)], edges: &[(usize, EdgeKind, u64)]| {
        let mut b = FuncGraphBuilder::new();
        let mut graph = FuncGraph::new();
        b.begin(Va(BASE));
        let ids: Vec<_> = blocks.iter().map(|&(s, e, k)| b.block(Va(BASE + s), Va(BASE + e), k)).collect();
        for &(from, kind, to) in edges {
            b.edge(ids[from], kind, Va(BASE + to));
        }
        b.finish(&mut graph).unwrap();
        graph
    };

    // A `ret` in the middle of a block: the block ends there, the rest is not lifted.
    let graph = build(&[(0, 6, BlockEnd::Return)], &[]);
    let lifted = lift_graph(&graph, &bytes);
    assert_eq!(count(&lifted.func, Op::Return), 1);
    assert_eq!(lifted.stats.machine_insts, 2);
    assert_eq!(lifted.scratch.diagnostics[0].code, DiagCode::GraphMismatch);

    // The graph says "falls through" where the bytes return.
    let graph =
        build(&[(0, 3, BlockEnd::Fallthrough), (3, 6, BlockEnd::Return)], &[(0, EdgeKind::Fallthrough, 3)]);
    let lifted = lift_graph(&graph, &bytes);
    assert_eq!(count(&lifted.func, Op::Return), 2);
    assert_eq!(count(&lifted.func, Op::Jump), 0);

    // The graph says "conditional jump" where there is none: control continues at the next
    // address, which is the not-taken edge.
    let graph = build(
        &[(0, 2, BlockEnd::CondJump), (2, 3, BlockEnd::Return), (3, 6, BlockEnd::Return)],
        &[(0, EdgeKind::CondTaken, 3), (0, EdgeKind::CondNotTaken, 2)],
    );
    let lifted = lift_graph(&graph, &bytes);
    assert_eq!(count(&lifted.func, Op::Branch), 0);
    assert!(body(&lifted.func).contains("jump b1"));
    assert_eq!(lifted.scratch.diagnostics[0].code, DiagCode::GraphMismatch);

    // A block that starts in the middle of an instruction and runs into bytes that do not
    // decode as one instruction ending at the block end.
    let graph = build(&[(0, 1, BlockEnd::Return)], &[]);
    let lifted = lift_graph(&graph, &bytes);
    assert_eq!(count(&lifted.func, Op::IndirectJump), 1);
    assert_eq!(lifted.scratch.diagnostics[0].code, DiagCode::InvalidInstruction);

    // Bytes that are not available at all.
    let graph = build(&[(0, 3, BlockEnd::Return)], &[]);
    let lifted = lift_graph(&graph, &bytes[..2]);
    assert_eq!(
        body(&lifted.func),
        "b0:\n  v0:64 = const 0x401000\n  ijump v0 [rax, rcx, rdx, rbx, rbp, rsi, rdi, r8, r9, r10, r11, r12, r13, r14, r15, rsp]"
    );
    assert_eq!(lifted.scratch.diagnostics[0].code, DiagCode::Truncated);

    // An `Invalid` end: the address of the undecodable bytes is the explicit continuation.
    let junk = [0x90, 0x06];
    let graph = build(&[(0, 1, BlockEnd::Invalid)], &[]);
    let lifted = lift_graph(&graph, &junk);
    assert_eq!(
        body(&lifted.func),
        "b0:\n  v0:64 = const 0x401001\n  ijump v0 [rax, rcx, rdx, rbx, rbp, rsi, rdi, r8, r9, r10, r11, r12, r13, r14, r15, rsp]"
    );
    assert_eq!(lifted.scratch.diagnostics[0].code, DiagCode::InvalidInstruction);
}

/// Random bytes through the linear-sweep graph builder: whatever they decode to, lifting does
/// not panic and the IR verifies. In a debug build the builder also type-checks every IR
/// instruction as it is emitted. `FD_FUZZ_ROUNDS` sets the number of byte strings.
#[test]
fn random_bytes_lift_to_valid_ir() {
    random_bytes_verify(Mode::Long);
}

#[test]
fn ia32_random_bytes_lift_to_valid_ir() {
    random_bytes_verify(Mode::Ia32);
}

fn random_bytes_verify(mode: Mode) {
    let mut rng = Rng::new(0xBAD_C0DE);
    let mut sweep = common::sweep::Sweep::new();
    let mut graph = FuncGraph::new();
    let mut func = Function::new(mode.isa());
    let mut scratch = LiftScratch::new();
    let options = LiftOptions::default();
    let (mut functions, mut instructions, mut unknown) = (0, 0u64, 0u64);
    let rounds: usize = std::env::var("FD_FUZZ_ROUNDS").ok().and_then(|v| v.parse().ok()).unwrap_or(4000);
    for round in 0..rounds {
        let mut bytes = vec![0u8; 16 + (round % 80)];
        rng.fill(&mut bytes);
        // Half the buffers get more plausible code: common opcode bytes and ModRM-heavy filler.
        if round % 2 == 0 {
            for byte in bytes.iter_mut().step_by(3) {
                *byte =
                    rng.pick(&[0x48, 0x0F, 0x66, 0x89, 0x8B, 0xE8, 0x74, 0xEB, 0xC3, 0xF3, 0xC5, 0x01, 0xFF]);
            }
        }
        if sweep.build_in_mode(u32::from(mode.isa().ptr_bits), BASE, &bytes, &mut graph).is_none() {
            continue;
        }
        let abi = match (mode, round % 3 == 0) {
            (Mode::Ia32, true) => &WIN32,
            (Mode::Ia32, false) => &SYSV32,
            (Mode::Long, true) => &WIN64,
            (Mode::Long, false) => &SYSV,
        };
        let stats = lift_mode(
            mode,
            &graph,
            &CodeSlice { base: Va(BASE), bytes: &bytes },
            abi,
            &options,
            &mut func,
            &mut scratch,
        );
        if let Err(violations) = fd_ir::verify(&func) {
            panic!("{bytes:02x?}\n{}\n{}", violations[0], text(&func));
        }
        functions += 1;
        instructions += u64::from(stats.machine_insts);
        unknown += u64::from(stats.unknown);
        // Truncated code must be reported, not read past.
        let cut = bytes.len() / 2;
        lift_mode(
            mode,
            &graph,
            &CodeSlice { base: Va(BASE), bytes: &bytes[..cut] },
            abi,
            &options,
            &mut func,
            &mut scratch,
        );
        assert!(fd_ir::verify(&func).is_ok());
    }
    println!("{functions} random functions, {instructions} instructions, {unknown} unknown");
    assert!(functions > 3000 && instructions > 20_000);
}

fn lift32(bytes: &[u8], abi: &fd_ir::AbiDesc, options: &LiftOptions) -> Lifted {
    let mut graph = FuncGraph::new();
    common::sweep::Sweep::new().build_in_mode(32, BASE, bytes, &mut graph).expect("decode fixture");
    let mut func = Function::new(&ISA32);
    let mut scratch = LiftScratch::new();
    let stats = lift_mode(
        Mode::Ia32,
        &graph,
        &CodeSlice { base: Va(BASE), bytes },
        abi,
        options,
        &mut func,
        &mut scratch,
    );
    assert!(fd_ir::verify(&func).is_ok(), "{}", text(&func));
    assert!(!scratch.diagnostics.iter().any(|d| d.code == DiagCode::GraphMismatch));
    Lifted { func, scratch, stats }
}

#[test]
fn ia32_pusha_popa_order_and_wrap_stack_accesses() {
    for (bytes, width) in [(&[0x60, 0x61, 0xcc][..], 4u32), (&[0x66, 0x60, 0x66, 0x61, 0xcc], 2)] {
        let lifted = lift32(bytes, &SYSV32, &LiftOptions { all_flags: true, ..LiftOptions::default() });
        assert_eq!((lifted.stats.machine_insts, lifted.stats.exact), (3, 3));
        // Exercise both sides of the wrap; the native harness cannot map page zero.
        let sp = 2 * width;
        let mut regs = RegState::random(&ISA32, 1);
        regs.set_u64(RSP, u64::from(sp));
        let mut memory = Memory::new(1);
        memory.record_accesses(true);
        let (trace, after) = run(&lifted.func, &regs, &mut memory);
        assert_eq!(trace.end(), Some(&EventKind::Trap(TrapKind::Breakpoint)));
        assert_eq!(after, regs.as_slice());

        let slot_addr = |slot| u64::from(sp.wrapping_sub(slot * width));
        let expected = (1..=8)
            .map(|slot| (slot_addr(slot), width, true))
            // Slot 5 in push order holds the original stack pointer; POPA must not load it.
            .chain((1..=8).rev().filter(|&slot| slot != 5).map(|slot| (slot_addr(slot), width, false)))
            .collect::<Vec<_>>();
        let accesses = memory.accesses().iter().map(|a| (a.addr, a.len, a.write)).collect::<Vec<_>>();
        assert_eq!(accesses, expected);
    }
}

#[test]
fn long_mode_lift_rejects_pusha_popa() {
    for bytes in [&[0x60][..], &[0x61], &[0x66, 0x60], &[0x66, 0x61]] {
        let mut b = FuncGraphBuilder::new();
        let mut graph = FuncGraph::new();
        b.begin(Va(BASE));
        b.block(Va(BASE), Va(BASE + bytes.len() as u64), BlockEnd::Unknown);
        b.finish(&mut graph).unwrap();
        let lifted = lift_graph(&graph, bytes);
        assert_eq!(lifted.stats.machine_insts, 0, "{bytes:02x?}");
        assert_eq!(lifted.scratch.diagnostics[0].code, DiagCode::InvalidInstruction);
        assert_eq!(count(&lifted.func, Op::Load) + count(&lifted.func, Op::Store), 0);
    }
}

#[test]
fn ia32_frame_subregisters_and_wrapping_addresses() {
    // push ebp; mov ebp,esp; mov eax,[ebp+8]; inc eax; mov ah,0x42;
    // movzx edx,byte [ecx+2]; or eax,edx; leave; ret 4
    let bytes = [
        0x55, 0x89, 0xe5, 0x8b, 0x45, 8, 0x40, 0xb4, 0x42, 0x0f, 0xb6, 0x51, 2, 0x09, 0xd0, 0xc9, 0xc2, 4, 0,
    ];
    let lifted = lift32(&bytes, &WIN32, &LiftOptions::default());
    assert_eq!(lifted.stats.unknown, 0);
    let func = &lifted.func;
    let ret = func.terminator(func.entry()).unwrap();
    assert_eq!(func.op(ret), Op::Return);
    let site = func.inst(ret).site();
    assert_eq!(func.site(site).return_pop, 4);
    assert_eq!(
        func.site_reads(site),
        &[RAX, RDX, RBX, RBP, RSI, RDI, RSP, FPR0, FPR1, FPR2, FPR3, FPR4, FPR5, FPR6, FPR7, FPSW, FPTW]
    );
    let ir = text(func);
    assert_eq!(text(&fd_ir::parse(&ir, &ISA32).unwrap()), ir);
    let mut regs = RegState::zeroed(&ISA32);
    regs.set(RSP, Value::new(Ty::I32, 0x8000));
    regs.set(RBP, Value::new(Ty::I32, 0x1234));
    regs.set(RCX, Value::new(Ty::I32, 0xffff_ffff));
    let mut memory = Memory::new(1);
    memory.write(0x8004, &0x1234_5600u32.to_le_bytes());
    memory.write(1, &[0x08]);
    let (trace, after) = run(&lifted.func, &regs, &mut memory);
    assert!(matches!(trace.end(), Some(EventKind::Return { .. })));
    for (reg, n) in [(RAX, 0x1234_4209), (RSP, 0x8008), (RBP, 0x1234)] {
        assert_eq!(after[reg.index()], Value::new(Ty::I32, n));
    }
}

#[test]
fn ia32_pic_call_next_and_thunk_preserve_flags() {
    // call next; pop edx; xor eax,eax; call thunk; jne bad; mov eax,ebx; ret;
    // bad: int3; thunk: mov ebx,[esp]; ret
    let bytes = [
        0xe8, 0, 0, 0, 0, 0x5a, 0x31, 0xc0, 0xe8, 6, 0, 0, 0, 0x75, 3, 0x89, 0xd8, 0xc3, 0xcc, 0x8b, 0x1c,
        0x24, 0xc3,
    ];
    let lifted = lift32(&bytes, &SYSV32, &LiftOptions::default());
    assert_eq!(count(&lifted.func, Op::Call), 0);
    let mut regs = RegState::zeroed(&ISA32);
    regs.set(RSP, Value::new(Ty::I32, 0x8000));
    let (trace, after) = run(&lifted.func, &regs, &mut Memory::new(1));
    assert!(matches!(trace.end(), Some(EventKind::Return { .. })));
    for (reg, n) in [(RAX, BASE + 13), (RDX, BASE + 5), (RSP, 0x8004)] {
        assert_eq!(after[reg.index()], Value::new(Ty::I32, n));
    }
}

#[test]
fn ia32_indirect_call_tracks_known_or_unknown_cleanup() {
    struct Cleanup;
    impl CallResolver for Cleanup {
        fn resolve(&self, _: Va, _: Option<Va>, _: bool) -> Option<CallSpec<'_>> {
            None
        }
        fn stack_cleanup(&self, _: Va, _: Option<Va>) -> Option<u16> {
            Some(8)
        }
    }
    // push 99; push 8; push 7; call [0x2000]; mov eax,[esp]; add esp,4; ret
    let bytes = [0x6a, 99, 0x6a, 8, 0x6a, 7, 0xff, 0x15, 0, 0x20, 0, 0, 0x8b, 4, 0x24, 0x83, 0xc4, 4, 0xc3];
    let lifted = lift32(&bytes, &WIN32, &LiftOptions { resolver: Some(&Cleanup), ..LiftOptions::default() });
    let mut regs = RegState::zeroed(&ISA32);
    regs.set(RSP, Value::new(Ty::I32, 0x8000));
    let mut memory = Memory::new(1);
    memory.write(0x2000, &0x4000u32.to_le_bytes());
    let (_, after) = run(&lifted.func, &regs, &mut memory);
    assert_eq!(after[RAX.index()], Value::new(Ty::I32, 99));
    assert_eq!(after[RSP.index()], Value::new(Ty::I32, 0x8004));

    let unknown = lift32(&bytes, &WIN32, &LiftOptions::default());
    let call =
        unknown.func.block_insts(unknown.func.entry()).find(|&i| unknown.func.op(i) == Op::Call).unwrap();
    let site = unknown.func.inst(call).site();
    assert_eq!(unknown.func.site_reads(site), [RCX, RDX, RSP]);
    assert!(unknown.func.site(site).writes.contains(RSP));
    assert_eq!(unknown.scratch.diagnostics[0].code, DiagCode::UnprovenStack);
}

#[test]
fn ia32_uses_address_size_independently_of_data_width() {
    // movq xmm0,[eax]; movq [ecx],xmm0; addr16 mov ax,[bx+si]; ret
    let bytes = [0xf3, 0x0f, 0x7e, 0x00, 0x66, 0x0f, 0xd6, 0x01, 0x67, 0x66, 0x8b, 0x00, 0xc3];
    let lifted = lift32(&bytes, &SYSV32, &LiftOptions::default());
    assert_eq!(lifted.stats.unknown, 0);
    let mut regs = RegState::zeroed(&ISA32);
    for (reg, n) in [(RAX, 0x1200_0000), (RCX, 0x2000), (RBX, 0x1000_ffff), (RSI, 0x2000_0002)] {
        regs.set(reg, Value::new(Ty::I32, n));
    }
    let mut memory = Memory::new(1);
    let word = 0xfedc_ba98_7654_3210u64;
    memory.write(0x1200_0000, &word.to_le_bytes());
    memory.write(1, &[0xef, 0xbe]);
    let (_, after) = run(&lifted.func, &regs, &mut memory);
    assert_eq!(memory.load(0x2000, Ty::I64), Value::new(Ty::I64, word));
    assert_eq!(after[RAX.index()], Value::new(Ty::I32, 0x1200_beef));
}

#[test]
fn ia32_fnstcw_and_fnstsw_ax_only_write_their_destinations() {
    // fnstcw [esp+12]; fnstsw ax; int3
    let bytes = [0xd9, 0x7c, 0x24, 12, 0xdf, 0xe0, 0xcc];
    let lifted = lift32(&bytes, &SYSV32, &LiftOptions { all_flags: true, ..LiftOptions::default() });
    assert_eq!(lifted.stats.unknown, 0);
    let func = &lifted.func;
    assert_eq!(count(func, Op::Load), 0);
    let writes: Vec<_> = func
        .blocks()
        .flat_map(|b| func.block_insts(b))
        .filter(|&i| func.op(i) == Op::SetReg)
        .map(|i| (func.inst_va(i), func.inst(i).reg()))
        .collect();
    assert_eq!(writes, [(Va(BASE + 4), RAX)]);

    let mut regs = RegState::random(&ISA32, 1);
    for (reg, value) in [(RSP, 0x8000), (RAX, 0xface_1234), (FPCW, 0x0a7f), (FPSW, 0x6d00)] {
        regs.set_u64(reg, value);
    }
    let (trace, after) = run(func, &regs, &mut Memory::new(1));
    assert_eq!(trace.end(), Some(&EventKind::Trap(TrapKind::Breakpoint)));
    let effects: Vec<_> = trace.events.iter().filter(|e| !e.kind.is_end()).collect();
    assert_eq!(effects.len(), 1);
    assert_eq!(effects[0].va, Va(BASE));
    assert_eq!(effects[0].kind, EventKind::Store { addr: 0x800c, value: Value::new(Ty::I16, 0x0a7f) });
    // Compare the raw interpreter registers, not V1's CpuState adapter (which copies input x87).
    regs.set_u64(RAX, 0xface_6d00);
    assert_eq!(after, regs.as_slice());
}

#[test]
fn ia32_wait_precedes_fnstsw_and_faults_at_its_own_address() {
    // nop; wait; fnstsw ax; int3
    let lifted = lift32(&[0x90, 0x9b, 0xdf, 0xe0, 0xcc], &SYSV32, &LiftOptions::default());
    assert_eq!(lifted.stats.unknown, 0);
    let ir = text(&lifted.func);
    assert!(ir.contains("trapif.mf "), "{ir}");
    assert_eq!(text(&fd_ir::parse(&ir, &ISA32).unwrap()), ir);

    let mut regs = RegState::zeroed(&ISA32);
    regs.set_u64(RAX, 0xface_1234);
    regs.set_u64(FPCW, 0x037e);
    regs.set_u64(FPSW, 0x8d81);
    let (trace, after) = run(&lifted.func, &regs, &mut Memory::new(1));
    let fault = trace.events.last().unwrap();
    assert_eq!((fault.va, fault.kind), (Va(BASE + 1), EventKind::Trap(TrapKind::X87FloatingPoint)));
    assert_eq!(after, regs.as_slice());

    regs.set_u64(FPCW, 0x037f);
    regs.set_u64(FPSW, 0x0d01); // The same sticky flag, now masked.
    let (trace, after) = run(&lifted.func, &regs, &mut Memory::new(1));
    assert_eq!(trace.end(), Some(&EventKind::Trap(TrapKind::Breakpoint)));
    let sw = after[FPSW.index()].low_u64();
    assert_eq!(sw & !0x4700, 0x0d01 & !0x4700);
    assert_eq!(after[RAX.index()].low_u64(), 0xface_0000 | sw);
}

#[test]
fn ia32_x87_scope_leaves_other_forms_and_long_mode_opaque() {
    // fstcw [eax]; fstsw ax; fnstsw [eax]; fldcw [eax]; fld m32; fld m64; fld st(0);
    // fld1; fldz; fldpi; fstp st(0); fstp st(1); fstp m32; fstp m64; fstp m80;
    // documented fxch st(1); alternate DD/DF fxch; four compare-to-EFLAGS forms;
    // fcom m32; fucom st(1); fcompp; fcom st(1); fcomp st(1); fcomp m32; fcom m64;
    // alternate DC/DE fcom/fcomp; fucompp; int3
    let bytes = [
        0x9b, 0xd9, 0x38, 0x9b, 0xdf, 0xe0, 0xdd, 0x38, 0xd9, 0x28, 0xd9, 0x00, 0xdd, 0x00, 0xd9, 0xc0, 0xd9,
        0xe8, 0xd9, 0xee, 0xd9, 0xeb, 0xdd, 0xd8, 0xdd, 0xd9, 0xd9, 0x18, 0xdd, 0x18, 0xdb, 0x38, 0xd9, 0xc9,
        0xdd, 0xc9, 0xdf, 0xc9, 0xdf, 0xf1, 0xdb, 0xf1, 0xdb, 0xe9, 0xdf, 0xe9, 0xd8, 0x10, 0xdd, 0xe1, 0xde,
        0xd9, 0xd8, 0xd1, 0xd8, 0xd9, 0xd8, 0x18, 0xdc, 0x10, 0xdc, 0xd1, 0xdc, 0xd9, 0xde, 0xd1, 0xda, 0xe9,
        0xcc,
    ];
    let ia32 = lift32(&bytes, &SYSV32, &LiftOptions::default());
    let unknown_addresses = |func: &Function| {
        func.blocks()
            .flat_map(|b| func.block_insts(b))
            .filter(|&i| func.op(i) == Op::Unknown)
            .map(|i| func.inst_va(i).0 - BASE)
            .collect::<Vec<_>>()
    };
    assert_eq!(unknown_addresses(&ia32.func), [6, 8, 20, 24, 28, 30, 34, 36, 48, 56, 58, 60, 62, 64, 66]);

    let mut graph = FuncGraph::new();
    common::sweep::Sweep::new().build_in_mode(64, BASE, &bytes, &mut graph).expect("decode fixture");
    let long = lift_graph(&graph, &bytes);
    assert_eq!(
        unknown_addresses(&long.func),
        [
            0, 1, 3, 4, 6, 8, 10, 12, 14, 16, 18, 20, 22, 24, 26, 28, 30, 32, 34, 36, 38, 40, 42, 44, 46, 48,
            50, 52, 54, 56, 58, 60, 62, 64, 66
        ]
    );
}

#[test]
fn ia32_fcom_status_forms_only_write_status_and_popped_tags() {
    for (bytes, pop, memory) in [
        (&[0xd8, 0xd1, 0xcc][..], false, false),
        (&[0xd8, 0xd9, 0xcc], true, false),
        (&[0xd8, 0x54, 0x24, 0x04, 0xcc], false, true),
    ] {
        let lifted = lift32(bytes, &SYSV32, &LiftOptions::default());
        let func = &lifted.func;
        assert_eq!(lifted.stats.unknown, 0);
        assert_eq!(count(func, Op::Load), usize::from(memory));
        assert_eq!(count(func, Op::Store), 0);
        let mut writes = Vec::new();
        for inst in func.blocks().flat_map(|b| func.block_insts(b)) {
            match func.op(inst) {
                Op::SetReg => writes.push(func.inst(inst).reg()),
                // The three condition bits are explicitly undefined for a newly deferred exception.
                Op::Undef => {
                    assert_eq!((func.ty(inst), func.inst(inst).undef_reason()), (Ty::I1, UndefReason::Flag))
                }
                _ => {}
            }
        }
        assert_eq!(count(func, Op::Undef), 3);
        assert_eq!(writes.as_slice(), if pop { &[FPTW, FPSW][..] } else { &[FPSW] });
    }
}

#[test]
fn ia32_fldz_fld1_and_fstp_st0_do_not_access_memory() {
    let bytes = [0xd9, 0xee, 0xd9, 0xe8, 0xdd, 0xd8, 0xcc]; // fldz; fld1; fstp st(0); int3
    let lifted = lift32(&bytes, &SYSV32, &LiftOptions::default());
    assert_eq!(lifted.stats.unknown, 0);
    assert_eq!(count(&lifted.func, Op::Load), 0);
    assert_eq!(count(&lifted.func, Op::Store), 0);
}

#[test]
fn ia32_fabs_and_fchs_do_not_access_memory_and_stay_opaque_in_long_mode() {
    let bytes = [0xd9, 0xe1, 0xd9, 0xe0, 0xcc]; // fabs; fchs; int3
    let ia32 = lift32(&bytes, &SYSV32, &LiftOptions::default());
    assert_eq!(ia32.stats.unknown, 0);
    assert_eq!(count(&ia32.func, Op::Load), 0);
    assert_eq!(count(&ia32.func, Op::Store), 0);

    let mut graph = FuncGraph::new();
    common::sweep::Sweep::new().build_in_mode(64, BASE, &bytes, &mut graph).expect("decode fixture");
    let long = lift_graph(&graph, &bytes);
    assert_eq!(long.stats.unknown, 2);
}

#[test]
fn ia32_fld_sti_and_fxch_sti_do_not_access_memory() {
    let bytes = [0xd9, 0xc0, 0xd9, 0xc7, 0xd9, 0xc8, 0xd9, 0xcf, 0xcc]; // fld st(0), st(7); fxch st(0), st(7); int3
    let lifted = lift32(&bytes, &SYSV32, &LiftOptions::default());
    assert_eq!(lifted.stats.unknown, 0);
    assert_eq!(count(&lifted.func, Op::Load), 0);
    assert_eq!(count(&lifted.func, Op::Store), 0);
    assert_eq!(count(&lifted.func, Op::TrapIf), 4);
}

#[test]
fn ia32_fcomip_carry_reaches_branch_after_fstp_without_memory_or_calls() {
    // fcomip st,st(1); fstp st(0); jb less; mov al,0; int3; less: mov al,1; int3
    let bytes = [0xdf, 0xf1, 0xdd, 0xd8, 0x72, 0x03, 0xb0, 0, 0xcc, 0xb0, 1, 0xcc];
    let lifted = lift32(&bytes, &SYSV32, &LiftOptions::default());
    let func = &lifted.func;
    assert_eq!(lifted.stats.unknown, 0);
    assert_eq!(count(func, Op::Load) + count(func, Op::Store) + count(func, Op::Call), 0);
    for (a, b, below) in [(0, 1, 1), (1, 0, 0)] {
        let mut regs = RegState::zeroed(&ISA32);
        regs.set_u64(FPCW, 0x037f);
        regs.set_u64(FPSW, 7 << 11);
        regs.set_u64(FPTW, 0x3ffc); // Physical slots 7 and 0 are occupied.
        regs.set_u64(CF, 1 - below);
        for (reg, low_bit) in [(FPR7, a), (FPR0, b)] {
            let normal = (0x3fffu128 << 64) | (1 << 63) | low_bit;
            regs.set(reg, Value::from_u128(Ty::bits_of(80), normal));
        }
        let (trace, after) = run(func, &regs, &mut Memory::new(1));
        assert_eq!(trace.end(), Some(&EventKind::Trap(TrapKind::Breakpoint)));
        assert_eq!(after[RAX.index()].low_u64(), below);
        assert_eq!(after[FPTW.index()].low_u64(), 0xffff);
        assert_eq!((after[FPSW.index()].low_u64() >> 11) & 7, 1);
    }
}

#[test]
fn ia32_string_prefixes_and_unsupported_x87() {
    // fs addr16 rep movsw; fldpi; ret
    let bytes = [0x64, 0x67, 0xf3, 0x66, 0xa5, 0xd9, 0xeb, 0xc3];
    let lifted = lift32(&bytes, &SYSV32, &LiftOptions::default());
    assert_eq!(lifted.stats.unknown, 1);
    let mut regs = RegState::zeroed(&ISA32);
    for (reg, n) in [(RSI, 0xaaaa_fffe), (RDI, 0xbbbb_0002), (RCX, 0xcccc_0002), (FS_BASE, 0x40000)] {
        regs.set(reg, Value::new(Ty::I32, n));
    }
    let mut memory = Memory::new(1);
    memory.write(0x4fffe, &[1, 2]);
    memory.write(0x40000, &[3, 4]);
    let (trace, after) = run(&lifted.func, &regs, &mut memory);
    assert!(matches!(trace.end(), Some(EventKind::Return { .. })));
    assert_eq!(memory.load(2, Ty::I32), Value::new(Ty::I32, 0x0403_0201));
    for (reg, n) in [(RSI, 0xaaaa_0002), (RDI, 0xbbbb_0006), (RCX, 0xcccc_0000)] {
        assert_eq!(after[reg.index()], Value::new(Ty::I32, n));
    }
}

/// Instructions the test harness cannot execute natively (their result depends on the host):
/// their operands and results are wired to the right registers.
#[test]
fn host_dependent_instructions_are_intrinsics() {
    let bytes = asm(&[
        (&[0x0F, 0xA2], "cpuid"),
        (&[0x0F, 0x31], "rdtsc"),
        (&[0x0F, 0x01, 0xF9], "rdtscp"),
        (&[0x0F, 0x01, 0xD0], "xgetbv"),
        (&[0x66, 0x0F, 0xC7, 0xF3], "rdrand bx"),
        (&[0x48, 0x0F, 0xC7, 0xFE], "rdseed rsi"),
        (&[0xF3, 0x90], "pause"),
        (&[0xC3], "ret"),
    ]);
    let mut b = FuncGraphBuilder::new();
    let mut graph = FuncGraph::new();
    b.begin(Va(BASE));
    b.block(Va(BASE), Va(BASE + bytes.len() as u64), BlockEnd::Return);
    b.finish(&mut graph).unwrap();
    let lifted =
        lift_graph_with(&graph, &bytes, &SYSV, &LiftOptions { all_flags: true, ..LiftOptions::default() });
    assert_eq!((lifted.stats.exact, lifted.stats.intrinsic, lifted.stats.unknown), (1, 7, 0));
    let text = body(&lifted.func);
    let expected = "b0:
  v0:64 = getreg rax
  v1:32 = trunc v0
  v2:64 = getreg rcx
  v3:32 = trunc v2
  v4 = intrinsic cpuid(v1, v3)
  v5:32 = result v4, 0
  v6:32 = result v4, 1
  v7:32 = result v4, 2
  v8:32 = result v4, 3
  v9:64 = zext v5
  setreg rax, v9
  v11:64 = zext v6
  setreg rbx, v11
  v13:64 = zext v7
  setreg rcx, v13
  v15:64 = zext v8
  setreg rdx, v15
  v17 = intrinsic rdtsc()
  v18:32 = result v17, 0
  v19:32 = result v17, 1
  v20:64 = zext v18
  setreg rax, v20
  v22:64 = zext v19
  setreg rdx, v22
  v24 = intrinsic rdtscp()
  v25:32 = result v24, 0
  v26:32 = result v24, 1
  v27:32 = result v24, 2
  v28:64 = zext v25
  setreg rax, v28
  v30:64 = zext v26
  setreg rdx, v30
  v32:64 = zext v27
  setreg rcx, v32
  v34 = intrinsic xgetbv(v27)
  v35:32 = result v34, 0
  v36:32 = result v34, 1
  v37:64 = zext v35
  setreg rax, v37
  v39:64 = zext v36
  setreg rdx, v39
  v41 = intrinsic rdrand()
  v42:64 = result v41, 0
  v43:1 = result v41, 1
  v44:16 = trunc v42
  v45:64 = insert v11, v44, 0
  setreg rbx, v45
  setreg cf, v43";
    assert!(text.starts_with(expected), "{text}");
    // `rdrand` and `rdseed` clear the five other flags; `rdseed rsi` writes the whole register.
    assert!(text.contains("  v58 = intrinsic rdseed()\n  v59:64 = result v58, 0\n  v60:1 = result v58, 1\n  setreg rsi, v59\n  setreg cf, v60"), "{text}");
    assert!(text.contains("intrinsic pause()"), "{text}");
    assert_eq!(text.matches("setreg zf").count(), 2);
}

/// A call or a tail call of a function that is only `jmp rax` (Control Flow Guard's
/// `_guard_dispatch_icall_nop`) is a call through `rax`, with no static target.
#[test]
fn calls_of_a_jmp_rax_stub_are_calls_through_rax() {
    let (graph, bytes) = call_graph(false);
    let stub = [Va(0x40_2000)];
    let options = LiftOptions { through_rax: &stub, ..LiftOptions::default() };
    let text = body(&lift_graph_with(&graph, &bytes, &SYSV, &options).func);
    assert!(text.contains("v4:64 = getreg rax\n  v5 = call v4 [rdi,"), "{text}");
    assert!(!text.contains("direct=0x402000"), "{text}");
    let bytes = asm(&[(&[0xE9, 0xFB, 0x0F, 0x00, 0x00], "jmp 0x0000000000402000")]);
    let mut b = FuncGraphBuilder::new();
    let mut graph = FuncGraph::new();
    b.begin(Va(BASE));
    b.block(Va(BASE), Va(BASE + 5), BlockEnd::TailCall { target: Some(Va(0x40_2000)) });
    b.finish(&mut graph).unwrap();
    let text = body(&lift_graph_with(&graph, &bytes, &SYSV, &options).func);
    assert!(text.contains("getreg rax\n  tailcall v"), "{text}");
    assert!(!text.contains("direct=0x402000"), "{text}");
}
