//! Rules of the interface stage (INTERFACE.md) on functions in the IR text form, x86-64 registers:
//! the summary's sound sets, the parameters, the arguments of each call, the results. Every case
//! is verified, checked by `check_summary`, and compared with its input under the frame checker
//! with snapshot-independent callees.

mod support;

use fd_analysis::check::{FrameCheckOptions, FrameChecker};
use fd_analysis::interface::{
    Callee, CalleeFacts, CalleeKind, Evidence, InterfaceContext, Loc, ParamShape, Proto, ProtoParam,
    ResultDemand, ResultDemands, ResultKind, ResultShape, ResultUse, StackArgLoad, Strings, Summary,
    ValueClass, VarRule, bottom_summary, check_summary, opaque_summary,
};
use fd_analysis::stack::StackContext;
use fd_analysis::{AnalysisScratch, Context, Facts, analyze};
use fd_ir::{AbiDesc, Function, RegId, RegSet, Va, verify};
use fd_x86::regs::*;
use support::{SYSV, WIN64, canonical, function};

/// What the tests' callees are, by static target.
#[derive(Default)]
struct Callees {
    summaries: Vec<(u64, Summary)>,
    protos: Vec<(u64, OwnedProto)>,
    /// Tail-call targets without a summary of their own: the sound sets assumed for them.
    opaque: Vec<(u64, Summary)>,
    /// Members of the caller's own call-graph component (the calls are lifted with the ABI's
    /// defaults) whose summary is known: `CalleeFacts::presented`.
    presented: Vec<(u64, Summary)>,
}

struct OwnedProto {
    params: Vec<ProtoParam>,
    variadic: bool,
    rule: Option<VarRule>,
    result: Option<(RegId, u16, ValueClass)>,
    reads: RegSet,
    writes: RegSet,
    clobbers: RegSet,
}

impl CalleeFacts for Callees {
    fn callee(&self, _site: Va, target: Option<Va>, _tail: bool) -> Callee<'_> {
        let Some(t) = target else { return Callee::Unknown };
        if let Some((_, s)) = self.summaries.iter().find(|(a, _)| *a == t.0) {
            return Callee::Summary(s, Evidence::Proven);
        }
        if let Some((_, s)) = self.opaque.iter().find(|(a, _)| *a == t.0) {
            return Callee::Opaque(s);
        }
        if let Some((_, p)) = self.protos.iter().find(|(a, _)| *a == t.0) {
            let proto = Proto {
                name: "proto",
                params: &p.params,
                variadic: p.variadic,
                rule: p.rule,
                result: p.result,
                noreturn: false,
                lifted: true,
                reads: p.reads,
                writes: p.writes,
                clobbers: p.clobbers,
            };
            return Callee::Proto(proto, Evidence::Proven);
        }
        Callee::Unknown
    }

    fn presented(&self, _site: Va, target: Va) -> Option<&Summary> {
        self.presented.iter().find(|(a, _)| *a == target.0).map(|(_, s)| s)
    }
}

/// A prototype placed on System V: integer and pointer parameters in order, `int` result.
fn sysv_proto(params: &[(&'static str, ValueClass)], variadic: bool, rule: Option<VarRule>) -> OwnedProto {
    let mut placed = Vec::new();
    let (mut ints, mut vecs) = (0, 0);
    let mut reads = RegSet::EMPTY;
    for &(name, class) in params {
        let reg = if class == ValueClass::Float {
            vecs += 1;
            SYSV.vec_args[vecs - 1]
        } else {
            ints += 1;
            SYSV.int_args[ints - 1]
        };
        reads.insert(reg);
        placed.push(ProtoParam { loc: Loc::Reg(reg), bits: 64, class, name });
    }
    if variadic {
        for &reg in SYSV.int_args[ints..].iter().chain(&SYSV.vec_args[vecs..]) {
            reads.insert(reg);
        }
        reads.insert(RAX);
    }
    let writes = RegSet::from_regs(&[RAX]);
    OwnedProto {
        params: placed,
        variadic,
        rule,
        result: Some((RAX, 32, ValueClass::Int)),
        reads,
        writes,
        clobbers: SYSV.call_clobbers.difference(writes),
    }
}

struct TestStrings;

impl Strings for TestStrings {
    fn string_at(&self, va: u64) -> Option<&[u8]> {
        match va {
            0x5000 => Some(b"%d %s %f\n"),
            0x5100 => Some(b"plain\n"),
            0x5200 => Some(b"%1$d"),
            _ => None,
        }
    }
}

struct Run {
    facts: Facts,
    after: String,
    /// The analysed function.
    func: Function,
}

/// The context the tests analyse with.
fn context<'a>(
    abi: &AbiDesc,
    callees: &'a Callees,
    written: Option<RegSet>,
    strings: &'a TestStrings,
) -> Context<'a> {
    Context {
        stack: StackContext::default(),
        interface: InterfaceContext {
            callees: Some(callees),
            strings: Some(strings),
            unknown_call: Some(fd_x86::call_sets(abi)),
            written,
            verify: true,
            ..InterfaceContext::default()
        },
        types: Default::default(),
    }
}

/// Analyses `body` with `abi` and the callees; checks the result (verifier, summary check, frame
/// checker with snapshot-independent callees).
fn run_with(body: &str, abi: &AbiDesc, callees: &Callees, written: Option<RegSet>) -> Run {
    let before = function(body);
    if let Err(v) = verify(&before) {
        panic!("input does not verify: {}\n{}", v[0], canonical(&before));
    }
    let mut work = before.clone();
    let mut facts = Facts::default();
    let mut scratch = AnalysisScratch::new();
    let strings = TestStrings;
    let ctx = context(abi, callees, written, &strings);
    analyze(&mut work, abi, &ctx, &mut facts, &mut scratch);
    if let Err(v) = verify(&work) {
        panic!("result does not verify: {}\n{}", v[0], canonical(&work));
    }
    if let Some(problem) = facts.interface.check.take() {
        panic!("summary check: {problem}\n{}", canonical(&work));
    }
    let options = FrameCheckOptions {
        runs: 32,
        seed: 3,
        step_limit: 10_000,
        sp: abi.sp,
        shadow_space: abi.shadow_space,
        object_bytes: 64,
        escape_rule: Default::default(),
        frame: &facts.frame,
        is_check: None,
        canary: &[],
        independent_answers: true,
    };
    if let Err(m) = FrameChecker::new().check(&before, &work, &options) {
        panic!("{m}\n--- before\n{}--- after\n{}", canonical(&before), canonical(&work));
    }
    Run { after: canonical(&work), facts, func: work }
}

fn run_sysv(body: &str) -> Run {
    run_with(body, &SYSV, &Callees::default(), None)
}

/// The decision of `body`'s result (System V) when its callers' use of the integer and vector
/// result registers is `demand` (return demand's second pass).
fn result_with_demand(body: &str, demand: ResultDemands) -> ResultShape {
    let mut work = function(body);
    let mut facts = Facts::default();
    let mut scratch = AnalysisScratch::new();
    let strings = TestStrings;
    let callees = Callees::default();
    let mut ctx = context(&SYSV, &callees, None, &strings);
    ctx.interface.result_demand = demand;
    analyze(&mut work, &SYSV, &ctx, &mut facts, &mut scratch);
    facts.interface.result.shape
}

impl Run {
    /// `check_summary` on the analysed function with the summary less `reg` in `reads`.
    fn check_without(&self, abi: &AbiDesc, callees: &Callees, reg: RegId) -> Result<(), String> {
        let strings = TestStrings;
        let ctx = context(abi, callees, None, &strings);
        let mut summary = self.facts.summary;
        assert!(summary.reads.remove(reg), "{reg:?} is read to begin with");
        check_summary(&self.func, abi, &ctx.interface, &self.facts.frame, &summary)
    }

    fn param_regs(&self) -> Vec<RegId> {
        self.facts
            .interface
            .params
            .iter()
            .filter_map(|p| match p.loc {
                Loc::Reg(r) => Some(r),
                Loc::Stack(_) => None,
            })
            .collect()
    }

    fn result(&self) -> ResultShape {
        self.facts.interface.result.shape
    }

    fn call(&self, i: usize) -> &fd_analysis::interface::CallArgs {
        &self.facts.interface.calls[i]
    }

    fn arg_regs(&self, i: usize) -> Vec<Loc> {
        let call = self.call(i);
        self.facts.interface.call_args(call).iter().map(|a| a.loc).collect()
    }

    /// The arguments the text shows of call `i`: (location, value).
    fn shown(&self, i: usize) -> Vec<(Loc, Option<fd_ir::Inst>)> {
        let call = self.call(i);
        self.facts.interface.shown_args(call).iter().map(|a| (a.loc, a.value)).collect()
    }
}

// ---------------------------------------------------------------------------------------------
// The summary (sound part).

/// A leaf that touches only `rax` and `rdi`: reads `rdi`, writes `rax`, preserves every other
/// volatile register (the register-form write set says nothing else changes). ARCHITECTURE.md lesson 5:
/// a caller may keep values in `rcx`, `r9`, `xmm2` … across a call to it.
#[test]
fn leaf_preserves_what_it_does_not_write() {
    let written = RegSet::from_regs(&[RAX, RSP]);
    let run = run_with(
        "
        b0:
          v0:64 = entryreg rdi
          v1:64 = entryreg rsp
          v2:64 = const 1
          v3:64 = add v0, v2
          v4:64 = const 8
          v5:64 = add v1, v4
          return [rax=v3, rsp=v5]
        ",
        &SYSV,
        &Callees::default(),
        Some(written),
    );
    let s = &run.facts.summary;
    assert!(s.known);
    assert_eq!(s.reads, RegSet::from_regs(&[RDI]));
    assert!(s.writes.contains(RAX));
    for reg in [RCX, RDX, RSI, RDI, R8, R9, R10, R11, XMM0, XMM2, XMM15, FPR0, YMM0H] {
        assert!(!s.writes.contains(reg) && !s.clobbers.contains(reg), "{reg:?} not preserved");
    }
    assert!(s.clobbers.contains(ZF), "the flags are always clobbered");
    assert_eq!(run.param_regs(), [RDI]);
    assert_eq!(run.result().kind, ResultKind::Value);
    assert_eq!(run.result().reg, Some(RAX));
}

/// Without the write set, a volatile register that is not listed at the return is not claimed
/// preserved: the ABI's default applies (clobbered, or written for a result register).
#[test]
fn without_the_write_set_nothing_unlisted_is_preserved() {
    let run = run_sysv(
        "
        b0:
          v0:64 = entryreg rdi
          v1:64 = entryreg rsp
          v4:64 = const 8
          v5:64 = add v1, v4
          return [rax=v0, rsp=v5]
        ",
    );
    let s = &run.facts.summary;
    assert!(s.clobbers.contains(R9) && s.clobbers.contains(RCX));
    assert!(s.writes.contains(RAX));
    assert!(s.writes.contains(FPR0), "x87 state: written by default (long double results)");
    assert_eq!(s.reads, RegSet::from_regs(&[RDI]));
}

/// IPA-RA, the caller's side: `r9` is kept across a call whose callee preserves it (the call's
/// sets do not list it), so `r9` at the return is the entry value and `r9` stays preserved
/// through this function too.
#[test]
fn a_value_kept_in_r9_across_a_preserving_call() {
    let run = run_with(
        "
        b0:
          v0:64 = entryreg rdi
          v1:64 = entryreg rsp
          v2:64 = entryreg r9
          v3:64 = const 0xfffffffffffffff8
          v4:64 = add v1, v3
          v5:64 = const 0x2000
          v6 = call v5 direct=0x2000 [rdi=v0, rsp=v4] -> {rax} clobbers {rcx, zf}
          v7:64 = calldef v6, rax
          v8:64 = add v7, v2
          v9:64 = const 8
          v10:64 = add v1, v9
          return [rax=v8, rsp=v10]
        ",
        &SYSV,
        &Callees::default(),
        Some(RegSet::from_regs(&[RAX, RCX, ZF, RSP])),
    );
    let s = &run.facts.summary;
    assert!(s.reads.contains(R9), "r9 is read: it is added to the result");
    assert!(!s.writes.contains(R9) && !s.clobbers.contains(R9), "r9 preserved");
    assert!(s.clobbers.contains(RCX));
    assert!(!s.writes.contains(RDX) && !s.clobbers.contains(RDX), "rdx: nothing writes it");
}

/// A result register that holds a value at some exit is written; a register that holds its entry
/// value on one path and a clobbered value on another is clobbered (not preserved).
#[test]
fn join_over_exits() {
    let run = run_sysv(
        "
        b0:
          v0:64 = entryreg rdi
          v1:64 = entryreg rsp
          v2:64 = entryreg rdx
          v3:64 = entryreg rcx
          v20:64 = undef.clobber rcx
          v4:64 = const 0
          v5:1 = eq v0, v4
          v6:64 = const 8
          v7:64 = add v1, v6
          branch v5, b1, b2
        b1:
          return [rax=v4, rdx=v2, rcx=v3, rsp=v7]
        b2:
          v8:64 = const 0xfffffffffffffff8
          v9:64 = add v1, v8
          v10:64 = const 0x2000
          v11 = call v10 direct=0x2000 [rdi=v0, rsp=v9] -> {rax, rdx} clobbers {rcx}
          v12:64 = calldef v11, rax
          v13:64 = calldef v11, rdx
          return [rax=v12, rdx=v13, rcx=v20, rsp=v7]
        ",
    );
    let s = &run.facts.summary;
    assert!(s.writes.contains(RAX) && s.writes.contains(RDX));
    assert!(s.clobbers.contains(RCX));
    // `rdx` comes back unchanged on one path: that is no read of `rdx`.
    assert_eq!(s.reads, RegSet::from_regs(&[RDI]));
    // The return snapshots keep only what a caller can read.
    assert!(!run.after.contains("rcx="), "{}", run.after);
}

/// A callee-saved register whose value at an exit is not its entry value is not claimed
/// preserved: it is written (whatever it holds).
#[test]
fn a_callee_saved_register_not_restored_is_written() {
    let run = run_sysv(
        "
        b0:
          v0:64 = entryreg rdi
          v1:64 = entryreg rsp
          v6:64 = const 8
          v7:64 = add v1, v6
          return [rax=v0, rbx=v0, rsp=v7]
        ",
    );
    assert!(run.facts.summary.writes.contains(RBX));
}

/// An unresolved jump: its continuation is code nothing is known about. It may read every
/// register its snapshot lists (and the vector argument registers, which the snapshot does not
/// list); after it every register is the ABI's default (premise P1: the callee-saved ones are
/// preserved).
#[test]
fn an_unresolved_jump_reads_every_listed_register() {
    let run = run_sysv(
        "
        b0:
          v0:64 = entryreg rdi
          v1:64 = entryreg rsp
          v2:64 = entryreg rbx
          v3:64 = entryreg r10
          v4:64 = load v0
          ijump v4 [rdi=v0, rbx=v2, r10=v3, rsp=v1]
        ",
    );
    let s = &run.facts.summary;
    assert!(s.reads.contains(RDI) && s.reads.contains(XMM0) && s.reads.contains(R9));
    assert!(s.reads.contains(RBX) && s.reads.contains(R10), "{:?}", s.reads);
    assert!(s.writes.contains(RAX) && s.clobbers.contains(RCX));
    assert!(!s.writes.contains(RBX) && !s.clobbers.contains(RBX), "callee-saved: premise P1");
    // The check points at a summary that leaves out what the jump hands on.
    let problem = run.check_without(&SYSV, &Callees::default(), RBX).expect_err("rbx is handed on");
    assert!(problem.starts_with("ijump hands entry rbx to code that may read rbx"), "{problem}");
}

/// A tail call: the exit state is the tail callee's (its summary writes `rax`, clobbers `rcx`,
/// preserves `r8`); a preserved register passes through.
#[test]
fn tail_call_through_a_summary() {
    let mut callees = Callees::default();
    let callee = Summary {
        known: true,
        reads: RegSet::from_regs(&[RDI]),
        writes: RegSet::from_regs(&[RAX]),
        clobbers: SYSV.call_clobbers.difference(RegSet::from_regs(&[RAX, R8])),
        ..Summary::default()
    };
    callees.summaries.push((0x2000, callee));
    let run = run_with(
        "
        b0:
          v0:64 = entryreg rdi
          v1:64 = entryreg rsp
          v2:64 = entryreg r8
          v3:64 = const 0x2000
          tailcall v3 direct=0x2000 [rdi=v0, r8=v2, rsp=v1]
        ",
        &SYSV,
        &callees,
        Some(RegSet::EMPTY),
    );
    let s = &run.facts.summary;
    assert!(s.writes.contains(RAX) && s.clobbers.contains(RCX));
    assert!(!s.writes.contains(R8) && !s.clobbers.contains(R8), "r8 preserved through the tail callee");
    assert_eq!(s.reads, RegSet::from_regs(&[RDI]));
    assert_eq!(run.call(0).callee, CalleeKind::Summary);
    assert!(run.call(0).tail && run.call(0).forwards_result);
}

/// A tail call to code without a summary for this function (a member of its own tail cycle, an
/// address that is no function entry): the target may read every register it is handed, the
/// callee-saved ones the stack stage took out of the snapshot as unchanged included. The check
/// points at a summary that leaves one out.
#[test]
fn an_opaque_tail_callee_reads_everything_it_is_handed() {
    let mut callees = Callees::default();
    callees.opaque.push((0x3000, opaque_summary(&fd_x86::ISA, &SYSV)));
    let body = "
        b0:
          v0:64 = entryreg rdi
          v1:64 = entryreg rsp
          v2:64 = entryreg rbx
          v3:64 = entryreg r10
          v4:64 = const 0x3000
          tailcall v4 direct=0x3000 [rdi=v3, rbx=v2, r12=v0, r10=v3, rsp=v1]
        ";
    let run = run_with(body, &SYSV, &callees, Some(RegSet::from_regs(&[RDI, R12])));
    let s = &run.facts.summary;
    // `rbx` unchanged (out of the snapshot), `rdi` in `r12`, `r10` in two places.
    assert!(s.reads.contains(RBX) && s.reads.contains(RDI) && s.reads.contains(R10), "{:?}", s.reads);
    assert!(!s.writes.contains(RBX) && !s.clobbers.contains(RBX), "callee-saved: premise P1");
    let problem = run.check_without(&SYSV, &callees, RBX).expect_err("rbx is handed on");
    assert!(problem.starts_with("tailcall hands entry rbx on unchanged"), "{problem}");
    let problem = run.check_without(&SYSV, &callees, RDI).expect_err("rdi is handed on");
    assert!(problem.starts_with("tailcall hands entry rdi to code that may read r12"), "{problem}");
}

/// A tail callee with a summary that reads a callee-saved register (a fragment of a split
/// function): the function reads what it hands on there, also when the stack stage took the
/// register out of the snapshot as unchanged.
#[test]
fn a_tail_callee_reading_a_callee_saved_register() {
    let mut callees = Callees::default();
    let callee = Summary {
        known: true,
        reads: RegSet::from_regs(&[RBX, RBP, R12]),
        writes: RegSet::from_regs(&[RAX]),
        clobbers: SYSV.call_clobbers.difference(RegSet::from_regs(&[RAX])),
        ..Summary::default()
    };
    callees.summaries.push((0x2000, callee));
    let run = run_with(
        "
        b0:
          v0:64 = entryreg rdi
          v1:64 = entryreg rsp
          v2:64 = entryreg rbp
          v3:64 = entryreg r12
          v4:64 = const 0x2000
          tailcall v4 direct=0x2000 [rbx=v0, rbp=v2, r12=v3, rsp=v1]
        ",
        &SYSV,
        &callees,
        Some(RegSet::from_regs(&[RBX])),
    );
    // `mov rbx, rdi; jmp g`: the value in `rbx` is the caller's `rdi`.
    assert_eq!(run.facts.summary.reads, RegSet::from_regs(&[RDI, RBP, R12]));
    let problem = run.check_without(&SYSV, &callees, RBP).expect_err("rbp is handed on");
    assert!(problem.starts_with("tailcall hands entry rbp on unchanged"), "{problem}");
}

/// A register the tail callee overwrites without reading it leaves the snapshot, with what was
/// computed only for it: here the old `rbx` that `sub bh, ch` merged into it is no read.
#[test]
fn a_register_the_tail_callee_overwrites_is_no_read() {
    let mut callees = Callees::default();
    let callee = Summary {
        known: true,
        reads: RegSet::from_regs(&[RSI]),
        writes: RegSet::from_regs(&[RAX, RBX]),
        clobbers: SYSV.call_clobbers.difference(RegSet::from_regs(&[RAX])),
        ..Summary::default()
    };
    callees.summaries.push((0x2000, callee));
    let run = run_with(
        "
        b0:
          v0:64 = entryreg rbx
          v1:64 = entryreg rsp
          v2:64 = entryreg rcx
          v3:64 = entryreg rsi
          v4:8 = extract v0, 8
          v5:8 = extract v2, 8
          v6:8 = sub v4, v5
          v7:64 = insert v0, v6, 8
          v8:64 = const 0x2000
          tailcall v8 direct=0x2000 [rsi=v3, rbx=v7, rsp=v1]
        ",
        &SYSV,
        &callees,
        Some(RegSet::from_regs(&[RBX])),
    );
    assert_eq!(run.facts.summary.reads, RegSet::from_regs(&[RSI]));
    assert!(!run.after.contains("rbx="), "{}", run.after);
    assert!(!run.after.contains("extract"), "{}", run.after);
}

/// Two pieces of code that tail-call each other with values in `rbx` and `r10` (a custom
/// convention, as split functions have), and pass `r12` around untouched. Their summaries are
/// a fixpoint: rounds from the bottom summary, each with the previous round's summaries of the
/// other, every round adding to the last, stable after a few. The fixpoint reads what the code
/// reads, not `r12`; the opaque assumption would read `r12` too.
#[test]
fn a_tail_cycle_converges_to_what_its_members_read() {
    let f = "
        b0:
          v0:64 = entryreg rcx
          v1:64 = entryreg rsp
          v2:64 = entryreg rbx
          v3:64 = entryreg r12
          v4:64 = const 0
          v5:1 = eq v0, v4
          branch v5, b1, b2
        b1:
          v6:64 = const 8
          v7:64 = add v1, v6
          return [rax=v2, rbx=v2, r12=v3, rsp=v7]
        b2:
          v8:64 = const 1
          v9:64 = sub v0, v8
          v10:64 = const 0x2000
          tailcall v10 direct=0x2000 [rcx=v9, rbx=v2, r10=v2, r12=v3, rsp=v1]
        ";
    let g = "
        b0:
          v0:64 = entryreg r10
          v1:64 = entryreg rsp
          v2:64 = entryreg rcx
          v3:64 = entryreg r12
          v4:64 = const 1
          v5:64 = add v0, v4
          v6:64 = const 0x1000
          tailcall v6 direct=0x1000 [rcx=v2, rbx=v5, r10=v0, r12=v3, rsp=v1]
        ";
    let written = Some(RegSet::from_regs(&[RCX, RBX]));
    let round = |assume_f: Summary, assume_g: Summary| {
        let mut callees = Callees::default();
        callees.opaque.push((0x1000, assume_f));
        callees.opaque.push((0x2000, assume_g));
        let sf = run_with(f, &SYSV, &callees, written).facts.summary;
        let sg = run_with(g, &SYSV, &callees, written).facts.summary;
        (sf, sg)
    };
    let sound = |s: &Summary| (s.reads, s.writes, s.clobbers, s.read_widths);
    let (mut sf, mut sg) = (bottom_summary(false), bottom_summary(false));
    let mut rounds = 0;
    loop {
        rounds += 1;
        let (nf, ng) = round(sf, sg);
        assert!(
            sf.reads.is_subset(&nf.reads) && sg.reads.is_subset(&ng.reads),
            "round {rounds} took reads away"
        );
        let stable = sound(&nf) == sound(&sf) && sound(&ng) == sound(&sg);
        (sf, sg) = (nf, ng);
        if stable {
            break;
        }
        assert!(rounds < 8, "no fixpoint");
    }
    assert_eq!(rounds, 3);
    assert_eq!(sf.reads, RegSet::from_regs(&[RCX, RBX]));
    assert_eq!(sg.reads, RegSet::from_regs(&[RCX, R10]));
    assert!(sf.writes.contains(RBX) && sg.writes.contains(RBX), "rbx comes back changed from the cycle");
    assert!(!sf.writes.contains(R12) && !sf.clobbers.contains(R12), "r12 goes round unchanged");
    // The fallback: the opaque assumption is sound and reads the pass-through `r12` as well.
    let opaque = opaque_summary(&fd_x86::ISA, &SYSV);
    let (of, og) = round(opaque, opaque);
    assert!(of.reads.contains(R12) && og.reads.contains(R12));
    assert!(sf.reads.is_subset(&of.reads) && sg.reads.is_subset(&og.reads));
}

// ---------------------------------------------------------------------------------------------
// Parameters.

/// A parameter used only through its low 32 bits is a 32-bit parameter; an unknown callee's
/// arguments end at the last prepared register.
#[test]
fn parameter_widths_and_unprepared_forwards() {
    let run = run_sysv(
        "
        b0:
          v0:64 = entryreg rdi
          v1:64 = entryreg rsp
          v2:64 = entryreg rsi
          v3:32 = trunc v0
          v4:32 = const 3
          v5:32 = add v3, v4
          v6:64 = zext v5
          v7:64 = const 0xfffffffffffffff8
          v8:64 = add v1, v7
          v9:64 = load v2
          v10 = call v9 [rdi=v6, rsi=v2, rsp=v8] -> {rax} clobbers {rcx}
          v11:64 = calldef v10, rax
          v12:64 = const 8
          v13:64 = add v1, v12
          return [rax=v11, rsp=v13]
        ",
    );
    let params = &run.facts.interface.params;
    assert_eq!(params.len(), 2, "{params:?}");
    assert_eq!((params[0].loc, params[0].bits, params[0].evidence), (Loc::Reg(RDI), 32, Evidence::Proven));
    // `rsi` is used as the call target's address: proven.
    assert_eq!((params[1].loc, params[1].evidence), (Loc::Reg(RSI), Evidence::Proven));
    // The unknown callee's prepared prefix ends at `rdi`, the last prepared slot: `rsi` holds
    // its entry value, untouched.
    assert_eq!(run.arg_regs(0), [Loc::Reg(RDI)]);
    assert_eq!(run.call(0).evidence, Evidence::Likely);
}

/// HANDOFF 4.1, `list_find(p, name)` → `strcmp(p->name, name)`: `name` stays in a callee-saved
/// register across the loop and is passed to `strcmp` (a prototype) in `rsi`: a proven parameter.
#[test]
fn forwarded_through_a_callee_saved_register() {
    let mut callees = Callees::default();
    callees
        .protos
        .push((0x1080, sysv_proto(&[("s1", ValueClass::Pointer), ("s2", ValueClass::Pointer)], false, None)));
    let run = run_with(
        "
        b0:
          v0:64 = entryreg rdi
          v2:64 = entryreg rsp
          v3:64 = entryreg rsi
          v55:64 = const 0x0
          v56:1 = eq v0, v55
          branch v56, b6, b1
        b1:
          v64:64 = const 0xffffffffffffffe8
          v65:64 = add v2, v64
          jump b3(v0)
        b2:
          v67:64 = const 0x8
          v68:64 = add v72, v67
          v69:64 = load v68
          v70:1 = eq v69, v55
          branch v70, b5, b3(v69)
        b3(v72:64):
          v73:64 = const 0x10
          v74:64 = add v72, v73
          v75:64 = const 0x1080
          v76 = call v75 direct=0x1080 [rdi=v74, rsi=v3, rsp=v65] -> {rax} clobbers {rcx, rdx, rsi, rdi, r8, r9, r10, r11, zf}
          v77:64 = calldef v76, rax
          v78:32 = trunc v77
          v79:32 = const 0x0
          v80:1 = ne v78, v79
          branch v80, b2, b4
        b4:
          v81:64 = const 0x8
          v82:64 = add v2, v81
          return [rax=v72, rsp=v82]
        b5:
          v85:64 = const 0x8
          v83:64 = add v2, v85
          return [rax=v55, rsp=v83]
        b6:
          v86:64 = const 0x8
          v84:64 = add v2, v86
          return [rax=v55, rsp=v84]
        ",
        &SYSV,
        &callees,
        None,
    );
    assert_eq!(run.param_regs(), [RDI, RSI]);
    assert!(run.facts.interface.params.iter().all(|p| p.evidence == Evidence::Proven));
    let args = run.facts.interface.call_args(run.call(0));
    assert_eq!(args.iter().map(|a| a.name).collect::<Vec<_>>(), [Some("s1"), Some("s2")]);
    assert_eq!(run.call(0).evidence, Evidence::Proven);
    assert_eq!(run.call(0).results, [Some(RAX), None]);
}

/// An unused parameter before a used one is present (the ABI places the second one after it).
#[test]
fn a_gap_before_a_used_parameter() {
    let run = run_sysv(
        "
        b0:
          v1:64 = entryreg rsp
          v2:64 = entryreg rdx
          v6:64 = const 8
          v7:64 = add v1, v6
          return [rax=v2, rsp=v7]
        ",
    );
    let params = &run.facts.interface.params;
    assert_eq!(run.param_regs(), [RDI, RSI, RDX]);
    assert!(!params[0].used && !params[1].used && params[2].used);
}

/// Stack parameters: the incoming slots the function reads (System V: from `entry_sp + 8`).
#[test]
fn stack_parameters() {
    let run = run_sysv(
        "
        b0:
          v1:64 = entryreg rsp
          v2:64 = const 0x10
          v3:64 = add v1, v2
          v4:64 = load v3
          v6:64 = const 8
          v7:64 = add v1, v6
          return [rax=v4, rsp=v7]
        ",
    );
    let stack: Vec<_> =
        run.facts.interface.params.iter().filter(|p| matches!(p.loc, Loc::Stack(_))).collect();
    assert_eq!(stack.len(), 2, "slots at +8 (unused) and +0x10");
    assert!(!stack[0].used && stack[1].used);
    assert_eq!(run.facts.summary.stack_bytes, 16);
}

/// Win64: positional parameters; a `double` in `xmm1` is the second position.
#[test]
fn win64_positions() {
    let run = run_with(
        "
        b0:
          v0:64 = entryreg rcx
          v1:64 = entryreg rsp
          v2:128 = entryreg xmm1
          v3:64 = trunc v2
          v4:64 = sitof v0
          v5:64 = fadd v3, v4
          v6:128 = zext v5
          v7:64 = const 8
          v8:64 = add v1, v7
          return [xmm0=v6, rsp=v8]
        ",
        &WIN64,
        &Callees::default(),
        None,
    );
    let params = &run.facts.interface.params;
    assert_eq!(run.param_regs(), [RCX, XMM1]);
    assert_eq!((params[1].class, params[1].bits), (ValueClass::Float, 64));
    assert_eq!(run.result().reg, Some(XMM0));
    assert_eq!(run.result().bits, 64);
}

/// Win64 fifth and later arguments: on the stack after the 32-byte home area, prepared stores the
/// call claims as arguments (and that may be hidden from the statement list).
#[test]
fn win64_fifth_argument() {
    let mut callees = Callees::default();
    let five = Summary {
        known: true,
        reads: RegSet::from_regs(&[RCX, RDX, R8, R9]),
        writes: RegSet::from_regs(&[RAX]),
        clobbers: WIN64.call_clobbers.difference(RegSet::from_regs(&[RAX])),
        stack_bytes: 8,
        params: ParamShape { present: 0b1111, stack_slots: 1, ..ParamShape::default() },
        result: ResultShape { kind: ResultKind::Value, reg: Some(RAX), bits: 32, ..ResultShape::default() },
        ..Summary::default()
    };
    callees.summaries.push((0x2000, five));
    let run = run_with(
        "
        b0:
          v0:64 = entryreg rcx
          v1:64 = entryreg rsp
          v2:64 = const 0xffffffffffffffc8
          v3:64 = add v1, v2
          v4:64 = const 0x20
          v5:64 = add v3, v4
          v6:64 = const 5
          store v5, v6
          v7:64 = const 1
          v8:64 = const 2
          v9:64 = const 3
          v10:64 = const 0x2000
          v11 = call v10 direct=0x2000 [rcx=v0, rdx=v7, r8=v8, r9=v9, rsp=v3] -> {rax} clobbers {r10, r11, zf}
          v12:64 = calldef v11, rax
          v13:64 = const 8
          v14:64 = add v1, v13
          return [rax=v12, rsp=v14]
        ",
        &WIN64,
        &callees,
        None,
    );
    let args = run.facts.interface.call_args(run.call(0));
    assert_eq!(args.len(), 5, "{args:?}");
    assert_eq!(args[4].loc, Loc::Stack(0x28));
    assert!(args[4].store.is_some() && args[4].store_removable);
    assert_eq!(run.call(0).evidence, Evidence::Proven);
}

/// A Win64 callee with four register positions and `slots` stack slots, of which those of
/// `unread` it does not read.
fn win64_stack_callee(slots: u8, unread: u32) -> Summary {
    Summary {
        known: true,
        reads: RegSet::from_regs(&[RCX, RDX, R8, R9]),
        writes: RegSet::from_regs(&[RAX]),
        clobbers: WIN64.call_clobbers.difference(RegSet::from_regs(&[RAX])),
        stack_bytes: 8 * u32::from(slots),
        params: ParamShape {
            present: 0b1111,
            stack_slots: slots,
            stack_unread: unread,
            ..ParamShape::default()
        },
        result: ResultShape { kind: ResultKind::Value, reg: Some(RAX), bits: 32, ..ResultShape::default() },
        ..Summary::default()
    }
}

/// The store that reaches a call at a stack position, in a block before the call's (an argument
/// prepared before a test): the call's fifth argument. Until the walk followed every path, only
/// the call's own block was looked at and the argument printed `__unset(stack_28)`.
#[test]
fn win64_stack_argument_stored_in_a_dominating_block() {
    let mut callees = Callees::default();
    callees.summaries.push((0x2000, win64_stack_callee(1, 0)));
    let run = run_with(
        "
        b0:
          v0:64 = entryreg rcx
          v1:64 = entryreg rsp
          v2:64 = const 0xffffffffffffffc8
          v3:64 = add v1, v2
          v4:64 = const 0x20
          v5:64 = add v3, v4
          v6:64 = const 5
          store v5, v6
          v7:1 = icmp.eq v0, v6
          branch v7, b1, b2
        b1:
          v8:64 = const 1
          v9:64 = const 0x2000
          v10 = call v9 direct=0x2000 [rcx=v0, rdx=v8, r8=v8, r9=v8, rsp=v3] -> {rax} clobbers {r10, r11, zf}
          v11:64 = calldef v10, rax
          v12:64 = const 8
          v13:64 = add v1, v12
          return [rax=v11, rsp=v13]
        b2:
          v14:64 = const 8
          v15:64 = add v1, v14
          return [rax=v6, rsp=v15]
        ",
        &WIN64,
        &callees,
        None,
    );
    let args = run.facts.interface.call_args(run.call(0));
    assert_eq!(args.len(), 5, "{args:?}");
    assert_eq!(
        (args[4].loc, args[4].value.map(|v| run.func.const_u64(v))),
        (Loc::Stack(0x28), Some(Some(5)))
    );
}

/// A store through a pointer that is no frame address does not write the argument positions
/// between the stores that prepare them and the call (P8(a)), even when a frame address escapes
/// (`&local` passed in `r9`): MSVC schedules `this->field = 0` between them.
#[test]
fn win64_stack_argument_past_a_store_through_a_pointer() {
    let mut callees = Callees::default();
    callees.summaries.push((0x2000, win64_stack_callee(1, 0)));
    let run = run_with(
        "
        b0:
          v0:64 = entryreg rcx
          v1:64 = entryreg rsp
          v2:64 = const 0xffffffffffffffb8
          v3:64 = add v1, v2
          v4:64 = const 0x20
          v5:64 = add v3, v4
          v6:64 = const 5
          store v5, v6
          v7:64 = const 0
          store v0, v7
          v8:64 = const 0x30
          v9:64 = add v3, v8
          store v9, v7
          v10:64 = const 0x2000
          v11 = call v10 direct=0x2000 [rcx=v0, rdx=v7, r8=v7, r9=v9, rsp=v3] -> {rax} clobbers {r10, r11, zf}
          v12:64 = calldef v11, rax
          v13:64 = const 0x48
          v14:64 = add v1, v13
          return [rax=v12, rsp=v14]
        ",
        &WIN64,
        &callees,
        None,
    );
    let args = run.facts.interface.call_args(run.call(0));
    assert_eq!(args.len(), 5, "{args:?}");
    assert_eq!(args[4].value.map(|v| run.func.const_u64(v)), Some(Some(5)));
}

/// After a dynamic allocation the stack pointer is no frame offset; the positions of a call are
/// then offsets from its stack pointer's value, written by stores addressed from that value.
#[test]
fn win64_stack_argument_after_alloca() {
    let mut callees = Callees::default();
    callees.summaries.push((0x2000, win64_stack_callee(1, 0)));
    let run = run_with(
        "
        b0:
          v0:64 = entryreg rcx
          v1:64 = entryreg rsp
          v2:64 = const 0xffffffffffffffc8
          v3:64 = add v1, v2
          v4:64 = sub v3, v0
          v5:64 = const 0x20
          v6:64 = add v4, v5
          v7:64 = const 5
          store v6, v7
          v8:64 = const 0x2000
          v9 = call v8 direct=0x2000 [rcx=v0, rdx=v7, r8=v7, r9=v7, rsp=v4] -> {rax} clobbers {r10, r11, zf}
          v10:64 = calldef v9, rax
          v11:64 = const 8
          v12:64 = add v1, v11
          return [rax=v10, rsp=v12]
        ",
        &WIN64,
        &callees,
        None,
    );
    let args = run.facts.interface.call_args(run.call(0));
    assert_eq!(args.len(), 5, "{args:?}");
    assert_eq!(args[4].value, Some(run.func.args(args[4].store.unwrap())[1]));
    assert!(!args[4].store_removable);
}

/// A stack slot the callee lists but does not read (an unused slot below a read one) passes
/// nothing when the call stores nothing there (`unread`, printed `__noarg`); the read one after
/// it takes its store. A store beyond a list that reaches the stack is a further argument
/// (`likely`): the callee hands it on, or does not read it.
#[test]
fn win64_unread_stack_slot_and_one_beyond_the_list() {
    let mut callees = Callees::default();
    callees.summaries.push((0x2000, win64_stack_callee(2, 0b01)));
    let run = run_with(
        "
        b0:
          v0:64 = entryreg rcx
          v1:64 = entryreg rsp
          v2:64 = const 0xffffffffffffffb8
          v3:64 = add v1, v2
          v4:64 = const 0x28
          v5:64 = add v3, v4
          v6:64 = const 6
          store v5, v6
          v7:64 = const 0x30
          v8:64 = add v3, v7
          v9:64 = const 7
          store v8, v9
          v10:64 = const 1
          v11:64 = const 0x2000
          v12 = call v11 direct=0x2000 [rcx=v0, rdx=v10, r8=v10, r9=v10, rsp=v3] -> {rax} clobbers {r10, r11, zf}
          v13:64 = calldef v12, rax
          v14:64 = const 0x48
          v15:64 = add v1, v14
          return [rax=v13, rsp=v15]
        ",
        &WIN64,
        &callees,
        None,
    );
    let args = run.facts.interface.call_args(run.call(0));
    let stack: Vec<_> =
        args[4..].iter().map(|a| (a.loc, a.value.and_then(|v| run.func.const_u64(v)), a.unread)).collect();
    assert_eq!(
        stack,
        [
            (Loc::Stack(0x28), None, true),
            (Loc::Stack(0x30), Some(6), false),
            (Loc::Stack(0x38), Some(7), false)
        ]
    );
    assert_eq!(run.call(0).evidence, Evidence::Likely);
}

/// Different stores on the two paths into a call (`f(.., c ? 5 : 6)`): no store reaches it on
/// every path; the argument is the slot's content at the call (`StackArgLoad::Frame`), which the text
/// prints as the slot's variable.
#[test]
fn win64_stack_argument_stored_on_two_paths() {
    let mut callees = Callees::default();
    callees.summaries.push((0x2000, win64_stack_callee(1, 0)));
    let run = run_with(
        "
        b0:
          v0:64 = entryreg rcx
          v1:64 = entryreg rsp
          v2:64 = const 0xffffffffffffffc8
          v3:64 = add v1, v2
          v4:64 = const 0x20
          v5:64 = add v3, v4
          v6:64 = const 5
          v7:1 = icmp.eq v0, v6
          branch v7, b1, b2
        b1:
          store v5, v6
          jump b3
        b2:
          v8:64 = const 6
          store v5, v8
          jump b3
        b3:
          v9:64 = const 1
          v10:64 = const 0x2000
          v11 = call v10 direct=0x2000 [rcx=v0, rdx=v9, r8=v9, r9=v9, rsp=v3] -> {rax} clobbers {r10, r11, zf}
          v12:64 = calldef v11, rax
          v13:64 = const 8
          v14:64 = add v1, v13
          return [rax=v12, rsp=v14]
        ",
        &WIN64,
        &callees,
        None,
    );
    let args = run.facts.interface.call_args(run.call(0));
    assert_eq!(args.len(), 5, "{args:?}");
    assert_eq!(
        (args[4].value, args[4].stack_load),
        (None, Some(StackArgLoad::Frame { offset: -0x18, size: 8 }))
    );
}

/// A jump at the entry stack pointer to a callee that reads its fifth argument hands on the
/// function's own incoming argument, which the function neither writes nor reads: the jump
/// passes that slot (`StackArgLoad::Frame`), and the function takes it as a parameter (with the four
/// register positions before it), so that its callers pass it. Until this rule the jump printed
/// `__unset(stack_28)` and the function's list had no fifth parameter.
#[test]
fn win64_tail_call_hands_on_a_stack_argument() {
    let mut callees = Callees::default();
    callees.summaries.push((0x2000, win64_stack_callee(1, 0)));
    let run = run_with(
        "
        b0:
          v0:64 = entryreg rcx
          v1:64 = entryreg rsp
          v2:64 = entryreg rdx
          v3:64 = entryreg r8
          v4:64 = entryreg r9
          v5:64 = const 0x2000
          tailcall v5 direct=0x2000 [rcx=v0, rdx=v2, r8=v3, r9=v4, rsp=v1]
        ",
        &WIN64,
        &callees,
        None,
    );
    let args = run.facts.interface.call_args(run.call(0));
    assert_eq!(args.len(), 5, "{args:?}");
    assert_eq!(
        (args[4].value, args[4].stack_load),
        (None, Some(StackArgLoad::Frame { offset: 0x28, size: 8 }))
    );
    let params = &run.facts.interface.params;
    assert_eq!(params.len(), 5, "{params:?}");
    assert_eq!((params[4].loc, params[4].used), (Loc::Stack(0x28), false));
    assert_eq!((run.facts.summary.params.stack_slots, run.facts.summary.params.stack_unread), (1, 0));
}

/// A callee whose list has a position it does not read (`rdx`, below `r8`): the lifter lists the
/// register at the call. What the caller sets there for the call prints (`f(32, tile, &x)`,
/// until this rule `f(32, __noarg, &x)`); the caller's own entry value left in place passes
/// nothing (`__noarg`) and is no read of the caller (its summary, its check).
#[test]
fn win64_unread_position_set_by_the_call() {
    let mut callees = Callees::default();
    let three = Summary {
        known: true,
        reads: RegSet::from_regs(&[RCX, R8]),
        writes: RegSet::from_regs(&[RAX]),
        clobbers: WIN64.call_clobbers.difference(RegSet::from_regs(&[RAX])),
        params: ParamShape { present: 0b111, ..ParamShape::default() },
        result: ResultShape { kind: ResultKind::Value, reg: Some(RAX), bits: 32, ..ResultShape::default() },
        ..Summary::default()
    };
    callees.summaries.push((0x2000, three));
    let run = run_with(
        "
        b0:
          v0:64 = entryreg rcx
          v1:64 = entryreg rsp
          v2:64 = entryreg rdx
          v3:64 = const 0xffffffffffffffd8
          v4:64 = add v1, v3
          v5:64 = const 1
          v6:64 = add v0, v5
          v7:64 = const 0x2000
          v8 = call v7 direct=0x2000 [rcx=v0, rdx=v6, r8=v0, rsp=v4] -> {rax} clobbers {r10, r11, zf}
          v9 = call v7 direct=0x2000 [rcx=v0, rdx=v2, r8=v0, rsp=v4] -> {rax} clobbers {r10, r11, zf}
          v13:64 = entryreg r9
          v14:64 = add v13, v5
          v15 = call v7 direct=0x2000 [rcx=v0, rdx=v14, r8=v0, rsp=v4] -> {rax} clobbers {r10, r11, zf}
          v10:64 = calldef v15, rax
          v11:64 = const 8
          v12:64 = add v1, v11
          return [rax=v10, rsp=v12]
        ",
        &WIN64,
        &callees,
        None,
    );
    let set = run.facts.interface.call_args(run.call(0));
    assert_eq!((set[1].loc, set[1].value), (Loc::Reg(RDX), Some(fd_ir::Inst::from_u32(6))), "{set:?}");
    let left = run.facts.interface.call_args(run.call(1));
    assert_eq!((left[1].loc, left[1].value), (Loc::Reg(RDX), None), "{left:?}");
    assert!(!run.facts.summary.reads.contains(RDX));
    // Made from an entry register the function reads for nothing else: the text would name a
    // register its declaration does not have; nothing passed (the computation is a read of `r9`,
    // as any computation passed to a call is).
    let other = run.facts.interface.call_args(run.call(2));
    assert_eq!((other[1].loc, other[1].value), (Loc::Reg(RDX), None), "{other:?}");
}

// ---------------------------------------------------------------------------------------------
// Variadic functions.

/// The System V `va_start` prologue (gcc): `rsi`..`r9` saved at consecutive offsets, the vector
/// registers saved under `test al, al`, the area's address in the `va_list`: one fixed parameter
/// and `...`, and a summary that says the vector registers are read only when `al` is not zero.
#[test]
fn variadic_definition_sysv() {
    let run = run_sysv(
        "
        b0:
          v0:64 = entryreg rdi
          v1:64 = entryreg rsp
          v2:64 = entryreg rsi
          v3:64 = entryreg rdx
          v4:64 = entryreg rcx
          v5:64 = entryreg r8
          v6:64 = entryreg r9
          v7:64 = entryreg rax
          v8:128 = entryreg xmm0
          v9:128 = entryreg xmm1
          v100:128 = entryreg xmm2
          v103:128 = entryreg xmm3
          v106:128 = entryreg xmm4
          v109:128 = entryreg xmm5
          v112:128 = entryreg xmm6
          v115:128 = entryreg xmm7
          v10:64 = const 0xffffffffffffff28
          v11:64 = add v1, v10
          store v11, v2
          v12:64 = const 0xffffffffffffff30
          v13:64 = add v1, v12
          store v13, v3
          v14:64 = const 0xffffffffffffff38
          v15:64 = add v1, v14
          store v15, v4
          v16:64 = const 0xffffffffffffff40
          v17:64 = add v1, v16
          store v17, v5
          v18:64 = const 0xffffffffffffff48
          v19:64 = add v1, v18
          store v19, v6
          v20:8 = trunc v7
          v21:8 = const 0
          v22:1 = eq v20, v21
          branch v22, b2, b1
        b1:
          v23:64 = const 0xffffffffffffff50
          v24:64 = add v1, v23
          store v24, v8
          v25:64 = const 0xffffffffffffff60
          v26:64 = add v1, v25
          store v26, v9
          v101:64 = const 0xffffffffffffff70
          v102:64 = add v1, v101
          store v102, v100
          v104:64 = const 0xffffffffffffff80
          v105:64 = add v1, v104
          store v105, v103
          v107:64 = const 0xffffffffffffff90
          v108:64 = add v1, v107
          store v108, v106
          v110:64 = const 0xffffffffffffffa0
          v111:64 = add v1, v110
          store v111, v109
          v113:64 = const 0xffffffffffffffb0
          v114:64 = add v1, v113
          store v114, v112
          v116:64 = const 0xffffffffffffffc0
          v117:64 = add v1, v116
          store v117, v115
          jump b2
        b2:
          v27:64 = const 0xffffffffffffff20
          v28:64 = add v1, v27
          v29:64 = const 0xfffffffffffffff0
          v30:64 = add v1, v29
          store v30, v28
          v31:64 = const 0xffffffffffffff00
          v32:64 = add v1, v31
          v38:8 = load v0
          store v0, v38
          v33:64 = const 0x3000
          v34 = call v33 direct=0x3000 [rdi=v0, rsi=v30, rsp=v32] -> {rax} clobbers {rcx, rdx, rsi, rdi, r8, r9, r10, r11, xmm0, xmm1, zf}
          v35:64 = calldef v34, rax
          v36:64 = const 8
          v37:64 = add v1, v36
          return [rax=v35, rsp=v37]
        ",
    );
    assert!(run.facts.interface.variadic);
    assert_eq!(run.param_regs(), [RDI], "{:?}", run.facts.interface.params);
    assert!(run.facts.summary.params.variadic && run.facts.summary.params.al_guarded);
}

/// Win64: the unnamed registers homed into the caller's home area, whose address is taken.
#[test]
fn variadic_definition_win64() {
    let run = run_with(
        "
        b0:
          v0:64 = entryreg rcx
          v1:64 = entryreg rsp
          v2:64 = entryreg rdx
          v3:64 = entryreg r8
          v4:64 = entryreg r9
          v5:64 = const 0x10
          v6:64 = add v1, v5
          store v6, v2
          v7:64 = const 0x18
          v8:64 = add v1, v7
          store v8, v3
          v9:64 = const 0x20
          v10:64 = add v1, v9
          store v10, v4
          v11:64 = const 0xffffffffffffffd8
          v12:64 = add v1, v11
          v18:8 = load v0
          store v0, v18
          v13:64 = const 0x3000
          v14 = call v13 direct=0x3000 [rcx=v0, rdx=v6, rsp=v12] -> {rax} clobbers {rcx, rdx, r8, r9, r10, r11, zf}
          v15:64 = calldef v14, rax
          v16:64 = const 8
          v17:64 = add v1, v16
          return [rax=v15, rsp=v17]
        ",
        &WIN64,
        &Callees::default(),
        None,
    );
    assert!(run.facts.interface.variadic);
    assert_eq!(run.param_regs(), [RCX]);
}

/// -O0-style homing of every register parameter is no `va_start`: the home area's address is
/// not used as a value.
#[test]
fn homing_without_va_start_is_not_variadic() {
    let run = run_with(
        "
        b0:
          v0:64 = entryreg rcx
          v1:64 = entryreg rsp
          v2:64 = entryreg rdx
          v5:64 = const 0x8
          v6:64 = add v1, v5
          store v6, v0
          v7:64 = const 0x10
          v8:64 = add v1, v7
          store v8, v2
          v9:64 = load v8
          v16:64 = const 8
          v17:64 = add v1, v16
          return [rax=v9, rsp=v17]
        ",
        &WIN64,
        &Callees::default(),
        None,
    );
    assert!(!run.facts.interface.variadic);
}

/// `printf` with a constant format: the argument count comes from the format (proven), the
/// vector argument in `xmm0`; `al = 1` and the format remove every other candidate register
/// from the snapshot.
#[test]
fn printf_with_a_constant_format() {
    let mut callees = Callees::default();
    callees
        .protos
        .push((0x1030, sysv_proto(&[("format", ValueClass::Pointer)], true, Some(VarRule::Printf(0)))));
    let run = run_with(
        "
        b0:
          v1:64 = entryreg rsp
          v2:64 = entryreg rsi
          v3:64 = entryreg rdx
          v4:64 = entryreg rcx
          v5:128 = entryreg xmm0
          v6:128 = entryreg xmm1
          v7:64 = const 0x5000
          v8:64 = const 1
          v9:64 = const 0xfffffffffffffff8
          v10:64 = add v1, v9
          v11:64 = const 0x1030
          v12 = call v11 direct=0x1030 [rdi=v7, rsi=v2, rdx=v3, rcx=v4, xmm0=v5, xmm1=v6, rax=v8, rsp=v10] -> {rax} clobbers {rcx, rdx, rsi, rdi, r8, r9, r10, r11, xmm0, xmm1, zf}
          v13:64 = calldef v12, rax
          v14:64 = const 8
          v15:64 = add v1, v14
          return [rax=v13, rsp=v15]
        ",
        &SYSV,
        &callees,
        None,
    );
    let call = run.call(0);
    assert_eq!(call.evidence, Evidence::Proven);
    assert_eq!(call.variadic_from, Some(1));
    assert_eq!(run.arg_regs(0), [Loc::Reg(RDI), Loc::Reg(RSI), Loc::Reg(RDX), Loc::Reg(XMM0)]);
    assert!(!run.after.contains("rcx=") && !run.after.contains("xmm1="), "{}", run.after);
    assert_eq!(run.facts.summary.reads, RegSet::from_regs(&[RSI, RDX, XMM0]));
}

/// A format the rules do not read (positional): the prepared prefix, `likely`; `al = 0` still
/// removes the vector registers.
#[test]
fn printf_with_an_unreadable_format() {
    let mut callees = Callees::default();
    callees
        .protos
        .push((0x1030, sysv_proto(&[("format", ValueClass::Pointer)], true, Some(VarRule::Printf(0)))));
    let run = run_with(
        "
        b0:
          v1:64 = entryreg rsp
          v4:64 = entryreg rcx
          v5:128 = entryreg xmm0
          v7:64 = const 0x5200
          v8:64 = const 0
          v2:64 = const 7
          v9:64 = const 0xfffffffffffffff8
          v10:64 = add v1, v9
          v11:64 = const 0x1030
          v12 = call v11 direct=0x1030 [rdi=v7, rsi=v2, rcx=v4, xmm0=v5, rax=v8, rsp=v10] -> {rax} clobbers {rcx, rdx, rsi, rdi, r8, r9, r10, r11, xmm0, xmm1, zf}
          v13:64 = calldef v12, rax
          v14:64 = const 8
          v15:64 = add v1, v14
          return [rax=v13, rsp=v15]
        ",
        &SYSV,
        &callees,
        None,
    );
    assert_eq!(run.call(0).evidence, Evidence::Likely);
    assert_eq!(run.arg_regs(0), [Loc::Reg(RDI), Loc::Reg(RSI)]);
    assert!(!run.after.contains("xmm0="), "{}", run.after);
    assert!(run.facts.summary.reads.contains(RCX), "rcx stays: printf may read it");
}

// ---------------------------------------------------------------------------------------------
// Results.

/// HANDOFF's `node_new`: the callee returns a pointer in `rax` while `xmm0` holds a leftover
/// double at the exit: with both written everywhere the integer register is chosen (and noted)
/// unless `rax` holds a leftover nothing else reads and `xmm0` a float at every exit; `xmm0`
/// alone written is a float result.
#[test]
fn rax_or_xmm0() {
    let run = run_sysv(
        "
        b0:
          v0:64 = entryreg rdi
          v1:64 = entryreg rsp
          v2:64 = sitof v0
          v3:128 = zext v2
          v4:64 = const 8
          v5:64 = add v1, v4
          return [rax=v0, xmm0=v3, rsp=v5]
        ",
    );
    // Both written, `rax` holds a value the function also uses otherwise: the integer result.
    assert_eq!(run.result().reg, Some(RAX));
    assert!(!run.facts.interface.notes.is_empty());
    // `xmm0` is computed by a float operation at every exit and `rax` holds a value nothing
    // else uses (TYPES.md): the float result.
    let run = run_sysv(
        "
        b0:
          v0:64 = entryreg rdi
          v1:64 = entryreg rsp
          v2:64 = sitof v0
          v3:128 = zext v2
          v4:64 = const 8
          v5:64 = add v1, v4
          v6:64 = const 3
          v7:64 = and v0, v6
          return [rax=v7, xmm0=v3, rsp=v5]
        ",
    );
    assert_eq!(run.result().reg, Some(XMM0));
    // `return 0;` in `rax` next to a float left in `xmm0`: the integer result.
    let run = run_sysv(
        "
        b0:
          v0:64 = entryreg rdi
          v1:64 = entryreg rsp
          v2:64 = sitof v0
          v3:128 = zext v2
          v4:64 = const 8
          v5:64 = add v1, v4
          v6:64 = const 0
          return [rax=v6, xmm0=v3, rsp=v5]
        ",
    );
    assert_eq!(run.result().reg, Some(RAX));
    let run = run_sysv(
        "
        b0:
          v0:64 = entryreg rdi
          v1:64 = entryreg rsp
          v6:64 = entryreg rax
          v2:64 = sitof v0
          v3:128 = zext v2
          v4:64 = const 8
          v5:64 = add v1, v4
          return [rax=v6, xmm0=v3, rsp=v5]
        ",
    );
    assert_eq!((run.result().reg, run.result().bits), (Some(XMM0), 64));
}

/// A void function ending in a call: `rax` holds the callee's result at the exit (forwarded),
/// `likely`; a function whose `rax` is its entry value at some exit is proven void.
#[test]
fn void_and_forwarded_results() {
    let run = run_sysv(
        "
        b0:
          v0:64 = entryreg rdi
          v1:64 = entryreg rsp
          v2:64 = const 0xfffffffffffffff8
          v3:64 = add v1, v2
          v4:64 = const 0x2000
          v5 = call v4 direct=0x2000 [rdi=v0, rsp=v3] -> {rax} clobbers {rcx, xmm0, zf}
          v6:64 = calldef v5, rax
          v7:64 = const 8
          v8:64 = add v1, v7
          return [rax=v6, rsp=v8]
        ",
    );
    let r = run.result();
    assert_eq!((r.kind, r.evidence, r.forwarded), (ResultKind::Value, Evidence::Likely, true));
    assert!(run.call(0).forwards_result);
    let run = run_sysv(
        "
        b0:
          v0:64 = entryreg rdi
          v1:64 = entryreg rsp
          v6:64 = entryreg rax
          v9:128 = undef.clobber xmm0
          v7:64 = const 8
          v8:64 = add v1, v7
          store v0, v7
          return [rax=v6, xmm0=v9, rsp=v8]
        ",
    );
    assert_eq!((run.result().kind, run.result().evidence), (ResultKind::Void, Evidence::Proven));
}

/// Result widths: a zero extension of 32 bits at every exit (and a constant that fits) is a
/// 32-bit result.
#[test]
fn result_width() {
    let run = run_sysv(
        "
        b0:
          v0:64 = entryreg rdi
          v1:64 = entryreg rsp
          v2:32 = trunc v0
          v3:64 = zext v2
          v4:64 = const 0
          v5:1 = eq v0, v4
          v6:64 = const 8
          v7:64 = add v1, v6
          branch v5, b1, b2
        b1:
          return [rax=v4, rsp=v7]
        b2:
          return [rax=v3, rsp=v7]
        ",
    );
    assert_eq!(run.result().bits, 32);
}

/// Per call: which results are used, and whether only by being returned.
#[test]
fn call_results_semantic_or_forwarded() {
    let run = run_sysv(
        "
        b0:
          v0:64 = entryreg rdi
          v1:64 = entryreg rsp
          v2:64 = const 0xfffffffffffffff8
          v3:64 = add v1, v2
          v4:64 = const 0x2000
          v5 = call v4 direct=0x2000 [rdi=v0, rsp=v3] -> {rax} clobbers {rcx, zf}
          v6:64 = calldef v5, rax
          v9 = call v4 direct=0x2000 [rdi=v6, rsp=v3] -> {rax} clobbers {rcx, zf}
          v10:64 = calldef v9, rax
          v7:64 = const 8
          v8:64 = add v1, v7
          return [rax=v10, rsp=v8]
        ",
    );
    assert!(run.call(0).semantic.contains(RAX) && !run.call(0).forwards_result);
    assert!(!run.call(1).semantic.contains(RAX) && run.call(1).forwards_result);
    assert_eq!(run.call(0).results, [Some(RAX), None]);
}

/// `sqlite3MutexInit`: an indirect call whose argument registers hold the caller's entry values
/// on one path and leftovers of a copy on the other (the source calls `xMutexInit()` without
/// arguments). A register that holds what it held anyway on some path is no prepared argument:
/// the prepared-prefix rule takes none, and the caller's entry values are no proven parameters.
#[test]
fn leftovers_make_only_likely_parameters() {
    let run = run_sysv(
        "
        b0:
          v0:64 = entryreg rsp
          v2:64 = entryreg rdi
          v3:64 = entryreg rsi
          v21:64 = const 0xfffffffffffffff8
          v22:64 = add v0, v21
          v23:64 = const 0x113210
          v24:64 = load v23
          v25:64 = const 0x0
          v26:1 = eq v24, v25
          branch v26, b2, b1(v2, v3)
        b1(v28:64, v29:64):
          v35:64 = const 0x113200
          v36:64 = load v35
          v37 = call v36 [rdi=v28, rsi=v29, rsp=v22] -> {rax} clobbers {rcx, rdx, rsi, rdi, zf}
          v41:64 = calldef v37, rax
          v42:64 = const 8
          v43:64 = add v0, v42
          return [rax=v41, rsp=v43]
        b2:
          v50:64 = const 0x16330
          v51:64 = const 0x162b0
          v77:64 = const 0x113208
          store v77, v50
          jump b1(v50, v51)
        ",
    );
    assert_eq!(run.arg_regs(0), []);
    let params = &run.facts.interface.params;
    assert!(params.iter().all(|p| p.evidence == Evidence::Likely), "{params:?}");
}

/// clang's `setne r9b` in a loop, then only `r9b` used: the bits of the caller's `r9` the byte
/// write leaves in place are never used, so `r9` is no parameter and no read.
#[test]
fn a_byte_write_does_not_read_the_old_register() {
    let run = run_sysv(
        "
        b0:
          v0:64 = entryreg rdi
          v1:64 = entryreg rsp
          v6:64 = entryreg r9
          v40:64 = const 0
          jump b4(v40, v6)
        b4(v44:64, v45:64):
          v46:64 = add v0, v44
          v47:8 = load v46
          v48:8 = const 0x0
          v49:1 = ne v47, v48
          v50:8 = zext v49
          v51:64 = insert v45, v50, 0
          v52:64 = const 1
          v54:64 = add v44, v52
          branch v49, b4(v54, v51), b5
        b5:
          v60:8 = trunc v51
          v64:8 = const 1
          v65:8 = or v60, v64
          v66:1 = eq v65, v64
          v61:64 = zext v66
          v62:64 = const 8
          v63:64 = add v1, v62
          return [rax=v61, rsp=v63]
        ",
    );
    assert_eq!(run.param_regs(), [RDI]);
    assert!(!run.facts.summary.reads.contains(R9), "{:?}", run.facts.summary.reads);
}

/// MSVC's `movzx ebx, r9b` of a by-value empty lambda (obs64's
/// `std::_Partition_by_median_guess_unchecked`), `bl` then overwritten in a loop by a comparison
/// result before it is read: the copy of `r9`'s byte never matters, so `r9` is no read, and the
/// summary check, which followed a register's bits only into the base of an insert, accepts it
/// (it reported `trunc reads entry r9`).
#[test]
fn a_copied_byte_overwritten_before_use_is_no_read() {
    let run = run_sysv(
        "
        b0:
          v0:64 = entryreg rdi
          v1:64 = entryreg rsp
          v6:64 = entryreg r9
          v7:8 = trunc v6
          v8:64 = zext v7
          v40:64 = const 0
          jump b4(v40, v8)
        b4(v44:64, v45:64):
          v46:64 = add v0, v44
          v47:8 = load v46
          v48:8 = const 0x0
          v49:1 = ne v47, v48
          v50:8 = zext v49
          v51:64 = insert v45, v50, 0
          v52:64 = const 1
          v54:64 = add v44, v52
          v55:8 = trunc v51
          v56:1 = ne v55, v48
          branch v56, b4(v54, v51), b5
        b5:
          v60:8 = trunc v51
          v61:64 = zext v60
          v62:64 = const 8
          v63:64 = add v1, v62
          return [rax=v61, rsp=v63]
        ",
    );
    assert_eq!(run.param_regs(), [RDI]);
    assert!(!run.facts.summary.reads.contains(R9), "{:?}", run.facts.summary.reads);
}

/// The same copy read before it is overwritten (the low byte compared): `r9` is read, and a
/// summary without it would fail the check.
#[test]
fn a_copied_byte_read_before_it_is_overwritten_is_a_read() {
    let run = run_sysv(
        "
        b0:
          v0:64 = entryreg rdi
          v1:64 = entryreg rsp
          v6:64 = entryreg r9
          v7:8 = trunc v6
          v8:64 = zext v7
          v9:8 = trunc v8
          v10:8 = const 0x0
          v11:1 = ne v9, v10
          v12:64 = zext v11
          v62:64 = const 8
          v63:64 = add v1, v62
          return [rax=v12, rsp=v63]
        ",
    );
    assert!(run.facts.summary.reads.contains(R9), "{:?}", run.facts.summary.reads);
    let problem = run.check_without(&SYSV, &Callees::default(), R9).expect_err("the byte is compared");
    assert!(problem.contains("reads entry r9"), "{problem}");
}

/// mingw's `___chkstk_ms`: `push rcx; push rax; …probe loop…; pop rax; pop rcx; ret`. The probes'
/// loads go (P7) and leave a dead cycle of frame addresses, which the stage removes before the
/// stack stage: the pushes are promoted and the probe preserves `rax` and `rcx` (the caller's
/// `sub rsp, rax` then has a constant frame).
#[test]
fn stack_probe_preserves_rax() {
    let run = run_with(
        "
        b0:
          v0:64 = entryreg rcx
          v1:64 = entryreg rsp
          v2:64 = entryreg rax
          v22:64 = const 0xfffffffffffffff8
          v23:64 = add v1, v22
          store v23, v0
          v25:64 = const 0xfffffffffffffff0
          v26:64 = add v1, v25
          store v26, v2
          v28:64 = const 0x1000
          v29:64 = const 0x8
          v30:64 = add v1, v29
          v31:1 = ult v2, v28
          branch v31, b2, b1(v30, v2)
        b1(v33:64, v34:64):
          v35:64 = const 0xfffffffffffff000
          v36:64 = add v33, v35
          v37:64 = add v34, v35
          v38:1 = ugt v37, v28
          branch v38, b1(v36, v37), b2
        b2:
          v40:64 = load v26
          v41:64 = load v23
          return [rax=v40, rcx=v41, rsp=v30]
        ",
        &WIN64,
        &Callees::default(),
        Some(RegSet::from_regs(&[RAX, RCX, RSP])),
    );
    let s = &run.facts.summary;
    assert!(!s.writes.contains(RAX) && !s.clobbers.contains(RAX), "rax preserved: {s:?}");
    assert!(!s.writes.contains(RCX) && !s.clobbers.contains(RCX));
    assert_eq!(s.reads, RegSet::from_regs(&[RAX]));
}

/// A recursive function's call of itself (its own cycle: no summary) takes the function's own
/// parameter list.
#[test]
fn a_self_call_uses_the_own_parameter_list() {
    let run = run_sysv(
        "
        b0:
          v0:64 = entryreg rdi
          v1:64 = entryreg rsp
          v2:64 = const 1
          v3:1 = ule v0, v2
          v4:64 = const 8
          v5:64 = add v1, v4
          branch v3, b1, b2
        b1:
          return [rax=v2, rsp=v5]
        b2:
          v6:64 = sub v0, v2
          v7:64 = const 0xfffffffffffffff8
          v8:64 = add v1, v7
          v9:64 = const 0x1000
          v10 = call v9 direct=0x1000 [rdi=v6, rsi=v0, rsp=v8] -> {rax} clobbers {rcx, rsi, rdi, zf}
          v11:64 = calldef v10, rax
          v12:64 = mul v11, v0
          return [rax=v12, rsp=v5]
        ",
    );
    assert_eq!(run.param_regs(), [RDI]);
    assert_eq!(run.arg_regs(0), [Loc::Reg(RDI)], "not the prefix rule's guess (rdi, rsi)");
    assert_eq!(run.call(0).results, [Some(RAX), None]);
}

// ---------------------------------------------------------------------------------------------
// Read widths, leftovers, `al`.

/// A function that uses only the low byte of `rsi` (a `bool`) reads 8 bits of it; a wrapper that
/// passes its own `rdx` there reads 8 bits of `rdx` too (the callee's width bounds the marking),
/// and its call argument says so. A register passed to an unknown callee is read whole.
#[test]
fn read_widths_follow_the_callees() {
    let leaf = run_sysv(
        "
        b0:
          v0:64 = entryreg rdi
          v1:64 = entryreg rsp
          v2:64 = entryreg rsi
          v3:8 = trunc v2
          v4:64 = zext v3
          store v0, v4
          v5:64 = const 8
          v6:64 = add v1, v5
          return [rsp=v6]
        ",
    );
    let s = leaf.facts.summary;
    assert_eq!(s.read_bits(&SYSV, RSI), 8);
    assert_eq!(s.read_bits(&SYSV, RDI), 64);
    let mut callees = Callees::default();
    callees.summaries.push((0x2000, s));
    let wrapper = run_with(
        "
        b0:
          v0:64 = entryreg rdi
          v1:64 = entryreg rsp
          v2:64 = entryreg rdx
          v3:64 = const 0xfffffffffffffff8
          v4:64 = add v1, v3
          v5:64 = const 0x2000
          v6 = call v5 direct=0x2000 [rdi=v0, rsi=v2, rsp=v4] -> {} clobbers {rax, rcx, rdx, rsi, rdi}
          v7:64 = load v0
          v8 = call v7 [rdi=v2, rsp=v4] -> {rax} clobbers {rcx, rdx, rsi, rdi}
          v9:64 = const 8
          v10:64 = add v1, v9
          return [rsp=v10]
        ",
        &SYSV,
        &callees,
        None,
    );
    let args = wrapper.facts.interface.call_args(wrapper.call(0));
    assert_eq!(args.iter().find(|a| a.loc == Loc::Reg(RSI)).map(|a| a.bits), Some(8));
    // rdx also reaches the indirect call whole.
    assert_eq!(wrapper.facts.summary.read_bits(&SYSV, RDX), 64);
}

/// One return block for a path that computes `rax` and a path that leaves what a void callee
/// left there: no result (likely), whatever the other path computes.
#[test]
fn a_leftover_on_some_path_is_no_result() {
    let mut callees = Callees::default();
    let void = Summary {
        known: true,
        reads: RegSet::from_regs(&[RDI]),
        writes: RegSet::from_regs(&[RAX]),
        clobbers: SYSV.call_clobbers.difference(RegSet::from_regs(&[RAX])),
        result: ResultShape { kind: ResultKind::Void, ..ResultShape::default() },
        ..Summary::default()
    };
    callees.summaries.push((0x2000, void));
    let run = run_with(
        "
        b0:
          v0:64 = entryreg rdi
          v1:64 = entryreg rsp
          v2:64 = const 0xfffffffffffffff8
          v3:64 = add v1, v2
          v4:64 = const 0
          v5:1 = eq v0, v4
          branch v5, b1, b2
        b1:
          v6:64 = const 0x2000
          v7 = call v6 direct=0x2000 [rdi=v0, rsp=v3] -> {rax} clobbers {rcx, rdx, rsi, rdi}
          v8:64 = calldef v7, rax
          jump b3(v8)
        b2:
          v9:64 = load v0
          jump b3(v9)
        b3(v10:64):
          v11:64 = const 8
          v12:64 = add v1, v11
          return [rax=v10, rsp=v12]
        ",
        &SYSV,
        &callees,
        None,
    );
    let shape = run.facts.interface.result.shape;
    assert_eq!((shape.kind, shape.evidence), (ResultKind::Void, Evidence::Likely));
}

/// A System V call of a variadic function with `al = 0` passes no vector argument, whatever the
/// vector registers hold.
#[test]
fn al_bounds_the_vector_arguments_of_a_variadic_call() {
    let mut callees = Callees::default();
    let variadic = Summary {
        known: true,
        reads: RegSet::from_regs(&[RDI, RAX, XMM0, XMM1]),
        writes: RegSet::from_regs(&[RAX]),
        clobbers: SYSV.call_clobbers.difference(RegSet::from_regs(&[RAX])),
        params: fd_analysis::interface::ParamShape { present: 1, variadic: true, ..Default::default() },
        ..Summary::default()
    };
    callees.summaries.push((0x2000, variadic));
    let run = run_with(
        "
        b0:
          v0:64 = entryreg rdi
          v1:64 = entryreg rsp
          v2:64 = const 0xfffffffffffffff8
          v3:64 = add v1, v2
          v4:64 = const 0x3ff0000000000000
          v5:128 = zext v4
          v6:64 = const 0
          v7:64 = const 0x2000
          v8 = call v7 direct=0x2000 [rdi=v0, rax=v6, xmm0=v5, xmm1=v5, rsp=v3] -> {rax} clobbers {rcx, rdx, rsi, rdi}
          v9:64 = const 8
          v10:64 = add v1, v9
          return [rsp=v10]
        ",
        &SYSV,
        &callees,
        None,
    );
    let regs: Vec<Loc> = run.facts.interface.call_args(run.call(0)).iter().map(|a| a.loc).collect();
    assert!(!regs.contains(&Loc::Reg(XMM0)) && !regs.contains(&Loc::Reg(XMM1)), "{regs:?}");
}

/// Return demand (INTERFACE.md section 5). A callee whose printed result is `rax` while its
/// callers read `xmm0`: the use of `xmm0` is recorded per result register, whatever the callee
/// prints.
#[test]
fn result_use_per_register() {
    let mut callees = Callees::default();
    let summary = Summary {
        known: true,
        reads: RegSet::from_regs(&[RDI]),
        writes: RegSet::from_regs(&[RAX, XMM0]),
        clobbers: SYSV.call_clobbers.difference(RegSet::from_regs(&[RAX, XMM0])),
        result: ResultShape { kind: ResultKind::Value, reg: Some(RAX), bits: 64, ..ResultShape::default() },
        ..Summary::default()
    };
    callees.summaries.push((0x2000, summary));
    let run = run_with(
        "
        b0:
          v0:64 = entryreg rdi
          v1:64 = entryreg rsp
          v2:64 = const 0xfffffffffffffff8
          v3:64 = add v1, v2
          v4:64 = const 0x2000
          v5 = call v4 direct=0x2000 [rdi=v0, rsp=v3] -> {rax, xmm0} clobbers {rcx, zf}
          v6:64 = calldef v5, rax
          v7:128 = calldef v5, xmm0
          v8:64 = trunc v7
          store v0, v8
          v9:64 = const 8
          v10:64 = add v1, v9
          return [rsp=v10]
        ",
        &SYSV,
        &callees,
        None,
    );
    assert_eq!(run.call(0).result_use, [ResultUse::None, ResultUse::Semantic, ResultUse::None]);
}

/// `clamp_sum<double>`: `rax` and `xmm0` are both written at every exit; `xmm0` holds the
/// computation, `rax` a value the function also stores: `xmm0` is the result, whatever the
/// callers read, and no demand makes it `void`.
#[test]
fn demand_of_the_other_result_register() {
    let body = "
        b0:
          v0:64 = entryreg rdi
          v1:64 = entryreg rsp
          v2:64 = load v0
          v8:64 = sitof v2
          v3:64 = fadd v8, v8
          v4:128 = zext v3
          v5:64 = const 8
          v6:64 = add v1, v5
          v7:64 = add v0, v5
          store v7, v2
          return [rax=v2, xmm0=v4, rsp=v6]
        ";
    // Without demand the tie already takes `xmm0`: it holds a computation, `rax` a load.
    assert_eq!(result_with_demand(body, ResultDemands::default()).reg, Some(XMM0));
    let demand = ResultDemands {
        int: ResultDemand::Unused,
        vec: ResultDemand::UsedProven,
        ..ResultDemands::default()
    };
    let shape = result_with_demand(body, demand);
    assert_eq!((shape.kind, shape.reg, shape.bits), (ResultKind::Value, Some(XMM0), 64));
    // No caller reads either: a void would hide the computation in `xmm0`, the value stays.
    let demand =
        ResultDemands { int: ResultDemand::Unused, vec: ResultDemand::Unused, ..ResultDemands::default() };
    assert_eq!(result_with_demand(body, demand).kind, ResultKind::Value);
}

/// A `likely` void never deletes computation: a value accumulated for the result keeps the
/// result even when no caller reads it; a leftover and a lone second output (the quotient
/// beside a remainder the function stores) do not.
#[test]
fn demand_never_deletes_computation() {
    let unused =
        ResultDemands { int: ResultDemand::Unused, vec: ResultDemand::Unused, ..ResultDemands::default() };
    // A sum in a loop, returned.
    let sum = "
        b0:
          v0:64 = entryreg rdi
          v1:64 = entryreg rsi
          v2:64 = entryreg rsp
          v3:64 = const 0
          v4:64 = const 8
          v5:64 = add v2, v4
          jump b1(v3, v3)
        b1(v6:64, v7:64):
          v8:64 = load v0
          v9:64 = add v7, v8
          v10:64 = const 1
          v11:64 = add v6, v10
          v12:1 = ult v11, v1
          branch v12, b1(v11, v9), b2
        b2:
          return [rax=v9, rsp=v5]
        ";
    let shape = result_with_demand(sum, unused);
    assert_eq!((shape.kind, shape.evidence), (ResultKind::Value, Evidence::Likely));
    // A quotient left in `rax` beside the remainder the function stores.
    let quotient = "
        b0:
          v0:64 = entryreg rdi
          v1:64 = entryreg rsi
          v2:64 = entryreg rsp
          v3:64 = const 8
          v4:64 = add v2, v3
          v5:64 = urem v0, v1
          store v0, v5
          v6:64 = udiv v0, v1
          return [rax=v6, rsp=v4]
        ";
    assert_eq!(result_with_demand(quotient, ResultDemands::default()).kind, ResultKind::Value);
    assert_eq!(result_with_demand(quotient, unused).kind, ResultKind::Void);
}

// ---------------------------------------------------------------------------------------------
// Calls inside the caller's own call-graph component, presented with the callee's summary.

/// A function calling a member of its own component (lifted with the ABI's defaults) at 0x3000:
/// `rdi` its own entry value passed on, `rsi` 5, `rdx` a computation, `rcx` 0, `r8` its own entry
/// value, `r9` what an earlier call left there.
const COMPONENT_CALL: &str = "
    b0:
      v0:64 = entryreg rdi
      v1:64 = entryreg rsp
      v2:64 = entryreg r8
      v3:64 = const 0xfffffffffffffff8
      v4:64 = add v1, v3
      v5:64 = const 0x4000
      v6 = call v5 direct=0x4000 [rsp=v4] -> {rax} clobbers {rcx, rdx, rsi, r9, zf}
      v8:64 = calldef v6, rax
      v7:64 = undef.clobber r9
      v9:64 = const 5
      v10:64 = const 3
      v11:64 = mul v8, v10
      v12:64 = const 0
      v13:64 = const 0x3000
      v14 = call v13 direct=0x3000 [rdi=v0, rsi=v9, rdx=v11, rcx=v12, r8=v2, r9=v7, rsp=v4] -> {rax} clobbers {rcx, rdx, rsi, rdi, r8, r9, zf}
      v15:64 = const 8
      v16:64 = add v1, v15
      return [rsp=v16]
";

/// The callee's summary: parameters `rdi`, `rsi` (unused) and `rdx`, reading `rdi` and `rdx`.
fn component_callee() -> Summary {
    Summary {
        known: true,
        reads: RegSet::from_regs(&[RDI, RDX]),
        params: ParamShape { present: 0b111, ..ParamShape::default() },
        ..Summary::default()
    }
}

/// The text shows the callee's parameters, the unused `rsi` with the 5 the call sets for it, and
/// after them the 0 in `rcx` (a constant set for the call: an unused trailing parameter of the
/// source); not `r8` (the caller's own entry value) nor `r9` (a leftover). The guessed list stays
/// the call's arguments, and the function's own parameters are those of the unpresented text.
#[test]
fn a_presented_call_shows_the_callees_parameters() {
    let presented = Callees { presented: vec![(0x3000, component_callee())], ..Callees::default() };
    let run = run_with(COMPONENT_CALL, &SYSV, &presented, None);
    let guess = run_sysv(COMPONENT_CALL);
    let call = run.call(1);
    assert!(call.presented && call.open);
    assert_eq!(call.callee, CalleeKind::Unknown);
    let shown: Vec<Loc> = run.shown(1).iter().map(|a| a.0).collect();
    assert_eq!(shown, [Loc::Reg(RDI), Loc::Reg(RSI), Loc::Reg(RDX), Loc::Reg(RCX)]);
    assert!(run.shown(1).iter().all(|a| a.1.is_some()), "{:?}", run.shown(1));
    assert_eq!(run.arg_regs(1), guess.arg_regs(1), "the guessed list stays the arguments");
    assert_eq!(run.facts.interface.params, guess.facts.interface.params);
    assert_eq!(run.facts.summary.params, guess.facts.summary.params);
    assert!(!guess.call(1).presented);
    assert_eq!(
        guess.facts.interface.shown_args(guess.call(1)),
        guess.facts.interface.call_args(guess.call(1))
    );
}

/// A position the presented callee does not read prints no value unless the call sets it: here
/// `rsi` holds the caller's own entry value, untouched since the entry.
#[test]
fn an_unused_position_the_call_does_not_set_has_no_value() {
    let body = COMPONENT_CALL
        .replace("v9:64 = const 5", "v9:64 = entryreg rsi")
        .replace("clobbers {rcx, rdx, rsi, r9, zf}", "clobbers {rcx, rdx, r9, zf}")
        .replace("v12:64 = const 0", "v12:64 = undef.clobber rcx");
    let presented = Callees { presented: vec![(0x3000, component_callee())], ..Callees::default() };
    let run = run_with(&body, &SYSV, &presented, None);
    let shown = run.shown(1);
    assert_eq!(shown.iter().map(|a| a.0).collect::<Vec<_>>(), [Loc::Reg(RDI), Loc::Reg(RSI), Loc::Reg(RDX)]);
    assert_eq!(shown[1].1, None, "rsi: no value");
    assert!(shown[0].1.is_some() && shown[2].1.is_some());
}

/// The guessed list of an indirect call ends before a register that holds the vtable the target
/// is loaded from (`call [rax+0x28]` with the table also in `rdx`), or a non-constant value an
/// earlier argument register holds too; a register holding what a call left there inside the
/// list passes nothing.
#[test]
fn a_guessed_list_does_not_end_at_the_calls_own_operands() {
    let run = run_sysv(
        "
        b0:
          v0:64 = entryreg rdi
          v1:64 = entryreg rsp
          v2:64 = const 0xfffffffffffffff8
          v3:64 = add v1, v2
          v4:64 = const 0x48
          v5:64 = add v0, v4
          v6:64 = load v5
          v7:64 = load v6
          v8:64 = const 0x28
          v9:64 = add v7, v8
          v10:64 = load v9
          v11:64 = const 15
          v12 = call v10 [rdi=v6, rsi=v11, rdx=v7, rcx=v6, rsp=v3] -> {rax} clobbers {rcx, rdx, rsi, rdi, zf}
          v13:64 = undef.clobber rsi
          v14:64 = load v6
          v15:64 = const 0x30
          v16:64 = add v14, v15
          v17:64 = load v16
          v18:64 = const 7
          v19 = call v17 [rdi=v6, rsi=v13, rdx=v18, rsp=v3] -> {rax} clobbers {rcx, rdx, rsi, rdi, zf}
          v20:64 = const 8
          v21:64 = add v1, v20
          return [rsp=v21]
        ",
    );
    assert_eq!(run.arg_regs(0), [Loc::Reg(RDI), Loc::Reg(RSI)]);
    assert_eq!(run.arg_regs(1), [Loc::Reg(RDI), Loc::Reg(RSI), Loc::Reg(RDX)]);
    let args = run.facts.interface.call_args(run.call(1));
    assert_eq!(args[1].value, None, "what the first call left in rsi");
}

// ---------------------------------------------------------------------------------------------
// The interface on MSVC's shapes (Win64): results nobody reads, lost parameters and arguments.

/// Analyses `body` on Win64 with a context `adjust` changed; no checks (the cases above have
/// them).
fn win64_with(body: &str, callees: &Callees, adjust: impl FnOnce(&mut InterfaceContext)) -> Run {
    let mut work = function(body);
    let mut facts = Facts::default();
    let mut scratch = AnalysisScratch::new();
    let strings = TestStrings;
    let mut ctx = context(&WIN64, callees, None, &strings);
    adjust(&mut ctx.interface);
    analyze(&mut work, &WIN64, &ctx, &mut facts, &mut scratch);
    if let Some(problem) = facts.interface.check.take() {
        panic!("summary check: {problem}\n{}", canonical(&work));
    }
    Run { after: canonical(&work), facts, func: work }
}

/// `f(x); return;` and `return f(x);` are the same code. Where the compiler keeps a result
/// nobody reads (`weak_unread_void`: MSVC), a callee's result left in `rax` is a weak candidate:
/// `void` unless a caller reads the register, and then only `likely`. Where it does not (gcc and
/// clang, on either ABI), the value is printed unless every caller is known and none reads it.
#[test]
fn a_weak_candidate_follows_the_compilers_rule_for_unread_results() {
    let body = "
        b0:
          v0:64 = entryreg rcx
          v1:64 = entryreg rsp
          v2:64 = const 0xffffffffffffffd8
          v3:64 = add v1, v2
          v4:64 = const 0x2000
          v5 = call v4 direct=0x2000 [rcx=v0, rsp=v3] -> {rax} clobbers {rcx, rdx, r8, r9, r10, r11, zf}
          v6:64 = calldef v5, rax
          v7:64 = const 8
          v8:64 = add v1, v7
          return [rax=v6, rsp=v8]
        ";
    let callees = Callees::default();
    let decide = |keeps: bool, int: ResultDemand| {
        let run = win64_with(body, &callees, |ctx| {
            ctx.weak_unread_void = keeps;
            ctx.result_demand = ResultDemands { int, vec: ResultDemand::Unknown, ..ResultDemands::default() };
        });
        let result = &run.facts.interface.result;
        (result.shape.kind, result.shape.evidence, result.candidate.is_some(), run.facts.summary.result.kind)
    };
    // MSVC: void with a candidate; the callers' summaries still see the value it may be.
    let void = (ResultKind::Void, Evidence::Likely, true, ResultKind::Value);
    assert_eq!(decide(true, ResultDemand::Unknown), void);
    assert_eq!(decide(true, ResultDemand::Unused), void);
    // A caller reads it: printed, and never more than likely.
    let value = (ResultKind::Value, Evidence::Likely, false, ResultKind::Value);
    assert_eq!(decide(true, ResultDemand::Used), value);
    assert_eq!(decide(true, ResultDemand::UsedProven), value);
    // gcc, clang: the value unless no caller can read it.
    assert_eq!(decide(false, ResultDemand::Unknown), value);
    assert_eq!(decide(false, ResultDemand::Unused).0, ResultKind::Void);
}

/// A value put in `rax` for the caller (the entry value of an argument register: `return
/// this;`) is no weak candidate: MSVC's code keeps it whoever reads it.
#[test]
fn a_value_set_for_the_caller_is_a_result_whoever_reads_it() {
    let body = "
        b0:
          v0:64 = entryreg rcx
          v1:64 = entryreg rsp
          v2:64 = const 0
          store v0, v2
          v7:64 = const 8
          v8:64 = add v1, v7
          return [rax=v0, rsp=v8]
        ";
    let callees = Callees::default();
    for demand in [ResultDemand::Unknown, ResultDemand::Unused] {
        let run = win64_with(body, &callees, |ctx| {
            ctx.weak_unread_void = true;
            ctx.result_demand =
                ResultDemands { int: demand, vec: ResultDemand::Unknown, ..ResultDemands::default() };
        });
        let result = &run.facts.interface.result;
        assert_eq!((result.shape.kind, result.shape.weak), (ResultKind::Value, false), "{demand:?}");
        assert!(result.candidate.is_none());
    }
    // gcc and clang drop the result nobody reads: with every caller known, void.
    let run = win64_with(body, &callees, |ctx| {
        ctx.result_demand = ResultDemands {
            int: ResultDemand::Unused,
            vec: ResultDemand::Unknown,
            ..ResultDemands::default()
        };
    });
    assert_eq!(run.result().kind, ResultKind::Void);
}

/// MSVC's variadic prologue homes all four registers, the fixed ones too, and `va_start` takes
/// the address of the home slot after the last fixed parameter: one fixed parameter and `...`,
/// and the home-area stores are no reads of parameters.
#[test]
fn an_msvc_variadic_prologue_homes_the_fixed_parameters_too() {
    let run = run_with(
        "
        b0:
          v0:64 = entryreg rcx
          v1:64 = entryreg rsp
          v2:64 = entryreg rdx
          v3:64 = entryreg r8
          v4:64 = entryreg r9
          v20:64 = const 8
          v21:64 = add v1, v20
          store v21, v0
          v5:64 = const 0x10
          v6:64 = add v1, v5
          store v6, v2
          v7:64 = const 0x18
          v8:64 = add v1, v7
          store v8, v3
          v9:64 = const 0x20
          v10:64 = add v1, v9
          store v10, v4
          v11:64 = const 0xffffffffffffffd8
          v12:64 = add v1, v11
          v18:8 = load v0
          store v0, v18
          v13:64 = const 0x3000
          v14 = call v13 direct=0x3000 [rcx=v0, rdx=v6, rsp=v12] -> {rax} clobbers {rcx, rdx, r8, r9, r10, r11, zf}
          v15:64 = calldef v14, rax
          v16:64 = const 8
          v17:64 = add v1, v16
          return [rax=v15, rsp=v17]
        ",
        &WIN64,
        &Callees::default(),
        None,
    );
    assert!(run.facts.interface.variadic);
    assert_eq!(run.param_regs(), [RCX]);
}

/// A jump made at the entry stack pointer hands the callee the function's own incoming stack
/// slots: a store into one before the jump is that argument of the tail call.
#[test]
fn a_tail_call_takes_the_stores_into_the_incoming_slots() {
    let mut callees = Callees::default();
    let six = Summary {
        known: true,
        reads: RegSet::from_regs(&[RCX, RDX, R8, R9]),
        writes: RegSet::from_regs(&[RAX]),
        clobbers: WIN64.call_clobbers.difference(RegSet::from_regs(&[RAX])),
        stack_bytes: 16,
        params: ParamShape { present: 0b1111, stack_slots: 2, ..ParamShape::default() },
        ..Summary::default()
    };
    callees.summaries.push((0x2000, six));
    let run = win64_with(
        "
        b0:
          v0:64 = entryreg rcx
          v1:64 = entryreg rsp
          v2:64 = entryreg rdx
          v3:64 = entryreg r8
          v4:64 = entryreg r9
          v5:64 = const 0x28
          v6:64 = add v1, v5
          v7:64 = const 7
          store v6, v7
          v8:64 = const 0x30
          v9:64 = add v1, v8
          store v9, v2
          v10:64 = const 0x2000
          tailcall v10 direct=0x2000 [rcx=v0, rdx=v2, r8=v3, r9=v4, rsp=v1]
        ",
        &callees,
        |_| {},
    );
    let args = run.facts.interface.call_args(run.call(0));
    assert_eq!(args.len(), 6, "{args:?}");
    assert_eq!((args[4].loc, args[5].loc), (Loc::Stack(0x28), Loc::Stack(0x30)));
    assert!(args[4].store.is_some() && args[5].store.is_some(), "{args:?}");
}

/// Win64: the fifth argument is on the stack, so a call of unknown code that prepares one passes
/// the four register positions, and the function's own entry values still in their registers
/// are parameters it hands on (`emit(this, id, o0, o1)` calling `this->_emit(id, o0, o1, none,
/// none)`). Not when the slot is read again (a local), and not on System V.
#[test]
fn stack_arguments_prove_the_register_positions() {
    let body = |tail: &str| {
        format!(
            "
        b0:
          v0:64 = entryreg rcx
          v1:64 = entryreg rsp
          v2:64 = entryreg rdx
          v3:64 = entryreg r8
          v4:64 = entryreg r9
          v5:64 = const 0xffffffffffffffc8
          v6:64 = add v1, v5
          v7:64 = load v0
          v8:64 = const 0x20
          v9:64 = add v7, v8
          v10:64 = load v9
          v11:64 = const 0x50
          v12:64 = add v0, v11
          v13:64 = add v6, v8
          store v13, v12
          v14 = call v10 [rcx=v0, rdx=v2, r8=v3, r9=v4, rsp=v6] -> {{rax}} clobbers {{rcx, rdx, r8, r9, r10, r11, zf}}
          v15:64 = calldef v14, rax
          {tail}
          v16:64 = const 8
          v17:64 = add v1, v16
          return [rax=v15, rsp=v17]
        "
        )
    };
    let callees = Callees::default();
    let run = win64_with(&body(""), &callees, |_| {});
    assert_eq!(run.param_regs(), [RCX, RDX, R8, R9]);
    let params = &run.facts.interface.params;
    assert_eq!(params[0].evidence, Evidence::Proven);
    assert!(params[1..].iter().all(|p| p.evidence == Evidence::Likely), "{params:?}");
    assert_eq!(run.arg_regs(0), [Loc::Reg(RCX), Loc::Reg(RDX), Loc::Reg(R8), Loc::Reg(R9), Loc::Stack(0x28)]);
    assert_eq!(run.facts.summary.params.present & 0b1111, 0b1111);
    // The slot is read after the call: a local variable, which proves nothing.
    let read_again = "v18:64 = load v13\n          store v0, v18";
    let run = win64_with(&body(read_again), &callees, |_| {});
    assert_eq!(run.param_regs(), [RCX]);
    assert!(run.arg_regs(0).is_empty(), "{:?}", run.arg_regs(0));
}

/// A jump to unknown code passes the function's own parameters that are still in their
/// registers (`return procs[type(tile)]->status(tile, ...)`); a call that returns does not.
#[test]
fn a_tail_call_through_a_pointer_passes_the_functions_parameters() {
    let callees = Callees::default();
    let run = win64_with(
        "
        b0:
          v0:64 = entryreg rcx
          v1:64 = entryreg rsp
          v2:64 = entryreg rdx
          v3:32 = trunc v2
          v4:64 = const 0x7000
          store v4, v3
          v5:64 = load v0
          v6:64 = const 0x28
          v7:64 = add v5, v6
          v8:64 = load v7
          tailcall v8 [rcx=v0, rdx=v2, rsp=v1]
        ",
        &callees,
        |_| {},
    );
    assert_eq!(run.param_regs(), [RCX, RDX]);
    assert!(run.call(0).tail && run.call(0).guessed);
    assert_eq!(run.arg_regs(0), [Loc::Reg(RCX), Loc::Reg(RDX)]);
    let run = win64_with(
        "
        b0:
          v0:64 = entryreg rcx
          v1:64 = entryreg rsp
          v2:64 = entryreg rdx
          v3:32 = trunc v2
          v4:64 = const 0x7000
          store v4, v3
          v9:64 = const 0xffffffffffffffd8
          v10:64 = add v1, v9
          v5:64 = load v4
          v8:64 = load v5
          v11 = call v8 [rcx=v0, rdx=v2, rsp=v10] -> {rax} clobbers {rcx, rdx, r8, r9, r10, r11, zf}
          v12:64 = const 8
          v13:64 = add v1, v12
          return [rsp=v13]
        ",
        &callees,
        |_| {},
    );
    assert!(run.arg_regs(0).is_empty(), "{:?}", run.arg_regs(0));
}

/// The first argument of a call through an object's table is the object, whatever `xmm0` holds
/// (zeroed for a 16-byte store): `reader->ReadSection(name)` is no `(0, name)`.
#[test]
fn the_object_of_a_table_call_is_its_first_argument() {
    let run = win64_with(
        "
        b0:
          v0:64 = entryreg rcx
          v1:64 = entryreg rsp
          v2:64 = const 0xffffffffffffffa8
          v3:64 = add v1, v2
          v4:128 = const 0
          v5:64 = const 0x30
          v6:64 = add v3, v5
          store v6, v4
          v7:64 = load v0
          v8:64 = const 8
          v9:64 = add v7, v8
          v10:64 = load v9
          v11 = call v10 [rcx=v0, rdx=v6, r8=v7, xmm0=v4, rsp=v3] -> {rax} clobbers {rcx, rdx, r8, r9, r10, r11, zf}
          v12:64 = add v1, v8
          return [rsp=v12]
        ",
        &Callees::default(),
        |_| {},
    );
    assert_eq!(run.arg_regs(0), [Loc::Reg(RCX), Loc::Reg(RDX)]);
}

/// A virtual call whose implementations' parameters are known prints them, and after them the
/// registers the call sets for its callee: a default argument no implementation reads (`xor
/// edx, edx; call [rax+0x38]` for `Close(0)`).
#[test]
fn a_virtual_call_takes_the_registers_set_for_it() {
    let body = "
        b0:
          v0:64 = entryreg rcx
          v1:64 = entryreg rsp
          v2:64 = const 0xffffffffffffffd8
          v3:64 = add v1, v2
          v4:64 = load v0
          v5:64 = const 0x38
          v6:64 = add v4, v5
          v7:64 = load v6
          v8:64 = const 0
          v9 = call v7 [rcx=v0, rdx=v8, rsp=v3] -> {rax} clobbers {rcx, rdx, r8, r9, r10, r11, zf}
          v10:64 = const 8
          v11:64 = add v1, v10
          return [rsp=v11]
        ";
    let callees = Callees::default();
    let run = win64_with(body, &callees, |_| {});
    let site = run.func.inst_va(run.call(0).call);
    // The implementations take the receiver only.
    let sites: &'static [(Va, u16)] = Box::leak(Box::new([(site, 1u16)]));
    let run = win64_with(body, &callees, |ctx| ctx.virtual_args = sites);
    assert_eq!(run.arg_regs(0), [Loc::Reg(RCX), Loc::Reg(RDX)]);
    assert!(!run.call(0).guessed);
    // A register that holds the function's own entry value was not set for the call.
    let own = body.replace("rdx=v8", "rdx=v12").replace("v8:64 = const 0", "v12:64 = entryreg rdx");
    let run = win64_with(&own, &callees, |ctx| ctx.virtual_args = sites);
    assert_eq!(run.arg_regs(0), [Loc::Reg(RCX)]);
}

/// What a call holds in the slots its callee reads beyond its parameter list
/// (`ParamShape::extra`), the evidence of passed-on parameters: set for the call (a value made
/// for it alone), a constant, a value set again after a change of the register, another value
/// of the function's making, and the function's own entry value, moved or never touched.
#[test]
fn the_slots_a_call_holds_beyond_its_callees_list() {
    let mut callees = Callees::default();
    let open = Summary {
        known: true,
        reads: RegSet::from_regs(&[RCX, RDX, R8, R9]),
        writes: RegSet::from_regs(&[RAX]),
        clobbers: WIN64.call_clobbers.difference(RegSet::from_regs(&[RAX])),
        params: ParamShape { present: 0b0001, extra: 0b1110, ..ParamShape::default() },
        ..Summary::default()
    };
    callees.summaries.push((0x2000, open));
    let run = win64_with(
        "
        b0:
          v0:64 = entryreg rcx
          v1:64 = entryreg rsp
          v2:64 = entryreg rdx
          v3:64 = entryreg r8
          v4:64 = entryreg r9
          v5:64 = const 0xffffffffffffffd8
          v6:64 = add v1, v5
          v7:64 = const 0x2000
          v8:32 = trunc v2
          v9:64 = zext v8
          v10:64 = load v0
          v18:64 = load v2
          store v3, v18
          v12:64 = const 5
          v11 = call v7 direct=0x2000 [rcx=v0, rdx=v10, r8=v9, r9=v4, rsp=v6] -> {rax} clobbers {rcx, rdx, r8, r9, r10, r11, zf}
          v13:64 = const 0x40
          v14:64 = add v0, v13
          v15 = call v7 direct=0x2000 [rcx=v14, rdx=v12, r8=v14, r9=v18, rsp=v6] -> {rax} clobbers {rcx, rdx, r8, r9, r10, r11, zf}
          v16:64 = const 8
          v17:64 = add v1, v16
          return [rsp=v17]
        ",
        &callees,
        |_| {},
    );
    let first = run.call(0);
    // rdx: a load made for the call alone. r8: the function's rdx, moved. r9: its own r9, never
    // touched (a leftover as far as this call shows).
    assert_eq!(first.extra_passed, 0b0110, "{first:?}");
    assert_eq!((first.extra_constant, first.extra_set_again, first.extra_prepared), (0, 0, 0));
    assert_eq!(first.extra_forwards, 2 << 8 | (4 | 8) << 12, "{:#x}", first.extra_forwards);
    let second = run.call(1);
    // rdx: a constant set after a call that changes the register. r8: a value with another use
    // (rcx holds it too), made after the call. r9: a value made before the first call (and
    // stored), put in the register again after it.
    assert_eq!(second.extra_passed, 0b0010, "{second:?}");
    assert_eq!(second.extra_set_again, 0b1000, "{second:?}");
    assert_eq!(second.extra_prepared, 0b0100, "{second:?}");
    assert_eq!(second.extra_forwards, 0);
    // The callee's list is incomplete: the calls print its parameters only.
    assert_eq!(run.arg_regs(0), [Loc::Reg(RCX)]);
}
