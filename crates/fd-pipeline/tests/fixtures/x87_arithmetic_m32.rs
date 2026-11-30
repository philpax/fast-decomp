//! Shared IA-32 native, lifted IR, optimized IR and emitted AST witness.

use fd_core::{BlockEnd, FuncGraph, FuncGraphBuilder, Va};
use fd_emit::{AstInterp, EmitInput, EmitOptions, EmitScratch, Facts, NoNames};
use fd_ir::{
    Access, Cfg, DomTree, EventKind, Function, HashOracle, Interp, Memory, Op, RegId, RegState, Trace, Ty,
    Value, X87ArithmeticM32, eval_x87_add_m32, eval_x87_mul_m32,
};
use fd_opt::{OptScratch, optimize};
use fd_structure::{Regions, StructureScratch, structure};
use fd_testkit::native::Error;
use fd_testkit::state::{flag, gpr};
use fd_testkit::{CpuState, Layout, NativeRunner, Outcome};
use fd_x86::{CodeSlice, ISA32, LiftOptions, LiftScratch, Mode, WIN32, lift_mode, regs};

pub const J: u64 = 1 << 63;
pub const C1: u16 = 1 << 9;
pub const UNDEFINED_FSW: u16 = 0x4500; // C0, C2, C3 after FADD or FMUL.
pub const QNAN_CLASS: u128 = 0x7fff_c000_0000_0000_0000;

pub struct Model {
    op: Op,
    lifted: Function,
    optimized: Function,
    emitted: EmitScratch,
    ir: Interp,
    ast: AstInterp,
    memory: Memory,
    trace: Trace,
}

impl Model {
    pub fn new(layout: Layout, bytes: &[u8], op: Op) -> Self {
        let entry = Va(layout.rip());
        let mut builder = FuncGraphBuilder::new();
        builder.begin(entry);
        builder.block(entry, Va(entry.0 + bytes.len() as u64), BlockEnd::Return);
        let mut graph = FuncGraph::new();
        builder.finish(&mut graph).unwrap();
        let mut lifted = Function::new(&ISA32);
        let code = CodeSlice { base: entry, bytes };
        let abi = fd_ir::AbiDesc { entry_values: &[], ..WIN32 };
        let opts = LiftOptions { all_flags: true, ..LiftOptions::default() };
        lift_mode(Mode::Ia32, &graph, &code, &abi, &opts, &mut lifted, &mut LiftScratch::new());
        fd_ir::verify(&lifted).unwrap();
        let insts = || lifted.blocks().flat_map(|b| lifted.block_insts(b));
        assert_eq!(insts().filter(|&v| lifted.op(v) == op).count(), 1);
        assert!(insts().all(|v| lifted.op(v) != Op::Unknown));
        let mut optimized = lifted.clone();
        optimize(&mut optimized, &mut OptScratch::new());
        fd_ir::verify(&optimized).unwrap();
        let mut cfg = Cfg::new();
        let mut dom = DomTree::new();
        let mut regions = Regions::new();
        cfg.compute(&optimized);
        dom.compute(&optimized, &cfg);
        structure(&optimized, &cfg, &dom, &mut regions, &mut StructureScratch::new());
        let input = EmitInput {
            func: &optimized,
            cfg: &cfg,
            dom: &dom,
            regions: &regions,
            abi: &abi,
            facts: &Facts::default(),
            names: &NoNames,
            options: EmitOptions { raw: true, ..EmitOptions::default() },
        };
        let mut emitted = EmitScratch::new();
        let mut text = String::new();
        fd_emit::emit(&input, &mut text, &mut emitted);
        fd_emit::check_frame(&emitted.ast).unwrap();
        let helper = match op {
            Op::X87AddM32 => "__x87_add_m32(",
            Op::X87MulM32 => "__x87_mul_m32(",
            _ => unreachable!(),
        };
        assert_eq!(text.matches(helper).count(), 1, "{text}");
        assert!(text.find("__trap(\"mf\")").unwrap() < text.find(helper).unwrap(), "{text}");
        assert!(!fd_emit::PRELUDE.contains(helper));
        assert!(fd_emit::PRELUDE_IA32.contains(helper));
        Self {
            op,
            lifted,
            optimized,
            emitted,
            ir: Interp::new(),
            ast: AstInterp::new(),
            memory: Memory::new(0),
            trace: Trace::new(),
        }
    }

    pub fn run(
        &mut self,
        input: &CpuState,
        mem: &fd_testkit::Memory,
        seed: u64,
        mut check: impl FnMut(&str, &Trace, &[Access]),
    ) {
        let mut regs = RegState::zeroed(&ISA32);
        for (reg, i) in [(regs::RCX, gpr::RCX), (regs::RDX, gpr::RDX), (regs::RSP, gpr::RSP)] {
            regs.set_u64(reg, input.gpr[i]);
        }
        regs.set_u64(regs::FPCW, u64::from(input.x87.fcw));
        regs.set_u64(regs::FPSW, u64::from(input.x87.fsw));
        regs.set_u64(regs::FPTW, full_tags(input));
        for (i, &raw) in input.x87.st.iter().enumerate() {
            regs.set(regs::fpr((input.x87.top() + i) as u32), Value::from_u128(Ty::bits_of(80), raw80(raw)));
        }

        for stage in ["lifted", "optimized", "AST"] {
            self.memory.reset(seed);
            self.memory.record_accesses(false);
            for region in mem.regions() {
                self.memory.write(region.addr, &region.data);
            }
            self.memory.set_write_ranges(
                mem.regions().iter().filter(|r| r.perm.writable()).map(|r| r.addr..r.end()),
            );
            self.memory.record_accesses(true);
            let mut oracle = HashOracle::new(seed);
            if stage == "AST" {
                self.ast.run(
                    &self.emitted.ast,
                    &ISA32,
                    WIN32.sp,
                    &regs,
                    &mut self.memory,
                    &mut oracle,
                    500,
                    &mut self.trace,
                );
            } else {
                let func = if stage == "lifted" { &self.lifted } else { &self.optimized };
                self.ir.run(func, &regs, &mut self.memory, &mut oracle, 500, &mut self.trace);
            }
            check(stage, &self.trace, self.memory.accesses());
        }
    }
}

pub fn raw80(raw: [u8; 10]) -> u128 {
    let mut bytes = [0; 16];
    bytes[..10].copy_from_slice(&raw);
    u128::from_le_bytes(bytes)
}

pub fn full_tags(state: &CpuState) -> u64 {
    let mut tags = 0;
    for (i, &raw) in state.x87.st.iter().enumerate() {
        let slot = (i + state.x87.top()) & 7;
        let exp = (raw80(raw) >> 64) & 0x7fff;
        let sig = raw80(raw) as u64;
        let tag = if state.x87.ftw & (1 << slot) == 0 {
            3
        } else {
            match (exp, sig) {
                (0, 0) => 1,
                (1..=0x7ffe, J..) => 0,
                _ => 2,
            }
        };
        tags |= tag << (2 * slot);
    }
    tags
}

pub fn returned(trace: &Trace, reg: RegId) -> Value {
    let Some(&EventKind::Return { snapshot }) = trace.end() else {
        panic!("expected return: {:?}", trace.events)
    };
    *trace.regs(snapshot).iter().zip(trace.values(snapshot)).find(|&(&r, _)| r == reg).unwrap().1
}

pub fn assert_native_stack(stage: &str, trace: &Trace, native: &CpuState, tied_nan: bool) {
    assert_eq!(
        (returned(trace, regs::FPSW).low_u64() as u16 ^ native.x87.fsw) & !UNDEFINED_FSW,
        0,
        "{stage} FSW"
    );
    assert_eq!(returned(trace, regs::FPTW).low_u64(), full_tags(native), "{stage} FPTW");
    for (i, &raw) in native.x87.st.iter().enumerate() {
        let got = returned(trace, regs::fpr((native.x87.top() + i) as u32)).low_u128();
        let mask = if i == 0 && tied_nan { QNAN_CLASS } else { u128::MAX };
        assert_eq!(got & mask, raw80(raw) & mask, "{stage} ST({i})");
    }
}

pub fn runner() -> Option<NativeRunner> {
    match NativeRunner::new_ia32() {
        Ok(runner) => Some(runner),
        Err(Error::Unsupported) => {
            eprintln!("skipped: native IA-32 execution needs Linux with IA-32 compatibility");
            None
        }
        Err(error) => panic!("IA-32 native runner: {error}"),
    }
}

pub fn binary80(exponent: u16, significand: u64) -> [u8; 10] {
    let mut payload = [0; 10];
    payload[..8].copy_from_slice(&significand.to_le_bytes());
    payload[8..].copy_from_slice(&exponent.to_le_bytes());
    payload
}

pub fn state(layout: Layout, st0: Option<[u8; 10]>, fcw: u16, top: u16, c1: u16) -> CpuState {
    let mut state =
        CpuState { rip: layout.rip(), rflags: flag::CF | flag::OF | flag::DF, ..Default::default() };
    state.gpr[gpr::RSP] = layout.rsp();
    state.gpr[gpr::RCX] = layout.data_mid() - 0x6c;
    state.mxcsr |= (1 << 6) | (1 << 15); // DAZ and FTZ do not affect x87.
    state.x87.fcw = fcw;
    state.x87.fsw = (top << 11) | UNDEFINED_FSW | c1 | 4; // Preserve masked ZE.
    state.x87.ftw = (0x96 & !(1 << top)) | (u8::from(st0.is_some()) << top);
    for (i, st) in state.x87.st.iter_mut().enumerate() {
        *st = binary80(0x3fff + i as u16, J + i as u64);
    }
    if let Some(payload) = st0 {
        state.x87.st[0] = payload;
    }
    state
}

pub fn check(
    runner: &mut NativeRunner,
    model: &mut Model,
    st0: Option<[u8; 10]>,
    m32: u32,
    fcw: u16,
    top: u16,
    c1: u16,
) -> Outcome {
    let layout = Layout::default();
    let input = state(layout, st0, fcw, top, c1);
    let (code, eval): (_, fn(_, _, _) -> Option<X87ArithmeticM32>) = match model.op {
        Op::X87AddM32 => ([0xd8, 0x41, 0x6c, 0x9b], eval_x87_add_m32),
        Op::X87MulM32 => ([0xd8, 0x49, 0x6c, 0x9b], eval_x87_mul_m32),
        _ => unreachable!(),
    };
    let mut memory = layout.memory(&code);
    assert!(memory.write(layout.data_mid(), &m32.to_le_bytes()));
    let native = runner.run(&input, &memory).expect("single-step x87 arithmetic");
    let mut expected = input.clone();
    // The reserved encoding only enters this comparison for pre-rounding outcomes.
    let defined_pc = if fcw & 0x300 == 0x100 { fcw | 0x200 } else { fcw };
    let result = eval(st0, m32, defined_pc).unwrap();
    expected.rip += 3;
    expected.x87.fsw &= !(UNDEFINED_FSW | C1);
    expected.x87.fsw |= result.raised | (u16::from(result.rounded_up) << 9);
    if result.raised & !fcw & 0x3f != 0 {
        expected.x87.fsw |= 0x8080; // ES/B; delivery is at the following WAIT.
    }
    if let Some(payload) = result.payload {
        expected.x87.st[0] = payload;
        expected.x87.ftw |= 1 << top;
    }
    let tied_nan = result.payload.is_some()
        && st0.is_some_and(|st0| {
            let rhs_sig = m32 & 0x7f_ffff;
            let rhs_nan = m32 & 0x7f80_0000 == 0x7f80_0000 && rhs_sig != 0;
            rhs_nan
                && raw80(st0)
                    == ((u128::from(m32 >> 31 ^ 1) << 79)
                        | (0x7fffu128 << 64)
                        | u128::from(J | (u64::from(rhs_sig) << 40)))
        });
    let mut actual = native.state().clone();
    actual.x87.fsw &= !UNDEFINED_FSW;
    if tied_nan {
        // Both vendors' documented common class is quiet NaN, not a particular payload/sign.
        for state in [&mut actual, &mut expected] {
            let class = raw80(state.x87.st[0]) & QNAN_CLASS;
            assert_eq!(class, QNAN_CLASS);
            state.x87.st[0] = binary80(0x7fff, 0xc000_0000_0000_0000);
        }
    }
    let diff = actual.diff(&expected);
    assert!(
        native.is_stepped() && native.mem().is_empty() && diff.is_empty(),
        "{:?}: st0={st0:02x?} m32={m32:08x} fcw={fcw:04x} old_c1={c1:x}: {diff}",
        model.op
    );
    model.run(&input, &memory, 0, |stage, trace, accesses| {
        assert_eq!(accesses, [Access { addr: layout.data_mid(), len: 4, write: false }], "{stage}");
        assert_eq!(trace.events.len(), 1, "{stage}: {:?}", trace.events);
        let context = format!("{stage} st0={st0:02x?} m32={m32:08x} fcw={fcw:04x}");
        assert_native_stack(&context, trace, native.state(), tied_nan);
    });
    native
}
