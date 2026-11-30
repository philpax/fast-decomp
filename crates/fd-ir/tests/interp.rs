//! The interpreter: both forms, the memory model, the oracle protocol, traces and their comparison.

use fd_ir::test_isa::{self, CF, ISA, R0, R1, R2, R3, SP, V0, ZF};
use fd_ir::*;

fn parsed(body: &str, form: &str) -> Function {
    let text = format!("func @0x1000 isa=test form={form} {{\n{body}}}\n");
    let func = parse(&text, &ISA).unwrap_or_else(|error| panic!("{error}\n{text}"));
    if let Err(violations) = verify(&func) {
        panic!("{}\n{text}", violations.iter().map(|v| v.to_string()).collect::<Vec<_>>().join("\n"));
    }
    func
}

struct Outcome {
    trace: Trace,
    regs: Vec<Value>,
    steps: u64,
    memory: Memory,
}

impl Outcome {
    fn lines(&self) -> Vec<String> {
        self.trace.events.iter().map(|event| self.trace.describe(event, &ISA)).collect()
    }

    fn reg(&self, reg: RegId) -> u64 {
        self.regs[reg.index()].low_u64()
    }
}

fn run_with(func: &Function, regs: &RegState, seed: u64, limit: u64) -> Outcome {
    let mut memory = Memory::new(seed);
    let mut trace = Trace::new();
    let mut interp = Interp::new();
    let stats = interp.run(func, regs, &mut memory, &mut HashOracle::new(seed), limit, &mut trace);
    Outcome { trace, regs: interp.regs().to_vec(), steps: stats.steps, memory }
}

fn regs(pairs: &[(RegId, u64)]) -> RegState {
    let mut state = RegState::zeroed(&ISA);
    for &(reg, value) in pairs {
        state.set_u64(reg, value);
    }
    state
}

#[test]
fn register_form_loop_computes_and_reports_final_registers() {
    // r0 = sum of 1..=r1.
    let func = parsed(
        "b0:
  v0:64 = const 0
  setreg r0, v0
  jump b1
b1:
  v1:64 = getreg r1
  v2:64 = const 0
  v3:1 = eq v1, v2
  setreg zf, v3
  branch v3, b3, b2
b2:
  v4:64 = getreg r0
  v5:64 = add v4, v1
  setreg r0, v5
  v6:64 = const 1
  v7:64 = sub v1, v6
  setreg r1, v7
  jump b1
b3:
  return [r0, zf, sp]
",
        "reg",
    );
    let out = run_with(&func, &regs(&[(R1, 10), (SP, 0x7000)]), 1, 10_000);
    assert_eq!(out.lines(), ["return [r0=0x37, zf=0x1, sp=0x7000]"]);
    assert_eq!((out.reg(R0), out.reg(R1), out.reg(ZF)), (55, 0, 1));
    assert_eq!(out.steps, 3 + 10 * 12 + 5 + 1);
    assert_eq!(out.trace.end(), Some(&out.trace.events[0].kind));
    // The step limit ends the run with its own event; one step more completes it.
    let cut = run_with(&func, &regs(&[(R1, 10)]), 1, out.steps - 1);
    assert_eq!(cut.lines(), ["step limit"]);
    assert_eq!(cut.steps, out.steps - 1);
    assert_eq!(run_with(&func, &regs(&[(R1, 10)]), 1, out.steps).lines().len(), 1);
    assert_eq!(run_with(&func, &regs(&[(R1, 10)]), 1, 0).lines(), ["step limit"]);
}

#[test]
fn memory_is_sparse_deterministic_and_byte_granular() {
    let mut a = Memory::new(7);
    let mut b = Memory::new(7);
    let mut c = Memory::new(8);
    let mut bytes_a = [0u8; 64];
    let mut bytes_b = [0u8; 64];
    let mut bytes_c = [0u8; 64];
    // Unwritten memory: same seed, same bytes, in any access pattern; another seed differs.
    a.read(0x7fff_ffff_0ff0, &mut bytes_a);
    for (i, byte) in bytes_b.iter_mut().enumerate().rev() {
        b.read(0x7fff_ffff_0ff0 + i as u64, core::slice::from_mut(byte));
    }
    c.read(0x7fff_ffff_0ff0, &mut bytes_c);
    assert_eq!(bytes_a, bytes_b);
    assert_ne!(bytes_a, bytes_c);
    for (i, &byte) in bytes_a.iter().enumerate() {
        assert_eq!(byte, Memory::background(7, 0x7fff_ffff_0ff0 + i as u64));
    }
    // The bytes look random enough: not all equal, and neighbours differ somewhere.
    assert!(bytes_a.iter().any(|&byte| byte != bytes_a[0]));
    assert_eq!(a.seed(), 7);

    // Writes are byte-granular and cross page boundaries; neighbours keep their background.
    a.write(0xffe, &[1, 2, 3, 4]);
    let mut around = [0u8; 8];
    a.read(0xffc, &mut around);
    assert_eq!(around[2..6], [1, 2, 3, 4]);
    assert_eq!(around[0], Memory::background(7, 0xffc));
    assert_eq!(around[7], Memory::background(7, 0x1003));
    // Values: little-endian, any whole number of bytes up to 64.
    a.store(0x2000, &Value::new(Ty::I32, 0xdead_beef));
    assert_eq!(a.load(0x2000, Ty::I32).low_u64(), 0xdead_beef);
    assert_eq!(a.load(0x2001, Ty::I16).low_u64(), 0xadbe);
    assert_eq!(a.load(0x2003, Ty::I8).low_u64(), 0xde);
    let wide = Value::ones(Ty::I512).lshr(3);
    a.store(0x2fe0, &wide);
    assert_eq!(a.load(0x2fe0, Ty::I512), wide);
    assert_eq!(a.load(0x2fe0 + 63, Ty::I8).low_u64(), 0x1f);
    let odd = Value::from_u128(Ty::new(24).unwrap(), 0x01_02_03);
    a.store(0x10, &odd);
    assert_eq!(a.load(0x10, Ty::new(24).unwrap()), odd);
    // The address space wraps.
    a.write(u64::MAX, &[0xaa, 0xbb]);
    assert_eq!(a.load(u64::MAX, Ty::I8).low_u64(), 0xaa);
    assert_eq!(a.load(0, Ty::I8).low_u64(), 0xbb);
    // Reset forgets the writes.
    a.reset(7);
    assert_eq!(a.load(0x2000, Ty::I8).low_u64(), u64::from(Memory::background(7, 0x2000)));

    // The access record: every read and write in order, only while recording.
    assert_eq!(a.accesses(), []);
    a.record_accesses(true);
    a.store(0x3000, &Value::new(Ty::I16, 7));
    a.load(0x3001, Ty::I64);
    let mut one = [0u8; 1];
    a.read(u64::MAX, &mut one);
    let access = |addr, len, write| Access { addr, len, write };
    assert_eq!(a.accesses(), [access(0x3000, 2, true), access(0x3001, 8, false), access(u64::MAX, 1, false)]);
    a.reset(7);
    assert_eq!(a.accesses(), []);
    a.load(0, Ty::I8);
    assert_eq!(a.accesses().len(), 1);
    a.record_accesses(false);
    a.load(0, Ty::I8);
    assert_eq!(a.accesses(), []);
}

#[test]
fn read_only_bytes_survive_a_wrapping_store_but_it_is_still_traced() {
    let func = parsed(
        "b0:
  v0:64 = const 0xfffffffffffffffe
  v1:32 = const 0x12345678
  store v0, v1
  v3:32 = load v0
  v4:64 = zext v3
  return [r0=v4]
",
        "ssa",
    );
    let mut memory = Memory::new(1);
    memory.record_accesses(true);
    memory.set_read_only(u64::MAX, &[0x7f, 0x45]);
    memory.set_read_only(0, &[0x4c]);
    assert!(memory.accesses().is_empty(), "memory setup is not an executed access");

    let mut trace = Trace::new();
    Interp::new().run(&func, &regs(&[]), &mut memory, &mut HashOracle::new(1), 10, &mut trace);
    assert_eq!(
        trace.events[0].kind,
        EventKind::Store { addr: u64::MAX - 1, value: Value::new(Ty::I32, 0x1234_5678) }
    );
    assert_eq!(trace.describe(&trace.events[1], &ISA), "return [r0=0x124c7f78]");
    assert_eq!(memory.accesses()[0], Access { addr: u64::MAX - 1, len: 4, write: true });

    memory.reset(1);
    memory.write(u64::MAX, &[0xaa, 0xbb]);
    assert_eq!(memory.load(u64::MAX, Ty::I16).low_u64(), 0xbbaa);
}

#[test]
fn recorded_accesses_show_what_a_run_touched() {
    // A load that feeds nothing and a store, in program order: what a harness needs to decide
    // whether the machine would have faulted.
    let func = parsed(
        "b0:\n  v0:64 = getreg r1\n  v1:32 = load v0\n  v2:64 = getreg r2\n  store v2, v1\n  return []\n",
        "reg",
    );
    let mut memory = Memory::new(1);
    memory.write(0x1000, &[1, 2, 3, 4]);
    memory.record_accesses(true);
    let mut trace = Trace::new();
    Interp::new().run(
        &func,
        &regs(&[(R1, 0x1000), (R2, 0x9000)]),
        &mut memory,
        &mut HashOracle::new(1),
        10,
        &mut trace,
    );
    let expected =
        [Access { addr: 0x1000, len: 4, write: false }, Access { addr: 0x9000, len: 4, write: true }];
    assert_eq!(memory.accesses(), expected);
    assert_eq!(memory.load(0x9000, Ty::I32).low_u64(), 0x0403_0201);
}

#[test]
fn loads_and_stores_are_traced_with_address_width_and_value() {
    let func = parsed(
        "b0:
  v0:64 = getreg r1
  v1:64 = load v0 ; @0x1000
  v2:32 = trunc v1
  v3:64 = const 8
  v4:64 = add v0, v3
  store v4, v2 ; @0x1004
  v5:32 = load v4
  v6:64 = zext v5
  setreg r0, v6
  v7:128 = concat v1, v1
  store v0, v7 ; @0x1008
  v8:16 = load v4
  v9:64 = zext v8
  setreg r2, v9
  return [r0, r2]
",
        "reg",
    );
    let out = run_with(&func, &regs(&[(R1, 0x5000)]), 3, 100);
    let background = Memory::new(3).load(0x5000, Ty::I64).low_u64();
    let low = background & 0xffff_ffff;
    // The second store overwrites [0x5000, 0x5010); 0x5008 then holds the low half of `v1` again.
    assert_eq!(
        out.lines(),
        [
            format!("store {low:#x}:32 at 0x5008 @0x1004"),
            format!("store {:#x}{background:016x}:128 at 0x5000 @0x1008", background),
            format!("return [r0={low:#x}, r2={:#x}]", background & 0xffff),
        ]
    );
    let EventKind::Store { addr, value } = out.trace.events[0].kind else { panic!() };
    assert_eq!((addr, value.ty(), out.trace.events[0].va), (0x5008, Ty::I32, Va(0x1004)));
    // The memory after the run holds what was stored.
    let mut memory = out.memory;
    assert_eq!(memory.load(0x5008, Ty::I64).low_u64(), background);
}

const CALLS_REG: &str = "b0:
  v0:64 = getreg r1
  v1:64 = const 0x2000
  v2 = call v1 direct=0x2000 [r1, r2, sp] -> {r0, r1, zf, v0} ; @0x1010
  v3:64 = getreg r0
  v4:64 = getreg r1
  v5:64 = add v3, v4
  v6:64 = add v5, v0
  setreg r3, v6
  v7 = unknown unlifted mem=read [r3, zf] -> {r2, cf} ; @0x1018
  v8:64 = getreg r2
  store v8, v6
  v9:128 = getreg v0
  v10:64 = extract v9, 64
  v11 = call v10 [r3] -> {} ; @0x1020
  return [r0, r2, r3, zf, cf, v0, sp]
";

const CALLS_SSA: &str = "b0:
  v0:64 = entryreg r1
  v20:64 = entryreg r2
  v21:64 = entryreg sp
  v1:64 = const 0x2000
  v2 = call v1 direct=0x2000 [r1=v0, r2=v20, sp=v21] -> {r0, r1, zf, v0} ; @0x1010
  v3:64 = calldef v2, r0
  v4:64 = calldef v2, r1
  v22:1 = calldef v2, zf
  v9:128 = calldef v2, v0
  v5:64 = add v3, v4
  v6:64 = add v5, v0
  v7 = unknown unlifted mem=read [r3=v6, zf=v22] -> {r2, cf} ; @0x1018
  v8:64 = effectdef v7, r2
  v23:1 = effectdef v7, cf
  store v8, v6
  v10:64 = extract v9, 64
  v11 = call v10 [r3=v6] -> {} ; @0x1020
  return [r0=v3, r2=v8, r3=v6, zf=v22, cf=v23, v0=v9, sp=v21]
";

#[test]
fn calls_and_unknown_effects_go_through_the_oracle_identically_in_both_forms() {
    let (reg_form, ssa_form) = (parsed(CALLS_REG, "reg"), parsed(CALLS_SSA, "ssa"));
    for seed in 0..20 {
        let initial = RegState::random(&ISA, seed);
        let a = run_with(&reg_form, &initial, seed, 1000);
        let b = run_with(&ssa_form, &initial, seed, 1000);
        assert_eq!(a.trace.first_difference(&b.trace, &TraceCompare::default(), &ISA), None, "seed {seed}");
        assert_eq!(a.lines(), b.lines());
        assert_eq!(a.trace.events.len(), 5);
        // The call's snapshot holds the entry values; its target and static callee are recorded.
        let EventKind::Call { target, direct, snapshot } = a.trace.events[0].kind else { panic!() };
        assert_eq!((target, direct), (0x2000, Some(Va(0x2000))));
        assert_eq!(a.trace.regs(snapshot), [R1, R2, SP]);
        assert_eq!(a.trace.values(snapshot), [initial.get(R1), initial.get(R2), initial.get(SP)]);
        // Register form: clobbered registers changed, the others kept their entry values.
        assert_ne!(a.regs[R0.index()], initial.get(R0));
        assert_ne!(a.regs[V0.index()], initial.get(V0));
        assert_eq!(a.regs[SP.index()], initial.get(SP));
        assert_eq!(a.regs[test_isa::R4.index()], initial.get(test_isa::R4));
        // SSA form leaves the register file alone.
        assert_eq!(b.regs, initial.as_slice());
        // The oracle's answers depend on the seed.
        let other = run_with(&reg_form, &initial, seed + 100, 1000);
        assert_ne!(other.regs[R0.index()], a.regs[R0.index()]);
    }
    let out = run_with(&reg_form, &regs(&[(R1, 5), (R2, 6), (SP, 0x7000)]), 1, 1000);
    assert!(
        out.lines()[0].starts_with("call 0x2000 direct=0x2000 [r1=0x5, r2=0x6, sp=0x7000] @0x1010"),
        "{:?}",
        out.lines()
    );
    assert!(out.lines()[1].starts_with("unknown unlifted [r3="));
    assert!(out.lines()[2].starts_with("store "));
    assert!(out.lines()[3].starts_with("call 0x"));
}

#[test]
fn noreturn_calls_end_the_run() {
    let body = "b0:
  v0:64 = getreg r1
  v1 = call v0 noreturn [r1] -> {r0}
  unreachable
";
    let out = run_with(&parsed(body, "reg"), &regs(&[(R1, 0x44)]), 1, 100);
    assert_eq!(out.lines(), ["call 0x44 [r1=0x44]", "noreturn call"]);
    assert_eq!(out.steps, 2);
    assert_eq!(out.trace.end(), Some(&EventKind::NoReturn));
    // `unreachable` after a call that does return is reported as such.
    let out = run_with(&parsed(&body.replace(" noreturn", ""), "reg"), &regs(&[(R1, 0x44)]), 1, 100);
    assert_eq!(out.lines(), ["call 0x44 [r1=0x44]", "unreachable executed"]);
}

#[test]
fn every_terminator_and_trap() {
    let run =
        |body: &str, initial: &[(RegId, u64)]| run_with(&parsed(body, "reg"), &regs(initial), 1, 100).lines();
    assert_eq!(run("b0:\n  trap.ud ; @0x10\n", &[]), ["trap ud @0x10"]);
    assert_eq!(
        run("b0:\n  v0:64 = getreg r1\n  tailcall v0 direct=0x9000 [r2, sp]\n", &[(R1, 0x9000), (R2, 3)]),
        ["tailcall 0x9000 direct=0x9000 [r2=0x3, sp=0x0]"]
    );
    assert_eq!(
        run("b0:\n  v0:64 = getreg r1\n  ijump v0 [r2]\n", &[(R1, 0x1234), (R2, 3)]),
        ["ijump 0x1234 [r2=0x3]"]
    );
    let trap_if =
        "b0:\n  v0:64 = getreg r1\n  v1:64 = const 5\n  v2:1 = ugt v0, v1\n  trapif.br v2\n  return []\n";
    assert_eq!(run(trap_if, &[(R1, 6)]), ["trap br"]);
    assert_eq!(run(trap_if, &[(R1, 5)]), ["return []"]);
    // Division traps where it stands: effects before it are visible, effects after it are not.
    let division = "b0:
  v0:64 = getreg r1
  v1:64 = getreg r2
  store v0, v0
  v2:64 = sdiv v0, v1 ; @0x77
  store v0, v2
  return []
";
    assert_eq!(run(division, &[(R1, 0x100), (R2, 0)]), ["store 0x100:64 at 0x100", "trap de @0x77"]);
    assert_eq!(run(division, &[(R1, 1 << 63), (R2, u64::MAX)]).last().unwrap(), "trap de @0x77");
    assert_eq!(
        run(division, &[(R1, 0x100), (R2, 0x10)]),
        ["store 0x100:64 at 0x100", "store 0x10:64 at 0x100", "return []"]
    );
    // Branch and switch.
    let switch = "b0:
  v0:64 = getreg r1
  v1:8 = trunc v0
  switch v1, 0 => b1, 7 => b2, 255 => b1, default => b3
b1:
  trap.bp
b2:
  trap.hlt
b3:
  v2:1 = trunc v0
  branch v2, b1, b2
";
    assert_eq!(run(switch, &[(R1, 0)]), ["trap bp"]);
    assert_eq!(run(switch, &[(R1, 0x107)]), ["trap hlt"]);
    assert_eq!(run(switch, &[(R1, 0xff)]), ["trap bp"]);
    assert_eq!(run(switch, &[(R1, 3)]), ["trap bp"]);
    assert_eq!(run(switch, &[(R1, 4)]), ["trap hlt"]);
}

#[test]
fn block_parameters_are_assigned_in_parallel() {
    // Swap two values around a loop three times, with a wide parameter riding along.
    let func = parsed(
        "b0:
  v0:64 = entryreg r1
  v1:64 = entryreg r2
  v2:128 = entryreg v0
  v3:8 = const 0
  jump b1(v0, v1, v2, v3)
b1(v4:64, v5:64, v6:128, v7:8):
  v8:8 = const 1
  v9:8 = add v7, v8
  v10:8 = const 3
  v11:1 = eq v9, v10
  v12:128 = not v6
  branch v11, b2(v4, v5, v12), b1(v5, v4, v12, v9)
b2(v13:64, v14:64, v15:128):
  return [r0=v13, r1=v14, v0=v15]
",
        "ssa",
    );
    let mut initial = regs(&[(R1, 111), (R2, 222)]);
    initial.set(V0, Value::from_u128(Ty::I128, 0xf0f0));
    let out = run_with(&func, &initial, 1, 1000);
    // Two swaps before the exit iteration; three negations of the vector.
    assert_eq!(out.lines(), ["return [r0=0x6f, r1=0xde, v0=0xffffffffffffffffffffffffffff0f0f]"]);
}

#[test]
fn wide_and_lane_wise_values_flow_through_registers_memory_and_blocks() {
    let func = parsed(
        "b0:
  v0:128 = getreg v0
  v1:128 = getreg v1
  v2:128 = add.x32 v0, v1
  v3:128 = ugt.x32 v2, v1
  v4:128 = select.x32 v3, v0, v1
  v5:256 = concat v2, v4
  v6:256 = const 0x100000000000000000000000000000000000000000000000000000001
  v7:256 = add v5, v6
  v8:64 = getreg sp
  store v8, v7
  v9:128 = load v8
  v10:128 = shuffle.x64 v9, v2, [3, 0]
  setreg v2, v10
  v11:64 = extract v7, 128
  v12:64 = const 3
  v13:64 = udiv v11, v12
  setreg r0, v13
  return [v2, r0]
",
        "reg",
    );
    let mut initial = regs(&[(SP, 0x8000)]);
    initial.set(V0, Value::from_u128(Ty::I128, 0x00000001_ffffffff_80000000_00000005));
    initial.set(test_isa::V1, Value::from_u128(Ty::I128, 0x00000001_00000002_80000000_00000003));
    let out = run_with(&func, &initial, 1, 100);
    // add.x32: [8, 0, 1, 2]; ugt against v1 lanes [3, 0x80000000, 2, 1]: [1, 0, 0, 1] -> select
    // picks v0 in lanes 0 and 3.
    let sum = 0x00000002_00000001_00000000_00000008u128;
    let selected = 0x00000001_00000002_80000000_00000005u128;
    let low = selected + 1;
    let high = sum + (1 << 96);
    assert_eq!(
        out.lines(),
        [
            format!("store {high:#x}{low:032x}:256 at 0x8000"),
            // shuffle.x64 [3, 0]: the high lane of the sum below the low lane of what was loaded.
            format!("return [v2={:#x}{:016x}, r0={:#x}]", low as u64, (sum >> 64) as u64, (high as u64) / 3),
        ]
    );
}

#[test]
fn intrinsics_and_undef() {
    let func = parsed(
        "b0:
  v0:64 = getreg r1
  v1:32 = trunc v0
  v2:8 = trunc v0
  v3 = intrinsic crc32(v1, v2)
  v4:32 = result v3, 0
  v5 = intrinsic crc32(v1, v2)
  v6:32 = result v5, 0
  v7:1 = eq v4, v6
  setreg zf, v7
  v8 = intrinsic rdtsc() ; @0x30
  v9:64 = result v8, 0
  v10 = intrinsic rdtsc()
  v11:64 = result v10, 0
  v12:1 = eq v9, v11
  setreg cf, v12
  v13 = intrinsic cpuid(v1, v1)
  v14:32 = result v13, 0
  v15:32 = result v13, 3
  v16:1 = eq v14, v15
  setreg sf, v16
  v17:64 = undef.flag ; @0x40
  v18:64 = undef.flag ; @0x40
  v19:64 = undef.value ; @0x44
  v20:1 = eq v17, v18
  setreg of, v20
  setreg r2, v19
  setreg r3, v17
  return [zf, cf, sf, of]
",
        "reg",
    );
    let out = run_with(&func, &regs(&[(R1, 0x1_0203_0405)]), 9, 100);
    // Pure intrinsics: no event, equal results for equal operands. Impure ones: an event each,
    // results that differ between executions and between result indices.
    assert_eq!(
        out.lines(),
        [
            "intrinsic rdtsc [] @0x30",
            "intrinsic rdtsc []",
            "intrinsic cpuid [0x2030405, 0x2030405]",
            "return [zf=0x1, cf=0x0, sf=0x0, of=0x1]",
        ]
    );
    // Undef is a fixed function of seed, provenance and type; distinct provenance gives another value.
    assert_ne!(out.reg(R2), out.reg(R3));
    let again = run_with(&func, &regs(&[(R1, 0x1_0203_0405)]), 9, 100);
    assert_eq!((again.reg(R2), again.reg(R3)), (out.reg(R2), out.reg(R3)));
    assert_ne!(run_with(&func, &regs(&[(R1, 0x1_0203_0405)]), 10, 100).reg(R3), out.reg(R3));
}

/// An oracle that models one callee: `memset(r1, r2 as u8, r3)` returning `r1` in `r0`.
struct MemsetOracle {
    calls: Vec<u64>,
    asked: Vec<RegId>,
}

impl Oracle for MemsetOracle {
    fn begin_effect(&mut self, effect: &Effect<'_>, memory: &mut Memory) {
        assert_eq!(effect.kind, EffectKind::Call);
        assert_eq!(effect.index, self.calls.len() as u64);
        self.calls.push(effect.target);
        let arg = |reg: RegId| effect.values[effect.regs.iter().position(|&r| r == reg).unwrap()].low_u64();
        for i in 0..arg(R3) {
            memory.write(arg(R1) + i, &[arg(R2) as u8]);
        }
    }

    fn reg_after(&mut self, effect: &Effect<'_>, reg: RegId, ty: Ty) -> Value {
        self.asked.push(reg);
        let first = effect.values[0];
        if reg == R0 { first } else { Value::zero(ty) }
    }

    fn intrinsic(&mut self, _: &IsaDesc, _: u32, _: u64, _: &[Value], _: &mut [Value]) {}

    fn undef(&mut self, _: Va, _: UndefReason, ty: Ty) -> Value {
        Value::zero(ty)
    }
}

#[test]
fn a_custom_oracle_can_model_callees_and_their_memory_effects() {
    let func = parsed(
        "b0:
  v0:64 = getreg r1
  v1:64 = const 0x2000
  v2 = call v1 [r1, r2, r3] -> {r0, r2, zf}
  v3:64 = getreg r0
  v4:32 = load v3
  v5:64 = zext v4
  setreg r4, v5
  v6:64 = const 1
  setreg r3, v6
  v7 = call v1 [r1, r2, r3] -> {r0, zf}
  return [r0, r4]
",
        "reg",
    );
    let mut memory = Memory::new(1);
    let mut trace = Trace::new();
    let mut interp = Interp::new();
    let mut oracle = MemsetOracle { calls: Vec::new(), asked: Vec::new() };
    let initial = regs(&[(R1, 0x4000), (R2, 0xab), (R3, 3)]);
    interp.run(&func, &initial, &mut memory, &mut oracle, 100, &mut trace);
    assert_eq!(oracle.calls, [0x2000, 0x2000]);
    // Every register of each write set is asked for once, by increasing id.
    assert_eq!(oracle.asked, [R0, R2, ZF, R0, ZF]);
    let fourth = u64::from(Memory::background(1, 0x4003));
    let loaded = 0xab_abab | fourth << 24;
    let lines: Vec<String> = trace.events.iter().map(|event| trace.describe(event, &ISA)).collect();
    assert_eq!(lines[2], format!("return [r0=0x4000, r4={loaded:#x}]"));
    // The second call saw r2 = 0 (clobbered by the first) and r3 = 1: it cleared one byte.
    assert_eq!(memory.load(0x4000, Ty::I16).low_u64(), 0xab00);
}

#[test]
fn the_hash_oracle_can_scribble_through_pointer_arguments() {
    // Store, call with the pointer in r1, load back: with scribbling the call clobbers the slot.
    let func = parsed(
        "b0:
  v0:64 = getreg r1
  v1:64 = const 0x1122334455667788
  store v0, v1
  v2 = call v0 [r1, sp] -> {}
  v3:64 = load v0
  setreg r0, v3
  v4:64 = getreg sp
  v5:64 = load v4
  setreg r2, v5
  return [r0]
",
        "reg",
    );
    let run = |scribble: bool, skip: &[RegId]| {
        let mut memory = Memory::new(1);
        let mut trace = Trace::new();
        let mut interp = Interp::new();
        let mut oracle = HashOracle::new(1);
        oracle.scribble = scribble;
        oracle.scribble_skip = RegSet::from_regs(skip);
        interp.run(&func, &regs(&[(R1, 0x4000), (SP, 0x7000)]), &mut memory, &mut oracle, 100, &mut trace);
        (interp.regs()[R0.index()].low_u64(), interp.regs()[R2.index()].low_u64())
    };
    let stack_background = Memory::new(1).load(0x7000, Ty::I64).low_u64();
    assert_eq!(run(false, &[]), (0x1122_3344_5566_7788, stack_background));
    let (slot, stack) = run(true, &[SP]);
    assert_ne!(slot, 0x1122_3344_5566_7788);
    assert_eq!(stack, stack_background);
    assert_ne!(run(true, &[]).1, stack_background);
    assert_eq!(run(true, &[SP]), (slot, stack));
}

#[test]
fn trace_comparison_explains_the_first_difference() {
    let base = "b0:
  v0:64 = getreg r1
  v1:64 = const 4
  v2:64 = add v0, v1
  store v0, v2
  v3 = call v0 [r1, r2] -> {r0}
  v4 = unknown syscall mem=none [r1] -> {}
  v5 = intrinsic rdtsc()
  return [r0, r1]
";
    let run = |body: &str| run_with(&parsed(body, "reg"), &regs(&[(R1, 0x100), (R2, 0x200)]), 1, 100).trace;
    let original = run(base);
    let exact = TraceCompare::default();
    let difference =
        |body: &str, options: &TraceCompare| original.first_difference(&run(body), options, &ISA);
    assert_eq!(difference(base, &exact), None);
    // Provenance is not compared; the events are.
    assert_eq!(difference(&base.replace("store v0, v2", "store v0, v2 ; @0x99"), &exact), None);

    let stored_value = difference(&base.replace("const 4", "const 5"), &exact).unwrap();
    assert_eq!(
        stored_value,
        "event 0: stores of different values or widths\n  left:  store 0x104:64 at 0x100\n  right: store 0x105:64 at 0x100"
    );
    let stored_address = difference(&base.replace("store v0, v2", "store v2, v2"), &exact).unwrap();
    assert!(stored_address.starts_with("event 0: stores at different addresses"), "{stored_address}");
    let width =
        difference(&base.replace("store v0, v2", "v9:32 = trunc v2\n  store v0, v9"), &exact).unwrap();
    assert!(width.starts_with("event 0: stores of different values or widths"), "{width}");
    let missing = difference(&base.replace("  store v0, v2\n", ""), &exact).unwrap();
    assert!(missing.starts_with("event 0: different events\n  left:  store"), "{missing}");
    assert!(missing.contains("right: call 0x100 [r1=0x100, r2=0x200]"), "{missing}");
    let target = difference(&base.replace("call v0", "call v2"), &exact).unwrap();
    assert!(target.starts_with("event 1: different targets"), "{target}");
    let snapshot_value =
        difference(&base.replace("  v3 = call", "  setreg r2, v2\n  v3 = call"), &exact).unwrap();
    assert!(snapshot_value.starts_with("event 1: register r2 differs"), "{snapshot_value}");
    let reason = difference(&base.replace("syscall", "io"), &exact).unwrap();
    assert!(reason.starts_with("event 2: different unknown effects"), "{reason}");
    let intrinsic = difference(&base.replace("  v5 = intrinsic rdtsc()\n", ""), &exact).unwrap();
    assert!(
        intrinsic.starts_with("event 3: different events\n  left:  intrinsic rdtsc []\n  right: return"),
        "{intrinsic}"
    );
    let ending = difference(&base.replace("return [r0, r1]", "trap.ud"), &exact).unwrap();
    assert!(ending.starts_with("event 4: different events"), "{ending}");
    let returned = difference(&base.replace("  return", "  setreg r1, v2\n  return"), &exact).unwrap();
    assert!(returned.starts_with("event 4: register r1 differs"), "{returned}");
    let longer =
        difference(&base.replace("  return [r0, r1]", "  store v0, v0\n  return [r0, r1]"), &exact).unwrap();
    assert!(longer.starts_with("event 4: different events"), "{longer}");
    // A static callee is a fact, not an observation: gaining one is no difference, two different ones are.
    assert_eq!(difference(&base.replace("call v0", "call v0 direct=0x100"), &exact), None);
    let direct_a = run(&base.replace("call v0", "call v0 direct=0x100"));
    let direct_b = run(&base.replace("call v0", "call v0 direct=0x104"));
    assert!(
        direct_a.first_difference(&direct_b, &exact, &ISA).unwrap().starts_with("event 1: different targets")
    );

    // Narrowed snapshots compare equal on the registers they share, when asked.
    let narrowed = base.replace("[r1, r2] -> {r0}", "[r2] -> {r0}").replace("return [r0, r1]", "return [r1]");
    let listed = difference(&narrowed, &exact).unwrap();
    assert!(listed.starts_with("event 1: snapshots list different registers"), "{listed}");
    let common = TraceCompare { common_registers_only: true, ..TraceCompare::default() };
    assert_eq!(difference(&narrowed, &common), None);
    let wrong = narrowed.replace("  v3 = call", "  setreg r2, v2\n  v3 = call");
    assert!(difference(&wrong, &common).unwrap().starts_with("event 1: register r2 differs"));

    // Stores inside an ignored range (promoted stack slots) are skipped on both sides.
    let without_store = base.replace("  store v0, v2\n", "");
    let ignore = |range| TraceCompare { ignore_stores: Some(range), ..TraceCompare::default() };
    assert_eq!(difference(&without_store, &ignore(0x100..0x108)), None);
    assert!(difference(&without_store, &ignore(0x101..0x108)).is_some());
    assert!(difference(&without_store, &ignore(0x0..0x100)).is_some());
    // Different lengths.
    let shorter = run("b0:\n  trap.ud\n");
    let message = shorter.first_difference(&Trace::new(), &exact, &ISA).unwrap();
    assert_eq!(message, "event 0: left has `trap ud`, right ends");
    assert_eq!(
        Trace::new().first_difference(&shorter, &exact, &ISA).unwrap(),
        "event 0: left ends, right has `trap ud`"
    );
}

#[test]
fn malformed_functions_end_with_a_malformed_event_instead_of_panicking() {
    let run = |func: &Function| run_with(func, &RegState::zeroed(&ISA), 1, 100).lines();
    assert_eq!(run(&Function::new(&ISA)), ["malformed IR"]);
    let unterminated = parse("func @0x0 isa=test form=reg {\nb0:\n  v0:64 = const 1\n}\n", &ISA).unwrap();
    assert_eq!(run(&unterminated), ["malformed IR"]);
    let missing_args =
        parse("func @0x0 isa=test form=ssa {\nb0:\n  jump b1\nb1(v0:64):\n  trap.ud\n}\n", &ISA).unwrap();
    assert_eq!(run(&missing_args), ["malformed IR"]);
    let stray_def = parse("func @0x0 isa=test form=ssa {\nb0:\n  v0:64 = entryreg r0\n  v1 = call v0 [] -> {r0}\n  v2:64 = calldef v1, r1\n  trap.ud\n}\n", &ISA).unwrap();
    assert_eq!(run(&stray_def), ["call 0x0 []", "malformed IR"]);
    let missing_snapshot = parse("func @0x0 isa=test form=ssa {\nb0:\n  return [r0]\n}\n", &ISA).unwrap();
    assert_eq!(run(&missing_snapshot), ["malformed IR"]);
}

#[test]
fn interpreter_and_trace_buffers_are_reusable() {
    let func = parsed(CALLS_REG, "reg");
    let mut memory = Memory::new(5);
    let mut trace = Trace::new();
    let mut interp = Interp::new();
    let initial = RegState::random(&ISA, 5);
    interp.run(&func, &initial, &mut memory, &mut HashOracle::new(5), 1000, &mut trace);
    let first: Vec<Event> = trace.events.clone();
    let first_regs = interp.regs().to_vec();
    // Another function in between, then the first again with fresh memory: identical.
    let other = parsed("b0:\n  trap.ud\n", "reg");
    interp.run(&other, &initial, &mut memory, &mut HashOracle::new(5), 1000, &mut trace);
    assert_eq!(trace.events.len(), 1);
    memory.reset(5);
    interp.run(&func, &initial, &mut memory, &mut HashOracle::new(5), 1000, &mut trace);
    assert_eq!(trace.events, first);
    assert_eq!(interp.regs(), first_regs);
    let v6 = func.block_insts(func.entry()).nth(6).unwrap();
    assert_eq!(interp.value(&func, v6).ty(), Ty::I64);
    let _ = CF;
}

/// Two calls clobber `r1`, `r2` and `zf`; the second reads `r1` and `r2`, the return `zf`.
const CLOBBERS_REG: &str = "b0:
  v0:64 = const 0x2000
  v1 = call v0 [r1, r2, sp] -> {r0} clobbers {r1, r2, zf, v1} ; @0x1010
  v2:64 = getreg r0
  setreg r2, v2
  v3 = call v0 [r1, r2, sp] -> {r0} clobbers {r1, r2, zf, v1} ; @0x1020
  v4:64 = getreg r1
  store v4, v4
  v5 = unknown unlifted mem=none [r1] -> {r3} clobbers {cf} ; @0x1030
  return [r0, r1, r2, r3, zf, cf, v1, sp]
";

const CLOBBERS_SSA: &str = "b0:
  v10:64 = entryreg sp
  v11:64 = entryreg r1
  v12:64 = entryreg r2
  v13:64 = undef.clobber r1
  v14:1 = undef.clobber zf
  v15:128 = undef.clobber v1
  v16:1 = undef.clobber cf
  v17:64 = undef.clobber r2
  v0:64 = const 0x2000
  v1 = call v0 [r1=v11, r2=v12, sp=v10] -> {r0} clobbers {r1, r2, zf, v1} ; @0x1010
  v2:64 = calldef v1, r0
  v3 = call v0 [r1=v13, r2=v2, sp=v10] -> {r0} clobbers {r1, r2, zf, v1} ; @0x1020
  v6:64 = calldef v3, r0
  store v13, v13
  v5 = unknown unlifted mem=none [r1=v13] -> {r3} clobbers {cf} ; @0x1030
  v7:64 = effectdef v5, r3
  return [r0=v6, r1=v13, r2=v17, r3=v7, zf=v14, cf=v16, v1=v15, sp=v10]
";

#[test]
fn clobbered_registers_hold_one_value_per_register_in_both_forms() {
    let (reg_form, ssa_form) = (parsed(CLOBBERS_REG, "reg"), parsed(CLOBBERS_SSA, "ssa"));
    for seed in 0..20 {
        let initial = RegState::random(&ISA, seed);
        let a = run_with(&reg_form, &initial, seed, 1000);
        let b = run_with(&ssa_form, &initial, seed, 1000);
        assert_eq!(a.trace.first_difference(&b.trace, &TraceCompare::default(), &ISA), None, "seed {seed}");
        // Both calls leave `r1` with the same value: the clobbered value of `r1` in this run.
        let clobbered = HashOracle::clobber_value(seed, R1, Ty::I64);
        let EventKind::Call { snapshot, .. } = a.trace.events[1].kind else { panic!() };
        assert_eq!(a.trace.values(snapshot)[0], clobbered);
        assert_eq!(a.reg(R1), clobbered.low_u64());
        assert_ne!(clobbered, HashOracle::clobber_value(seed, R2, Ty::I64));
        assert_ne!(clobbered, HashOracle::clobber_value(seed + 1, R1, Ty::I64));
        assert_eq!(a.regs[CF.index()], HashOracle::clobber_value(seed, CF, Ty::I1));
    }
}

/// A custom oracle that does not implement `clobbered` answers through `undef`.
struct ZeroOracle;

impl Oracle for ZeroOracle {
    fn begin_effect(&mut self, _: &Effect<'_>, _: &mut Memory) {}
    fn reg_after(&mut self, _: &Effect<'_>, _: RegId, ty: Ty) -> Value {
        Value::zero(ty)
    }
    fn intrinsic(&mut self, _: &IsaDesc, _: u32, _: u64, _: &[Value], _: &mut [Value]) {}
    fn undef(&mut self, va: Va, reason: UndefReason, ty: Ty) -> Value {
        assert_eq!((va, reason), (SYNTHETIC, UndefReason::Clobber));
        Value::new(ty, 7)
    }
}

#[test]
fn clobbered_values_default_to_the_oracles_undef() {
    let func = parsed(CLOBBERS_SSA, "ssa");
    let (mut memory, mut trace) = (Memory::new(1), Trace::new());
    Interp::new().run(&func, &RegState::zeroed(&ISA), &mut memory, &mut ZeroOracle, 100, &mut trace);
    let EventKind::Store { addr, .. } = trace.events[2].kind else { panic!() };
    assert_eq!(addr, 7);
}

#[test]
fn dropping_clobbered_call_arguments_is_accepted_only_where_asked() {
    // `r1` is clobbered by the first call; the second call lists it, or not.
    let body = "b0:
  v0:64 = const 0x2000
  v1 = call v0 [r1, sp] -> {r0} clobbers {r1, r2}
  v2 = call v0 [r1, r2, r3, sp] -> {r0} clobbers {r1, r2}
  v3:64 = getreg r0
  store v3, v3
  return [r0, r1, sp]
";
    let seed = 3;
    let initial = RegState::random(&ISA, seed);
    let run = |text: &str| run_with(&parsed(text, "reg"), &initial, seed, 100).trace;
    let full = run(body);
    let narrowed = run(&body.replace("[r1, r2, r3, sp]", "[r3, sp]"));
    let exact = TraceCompare::default();
    let p1 = TraceCompare { dropped_clobbers: Some(seed), ..TraceCompare::default() };
    // The oracle ignores clobbered call arguments, so the store after the call is unchanged.
    assert!(full.first_difference(&narrowed, &exact, &ISA).unwrap().contains("list different registers"));
    assert_eq!(full.first_difference(&narrowed, &p1, &ISA), None);
    // Not the other way round, not for a register holding something else (`r3`), not for the
    // return, not with another seed.
    assert!(narrowed.first_difference(&full, &p1, &ISA).is_some());
    let dropped_r3 = run(&body.replace("[r1, r2, r3, sp]", "[r1, r2, sp]"));
    assert!(full.first_difference(&dropped_r3, &p1, &ISA).is_some());
    let dropped_return = run(&body.replace("return [r0, r1, sp]", "return [r0, sp]"));
    assert!(full.first_difference(&dropped_return, &p1, &ISA).is_some());
    let other_seed = TraceCompare { dropped_clobbers: Some(seed + 1), ..TraceCompare::default() };
    assert!(full.first_difference(&narrowed, &other_seed, &ISA).is_some());
    // Reordering is a difference.
    let reordered = run(&body.replace("[r1, r2, r3, sp]", "[r2, r1, r3, sp]"));
    assert!(full.first_difference(&reordered, &p1, &ISA).is_some());
}

#[test]
fn storecheckedif_denies_read_only_bytes_without_a_permission_map() {
    let func = parsed(
        "b0:
  v0:64 = const 0xffe
  v1:32 = const 0x12345678
  v2:1 = getreg zf
  storecheckedif v0, v1, v2 ; @0x1004
  trap.bp
",
        "reg",
    );
    let mut text = String::new();
    print(&func, &mut text);
    assert!(text.contains("storecheckedif"), "{text}");
    let roundtrip = parse(&text, &ISA).unwrap();
    verify(&roundtrip).unwrap();
    assert!(func.structural_eq(&roundtrip), "{text}");
    let mut interp = Interp::new();
    let mut trace = Trace::new();
    for commit in [0, 1] {
        let mut memory = Memory::new(0);
        memory.write(0xffe, &[0xa5; 4]);
        memory.set_read_only(0x1001, &[0xb6]);
        memory.record_accesses(true);
        interp.run(&roundtrip, &regs(&[(ZF, commit)]), &mut memory, &mut HashOracle::new(0), 100, &mut trace);
        assert_eq!(
            trace.events,
            [
                Event { va: Va(0x1004), kind: EventKind::WriteCheck { addr: 0xffe, len: 4 } },
                Event { va: Va(0x1004), kind: EventKind::WriteFault { addr: 0x1001 } },
            ]
        );
        assert!(memory.accesses().is_empty());
        let mut bytes = [0; 4];
        memory.read(0xffe, &mut bytes);
        assert_eq!(bytes, [0xa5, 0xa5, 0xa5, 0xb6]);
    }
}
