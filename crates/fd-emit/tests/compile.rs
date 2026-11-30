//! The dialect is C: emitted functions compile with the host `gcc` against `fd_prelude.h`, and
//! pure integer functions compute what the IR computes (the seed of validity check V5).
//!
//! Skipped with a notice when `gcc` is not installed.

mod support;

use std::fmt::Write as _;
use std::path::{Path, PathBuf};
use std::process::Command;

use fd_emit::{AddressKind, EmitOptions, EmitScratch, Facts, Names, NoNames, PRELUDE, PRELUDE_IA32};
use fd_ir::test_isa::{ABI, ISA, R0};
use fd_ir::{
    Builder, EventKind, Form, Function, HashOracle, IntCC, Interp, Memory, Op, RegState, Trace, Ty, Va,
};
use support::generate::{GenOptions, Rng, build_function};
use support::structure_generate::{ProgramOptions, random_program};
use support::{Prepared, prepare};

/// Runs per function: inputs on which the IR returns within the step limit.
const INPUTS: u64 = 24;
const STEP_LIMIT: u64 = 20_000;

fn gcc_available() -> bool {
    Command::new("gcc").arg("--version").output().is_ok_and(|out| out.status.success())
}

fn scratch_dir(name: &str, prelude: &str) -> PathBuf {
    let dir = Path::new(env!("CARGO_TARGET_TMPDIR")).join(name);
    std::fs::create_dir_all(&dir).unwrap();
    std::fs::write(dir.join("fd_prelude.h"), prelude).unwrap();
    dir
}

fn emit_text(prepared: &Prepared, scratch: &mut EmitScratch) -> String {
    emit_named(prepared, &NoNames, scratch)
}

fn emit_named(prepared: &Prepared, names: &dyn Names, scratch: &mut EmitScratch) -> String {
    emit_options(prepared, names, EmitOptions::default(), scratch)
}

fn emit_options(
    prepared: &Prepared,
    names: &dyn Names,
    options: EmitOptions,
    scratch: &mut EmitScratch,
) -> String {
    let facts = Facts::default();
    let input = prepared.input(&ABI, &facts, names, options);
    if let Err(error) = fd_emit::check_ast(&input, &[1, 2, 3]) {
        panic!("{error}\n{}", support::ir_text(&prepared.func));
    }
    let mut text = String::new();
    fd_emit::emit(&input, &mut text, scratch);
    text
}

/// The parameter registers of an emitted signature, in order (`uint64_t f(uint64_t r1, ..)`).
fn signature_params(text: &str) -> Vec<fd_ir::RegId> {
    let line = text.lines().find(|line| line.contains("sub_") && !line.starts_with("//")).unwrap();
    let inner = &line[line.find('(').unwrap() + 1..line.rfind(')').unwrap()];
    if inner == "void" {
        return Vec::new();
    }
    inner
        .split(", ")
        .map(|param| {
            let name = param.rsplit(' ').next().unwrap();
            ISA.reg_by_name(name).unwrap_or_else(|| panic!("parameter {name} in `{line}`"))
        })
        .collect()
}

/// Runs gcc; errors fail, warnings are printed (generated programs compare constants with
/// themselves and assign values nobody reads, which `-Wall` points out).
fn gcc(dir: &Path, args: &[&str]) -> Result<(), String> {
    // One compile at a time: several large -O2 compiles at once outgrow the tests' memory cap.
    static GCC: std::sync::Mutex<()> = std::sync::Mutex::new(());
    let _one = GCC.lock().unwrap_or_else(|poisoned| poisoned.into_inner());
    let out = Command::new("gcc").current_dir(dir).args(args).output().map_err(|e| e.to_string())?;
    let stderr = String::from_utf8_lossy(&out.stderr);
    if !out.status.success() {
        return Err(stderr.into_owned());
    }
    let warnings = stderr.matches("warning:").count();
    if warnings != 0 {
        println!("gcc: {warnings} warnings");
        for line in stderr.lines().filter(|line| line.contains("warning:")).take(20) {
            println!("  {line}");
        }
    }
    Ok(())
}

const GCC_FLAGS: &[&str] =
    &["-std=gnu17", "-Wall", "-fwrapv", "-fno-strict-aliasing", "-ffp-contract=off", "-g0"];

/// Random registers. For float functions (`floats`), half of the seeds put special patterns
/// (NaNs of both kinds, zeros of both signs, infinities, values at the integer conversion
/// bounds) in one of r1..r3, in both float widths, and the other registers hold no NaN: with two
/// NaN operands C leaves open which one propagates (gcc commutes `+` and `*`), so the text cannot
/// promise the IR's choice there.
fn input_state(seed: u64, index: u64, floats: bool) -> RegState {
    use fd_ir::test_isa::{R1, R2, R3};
    const SPECIAL: [u64; 12] = [
        0x7fc0_0000,
        0x7f80_0001,
        0x8000_0000,
        0,
        0x7f80_0000,
        0x4f00_0000,
        0x7ff8_0000_0000_0000,
        0x7ff0_0000_0000_0001,
        0x8000_0000_0000_0000,
        0xfff0_0000_0000_0000,
        0xc1e0_0000_0000_0000,
        0x3ff8_0000_0000_0000,
    ];
    let mut regs = RegState::random(&ISA, seed * 7 + index);
    if !floats {
        return regs;
    }
    let mut rng = Rng::new(seed * 31 + index);
    let special = (seed % 2 == 1).then(|| [R1, R2, R3][rng.below(3)]);
    for reg in [R1, R2, R3] {
        let value = if Some(reg) == special {
            let low = SPECIAL[rng.below(SPECIAL.len())];
            let high = SPECIAL[rng.below(SPECIAL.len())];
            if low >> 32 == 0 && rng.chance(50) { low | high << 32 } else { low }
        } else {
            // No exponent of all ones in either float width: no NaN, no infinity.
            regs.get(reg).low_u64() & !(1 << 30 | 1 << 62)
        };
        regs.set(reg, fd_ir::Value::new(Ty::I64, value));
    }
    regs
}

/// The result register of the IR's run, or `None` when it did not return in time.
fn ir_result(func: &Function, regs: &RegState, interp: &mut Interp, trace: &mut Trace) -> Option<u64> {
    let mut memory = Memory::new(1);
    interp.run(func, regs, &mut memory, &mut HashOracle::new(1), STEP_LIMIT, trace);
    match trace.events.last()?.kind {
        EventKind::Return { snapshot } => {
            let position = trace.regs(snapshot).iter().position(|&reg| reg == R0)?;
            Some(trace.values(snapshot)[position].low_u64())
        }
        _ => None,
    }
}

/// Compiles the functions into one program that prints every function's result on its inputs,
/// runs it, and compares with the IR interpreter.
fn run_compiled(name: &str, funcs: &[Function], floats: bool) {
    if !gcc_available() {
        println!("gcc not found: skipping the compiled-C comparison");
        return;
    }
    let dir = scratch_dir(name, PRELUDE);
    let mut source = String::from("#include <stdio.h>\n#include \"fd_prelude.h\"\n\n");
    // One small driver function per function: one huge `main` makes gcc slow and greedy.
    let mut drivers = String::new();
    let mut main = String::from("int main(void) {\n");
    let mut expected = String::new();
    let mut inputs: Vec<u64> = Vec::new();
    let (mut interp, mut trace, mut scratch) = (Interp::new(), Trace::new(), EmitScratch::new());
    for (index, func) in funcs.iter().enumerate() {
        let prepared = prepare(func.clone());
        let text = emit_text(&prepared, &mut scratch);
        let params = signature_params(&text);
        source.push_str(&text);
        source.push('\n');
        let callee = format!("sub_{:x}", func.va.0);
        writeln!(drivers, "static __attribute__((noinline)) void run_{index}(void) {{").unwrap();
        writeln!(main, "    run_{index}();").unwrap();
        for seed in 0..INPUTS {
            let regs = input_state(seed, index as u64, floats);
            let Some(result) = ir_result(func, &regs, &mut interp, &mut trace) else { continue };
            // Through a volatile array: inputs gcc could fold at compile time would be evaluated
            // by the compiler, whose NaN results differ from the CPU's (C leaves them open).
            let args: Vec<String> = params
                .iter()
                .map(|&reg| {
                    let slot = format!("in[{}]", inputs.len());
                    inputs.push(regs.get(reg).low_u64());
                    slot
                })
                .collect();
            writeln!(
                drivers,
                "    printf(\"{index} {seed} %016llx\\n\", (unsigned long long){callee}({}));",
                args.join(", ")
            )
            .unwrap();
            writeln!(expected, "{index} {seed} {result:016x}").unwrap();
        }
        drivers.push_str("}\n");
    }
    main.push_str("    return 0;\n}\n");
    source.push_str("static volatile const uint64_t in[] = {\n");
    for value in &inputs {
        writeln!(source, "    0x{value:x}ull,").unwrap();
    }
    source.push_str("    0\n};\n\n");
    source.push_str(&drivers);
    source.push_str(&main);
    std::fs::write(dir.join("run.c"), &source).unwrap();
    if let Err(error) = gcc(&dir, &[GCC_FLAGS, &["-O2", "run.c", "-o", "run", "-lm"]].concat()) {
        panic!("gcc rejected {}:\n{error}", dir.join("run.c").display());
    }
    let out = Command::new("timeout").current_dir(&dir).args(["60", "./run"]).output().unwrap();
    assert!(out.status.success(), "the compiled program failed: {:?}", out.status);
    let actual = String::from_utf8(out.stdout).unwrap();
    for (got, want) in actual.lines().zip(expected.lines()) {
        if got != want {
            let index: usize = want.split(' ').next().unwrap().parse().unwrap();
            let prepared = prepare(funcs[index].clone());
            panic!(
                "compiled C differs from the IR: got `{got}`, want `{want}`\n{}\n{}",
                support::ir_text(&funcs[index]),
                emit_text(&prepared, &mut scratch)
            );
        }
    }
    assert_eq!(actual.lines().count(), expected.lines().count());
    println!("{name}: {} functions, {} runs agree with the IR", funcs.len(), expected.lines().count());
}

/// `return [r0 = zext(op(a, b))]` for every scalar integer op and width, the operands being
/// truncated inputs or constants.
fn single_op_functions(derived: bool) -> Vec<Function> {
    use Op::*;
    let binary = [
        Add, Sub, Mul, MulHiU, MulHiS, UDiv, URem, SDiv, SRem, And, Or, Xor, Shl, LShr, AShr, Rol, Ror, UMin,
        UMax, SMin, SMax, AddSatU, SubSatU, AddSatS, SubSatS,
    ];
    let unary = [Not, Neg, Clz, Ctz, Popcnt, Bswap];
    let widths = [1, 8, 9, 16, 17, 32, 33, 64, 127, 128];
    let mut funcs = Vec::new();
    let mut rng = Rng::new(77);
    let mut va = 0x10_0000u64;
    let mut make = |build: &mut dyn FnMut(
        &mut Builder<'_>,
        fd_ir::Inst,
        fd_ir::Inst,
        fd_ir::Inst,
    ) -> Option<fd_ir::Inst>| {
        let mut func = Function::new(&ISA);
        func.form = Form::Ssa;
        va += 0x10;
        func.va = Va(va);
        let mut b = Builder::new(&mut func);
        let block = b.new_block();
        b.switch_to(block);
        let (r1, r2, r3) = (
            b.entry_reg(fd_ir::test_isa::R1),
            b.entry_reg(fd_ir::test_isa::R2),
            b.entry_reg(fd_ir::test_isa::R3),
        );
        let wide = {
            let high = b.zext(Ty::I128, r2);
            let low = b.zext(Ty::I128, r1);
            let k = b.iconst(Ty::I128, 64);
            let high = b.shl(high, k);
            b.or(high, low)
        };
        let value = build(&mut b, wide, r3, r2)?;
        let result = match b.ty(value).bits() {
            64 => value,
            bits if bits < 64 => b.zext(Ty::I64, value),
            _ => {
                let low = b.trunc(Ty::I64, value);
                let k = b.iconst(Ty::I8, 64);
                let high = b.emit(fd_ir::InstData::binary(LShr, fd_ir::Sub::NONE, b.ty(value), value, k, 0));
                let high = b.trunc(Ty::I64, high);
                b.xor(low, high)
            }
        };
        b.ret(&[R0], &[result]);
        Some(func)
    };
    // `v` resized to `bits` bits.
    let truncate = |b: &mut Builder<'_>, v: fd_ir::Inst, bits: u32| {
        let from = b.ty(v).bits();
        if from == bits {
            v
        } else if from > bits {
            b.trunc(Ty::bits_of(bits), v)
        } else {
            b.zext(Ty::bits_of(bits), v)
        }
    };
    // The first operand: a plain input, or (`derived`) the sum of two inputs, whose natural
    // form in C holds more than `bits` bits when `bits` is narrow.
    let first = |b: &mut Builder<'_>, wide: fd_ir::Inst, bits: u32| {
        let a = truncate(b, wide, bits);
        if !derived {
            return a;
        }
        let k = b.const_value(&fd_ir::Value::new(Ty::bits_of(bits), 0x5a5a_5a5a_5a5a_5a5a & mask(bits)));
        let c = b.const_value(&fd_ir::Value::new(Ty::bits_of(bits), 0xffff_ffff_ffff_fff3 & mask(bits)));
        let shifted = b.emit(fd_ir::InstData::binary(Op::Mul, fd_ir::Sub::NONE, Ty::bits_of(bits), a, k, 0));
        b.emit(fd_ir::InstData::binary(Op::Add, fd_ir::Sub::NONE, Ty::bits_of(bits), shifted, c, 0))
    };
    for &bits in &widths {
        for &op in &binary {
            if matches!(op, UDiv | URem | SDiv | SRem | MulHiU | MulHiS) && bits > 64 && bits != 128 {
                // Division wider than 64 bits and odd 65..127-bit high products: not printed
                // as C operators, covered elsewhere.
                continue;
            }
            for form in 0..3 {
                let constant = rng.next();
                let shift = rng.next() % (2 * u64::from(bits)).max(2);
                let built = make(&mut |b, wide, other, _| {
                    let a = first(b, wide, bits);
                    let c = match (form, op) {
                        (0, _) => truncate(b, other, bits),
                        (_, Shl | LShr | AShr | Rol | Ror) => {
                            let ty = if form == 1 { Ty::I8 } else { Ty::bits_of(bits) };
                            if form == 1 { b.iconst(ty, shift & 0xff) } else { truncate(b, other, bits) }
                        }
                        _ => {
                            let value = fd_ir::Value::new(Ty::bits_of(bits), constant & mask(bits));
                            b.const_value(&value)
                        }
                    };
                    let c = if matches!(op, UDiv | URem | SDiv | SRem) {
                        // A divisor that is never zero, and a dividend that is not the most
                        // negative value, so that nothing traps.
                        let one = b.iconst(Ty::bits_of(bits), 1);
                        b.or(c, one)
                    } else {
                        c
                    };
                    let a = if matches!(op, SDiv | SRem) {
                        // A non-negative dividend: never the most negative value.
                        let k = b.iconst(Ty::I8, 1);
                        b.emit(fd_ir::InstData::binary(LShr, fd_ir::Sub::NONE, Ty::bits_of(bits), a, k, 0))
                    } else {
                        a
                    };
                    if bits == 1 && !matches!(op, And | Or | Xor | Add | Sub) {
                        return None;
                    }
                    Some(b.emit(fd_ir::InstData::binary(op, fd_ir::Sub::NONE, Ty::bits_of(bits), a, c, 0)))
                });
                funcs.extend(built);
            }
        }
        for &op in &unary {
            if (op == Bswap && (bits % 16 != 0)) || (bits == 1 && op != Not) {
                continue;
            }
            funcs.extend(make(&mut |b, wide, _, _| {
                let a = first(b, wide, bits);
                Some(b.emit(fd_ir::InstData::unary(op, fd_ir::Sub::NONE, Ty::bits_of(bits), a, 0)))
            }));
        }
        for &cc in IntCC::ALL.iter() {
            for form in 0..2 {
                let constant = rng.next() & mask(bits);
                funcs.extend(make(&mut |b, wide, other, _| {
                    let a = first(b, wide, bits);
                    let c = if form == 0 {
                        truncate(b, other, bits)
                    } else {
                        b.const_value(&fd_ir::Value::new(Ty::bits_of(bits), constant))
                    };
                    Some(b.icmp(cc, a, c))
                }));
            }
        }
        // Width changes from this width to every other.
        for &to in &widths {
            if to == bits {
                continue;
            }
            for op in [ZExt, SExt, Trunc, TruncSatU, TruncSatS, TruncSatSU] {
                let widening = matches!(op, ZExt | SExt);
                if widening != (to > bits) {
                    continue;
                }
                funcs.extend(make(&mut |b, wide, _, _| {
                    let a = first(b, wide, bits);
                    Some(b.emit(fd_ir::InstData::unary(op, fd_ir::Sub::NONE, Ty::bits_of(to), a, 0)))
                }));
            }
            if to < bits {
                let lo = (rng.next() % u64::from(bits - to + 1)) as u32;
                funcs.extend(make(&mut |b, wide, _, _| {
                    let a = first(b, wide, bits);
                    Some(b.extract(Ty::bits_of(to), a, lo))
                }));
                let lo = (rng.next() % u64::from(bits - to + 1)) as u32;
                funcs.extend(make(&mut |b, wide, other, _| {
                    let a = first(b, wide, bits);
                    let part = truncate(b, other, to);
                    Some(b.insert(a, part, lo))
                }));
            }
            if to + bits <= 128 {
                funcs.extend(make(&mut |b, wide, other, _| {
                    let a = first(b, wide, bits);
                    let c = truncate(b, other, to);
                    Some(b.concat(a, c))
                }));
            }
        }
        if bits >= 8 {
            for op in [AddCarry, AddOverflow, SubBorrow, SubOverflow] {
                for carry_form in 0..2 {
                    funcs.extend(make(&mut |b, wide, other, extra| {
                        let a = first(b, wide, bits);
                        let c = truncate(b, other, bits);
                        let carry =
                            if carry_form == 0 { b.iconst(Ty::I1, 0) } else { b.trunc(Ty::I1, extra) };
                        Some(b.emit(fd_ir::InstData::ternary(op, fd_ir::Sub::NONE, Ty::I1, a, c, carry)))
                    }));
                }
            }
            funcs.extend(make(&mut |b, wide, _, _| {
                let a = first(b, wide, bits);
                Some(b.parity(a))
            }));
        }
        funcs.extend(make(&mut |b, wide, other, extra| {
            let a = first(b, wide, bits);
            let c = truncate(b, other, bits);
            let cond = b.trunc(Ty::I1, extra);
            Some(b.select(cond, a, c))
        }));
    }
    funcs
}

fn mask(bits: u32) -> u64 {
    if bits >= 64 { u64::MAX } else { (1 << bits) - 1 }
}

#[test]
fn every_scalar_integer_op_computes_what_the_ir_computes() {
    let funcs = single_op_functions(false);
    assert!(funcs.len() > 1000, "{}", funcs.len());
    run_compiled("single_ops", &funcs, false);
}

/// The same with a first operand computed at its width (a narrow sum holds more bits in C).
#[test]
fn every_scalar_integer_op_on_computed_operands() {
    run_compiled("single_ops_derived", &single_op_functions(true), false);
}

fn random_functions(count: u64, opts: &GenOptions, base: u64) -> Vec<Function> {
    let mut rng = Rng::new(base);
    (0..count)
        .map(|index| {
            let options = ProgramOptions { max_depth: 3, ..ProgramOptions::DEFAULT };
            let mut graph = random_program(&mut rng, options).graph;
            if rng.chance(50) {
                graph.simplify();
            }
            build_function(&graph, base + index, opts)
        })
        .collect()
}

#[test]
fn random_pure_programs_compute_what_the_ir_computes() {
    run_compiled("pure_programs", &random_functions(150, &GenOptions::PURE_INT, 90_000), false);
}

/// Names a third of the pointer-sized constants a string literal, a third data, a third code:
/// symbols then stand wherever constants do (assignments, returns, arithmetic, stores,
/// comparisons, call arguments) and must convert like any pointer.
struct SymbolNames;

impl Names for SymbolNames {
    fn string_literal(&self, va: Va) -> Option<&[u8]> {
        va.0.is_multiple_of(3).then_some(b"text \"quoted\"\n")
    }

    fn address_kind(&self, va: Va) -> AddressKind {
        match va.0 % 3 {
            1 => AddressKind::Data,
            _ => AddressKind::Code,
        }
    }
}

/// Functions with memory, calls, unknown effects and traps compile (`gcc -fsyntax-only -Wall`
/// with a declaration of every callee).
#[test]
fn integer_programs_compile() {
    if !gcc_available() {
        println!("gcc not found: skipping the C syntax check");
        return;
    }
    let dir = scratch_dir("int_programs", PRELUDE);
    let mut scratch = EmitScratch::new();
    let mut source = String::from("#include \"fd_prelude.h\"\n");
    let mut body = String::new();
    let mut callees = std::collections::BTreeSet::new();
    let mut data = std::collections::BTreeSet::new();
    for func in random_functions(150, &GenOptions::INT, 95_000) {
        let prepared = prepare(func);
        let text = emit_named(&prepared, &SymbolNames, &mut scratch);
        let own = format!("sub_{:x}", prepared.func.va.0);
        for (at, _) in text.match_indices("&g_") {
            let name: String =
                text[at + 1..].chars().take_while(|c| c.is_ascii_alphanumeric() || *c == '_').collect();
            data.insert(name);
        }
        for (at, _) in text.match_indices("sub_") {
            let name: String =
                text[at..].chars().take_while(|c| c.is_ascii_alphanumeric() || *c == '_').collect();
            let is_address = name[4..].bytes().all(|byte| byte.is_ascii_hexdigit());
            if is_address && name != own {
                callees.insert(name);
            }
        }
        body.push_str(&text);
        body.push('\n');
    }
    // The intrinsics of the test ISA.
    source.push_str("void cpuid();\nuint64_t rdtsc(void);\nuint32_t crc32(uint32_t, uint8_t);\n");
    source.push_str("extern const uint64_t __clobbered_r0, __clobbered_r2, __clobbered_r3;\n");
    for name in &data {
        writeln!(source, "extern uint8_t {name};").unwrap();
    }
    for callee in &callees {
        writeln!(source, "uint64_t {callee}();").unwrap();
    }
    source.push_str(&body);
    std::fs::write(dir.join("int.c"), &source).unwrap();
    if let Err(error) = gcc(&dir, &[GCC_FLAGS, &["-fsyntax-only", "int.c"]].concat()) {
        panic!("gcc rejected {}:\n{error}", dir.join("int.c").display());
    }
}

/// One function `return [r0 = fold(build(x, y, r3))]` where `x` = r2:r1 and `y` = r3:r2 are
/// 128-bit values and the result is folded to 64 bits.
fn one_function(
    va: u64,
    build: impl FnOnce(&mut Builder<'_>, fd_ir::Inst, fd_ir::Inst, fd_ir::Inst) -> fd_ir::Inst,
) -> Function {
    use fd_ir::test_isa::{R1, R2, R3};
    let mut func = Function::new(&ISA);
    func.form = Form::Ssa;
    func.va = Va(va);
    let mut b = Builder::new(&mut func);
    let block = b.new_block();
    b.switch_to(block);
    let (r1, r2, r3) = (b.entry_reg(R1), b.entry_reg(R2), b.entry_reg(R3));
    let pair = |b: &mut Builder<'_>, high: fd_ir::Inst, low: fd_ir::Inst| b.concat(high, low);
    let (x, y) = (pair(&mut b, r2, r1), pair(&mut b, r3, r2));
    let value = build(&mut b, x, y, r3);
    let result = match b.ty(value).bits() {
        64 => value,
        bits if bits < 64 => b.zext(Ty::I64, value),
        _ => {
            let low = b.trunc(Ty::I64, value);
            let high = b.extract(Ty::I64, value, 64);
            b.xor(low, high)
        }
    };
    b.ret(&[R0], &[result]);
    func
}

/// Lane-wise integer and float operations on 128-bit values, and scalar float operations.
fn lane_and_float_functions() -> Vec<Function> {
    use Op::*;
    use fd_ir::{FToIMode, FloatCC, Lane, MinMaxKind, RoundMode, Sub};
    let mut funcs = Vec::new();
    let mut va = 0x20_0000u64;
    let mut next = || {
        va += 0x10;
        va
    };
    let mut rng = Rng::new(5);
    let int_lanes = [Lane::X8, Lane::X16, Lane::X32, Lane::X64];
    let binary = [
        Add, Sub, Mul, MulHiU, MulHiS, And, Or, Xor, UMin, UMax, SMin, SMax, AddSatU, SubSatU, AddSatS,
        SubSatS,
    ];
    for &lane in &int_lanes {
        for &op in &binary {
            funcs.push(one_function(next(), |b, x, y, _| b.vbinary(op, lane, x, y)));
        }
        for &cc in IntCC::ALL {
            funcs.push(one_function(next(), |b, x, y, _| b.vbinary_kind(ICmp, cc as u8, lane, x, y)));
        }
        for op in [Shl, LShr, AShr, Rol, Ror] {
            // One count for every lane (a constant, or a register), then one count per lane.
            let count = rng.next() % u64::from(2 * lane.bits());
            funcs.push(one_function(next(), |b, x, _, _| {
                let k = b.iconst(Ty::I8, count);
                b.vbinary(op, lane, x, k)
            }));
            funcs.push(one_function(next(), |b, x, _, r3| {
                let mask = b.iconst(Ty::I64, 0x7f);
                let k = b.and(r3, mask);
                b.vbinary(op, lane, x, k)
            }));
            funcs.push(one_function(next(), |b, x, y, _| {
                let limit = b.const_value(&fd_ir::Value::from_u128(Ty::I128, u128::MAX / 255 * 0x47));
                let counts = b.and(y, limit);
                b.vbinary(op, lane, x, counts)
            }));
        }
        for op in [Not, Neg, Clz, Ctz, Popcnt, Bswap] {
            if op == Bswap && lane.bits() == 8 {
                continue;
            }
            funcs.push(one_function(next(), |b, x, _, _| b.vunary(op, lane, x)));
        }
        funcs.push(one_function(next(), |b, x, y, _| {
            let mask = b.vbinary_kind(ICmp, IntCC::Ult as u8, lane, y, x);
            b.vselect(lane, mask, x, y)
        }));
        let lanes = 128 / lane.bits();
        let table: Vec<u8> = (0..lanes)
            .map(|_| match rng.below(5) {
                0 => 0xff,
                _ => rng.below(2 * lanes as usize) as u8,
            })
            .collect();
        funcs.push(one_function(next(), |b, x, y, _| b.shuffle(lane, x, y, &table)));
    }
    // Lane conversions between 128-bit vectors and their halves or quarters.
    for (from, to, lanes) in
        [(8u32, 16u32, 8u32), (8, 32, 4), (8, 64, 2), (16, 32, 4), (16, 64, 2), (32, 64, 2)]
    {
        let (narrow, wide) = (Ty::bits_of(from * lanes), Ty::bits_of(to * lanes));
        for op in [ZExt, SExt] {
            let lane = Lane::from_bits(to).unwrap();
            funcs.push(one_function(next(), |b, x, _, _| {
                let a = b.trunc(narrow, x);
                b.vcast(op, 0, lane, wide, a)
            }));
        }
        for op in [Trunc, TruncSatU, TruncSatS, TruncSatSU] {
            let lane = Lane::from_bits(from).unwrap();
            let (wide_from, narrow_to) = (Ty::bits_of(to * lanes), Ty::bits_of(from * lanes));
            funcs.push(one_function(next(), |b, x, _, _| {
                let a = if wide_from == Ty::I128 { x } else { b.trunc(wide_from, x) };
                b.vcast(op, 0, lane, narrow_to, a)
            }));
        }
    }
    for (lane, bits) in [(Lane::X32, 32u32), (Lane::X64, 64)] {
        for op in [SIToF, UIToF] {
            funcs.push(one_function(next(), |b, x, _, _| b.vcast(op, 0, lane, Ty::I128, x)));
        }
        for (op, round) in [
            (FToSI, RoundMode::TowardZero),
            (FToSI, RoundMode::NearestEven),
            (FToUI, RoundMode::TowardZero),
            (FToUI, RoundMode::NearestEven),
        ] {
            let kind = FToIMode::new(round, false).raw();
            funcs.push(one_function(next(), |b, x, _, _| b.vcast(op, kind, lane, Ty::I128, x)));
        }
        let _ = bits;
    }
    funcs.push(one_function(next(), |b, x, _, _| {
        let a = b.trunc(Ty::I64, x);
        b.vcast(FConvert, 0, Lane::X64, Ty::I128, a)
    }));
    funcs.push(one_function(next(), |b, x, _, _| b.vcast(FConvert, 0, Lane::X32, Ty::I64, x)));
    for (lane, bits) in [(Lane::X32, 32u32), (Lane::X64, 64)] {
        let ty = Ty::bits_of(bits);
        for op in [FAdd, FSub, FMul, FDiv] {
            funcs.push(one_function(next(), |b, x, y, _| b.vbinary(op, lane, x, y)));
            funcs.push(one_function(next(), |b, x, y, _| {
                let (p, q) = (b.trunc(ty, x), b.trunc(ty, y));
                b.binary(op, p, q)
            }));
        }
        for op in [FMin, FMax] {
            for kind in MinMaxKind::ALL {
                funcs.push(one_function(next(), |b, x, y, _| b.vbinary_kind(op, *kind as u8, lane, x, y)));
                funcs.push(one_function(next(), |b, x, y, _| {
                    let (p, q) = (b.trunc(ty, x), b.trunc(ty, y));
                    b.emit(fd_ir::InstData::binary(op, Sub::kind_only(*kind as u8), ty, p, q, 0))
                }));
            }
        }
        for op in [FSqrt, FNeg, FAbs] {
            funcs.push(one_function(next(), |b, x, _, _| b.vunary(op, lane, x)));
            funcs.push(one_function(next(), |b, x, _, _| {
                let p = b.trunc(ty, x);
                b.unary(op, p)
            }));
        }
        for &cc in FloatCC::ALL {
            funcs.push(one_function(next(), |b, x, y, _| b.vbinary_kind(FCmp, cc as u8, lane, x, y)));
            // A comparison with itself sees NaN inputs as unordered.
            funcs.push(one_function(next(), |b, x, y, _| {
                let (p, q) = (b.trunc(ty, x), b.trunc(ty, y));
                let same = b.fcmp(cc, p, p);
                let other = b.fcmp(cc, p, q);
                b.concat(same, other)
            }));
        }
        for mode in RoundMode::ALL {
            funcs.push(one_function(next(), |b, x, _, _| {
                let p = b.trunc(ty, x);
                b.emit(fd_ir::InstData::unary(FRound, Sub::kind_only(*mode as u8), ty, p, 0))
            }));
            for saturate in [false, true] {
                for (op, to) in [(FToSI, 32), (FToSI, 64), (FToUI, 32), (FToUI, 64)] {
                    funcs.push(one_function(next(), |b, x, _, _| {
                        // Mostly representable: a small value scaled by a power of two.
                        let p = b.trunc(ty, x);
                        let kind = FToIMode::new(*mode, saturate).raw();
                        b.emit(fd_ir::InstData::unary(op, Sub::kind_only(kind), Ty::bits_of(to), p, 0))
                    }));
                }
            }
        }
        funcs.push(one_function(next(), |b, x, y, r3| {
            let (p, q) = (b.trunc(ty, x), b.trunc(ty, y));
            let c = if ty == Ty::I64 { r3 } else { b.trunc(ty, r3) };
            b.emit(fd_ir::InstData::ternary(FMulAdd, Sub::NONE, ty, p, q, c))
        }));
        let other = Ty::bits_of(96 - bits);
        funcs.push(one_function(next(), |b, x, _, _| {
            let p = b.trunc(ty, x);
            b.emit(fd_ir::InstData::unary(FConvert, Sub::NONE, other, p, 0))
        }));
        for op in [SIToF, UIToF] {
            for from in [Ty::I32, Ty::I64] {
                funcs.push(one_function(next(), |b, x, _, _| {
                    let p = b.trunc(from, x);
                    b.emit(fd_ir::InstData::unary(op, Sub::NONE, ty, p, 0))
                }));
            }
        }
    }
    funcs
}

#[test]
fn lane_and_float_ops_compute_what_the_ir_computes() {
    let funcs = lane_and_float_functions();
    assert!(funcs.len() > 300, "{}", funcs.len());
    run_compiled("lanes_floats", &funcs, true);
}

/// `fadd(x, c)` for float constants `c` of both widths at the edges (zeros of both signs, the
/// smallest subnormal, the largest finite values, infinities, NaNs with payloads, quiet and
/// signalling) and random bit patterns, `x` an input that is no NaN (its top exponent bit
/// cleared): the printed literal must have exactly the constant's bits (a NaN constant is the
/// result, quieted, as on the CPU).
fn float_constant_functions() -> Vec<Function> {
    use fd_ir::test_isa::R1;
    const EDGES32: [u64; 12] = [
        0,
        0x8000_0000,
        1,
        0x7f7f_ffff,
        0xff7f_ffff,
        0x3f80_0000,
        0x3dcc_cccd,
        0x7f80_0000,
        0xff80_0000,
        0x7fc0_0001,
        0x7f80_0123,
        0x0080_0000,
    ];
    const EDGES64: [u64; 12] = [
        0,
        0x8000_0000_0000_0000,
        1,
        0x7fef_ffff_ffff_ffff,
        0xffef_ffff_ffff_ffff,
        0x3ff0_0000_0000_0000,
        0x3fb9_9999_9999_999a,
        0x7ff0_0000_0000_0000,
        0xfff0_0000_0000_0000,
        0x7ff8_0000_0000_0123,
        0x7ff0_0000_0000_0123,
        0x4050_0000_0000_0000,
    ];
    let mut rng = Rng::new(17);
    let mut constants: Vec<(u32, u64)> = Vec::new();
    constants.extend(EDGES32.iter().map(|&c| (32, c)));
    constants.extend(EDGES64.iter().map(|&c| (64, c)));
    for _ in 0..60 {
        constants.push((32, rng.next() & 0xffff_ffff));
        constants.push((64, rng.next()));
    }
    let mut funcs = Vec::new();
    for (index, &(bits, c)) in constants.iter().enumerate() {
        let mut func = Function::new(&ISA);
        func.form = Form::Ssa;
        func.va = Va(0x30_0000 + 0x10 * index as u64);
        let mut b = Builder::new(&mut func);
        let block = b.new_block();
        b.switch_to(block);
        let ty = Ty::bits_of(bits);
        let r1 = b.entry_reg(R1);
        let x = b.zext_or_trunc(ty, r1);
        let no_nan = b.iconst(ty, !(1u64 << (bits - 2)) & mask(bits));
        let x = b.binary(Op::And, x, no_nan);
        let k = b.iconst(ty, c);
        let sum = b.binary(Op::FAdd, x, k);
        let result = if bits == 64 { sum } else { b.zext_or_trunc(Ty::I64, sum) };
        b.ret(&[R0], &[result]);
        funcs.push(func);
    }
    funcs
}

#[test]
fn float_literals_have_the_constants_bits() {
    let funcs = float_constant_functions();
    run_compiled("float_literals", &funcs, false);
}

/// Where the compiled memory programs find their buffer: `r2` points `BUFFER_BASE_OFFSET` bytes
/// into a page mapped at this address, so the IR and the C code see the same pointer values.
const BUFFER: u64 = 0x100_0000_0000;
const BUFFER_BASE_OFFSET: u64 = 256;
/// The bytes around `r2` that the programs can reach (offsets up to 0x18 + 16 plus a 16-byte
/// access), compared after each run.
const WINDOW: std::ops::Range<u64> = BUFFER + 192..BUFFER + 448;

/// Programs that load and store through `r2` and return `r0` and `r1` (`__regs_t`), compiled
/// and run with `r2` pointing into a real buffer filled like the IR interpreter's memory; the
/// results and the buffer afterwards must equal the IR's.
fn run_memory(name: &str, funcs: &[Function]) {
    use fd_ir::test_isa::{R1, R2};
    if !gcc_available() {
        println!("gcc not found: skipping the compiled-C memory comparison");
        return;
    }
    let dir = scratch_dir(name, PRELUDE);
    let mut source = String::from(
        "#define _GNU_SOURCE\n#include <stdio.h>\n#include <stdlib.h>\n#include <sys/mman.h>\n#include \"fd_prelude.h\"\n\n",
    );
    let mut drivers = String::new();
    let mut main = format!(
        "int main(void) {{\n    void *page = mmap((void *)0x{BUFFER:x}ull, 4096, PROT_READ | PROT_WRITE, \
         MAP_PRIVATE | MAP_ANONYMOUS | MAP_FIXED_NOREPLACE, -1, 0);\n    if (page != (void *)0x{BUFFER:x}ull) return 2;\n"
    );
    let (mut expected, mut inputs) = (String::new(), Vec::<u64>::new());
    let (mut interp, mut trace, mut scratch) = (Interp::new(), Trace::new(), EmitScratch::new());
    let raw = EmitOptions { raw: true, ..EmitOptions::default() };
    let mut runs = 0;
    for (index, func) in funcs.iter().enumerate() {
        let prepared = prepare(func.clone());
        let text = emit_options(&prepared, &NoNames, raw, &mut scratch);
        // A function without a reachable return (its loops never end) returns `void`.
        if !text.contains("__regs_t sub_") {
            continue;
        }
        let params = signature_params(&text);
        source.push_str(&text);
        source.push('\n');
        let callee = format!("sub_{:x}", func.va.0);
        writeln!(drivers, "static __attribute__((noinline)) void run_{index}(void) {{").unwrap();
        writeln!(main, "    run_{index}();").unwrap();
        for seed in 0..INPUTS {
            let mut regs = input_state(seed, index as u64, false);
            regs.set(R2, fd_ir::Value::new(Ty::I64, BUFFER + BUFFER_BASE_OFFSET));
            let mut memory = Memory::new(1);
            interp.run(func, &regs, &mut memory, &mut HashOracle::new(1), STEP_LIMIT, &mut trace);
            let Some(EventKind::Return { snapshot }) = trace.events.last().map(|event| event.kind) else {
                continue;
            };
            let value = |reg| {
                let position = trace.regs(snapshot).iter().position(|&r| r == reg).unwrap();
                trace.values(snapshot)[position].low_u64()
            };
            let (r0, r1) = (value(R0), value(R1));
            let mut window = vec![0u8; (WINDOW.end - WINDOW.start) as usize];
            memory.read(WINDOW.start, &mut window);
            let args: Vec<String> = params
                .iter()
                .map(|&reg| {
                    inputs.push(regs.get(reg).low_u64());
                    format!("in[{}]", inputs.len() - 1)
                })
                .collect();
            writeln!(
                drivers,
                "    fd_fill(); {{ __regs_t r = {callee}({}); printf(\"{index} {seed} %016llx %016llx \", \
                 (unsigned long long)r.reg[0], (unsigned long long)r.reg[1]); }} fd_dump();",
                args.join(", ")
            )
            .unwrap();
            let bytes: String = window.iter().map(|byte| format!("{byte:02x}")).collect();
            writeln!(expected, "{index} {seed} {r0:016x} {r1:016x} {bytes}").unwrap();
            runs += 1;
        }
        drivers.push_str("}\n");
        let _ = R1;
    }
    // The memory the IR interpreter starts from, and the window dump.
    source.push_str("static const unsigned char fd_background[] = {");
    for addr in WINDOW {
        write!(source, "{},", Memory::background(1, addr)).unwrap();
    }
    source.push_str("};\n");
    writeln!(
        source,
        "static void fd_fill(void) {{ for (unsigned i = 0; i < sizeof fd_background; i++) \
         ((volatile unsigned char *)0x{:x}ull)[i] = fd_background[i]; }}",
        WINDOW.start
    )
    .unwrap();
    writeln!(
        source,
        "static void fd_dump(void) {{ for (unsigned i = 0; i < sizeof fd_background; i++) \
         printf(\"%02x\", ((volatile unsigned char *)0x{:x}ull)[i]); printf(\"\\n\"); }}",
        WINDOW.start
    )
    .unwrap();
    source.push_str("static volatile const uint64_t in[] = {\n");
    for value in &inputs {
        writeln!(source, "    0x{value:x}ull,").unwrap();
    }
    source.push_str("    0\n};\n\n");
    source.push_str(&drivers);
    main.push_str("    return 0;\n}\n");
    source.push_str(&main);
    std::fs::write(dir.join("run.c"), &source).unwrap();
    if let Err(error) = gcc(&dir, &[GCC_FLAGS, &["-O2", "run.c", "-o", "run", "-lm"]].concat()) {
        panic!("gcc rejected {}:\n{error}", dir.join("run.c").display());
    }
    let out = Command::new("timeout").current_dir(&dir).args(["60", "./run"]).output().unwrap();
    assert!(out.status.success(), "the compiled program failed: {:?}", out.status);
    let actual = String::from_utf8(out.stdout).unwrap();
    for (got, want) in actual.lines().zip(expected.lines()) {
        if got != want {
            let index: usize = want.split(' ').next().unwrap().parse().unwrap();
            let prepared = prepare(funcs[index].clone());
            panic!(
                "compiled C differs from the IR:\n got `{got}`\nwant `{want}`\n{}\n{}",
                support::ir_text(&funcs[index]),
                emit_options(&prepared, &NoNames, raw, &mut scratch)
            );
        }
    }
    assert_eq!(actual.lines().count(), expected.lines().count());
    println!("{name}: {} functions, {runs} runs agree with the IR (results and memory)", funcs.len());
}

#[test]
fn memory_programs_compute_what_the_ir_computes() {
    run_memory("memory_programs", &random_functions(150, &GenOptions::MEMORY, 97_000));
}

#[test]
fn storecheckedif_compiles_as_one_ia32_prelude_primitive() {
    let primitive = "__store_checked_if32(";
    assert!(!PRELUDE.contains(primitive));
    assert!(PRELUDE_IA32.contains(primitive));
    if !gcc_available() {
        println!("gcc not found: skipping the C syntax check");
        return;
    }
    let func = fd_ir::parse(
        "func @0x1000 isa=x86 form=ssa {
        b0:
          v0:32 = entryreg esp
          v1:32 = const 0xfffffff8
          v2:32 = add v0, v1
          v3:32 = entryreg eax
          v4:1 = entryreg zf
          storecheckedif v2, v3, v4
          v5:32 = load v2
          return [eax=v5]
        }",
        &fd_x86::ISA32,
    )
    .unwrap();
    fd_ir::verify(&func).unwrap();
    let prepared = prepare(func);
    let facts = Facts::default();
    let input = prepared.input(&fd_x86::WIN32, &facts, &NoNames, EmitOptions::default());
    let mut scratch = EmitScratch::new();
    let mut out = String::new();
    fd_emit::emit(&input, &mut out, &mut scratch);
    fd_emit::check_frame(&scratch.ast).unwrap();
    assert_eq!(out.matches(primitive).count(), 1, "{out}");
    assert!(out.contains("&local_8"), "{out}");
    let dir = scratch_dir("storecheckedif", PRELUDE_IA32);
    std::fs::write(dir.join("checked.c"), format!("#include \"fd_prelude.h\"\n{out}")).unwrap();
    gcc(&dir, &[GCC_FLAGS, &["-fsyntax-only", "-Werror", "checked.c"]].concat()).unwrap();
}

#[test]
fn ia32_x87mulm32_compiles_against_only_the_ia32_prelude() {
    ia32_x87_m32_compiles("x87mulm32", "__x87_mul_m32(");
}

#[test]
fn ia32_x87addm32_compiles_against_only_the_ia32_prelude() {
    ia32_x87_m32_compiles("x87addm32", "__x87_add_m32(");
}

fn ia32_x87_m32_compiles(op: &str, helper: &str) {
    assert!(!PRELUDE.contains(helper));
    assert!(PRELUDE_IA32.contains(helper));
    if !gcc_available() {
        println!("gcc not found: skipping the C syntax check");
        return;
    }
    let func = fd_ir::parse(
        &format!(
            "func @0x1000 isa=x86 form=ssa {{
        b0:
          v0:80 = entryreg fpr0
          v1:32 = entryreg ecx
          v2:17 = const 0x37f
          v3:128 = {op} v0, v1, v2
          v4:32 = trunc v3
          return [eax=v4]
        }}"
        ),
        &fd_x86::ISA32,
    )
    .unwrap();
    fd_ir::verify(&func).unwrap();
    let prepared = prepare(func);
    let facts = Facts::default();
    let input = prepared.input(&fd_x86::WIN32, &facts, &NoNames, EmitOptions::default());
    let mut scratch = EmitScratch::new();
    let mut out = String::new();
    fd_emit::emit(&input, &mut out, &mut scratch);
    assert_eq!(out.matches(helper).count(), 1, "{out}");
    let dir = scratch_dir(op, PRELUDE_IA32);
    std::fs::write(dir.join("arithmetic.c"), format!("#include \"fd_prelude.h\"\n{out}")).unwrap();
    gcc(&dir, &[GCC_FLAGS, &["-fsyntax-only", "-Werror", "arithmetic.c"]].concat()).unwrap();
}

#[test]
fn ia32_fstp_m32_emits_one_conversion_and_one_ordered_checked_store() {
    if !gcc_available() {
        println!("gcc not found: skipping the C syntax check");
        return;
    }
    use fd_core::{BlockEnd, FuncGraph, FuncGraphBuilder};
    use fd_ir::{Event, TrapKind, Value};
    use fd_x86::{CodeSlice, ISA32, LiftOptions, LiftScratch, Mode, WIN32, lift_mode, regs};

    let entry = Va(0x1000);
    // The FSTP/FLD pair at 0x00b05d00 followed by a fixture RET.
    let bytes = [0xd9, 0x5c, 0x24, 8, 0xd9, 0x44, 0x24, 8, 0xc3];
    let mut builder = FuncGraphBuilder::new();
    builder.begin(entry);
    builder.block(entry, Va(entry.0 + bytes.len() as u64), BlockEnd::Return);
    let mut graph = FuncGraph::new();
    builder.finish(&mut graph).unwrap();
    let mut func = Function::new(&ISA32);
    let mut lift = LiftScratch::new();
    let code = CodeSlice { base: entry, bytes: &bytes };
    lift_mode(Mode::Ia32, &graph, &code, &WIN32, &LiftOptions::default(), &mut func, &mut lift);
    fd_ir::verify(&func).unwrap();
    fd_opt::optimize(&mut func, &mut fd_opt::OptScratch::new());
    fd_ir::verify(&func).unwrap();
    let prepared = prepare(func);
    let facts = Facts::default();
    let input = prepared.input(&WIN32, &facts, &NoNames, EmitOptions::default());
    let mut scratch = EmitScratch::new();
    let mut out = String::new();
    fd_emit::emit(&input, &mut out, &mut scratch);
    fd_emit::check_frame(&scratch.ast).unwrap();
    fd_emit::check_ast(&input, support::SEEDS).unwrap();
    let conversion = "__x87_store_m32(";
    let checked_store = "__store_checked_if32(";
    assert_eq!(out.matches(conversion).count(), 1, "{out}");
    assert_eq!(out.matches(checked_store).count(), 1, "{out}");
    assert!(out.find("__trap(\"mf\")").unwrap() < out.find(conversion).unwrap(), "{out}");
    assert!(out.find(conversion).unwrap() < out.find(checked_store).unwrap(), "{out}");
    assert!(!PRELUDE.contains(conversion));

    // Just above a binary32 midpoint. Its store (and pop) commit even with precision unmasked;
    // the following FLD traps before it can load the narrowed value.
    let mut state = RegState::zeroed(&ISA32);
    state.set_u64(regs::RSP, 0x8000);
    state.set_u64(regs::FPCW, 0x035f);
    state.set_u64(regs::FPSW, 7 << 11);
    state.set_u64(regs::FPTW, 0x3fff); // Physical R7 is the only occupied slot.
    state.set(regs::fpr(7), Value::from_u128(Ty::bits_of(80), 0x3fff_8000_0080_0000_0001));
    let mut trace = Trace::new();
    fd_emit::AstInterp::new().run(
        &scratch.ast,
        &ISA32,
        WIN32.sp,
        &state,
        &mut Memory::new(0),
        &mut HashOracle::new(0),
        200,
        &mut trace,
    );
    assert_eq!(
        trace.events,
        [
            Event { va: entry, kind: EventKind::WriteCheck { addr: 0x8008, len: 4 } },
            Event {
                va: entry,
                kind: EventKind::Store { addr: 0x8008, value: Value::new(Ty::I32, 0x3f80_0001) }
            },
            Event { va: Va(entry.0 + 4), kind: EventKind::Trap(TrapKind::X87FloatingPoint) },
        ]
    );

    let dir = scratch_dir("ia32_fstp_m32", PRELUDE_IA32);
    std::fs::write(dir.join("fstp.c"), format!("#include \"fd_prelude.h\"\n{out}")).unwrap();
    gcc(&dir, &[GCC_FLAGS, &["-fsyntax-only", "-Werror", "fstp.c"]].concat()).unwrap();
}
