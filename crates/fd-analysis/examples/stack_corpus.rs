//! Runs discovery, lifting, `optimize` and `analyze` on every function of the given x86-64
//! binaries and reports what the stack analysis did, its validity checks and its throughput.
//!
//! ```sh
//! cargo run --release -p fd-analysis --example stack_corpus -- [--check RUNS] [--floor] FILE...
//! cargo run --release -p fd-analysis --example stack_corpus -- --dump NAME|0xADDR FILE
//! ```
//!
//! `--check RUNS` verifies every result and compares it with the optimized function on `RUNS`
//! states with the frame-aware checker (V2, V3). `--floor` uses the floor escape rule instead of the
//! default. `--dump` prints one function before and after with its `FrameInfo`. `--reasons` lists a
//! few functions per reason for not being fully proven.

use std::collections::{BTreeMap, HashSet};
use std::time::{Duration, Instant};

use fd_analysis::check::{FrameCheckOptions, FrameChecker};
use fd_analysis::stack::{
    Balance, CanaryFacts, CanarySource, EscapeRule, MemoryReason, SlotKind, StackContext,
};
use fd_analysis::{AnalysisScratch, Context, Facts, analyze};
use fd_core::{FuncGraph, FuncGraphBuilder, Va};
use fd_discover::{Options, discover};
use fd_image::{Abi, Image};
use fd_ir::{Function, Op, print, verify};
use fd_opt::{OptScratch, optimize};

fn cpu_time(start: Instant) -> Duration {
    use std::io::Read;
    let mut buffer = [0u8; 64];
    let nanoseconds = std::fs::File::open("/proc/thread-self/schedstat")
        .and_then(|mut file| file.read(&mut buffer))
        .ok()
        .and_then(|length| {
            std::str::from_utf8(&buffer[..length]).ok()?.split_whitespace().next()?.parse().ok()
        });
    nanoseconds.map_or_else(|| start.elapsed(), Duration::from_nanos)
}

#[derive(Default)]
struct Totals {
    functions: u64,
    machine_insts: u64,
    optimized_insts: u64,
    analyzed_insts: u64,
    opt_time: Duration,
    analyze_time: Duration,
    accesses_promoted: u64,
    accesses_memory: u64,
    accesses_unclassified: u64,
    memory_reasons: BTreeMap<&'static str, u64>,
    slots_saved: u64,
    stores_removed: u64,
    stores_kept: u64,
    loads_replaced: u64,
    with_escape: u64,
    fully_proven: u64,
    /// Why a function is not fully proven (first reason found), with examples.
    reasons: BTreeMap<&'static str, (u64, Vec<String>)>,
    canaries: u64,
    calls_check: u64,
    canary_misses: Vec<String>,
    shape_examples: Vec<String>,
    violations: u64,
    differences: u64,
    compared_runs: u64,
    uninit_runs: u64,
    cut_off: u64,
}

fn reason_name(reason: MemoryReason) -> &'static str {
    match reason {
        MemoryReason::Aligned => "aligned base",
        MemoryReason::ReturnAddress => "return address",
        MemoryReason::Shape => "partial overlap / mixed widths",
        MemoryReason::CheckedWrite => "possible checked write",
        MemoryReason::Escaped => "escaped",
        MemoryReason::BelowCall => "live below a call",
        MemoryReason::EntryLoop => "entry loop",
    }
}

fn main() {
    let mut args = std::env::args().skip(1).peekable();
    let (mut check, mut rule, mut dump, mut show_reasons) = (0u32, EscapeRule::WholeFrame, None, false);
    let mut files = Vec::new();
    while let Some(arg) = args.next() {
        match arg.as_str() {
            "--check" => check = args.next().and_then(|n| n.parse().ok()).unwrap_or(8),
            "--floor" => rule = EscapeRule::Floor,
            "--dump" => dump = args.next(),
            "--reasons" => show_reasons = true,
            _ => files.push(arg),
        }
    }
    for file in &files {
        match run_file(file, check, rule, dump.as_deref(), show_reasons) {
            Ok(()) => {}
            Err(error) => eprintln!("{file}: {error}"),
        }
    }
}

fn run_file(
    path: &str,
    check: u32,
    rule: EscapeRule,
    dump: Option<&str>,
    show_reasons: bool,
) -> Result<(), String> {
    let image = Image::open(path).map_err(|e| format!("{e:?}"))?;
    let lib = fd_libdata::Library::for_abi(match image.abi() {
        Abi::Win64 => fd_libdata::Abi::Win64,
        Abi::SysV => fd_libdata::Abi::SysV,
        Abi::Darwin => fd_libdata::Abi::DarwinArm64,
        Abi::Win32 | Abi::SysV32 => return Err("stack_corpus uses x86-64 fixtures".into()),
    });
    let noreturn_import = |name: &str, library: Option<&str>| lib.is_noreturn(name, library);
    let noreturn_symbol = |name: &str| lib.is_noreturn_symbol(name);
    let options = Options {
        noreturn_import: &noreturn_import,
        noreturn_symbol: Some(&noreturn_symbol),
        ..Options::default()
    };
    let program = discover(&image, &options).map_err(|e| format!("{e:?}"))?;
    let abi = if image.abi() == Abi::Win64 { &fd_x86::WIN64 } else { &fd_x86::SYSV };

    // Stack protector facts from names: what the pipeline will supply.
    const CHECKS: [&str; 4] =
        ["__stack_chk_fail", "__stack_chk_fail_local", "__security_check_cookie", "__report_gsfailure"];
    let imports: Vec<_> = image.imports().collect();
    let mut check_targets = HashSet::new();
    for (stub, import) in image.import_stubs() {
        if CHECKS.contains(&import.name) {
            check_targets.insert(Va(stub));
        }
    }
    for function in program.functions() {
        let thunk = function.thunk_import().and_then(|i| imports.get(i as usize)).map(|i| i.name);
        if function.name().is_some_and(|n| CHECKS.contains(&n)) || thunk.is_some_and(|n| CHECKS.contains(&n))
        {
            check_targets.insert(function.entry());
        }
    }
    let mut sources = Vec::new();
    if image.abi() == Abi::SysV {
        sources.push(CanarySource::Tls { base: fd_x86::regs::FS_BASE, offset: 0x28 });
    }
    for symbol in image.symbols() {
        match symbol.name {
            "__security_cookie" | "__stack_chk_guard" => sources.push(CanarySource::Global(symbol.va)),
            ".refptr.__stack_chk_guard" => sources.push(CanarySource::Indirect(symbol.va)),
            _ => {}
        }
    }
    let is_check = |va: Va| check_targets.contains(&va);
    let ctx = Context {
        stack: StackContext {
            canary: CanaryFacts { sources: &sources, is_check: Some(&is_check) },
            escape_rule: rule,
        },
        interface: Default::default(),
        types: Default::default(),
    };

    let code = |va: Va, len: usize| image.bytes_from(va.0).and_then(|bytes| bytes.get(..len));
    let mut builder = FuncGraphBuilder::new();
    let mut graph = FuncGraph::new();
    let mut lifted = Function::new(&fd_x86::ISA);
    let mut optimized = Function::new(&fd_x86::ISA);
    let mut lift_scratch = fd_x86::LiftScratch::new();
    let mut opt = OptScratch::new();
    let mut scratch = AnalysisScratch::new();
    let mut facts = Facts::default();
    let mut checker = FrameChecker::new();
    let mut totals = Totals::default();
    let mut text = String::new();
    for function in program.functions() {
        if function.graph(&mut builder, &mut graph).is_err() {
            continue;
        }
        let name = function.name().unwrap_or("");
        let hex = format!("{:#x}", function.entry().0);
        if dump.is_some_and(|d| d != name && d != hex) {
            continue;
        }
        let lift = fd_x86::lift(&graph, &code, abi, &mut lifted, &mut lift_scratch);
        let start = Instant::now();
        let before = cpu_time(start);
        optimize(&mut lifted, &mut opt);
        let mid = cpu_time(start);
        optimized.clone_from(&lifted);
        let stats = analyze(&mut lifted, abi, &ctx, &mut facts, &mut scratch);
        let end = cpu_time(start);
        totals.opt_time += mid - before;
        totals.analyze_time += end - mid;
        totals.functions += 1;
        totals.machine_insts += u64::from(lift.machine_insts);
        totals.optimized_insts += u64::from(stats.input_insts);
        totals.analyzed_insts += u64::from(stats.output_insts);
        let s = stats.stack;
        totals.accesses_promoted += u64::from(s.accesses_promoted);
        totals.accesses_memory += u64::from(s.accesses_memory);
        totals.accesses_unclassified += u64::from(s.accesses_unclassified);
        totals.slots_saved += u64::from(s.slots_saved);
        totals.stores_removed += u64::from(s.stores_removed);
        totals.stores_kept += u64::from(s.stores_kept);
        totals.loads_replaced += u64::from(s.loads_replaced);
        totals.canaries += u64::from(s.canaries);
        totals.cut_off += u64::from(s.cut_off);
        let frame = &facts.frame;
        totals.with_escape += u64::from(frame.escaped);
        for slot in &frame.slots {
            if let SlotKind::Memory(reason) = slot.kind {
                *totals.memory_reasons.entry(reason_name(reason)).or_default() +=
                    u64::from(slot.loads + slot.stores);
                if show_reasons && reason == MemoryReason::Shape && totals.shape_examples.len() < 12 {
                    totals.shape_examples.push(format!("{name}@{hex}[{}+{}]", slot.offset, slot.size));
                }
            }
        }
        if calls_check(&optimized, &is_check) {
            totals.calls_check += 1;
            if s.canaries == 0 && totals.canary_misses.len() < 8 {
                totals.canary_misses.push(format!("{name}@{hex}"));
            }
        }
        let reason = unproven_reason(frame, abi, &lifted);
        match reason {
            None => totals.fully_proven += 1,
            Some(reason) => {
                let entry = totals.reasons.entry(reason).or_default();
                entry.0 += 1;
                if entry.1.len() < 4 {
                    entry.1.push(format!("{name}@{hex}"));
                }
            }
        }
        if check > 0 {
            if let Err(violations) = verify(&lifted) {
                totals.violations += 1;
                eprintln!("{name}@{hex}: verifier: {}", violations[0]);
            }
            let options = FrameCheckOptions {
                runs: check,
                seed: function.entry().0,
                step_limit: 4_000,
                sp: abi.sp,
                shadow_space: abi.shadow_space,
                object_bytes: 64,
                escape_rule: rule,
                frame,
                is_check: Some(&is_check),
                canary: &sources,
                independent_answers: false,
            };
            if dump.is_some() {
                let result = checker.check_run(&optimized, &lifted, function.entry().0, false, &options);
                let (left, right) = checker.traces();
                for (i, (a, b)) in left.events.iter().zip(&right.events).enumerate() {
                    println!(
                        "{i:4} {}\n     {}",
                        left.describe(a, &fd_x86::ISA),
                        right.describe(b, &fd_x86::ISA)
                    );
                }
                println!("run 0: {result:?}");
            }
            match checker.check(&optimized, &lifted, &options) {
                Ok(stats) => {
                    totals.compared_runs += u64::from(stats.runs);
                    totals.uninit_runs += u64::from(stats.uninit_runs);
                }
                Err(mismatch) => {
                    totals.differences += 1;
                    eprintln!("{name}@{hex}: {mismatch}");
                }
            }
        }
        if dump.is_some() {
            text.clear();
            print(&optimized, &mut text);
            println!("; {name} {hex} optimized\n{text}");
            text.clear();
            print(&lifted, &mut text);
            println!("; analyzed\n{text}");
            println!("{frame:#?}\n{stats:#?}");
        }
    }
    report(path, &totals, show_reasons);
    Ok(())
}

/// Whether the function calls a stack-protector check function.
fn calls_check(func: &Function, is_check: &dyn Fn(Va) -> bool) -> bool {
    func.blocks().flat_map(|b| func.block_insts(b)).any(|i| {
        matches!(func.op(i), Op::Call) && func.site(func.inst(i).site()).target.is_some_and(is_check)
    })
}

/// Why not every callee-saved register is proven preserved with every exit balanced (`None`: it is).
fn unproven_reason(
    frame: &fd_analysis::stack::FrameInfo,
    abi: &fd_ir::AbiDesc,
    func: &Function,
) -> Option<&'static str> {
    if frame.exits.is_empty() {
        return Some("no return or tail call (noreturn)");
    }
    let ijump = func.blocks().any(|b| func.terminator(b).is_some_and(|t| func.op(t) == Op::IndirectJump));
    if ijump {
        return Some("unresolved indirect jump");
    }
    if frame.exits.iter().any(|e| e.balance == Balance::Unknown) {
        return Some(if frame.dynamic {
            "exit stack pointer unknown (dynamic stack)"
        } else {
            "exit stack pointer unknown"
        });
    }
    if frame.exits.iter().any(|e| matches!(e.balance, Balance::Offset(_))) {
        return Some("exit stack pointer at another offset");
    }
    if frame.preserved != abi.callee_saved {
        let saved_memory = frame.slots.iter().any(|s| matches!(s.kind, SlotKind::Memory(_)) && s.stores > 0);
        return Some(if saved_memory {
            "callee-saved register not proven (slot in memory)"
        } else {
            "callee-saved register not proven"
        });
    }
    None
}

fn percent(part: u64, whole: u64) -> f64 {
    if whole == 0 { 0.0 } else { 100.0 * part as f64 / whole as f64 }
}

fn report(path: &str, t: &Totals, show_reasons: bool) {
    let accesses = t.accesses_promoted + t.accesses_memory + t.accesses_unclassified;
    println!("== {path}");
    println!(
        "functions {}  machine instructions {}  IR after optimize {}  after analyze {} ({:+.1} %)",
        t.functions,
        t.machine_insts,
        t.optimized_insts,
        t.analyzed_insts,
        percent(t.analyzed_insts, t.optimized_insts) - 100.0
    );
    println!(
        "fully proven (callee-saved preserved, balanced): {} ({:.1} %)",
        t.fully_proven,
        percent(t.fully_proven, t.functions)
    );
    for (reason, (count, examples)) in &t.reasons {
        if show_reasons {
            println!("  {count:6}  {reason}   e.g. {}", examples.join(" "));
        } else {
            println!("  {count:6}  {reason}");
        }
    }
    println!(
        "stack accesses {}: promoted {:.1} %, memory {:.1} %, unclassified {:.1} %",
        accesses,
        percent(t.accesses_promoted, accesses),
        percent(t.accesses_memory, accesses),
        percent(t.accesses_unclassified, accesses)
    );
    for (reason, count) in &t.memory_reasons {
        println!("  memory: {:5.1} %  {reason}", percent(*count, accesses));
    }
    if show_reasons && !t.shape_examples.is_empty() {
        println!("  partial overlap / mixed widths, e.g. {}", t.shape_examples.join(" "));
    }
    println!(
        "saved-register slots {}  loads replaced {}  stores removed {}  kept {}  functions with an escape {} ({:.1} %)",
        t.slots_saved,
        t.loads_replaced,
        t.stores_removed,
        t.stores_kept,
        t.with_escape,
        percent(t.with_escape, t.functions)
    );
    println!("canaries removed {}  functions calling a check function {}", t.canaries, t.calls_check);
    if show_reasons && !t.canary_misses.is_empty() {
        println!("  not removed, e.g. {}", t.canary_misses.join(" "));
    }
    let opt = t.opt_time.as_secs_f64();
    let ana = t.analyze_time.as_secs_f64();
    println!(
        "time: optimize {:.3} s ({:.2} M machine insts/s), analyze {:.3} s ({:.2} M machine insts/s, {:.0} % of optimize)",
        opt,
        t.machine_insts as f64 / opt.max(1e-9) / 1e6,
        ana,
        t.machine_insts as f64 / ana.max(1e-9) / 1e6,
        100.0 * ana / opt.max(1e-9)
    );
    if t.cut_off > 0 {
        println!("liveness cut-off in {} functions", t.cut_off);
    }
    if t.compared_runs > 0 || t.differences > 0 || t.violations > 0 {
        println!(
            "check: verifier violations {}, differences {}, runs compared {}, runs skipped (uninitialised read) {}",
            t.violations, t.differences, t.compared_runs, t.uninit_runs
        );
    }
}
