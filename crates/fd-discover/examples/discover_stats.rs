//! Runs discovery on one file and prints its counters and timings.
//!
//! ```text
//! cargo run --release -p fd-discover --example discover_stats -- FILE [--threads N] [--repeat N]
//!     [--no-hints] [--no-pointers] [--no-gaps] [--proven-tables-only] [--functions] [--diagnostics] [--unresolved] [--indirect] [--check]
//! ```

use std::io::Write;
use std::time::Instant;

use fd_discover::{Options, Program, Source, Timings, discover_timed};
use fd_image::Image;

fn usage() -> ! {
    eprintln!(
        "usage: discover_stats FILE [--threads N] [--repeat N] [--no-hints] [--no-pointers] [--no-gaps] \
         [--functions] [--diagnostics] [--unresolved] [--indirect] [--check]"
    );
    std::process::exit(2)
}

/// User and system CPU seconds of this process.
fn cpu_seconds() -> f64 {
    let stat = std::fs::read_to_string("/proc/self/stat").unwrap_or_default();
    // Fields 14 and 15 (after the parenthesised command name) are utime and stime in ticks.
    let after = stat.rsplit(')').next().unwrap_or("");
    let fields: Vec<&str> = after.split_whitespace().collect();
    let ticks = |i: usize| fields.get(i).and_then(|f| f.parse::<f64>().ok()).unwrap_or(0.0);
    (ticks(11) + ticks(12)) / 100.0
}

fn peak_rss_mb() -> f64 {
    let status = std::fs::read_to_string("/proc/self/status").unwrap_or_default();
    let line = status.lines().find(|l| l.starts_with("VmHWM:")).unwrap_or("");
    line.split_whitespace().nth(1).and_then(|kb| kb.parse::<f64>().ok()).unwrap_or(0.0) / 1024.0
}

fn main() {
    let mut args = std::env::args().skip(1);
    let mut file = None;
    let (mut threads, mut repeat) = (None, 1usize);
    let (mut hints, mut pointers, mut gaps, mut unproven) = (true, true, true, true);
    let (mut list, mut diagnostics, mut unresolved, mut indirect, mut check) =
        (false, false, false, false, false);
    while let Some(arg) = args.next() {
        let mut number = || args.next().and_then(|v| v.parse::<usize>().ok()).unwrap_or_else(|| usage());
        match arg.as_str() {
            "--threads" => threads = Some(number()),
            "--repeat" => repeat = number().max(1),
            "--no-hints" => hints = false,
            "--no-pointers" => pointers = false,
            "--no-gaps" => gaps = false,
            "--proven-tables-only" => unproven = false,
            "--functions" => list = true,
            "--diagnostics" => diagnostics = true,
            "--unresolved" => unresolved = true,
            "--indirect" => indirect = true,
            "--check" => check = true,
            _ if file.is_none() && !arg.starts_with("--") => file = Some(arg),
            _ => usage(),
        }
    }
    let Some(file) = file else { usage() };
    let load_start = Instant::now();
    let image = match Image::open(&file) {
        Ok(image) => image,
        Err(error) => {
            eprintln!("{file}: {error}");
            std::process::exit(1);
        }
    };
    let load = load_start.elapsed();
    let abi = match image.abi() {
        fd_image::Abi::Win64 => Some(fd_libdata::Abi::Win64),
        fd_image::Abi::SysV => Some(fd_libdata::Abi::SysV),
        fd_image::Abi::Darwin => Some(fd_libdata::Abi::DarwinArm64),
        fd_image::Abi::Win32 | fd_image::Abi::SysV32 => None,
    };
    let library = abi.map(fd_libdata::Library::for_abi);
    let noreturn_import = |name: &str, lib: Option<&str>| {
        library.map_or_else(
            || fd_discover::default_noreturn_import(name, lib),
            |library| library.is_noreturn(name, lib),
        )
    };
    let noreturn_symbol = |name: &str| library.is_some_and(|library| library.is_noreturn_symbol(name));
    let options = Options {
        noreturn_import: &noreturn_import,
        noreturn_symbol: Some(&noreturn_symbol),
        use_hints: hints,
        unproven_tables: unproven,
        pointer_scan: pointers,
        gap_scan: gaps,
        ..Options::default()
    };
    let pool =
        rayon::ThreadPoolBuilder::new().num_threads(threads.unwrap_or(0)).build().expect("thread pool");
    let mut best = f64::INFINITY;
    let mut cpu = 0.0;
    let mut program = None;
    for _ in 0..repeat {
        let (cpu_before, start) = (cpu_seconds(), Instant::now());
        let result = pool.install(|| discover_timed(&image, &options));
        let wall = start.elapsed().as_secs_f64();
        if wall < best {
            best = wall;
            cpu = cpu_seconds() - cpu_before;
        }
        match result {
            Ok(found) => program = Some(found),
            Err(error) => {
                eprintln!("{file}: {error}");
                std::process::exit(1);
            }
        }
    }
    let (program, timings) = program.expect("at least one run");
    report(&file, &program, pool.current_num_threads(), load.as_secs_f64(), best, cpu);
    phases(&timings);
    if list {
        for f in program.functions() {
            println!(
                "{:#x} {:>7} {:>5} {:<11} {}{}{}",
                f.entry().0,
                f.code_size(),
                f.num_blocks(),
                f.source().name(),
                f.name().unwrap_or("-"),
                if f.is_noreturn() { " noreturn" } else { "" },
                if f.thunk_import().is_some() { " thunk" } else { "" },
            );
        }
    }
    if check {
        check_graphs(&image, &program);
    }
    if indirect {
        // Every unresolved indirect jump: the function and the end of the block it ends.
        let mut builder = fd_core::FuncGraphBuilder::new();
        let mut graph = fd_core::FuncGraph::new();
        for f in program.functions() {
            if f.graph(&mut builder, &mut graph).is_err() {
                continue;
            }
            for block in graph.blocks().iter().filter(|b| b.end_kind == fd_core::BlockEnd::IndirectJump) {
                println!("indirect {:#x} {:#x} {:#x}", f.entry().0, block.start.0, block.end.0);
            }
        }
    }
    if diagnostics || unresolved {
        for d in program.diagnostics() {
            if diagnostics || d.code == fd_core::DiagCode::UnresolvedIndirectJump {
                println!("{:#x} {} {}", d.va.map_or(0, |va| va.0), d.code.name(), d.message);
            }
        }
    }
}

/// Builds every `FuncGraph` and checks it against the bytes: each block must decode instruction
/// by instruction exactly to its end, and no two functions may own the same byte unless they
/// are flagged as overlapping.
fn check_graphs(image: &Image, program: &Program) {
    use iced_x86::{Decoder, DecoderOptions};
    let bits = image.arch().x86_bitness().expect("discovery succeeded on an x86 image");
    let mut builder = fd_core::FuncGraphBuilder::new();
    let mut graph = fd_core::FuncGraph::new();
    let (mut invalid_graphs, mut bad_blocks, mut blocks, mut instructions) = (0u64, 0u64, 0u64, 0u64);
    let mut ranges: Vec<(u64, u64, bool)> = Vec::new();
    // With FD_DUMP_STARTS=FILE every instruction address is written there (to compare with
    // `objdump -d`).
    let mut starts = std::env::var_os("FD_DUMP_STARTS")
        .and_then(|path| std::fs::File::create(path).ok())
        .map(std::io::BufWriter::new);
    for f in program.functions() {
        if let Err(error) = f.graph(&mut builder, &mut graph) {
            invalid_graphs += 1;
            eprintln!("invalid graph {:#x}: {error}", f.entry().0);
            continue;
        }
        for block in graph.blocks().iter() {
            blocks += 1;
            ranges.push((block.start.0, block.end.0, f.overlaps_other()));
            let len = (block.end.0 - block.start.0) as usize;
            let Some(bytes) = image.bytes_from(block.start.0).and_then(|b| b.get(..len)) else {
                bad_blocks += 1;
                continue;
            };
            let mut decoder = Decoder::with_ip(bits, bytes, block.start.0, DecoderOptions::NONE);
            let mut ok = true;
            while decoder.can_decode() {
                ok &= !decoder.decode().is_invalid();
                instructions += 1;
            }
            if let Some(out) = starts.as_mut() {
                let mut decoder = Decoder::with_ip(bits, bytes, block.start.0, DecoderOptions::NONE);
                while decoder.can_decode() {
                    let _ = writeln!(out, "{:x}", decoder.ip());
                    let _ = decoder.decode();
                }
            }
            if !ok || decoder.ip() != block.end.0 {
                bad_blocks += 1;
                eprintln!("bad block {:#x}..{:#x} in {:#x}", block.start.0, block.end.0, f.entry().0);
            }
        }
    }
    ranges.sort_unstable();
    let overlaps = ranges.windows(2).filter(|w| w[1].0 < w[0].1 && !(w[0].2 && w[1].2)).count();
    println!(
        "check                    {blocks} blocks, {instructions} instructions: {invalid_graphs} invalid graphs, \
         {bad_blocks} blocks that do not decode to their end, {overlaps} unflagged overlaps between functions"
    );
}

fn report(file: &str, program: &Program, threads: usize, load: f64, wall: f64, cpu: f64) {
    let s = program.stats();
    println!("file                     {file}");
    println!("threads                  {threads}");
    println!("load                     {:.3} ms", load * 1e3);
    println!("discover wall            {:.3} ms (best run)", wall * 1e3);
    println!("discover cpu             {:.3} ms", cpu * 1e3);
    println!("peak rss                 {:.1} MB", peak_rss_mb());
    println!("fingerprint              {:016x}", program.fingerprint());
    println!("functions                {}", s.functions);
    for source in Source::ALL {
        let n = s.by_source[source as usize];
        if n > 0 {
            println!("  {:<22} {n}", source.name());
        }
    }
    println!("  noreturn               {}", s.noreturn_functions);
    println!("  import thunks          {}", s.import_thunks);
    println!("blocks                   {}", s.blocks);
    println!("instructions             {}", s.instructions);
    println!(
        "instructions decoded     {} ({:.2}x)",
        s.instructions_decoded,
        ratio(s.instructions_decoded, s.instructions)
    );
    println!("  per second (wall)      {:.1} M", s.instructions_decoded as f64 / wall / 1e6);
    println!("  per cpu second         {:.1} M", s.instructions_decoded as f64 / cpu.max(1e-9) / 1e6);
    println!("explorations             {}", s.explorations);
    println!("call sites               {}", s.call_sites);
    println!("import sites             {}", s.import_sites);
    println!("code bytes               {}", s.code_bytes);
    let percent = |n: u64| 100.0 * ratio(n, s.code_bytes);
    println!("  in functions           {} ({:.2}%)", s.bytes_in_functions, percent(s.bytes_in_functions));
    println!("  padding                {} ({:.2}%)", s.bytes_padding, percent(s.bytes_padding));
    println!("  data                   {} ({:.2}%)", s.bytes_data, percent(s.bytes_data));
    println!("  unreached in functions {} ({:.2}%)", s.bytes_unreached, percent(s.bytes_unreached));
    println!("  after noreturn calls   {} ({:.2}%)", s.bytes_unreachable, percent(s.bytes_unreachable));
    println!("  linker stubs           {} ({:.2}%)", s.bytes_linker_stubs, percent(s.bytes_linker_stubs));
    println!("  unexplained            {} ({:.2}%)", s.bytes_unexplained, percent(s.bytes_unexplained));
    println!("jump tables              {} ({} with unproven bound)", s.jump_tables, s.jump_tables_unproven);
    println!("unresolved indirect jmp  {} table-like, {} other", s.unresolved_table_like, s.unresolved_other);
    println!("import tail jumps        {}", s.import_tail_jumps);
    println!("tail exits               {}", s.tail_exits);
    println!("indirect tail calls      {}", s.indirect_tail_calls);
    println!("exits on a frame         {} (depth unknown {})", s.exits_on_frame, s.exits_depth_unknown);
    println!("calls taken not to return {}", s.calls_cut);
    println!("invalid blocks           {}", s.invalid_blocks);
    println!("unknown-flow blocks      {}", s.unknown_blocks);
    println!("merged fragments         {}", s.merged_fragments);
    println!("interior calls           {}", s.interior_calls);
    println!("rejected candidates      {}", s.rejected_candidates);
    println!("diagnostics              {}", program.diagnostics().len());
    let funclets = program.functions().filter(|f| f.funclet().is_some()).count();
    let mut thunks = [0usize; 4];
    for t in program.functions().filter_map(|f| f.thunk()) {
        thunks[match t {
            fd_discover::Thunk::Jump { .. } => 0,
            fd_discover::Thunk::ThisAdjust { .. } => 1,
            fd_discover::Thunk::VirtualCall { .. } => 2,
            fd_discover::Thunk::JumpRax => 3,
        }] += 1;
    }
    println!("funclets                 {funclets}");
    println!(
        "thunks                   {} jump, {} this-adjust, {} vcall, {} jmp rax",
        thunks[0], thunks[1], thunks[2], thunks[3]
    );
}

fn phases(timings: &Timings) {
    println!("phases (last run)");
    for (name, seconds, runs) in &timings.phases {
        println!("  {name:<22} {:>9.3} ms in {runs} runs", seconds * 1e3);
    }
}

fn ratio(a: u64, b: u64) -> f64 {
    if b == 0 { 0.0 } else { a as f64 / b as f64 }
}
