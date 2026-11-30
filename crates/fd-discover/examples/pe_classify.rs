//! Classifies the functions of a PE image that have no `.pdata` record of their own, with the
//! evidence for each: what refers to the entry and what the code does.
//!
//! ```text
//! cargo run --release -p fd-discover --example pe_classify -- FILE [--list CLASS]
//! ```
//!
//! On Win64 every function that moves the stack pointer, saves a nonvolatile register or calls
//! has a `.pdata` record (the unwinder needs one to walk past it); a function without one is a
//! *leaf*. So a function found without a record is expected to be a leaf or a thunk, and one that
//! calls or moves `rsp` is either hand-written code without unwind data or not a function.

use std::collections::{BTreeMap, HashMap, HashSet};

use fd_discover::{Options, discover};
use fd_image::{Abi, HintSource, Image};
use iced_x86::{Code, Decoder, DecoderOptions, FlowControl, Instruction, Mnemonic, OpKind, Register};

fn main() {
    let mut args = std::env::args().skip(1);
    let mut file = None;
    let mut list = None;
    while let Some(arg) = args.next() {
        match arg.as_str() {
            "--list" => list = args.next(),
            _ => file = Some(arg),
        }
    }
    let Some(file) = file else {
        eprintln!("usage: pe_classify FILE [--list CLASS]");
        std::process::exit(2)
    };
    let image = Image::open(&file).expect("image");
    if image.abi() != Abi::Win64 {
        eprintln!("pe_classify requires Win64 unwind and calling conventions");
        std::process::exit(2);
    }
    let library = fd_libdata::Library::for_abi(fd_libdata::Abi::Win64);
    let noreturn_import = |name: &str, lib: Option<&str>| library.is_noreturn(name, lib);
    let options = Options { noreturn_import: &noreturn_import, ..Options::default() };
    let program = discover(&image, &options).expect("discover");

    // Entries named by a .pdata record that is a function start.
    let pdata: HashSet<u64> = image
        .function_hints()
        .iter()
        .filter(|h| h.source == HintSource::Pdata && h.is_function_start())
        .map(|h| h.start)
        .collect();
    let slots: HashSet<u64> = image.pointer_slots().iter().map(|s| s.target).collect();
    // Addresses materialised by code (`lea r, [rip+x]`, `mov r, [rip+x]` operands) in any function.
    let mut code_refs: HashSet<u64> = HashSet::new();
    let entries: HashSet<u64> = program.functions().map(|f| f.entry().0).collect();
    let mut insts: HashMap<u64, Vec<Instruction>> = HashMap::new();
    for f in program.functions() {
        let mut list = Vec::new();
        for (start, end) in f.block_ranges() {
            let Some(bytes) = image.bytes_from(start.0).and_then(|b| b.get(..(end.0 - start.0) as usize))
            else {
                continue;
            };
            let mut decoder = Decoder::with_ip(64, bytes, start.0, DecoderOptions::NONE);
            while decoder.can_decode() {
                let i = decoder.decode();
                for op in 0..i.op_count() {
                    if i.op_kind(op) == OpKind::Memory && i.is_ip_rel_memory_operand() {
                        let t = i.ip_rel_memory_address();
                        if i.mnemonic() == Mnemonic::Lea && entries.contains(&t) {
                            code_refs.insert(t);
                        }
                    }
                }
                list.push(i);
            }
        }
        insts.insert(f.entry().0, list);
    }

    // Image-relative references from read-only data, at any byte offset: exception-handling
    // tables (FH3 aligned, FH4 compressed) and unwind data hold the entries of funclets and
    // handlers as RVAs.
    let base = image.image_base();
    let mut rvas: HashSet<u64> = HashSet::new();
    for section in image.sections().filter(|s| s.name == ".rdata" || s.name == "_RDATA") {
        if let Some(bytes) = image.bytes_from(section.va).map(|b| &b[..b.len().min(section.size as usize)]) {
            for w in bytes.windows(4) {
                let va = base + u64::from(u32::from_le_bytes([w[0], w[1], w[2], w[3]]));
                if entries.contains(&va) {
                    rvas.insert(va);
                }
            }
        }
    }
    // Functions whose bytes equal another function's: what identical-code folding would merge.
    let mut by_bytes: HashMap<Vec<u8>, u32> = HashMap::new();
    let body = |f: &fd_discover::Function<'_>| -> Vec<u8> {
        let mut out = Vec::new();
        for (start, end) in f.block_ranges() {
            if let Some(b) = image.bytes_from(start.0).and_then(|b| b.get(..(end.0 - start.0) as usize)) {
                out.extend_from_slice(b);
            }
        }
        out
    };
    for f in program.functions() {
        *by_bytes.entry(body(&f)).or_default() += 1;
    }
    let mut classes: BTreeMap<String, Vec<u64>> = BTreeMap::new();
    let mut sizes: BTreeMap<String, u64> = BTreeMap::new();
    // Per class: entries 16-aligned after int3 padding, and functions with an identical twin.
    let mut aligned: BTreeMap<String, u64> = BTreeMap::new();
    let mut twins: BTreeMap<String, u64> = BTreeMap::new();
    for f in program.functions() {
        let entry = f.entry().0;
        if pdata.contains(&entry) {
            let class = format!("pdata/{}", f.source().name());
            *sizes.entry(class.clone()).or_default() += f.code_size();
            classes.entry(class).or_default().push(entry);
            continue;
        }
        let code = &insts[&entry];
        let shape = shape(code, &image);
        let calls = program.callers(f.id()).iter().any(|e| !e.is_tail());
        let tails = program.callers(f.id()).iter().any(|e| e.is_tail());
        let referenced = if calls {
            "called"
        } else if tails {
            "tail-called"
        } else if slots.contains(&entry) {
            "pointer"
        } else if code_refs.contains(&entry) {
            "lea"
        } else if rvas.contains(&entry) {
            "rva"
        } else {
            "unreferenced"
        };
        let class = format!("{}/{}/{}", f.source().name(), shape, referenced);
        *sizes.entry(class.clone()).or_default() += f.code_size();
        let after_padding = entry % 16 == 0 && image.read_u8(entry - 1).is_none_or(|b| b == 0xcc);
        *aligned.entry(class.clone()).or_default() += u64::from(after_padding);
        *twins.entry(class.clone()).or_default() += u64::from(by_bytes[&body(&f)] > 1);
        classes.entry(class).or_default().push(entry);
    }
    let mut total = 0;
    println!("  count     bytes  aligned  twins  class (source/shape/reference)");
    for (class, list) in &classes {
        total += list.len();
        let get = |m: &BTreeMap<String, u64>| m.get(class).copied().unwrap_or(0);
        println!("{:>7} {:>9} {:>8} {:>6}  {class}", list.len(), sizes[class], get(&aligned), get(&twins));
    }
    println!("{total:>7} total");
    if let Some(want) = list {
        for (class, list) in &classes {
            if class.contains(want.as_str()) {
                for va in list {
                    println!("{class} {va:#x}");
                }
            }
        }
    }
}

/// What the code of a function without a record looks like.
fn shape(code: &[Instruction], image: &Image) -> &'static str {
    let writes_rsp = |i: &Instruction| {
        matches!(i.mnemonic(), Mnemonic::Push | Mnemonic::Pop | Mnemonic::Pushfq | Mnemonic::Popfq)
            || (i.op_count() > 0 && i.op0_kind() == OpKind::Register && i.op0_register() == Register::RSP)
    };
    let is_call = |i: &Instruction| {
        i.flow_control() == FlowControl::Call || i.flow_control() == FlowControl::IndirectCall
    };
    match code {
        [] => "empty",
        [j] if j.code() == Code::Jmp_rel32_64 || j.code() == Code::Jmp_rel8_64 => "jmp-thunk",
        [j] if j.flow_control() == FlowControl::IndirectBranch && j.is_ip_rel_memory_operand() => {
            if image.import_by_slot(j.ip_rel_memory_address()).is_some() {
                "import-thunk"
            } else {
                "jmp-slot"
            }
        }
        [a, j]
            if (j.code() == Code::Jmp_rel32_64 || j.code() == Code::Jmp_rel8_64)
                && a.mnemonic() == Mnemonic::Lea
                && a.op0_register() == Register::RCX
                && a.memory_base() == Register::RDX =>
        {
            "lea-rcx-rdx-jmp"
        }
        [a, j]
            if (j.code() == Code::Jmp_rel32_64 || j.code() == Code::Jmp_rel8_64)
                && matches!(a.mnemonic(), Mnemonic::Add | Mnemonic::Sub | Mnemonic::Lea)
                && a.op0_register() == Register::RCX
                && !(a.mnemonic() == Mnemonic::Lea && a.is_ip_rel_memory_operand()) =>
        {
            "this-adjust-thunk"
        }
        [a, j]
            if (j.code() == Code::Jmp_rel32_64 || j.code() == Code::Jmp_rel8_64)
                && a.mnemonic() == Mnemonic::Lea
                && a.is_ip_rel_memory_operand() =>
        {
            "lea-jmp-thunk"
        }
        [m, j]
            if m.mnemonic() == Mnemonic::Mov
                && m.op0_register() == Register::RAX
                && m.op1_kind() == OpKind::Memory
                && m.memory_base() == Register::RCX
                && j.flow_control() == FlowControl::IndirectBranch =>
        {
            "vcall-thunk"
        }
        _ if code.iter().any(is_call) => "non-leaf-call",
        _ if code.iter().any(writes_rsp) => "non-leaf-rsp",
        [r] if r.flow_control() == FlowControl::Return => "ret-only",
        _ if code.len() <= 4 => "leaf-small",
        _ => "leaf",
    }
}
