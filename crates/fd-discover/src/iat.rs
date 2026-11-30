//! PE32 IAT register provenance, after discovery has settled ownership and block entries.

use std::collections::{HashMap, HashSet, VecDeque, hash_map::Entry};

use fd_image::Import;
use iced_x86::{
    Code, Decoder, DecoderOptions, FlowControl, InstructionInfoFactory, InstructionInfoOptions, OpKind,
};
use rayon::prelude::*;

use crate::code::{AtomicBits, Bits, NONE};
use crate::ctx::Ctx;
use crate::data::{Block, Call, FuncData, Kind, flag};
use crate::driver::Func;
use crate::explore::CALL_CUT;
use crate::x86::{constant_address, gpr_number, writes};

type Registers = [Option<u32>; 8];
const UNKNOWN: Registers = [None; 8];

pub(crate) fn register_calls(
    ctx: &Ctx<'_>,
    funcs: &[&Func],
    thunks: &[u32],
    address_taken: impl Iterator<Item = u32>,
    preserves_nonvolatile: &dyn Fn(Import<'_>) -> bool,
) -> Vec<(u32, u32)> {
    let mut preserves = vec![None; ctx.image.imports().len()];
    let mut slots = HashMap::new();
    for (i, import) in ctx.image.imports().enumerate() {
        match slots.entry(import.slot) {
            Entry::Vacant(slot) => {
                slot.insert(i);
                if !import.data_copy {
                    preserves[i] = Some(!import.delay && preserves_nonvolatile(import));
                }
            }
            // Competing declarations for the same slot are not exact import evidence.
            Entry::Occupied(slot) => preserves[*slot.get()] = None,
        }
    }

    let mut entries = ctx.entries.clone();
    for target in address_taken.chain(ctx.part_owner.keys().copied()) {
        entries.set(target);
    }
    let owned = AtomicBits::new(&ctx.space);
    let shared = AtomicBits::new(&ctx.space);
    let mut jump_targets = Bits::new(&ctx.space);
    for f in funcs {
        for block in &f.data.blocks {
            owned.claim(block.start, block.end(), &shared);
            if matches!(block.kind(), Kind::Jump | Kind::CondJump | Kind::CondFallOut) {
                jump_targets.set(block.payload);
            }
        }
        for &target in &f.data.table_targets {
            jump_targets.set(target);
        }
        for target in f
            .data
            .calls
            .iter()
            .filter_map(|call| call.direct())
            .chain(f.data.exits.iter().map(|&(target, _)| target))
        {
            entries.set(target);
        }
    }
    let shared = shared.to_bits();
    let ambiguous_block = |b: &Block| {
        shared.any(b.start, b.end())
            || entries.any(b.start + 1, b.end())
            || jump_targets.any(b.start + 1, b.end())
    };
    let preserving_thunk_entries = funcs
        .iter()
        .zip(thunks)
        .filter_map(|(f, &import)| {
            if import == NONE || preserves[import as usize] != Some(true) || f.overlap {
                return None;
            }
            let [block] = f.data.blocks.as_slice() else { return None };
            if ambiguous_block(block) {
                return None;
            }
            // A finalized import tail alone does not prove that the thunk left the GPRs alone.
            // Require the single IA-32 `jmp dword ptr [abs32]` to that exact slot.
            let bytes = ctx.space.bytes_from(block.start)?.get(..(block.end() - block.start) as usize)?;
            let [0xff, 0x25, slot @ ..] = bytes else { return None };
            let slot = u32::from_le_bytes(slot.try_into().ok()?);
            (ctx.imports.by_slot(u64::from(slot)) == Some(import)).then_some(f.entry)
        })
        .collect();
    let evidence = ImportEvidence { preserves, preserving_thunk_entries };
    funcs
        .par_iter()
        .flat_map_iter(|f| prove_calls(ctx, f, &entries, ambiguous_block, &evidence).unwrap_or_default())
        .collect()
}

struct ImportEvidence {
    preserves: Vec<Option<bool>>,
    preserving_thunk_entries: HashSet<u32>,
}

fn prove_calls(
    ctx: &Ctx<'_>,
    func: &Func,
    entries: &Bits,
    ambiguous_block: impl Fn(&Block) -> bool,
    evidence: &ImportEvidence,
) -> Option<Vec<(u32, u32)>> {
    let data = &func.data;
    // Missing edges could lead into the slice. Do not rely on partial graphs here.
    let incomplete = flag::INVALID
        | flag::UNKNOWN
        | flag::DANGLING
        | flag::UNRESOLVED
        | flag::TRUNCATED_TABLE
        | flag::TABLES_OFF;
    if func.overlap
        || data.flags & incomplete != 0
        || data.indirect_tail_calls != 0
        || !data.calls.iter().any(|call| call.target == NONE)
        || data.diags.iter().any(|d| d.what == CALL_CUT)
        || data.blocks.iter().any(ambiguous_block)
    {
        return None;
    }

    let mut incoming = vec![None; data.blocks.len()];
    let mut pending = VecDeque::new();
    for (i, block) in data.blocks.iter().enumerate() {
        // Unlike ordinary local jumps, independently enterable addresses supply no facts.
        if block.start == func.entry || entries.get(block.start) {
            incoming[i] = Some(UNKNOWN);
            pending.push_back(i);
        }
    }

    let mut info = InstructionInfoFactory::new();
    while let Some(i) = pending.pop_front() {
        let block = &data.blocks[i];
        let outgoing = scan(ctx, block, data.calls_of(i), incoming[i]?, evidence, &mut info, |_, _| {})?;
        for successor in successors(data, block) {
            let j = data.block_at(successor)?;
            // An unvisited predecessor contributes no path yet. Once visited, retain only
            // facts that every incoming path agrees on, including back edges and entry paths.
            let joined = Some(incoming[j].map_or(outgoing, |prior| {
                std::array::from_fn(|r| prior[r].filter(|_| prior[r] == outgoing[r]))
            }));
            if incoming[j] != joined {
                incoming[j] = joined;
                pending.push_back(j);
            }
        }
    }

    // Only the fixed point is evidence; the first path to a join can be misleading.
    let mut sites = Vec::new();
    for (i, block) in data.blocks.iter().enumerate() {
        let registers = incoming[i]?;
        let calls = data.calls_of(i);
        if calls.iter().any(|call| call.target == NONE) {
            scan(ctx, block, calls, registers, evidence, &mut info, |site, import| {
                sites.push((site, import))
            })?;
        }
    }
    Some(sites)
}

fn successors<'a>(data: &'a FuncData, block: &'a Block) -> impl Iterator<Item = u32> + 'a {
    let fallthrough = matches!(block.kind(), Kind::Fallthrough | Kind::CondJump | Kind::CondTail);
    let taken = match block.kind() {
        Kind::Jump | Kind::CondJump | Kind::CondFallOut => std::slice::from_ref(&block.payload),
        Kind::Switch => data.table_targets_of(block.payload),
        _ => &[],
    };
    fallthrough.then(|| block.end()).into_iter().chain(taken.iter().copied())
}

fn scan(
    ctx: &Ctx<'_>,
    block: &Block,
    calls: &[Call],
    mut imports: Registers,
    evidence: &ImportEvidence,
    info: &mut InstructionInfoFactory,
    mut record: impl FnMut(u32, u32),
) -> Option<Registers> {
    let bytes = ctx.space.bytes_from(block.start)?.get(..(block.end() - block.start) as usize)?;
    let va = ctx.space.va(block.start);
    let mut decoder = Decoder::with_ip(32, bytes, va, DecoderOptions::NONE);
    while decoder.can_decode() {
        let instr = decoder.decode();
        if instr.is_invalid() {
            return None;
        }
        let reg = |op| {
            let r = instr.op_register(op);
            (instr.op_kind(op) == OpKind::Register && r.is_gpr32()).then(|| r.number())
        };
        let slot_import = || {
            constant_address(&instr)
                .and_then(|slot| ctx.imports.by_slot(slot))
                .filter(|&i| evidence.preserves[i as usize].is_some())
        };
        let site = || block.start + (instr.ip() - va) as u32;
        let preserves_nonvolatile = match instr.code() {
            Code::Call_rm32 => {
                let import = match instr.op0_kind() {
                    OpKind::Register => {
                        reg(0).and_then(|r| imports[r]).inspect(|&import| record(site(), import))
                    }
                    OpKind::Memory => slot_import(),
                    _ => None,
                };
                import.is_some_and(|i| evidence.preserves[i as usize] == Some(true))
            }
            Code::Call_rel32_32 => calls
                .binary_search_by_key(&site(), |call| call.va)
                .ok()
                .and_then(|i| calls[i].direct())
                .is_some_and(|target| evidence.preserving_thunk_entries.contains(&target)),
            _ => false,
        };
        if preserves_nonvolatile {
            // Win32's saved GPRs are EBX, EBP, ESI and EDI. Never carry ESP through a call.
            imports[0..3].fill(None);
            imports[4] = None;
            continue;
        }
        if !matches!(
            instr.flow_control(),
            FlowControl::Next | FlowControl::ConditionalBranch | FlowControl::UnconditionalBranch
        ) {
            imports = UNKNOWN;
            continue;
        }
        let written_import = match instr.code() {
            Code::Mov_r32_rm32 | Code::Mov_rm32_r32 | Code::Mov_EAX_moffs32 => reg(0).and_then(|dest| {
                let import = match instr.op1_kind() {
                    OpKind::Memory => slot_import(),
                    OpKind::Register => reg(1).and_then(|src| imports[src]),
                    _ => None,
                }?;
                Some((dest, import))
            }),
            _ => None,
        };
        if imports.iter().any(Option::is_some) {
            for used in info.info_options(&instr, InstructionInfoOptions::NO_MEMORY_USAGE).used_registers() {
                if writes(used.access())
                    && let Some(r) = gpr_number(used.register())
                    && let Some(import) = imports.get_mut(usize::from(r))
                {
                    *import = None;
                }
            }
        }
        if let Some((dest, import)) = written_import {
            imports[dest] = Some(import);
        }
    }
    Some(imports)
}
