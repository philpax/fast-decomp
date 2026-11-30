//! Return demand (INTERFACE.md section 5): what the callers of each function do with its result,
//! once every function has been analysed. A function's result decision can then change: a
//! `likely` value nobody reads becomes `void`, one a caller computes with becomes proven.

use fd_analysis::interface::{ParamShape, ResultDemand, ResultDemands, ResultKind, Summary};
use fd_analysis::types::{CallKinds, KindDemand};
use fd_core::Va;
use fd_discover::{FuncId, Program};
use fd_image::Image;

use crate::worker::Use;

/// What the first pass recorded about one function.
#[derive(Clone, Debug, Default)]
pub(crate) struct DemandRecord {
    /// Per direct call or tail call: the callee and the use of its result registers.
    pub(crate) uses: Box<[(FuncId, [Use; 3])]>,
    /// Per direct call or tail call of a callee whose parameter list is "at least these": the
    /// callee, the argument slots beyond its list the call sets for it, those it holds a
    /// constant in that may be older than the call, those that hold another value of the
    /// function's making, those set again with a value it already had, and those that hold its
    /// own entry values (`CallArgs::extra_forwards`, in two halves): passed-on parameters.
    pub(crate) extra: Box<[(FuncId, [u16; 6])]>,
    /// Per direct call of a member of the function's own call-graph component (lifted without
    /// its summary): the callee and what `FuncOutput::guesses` says of the call (the guessed
    /// list's register slots, the slots holding the function's own entry value, those the call
    /// sets, the stack arguments, whether the text presented the callee's parameters).
    pub(crate) guesses: Box<[CallGuess]>,
    /// Per virtual call site with a known class (by address): the use of the result registers.
    pub(crate) vcall_uses: Box<[(u64, [Use; 2])]>,
    /// Functions whose address the function uses as a value.
    pub(crate) taken: Box<[FuncId]>,
    /// The function's result is a `likely` value (not a prototype's) in the integer (0) or
    /// vector (1) result register, or `void` with a weak candidate in the integer register
    /// ([`WEAK_CANDIDATE`]): return demand can change it.
    pub(crate) sensitive: Option<u8>,
    pub(crate) pair_dependencies: Box<[Va]>,
    /// Per direct call of a callee with a summary that shows something: what the function passes
    /// and how it uses the result (kind demand, TYPES.md section 3a).
    pub(crate) kinds: Box<[CallKind]>,
}

/// [`crate::worker::Guess`] with the callee by id.
pub(crate) type CallGuess = (FuncId, u16, u16, u16, u8, bool);

/// [`CallKinds`] in the record's compact form: callee, pointer and other argument slots, result
/// use (1 pointer, 2 other, 0 none).
#[derive(Clone, Copy, Debug)]
pub(crate) struct CallKind(FuncId, u16, u16, u8);

/// `DemandRecord::sensitive`: the text prints `void` and leaves out a weak candidate
/// (`FuncResult::candidate`), which a caller's use of the register makes the result.
pub(crate) const WEAK_CANDIDATE: u8 = 2;
/// `DemandRecord::sensitive`: the printed value is `void` when no caller reads the register
/// (`FuncResult::unused_voids`).
pub(crate) const UNUSED_VOIDS: u8 = 3;

impl DemandRecord {
    pub(crate) fn new(
        program: &Program,
        calls: &[(Va, [Use; 3], [u16; 6])],
        guesses: &[crate::worker::Guess],
        vcall_uses: &[(u64, [Use; 2])],
        addresses: &[u64],
        sensitive: Option<u8>,
        kinds: &[CallKinds],
    ) -> Self {
        let extra = calls
            .iter()
            .filter(|c| c.2 != [0; 6])
            .filter_map(|&(t, _, e)| program.function_at(t).map(|f| (f, e)))
            .collect();
        let uses = calls.iter().filter_map(|&(t, u, _)| program.function_at(t).map(|f| (f, u))).collect();
        let guesses = guesses
            .iter()
            .filter_map(|&(t, guessed, forwarded, set, stack, presented)| {
                program.function_at(t).map(|f| (f, guessed, forwarded, set, stack, presented))
            })
            .collect();
        let taken = addresses.iter().filter_map(|&a| program.function_at(Va(a))).collect();
        let kinds = kinds
            .iter()
            .filter(|k| k.ptr_args | k.other_args != 0 || k.result.is_some())
            .filter_map(|k| {
                let result = match k.result {
                    Some(true) => 1,
                    Some(false) => 2,
                    None => 0,
                };
                program.function_at(k.target).map(|f| CallKind(f, k.ptr_args, k.other_args, result))
            })
            .collect();
        DemandRecord {
            uses,
            extra,
            guesses,
            vcall_uses: vcall_uses.into(),
            taken,
            sensitive,
            kinds,
            ..Self::default()
        }
    }
}

/// Kind demand (TYPES.md section 3a): per function, the result is a pointer when some caller
/// uses it as one (proven in the caller) and none as an integer or a float; a parameter slot
/// likewise from what the callers pass. Callers outside the image are not seen, so this is
/// presentation evidence only (`likely`).
pub(crate) fn kinds(n: usize, records: &[Option<&DemandRecord>]) -> Vec<KindDemand> {
    // Per function: result (pointer votes, other votes), slots (pointer, other) masks.
    let mut result = vec![(0u32, 0u32); n];
    let mut ptr = vec![0u16; n];
    let mut other = vec![0u16; n];
    for record in records.iter().flatten() {
        for &CallKind(callee, ptr_args, other_args, use_) in record.kinds.iter() {
            let f = callee.index();
            if f >= n {
                continue;
            }
            match use_ {
                1 => result[f].0 += 1,
                2 => result[f].1 += 1,
                _ => {}
            }
            ptr[f] |= ptr_args;
            other[f] |= other_args;
        }
    }
    (0..n)
        .map(|f| KindDemand {
            result_ptr: result[f].0 > 0 && result[f].1 == 0,
            param_ptr: ptr[f] & !other[f],
        })
        .collect()
}

/// Per function, whether every caller is known and there is one: the function is not
/// exported, not an entry point, not the target of a relocated pointer, its address is used as a
/// value by no function, every function calling it was processed, and it has a direct caller.
/// Also per function and result register (integer, vector, IA-32 high word) the strongest use a caller makes of
/// it beyond forwarding it, and the forwarding edges (callee, caller, register).
#[allow(clippy::type_complexity)]
fn callers(
    program: &Program,
    image: &Image,
    records: &[Option<&DemandRecord>],
) -> (Vec<bool>, [Vec<Use>; 3], Vec<(FuncId, FuncId, usize)>) {
    let n = program.num_functions();
    let mut open = vec![false; n];
    let mark = |va: u64, open: &mut Vec<bool>| {
        if let Some(f) = program.function_at(Va(va)) {
            open[f.index()] = true;
        }
    };
    for export in image.exports() {
        if let Some(va) = export.va {
            mark(va, &mut open);
        }
    }
    for entry in image.entry_points() {
        mark(entry.va, &mut open);
    }
    for slot in image.pointer_slots() {
        mark(slot.target, &mut open);
    }
    let mut forwards: Vec<(FuncId, FuncId, usize)> = Vec::new();
    let mut level = [vec![Use::None; n], vec![Use::None; n], Vec::new()];
    if image.arch() == fd_image::Arch::X86 {
        level[2].resize(n, Use::None);
    }
    let mut has_callers = vec![false; n];
    for (caller, record) in records.iter().enumerate() {
        let Some(record) = record else { continue };
        for &f in record.taken.iter() {
            open[f.index()] = true;
        }
        for &(callee, uses) in record.uses.iter() {
            has_callers[callee.index()] = true;
            for (class, &use_) in uses.iter().enumerate() {
                if level[class].is_empty() {
                    continue;
                }
                if use_ == Use::Forwarded {
                    forwards.push((callee, FuncId::from_u32(caller as u32), class));
                } else if use_ > Use::Forwarded {
                    level[class][callee.index()] = level[class][callee.index()].max(use_);
                }
            }
        }
    }
    // A function some record is missing for (not processed) leaves its callees open.
    for (f, record) in records.iter().enumerate() {
        if record.is_none() {
            for edge in program.callees(FuncId::from_u32(f as u32)) {
                open[edge.function().index()] = true;
            }
        }
    }
    let complete = (0..n).map(|f| !open[f] && has_callers[f]).collect();
    (complete, level, forwards)
}

/// One virtual slot and everything that can be called through it: the implementations (the
/// slot in the table of the class that introduces it and of every class derived from it), and
/// per call site through the slot whose receiver's class is known the calling function and what
/// it does with the result registers.
#[derive(Clone, Debug, Default)]
pub(crate) struct SlotFamily {
    pub(crate) members: Vec<FuncId>,
    pub(crate) uses: Vec<(FuncId, [Use; 2])>,
}

/// The demand of every function (by id) from the records of all of them (`None`: the function
/// was not processed), and per function whether its callers are all known. Callers are complete
/// only for a function that is not exported, not an entry point, not the target of a relocated
/// pointer and whose address no function uses as a value, and that has at least one direct
/// caller. A result register is `Unused` only when no caller can read it: any use as an
/// argument (proven or `likely`, or a snapshot entry a callee may read), a store, a comparison
/// counts, and a caller that returns it unchanged counts as its own callers' use.
///
/// `prints` (where the compiler keeps unread results, INTERFACE.md section 5): the function
/// prints its integer result whatever its callers do. A callee's result that reaches such a
/// function's result is shown by its text (`return f(x) * 5;`, `return f(x);`), so it counts as
/// read: the callee, were it a weak candidate, prints its value.
///
/// `slots` (one answer per virtual slot: the implementations of a slot have one return type).
/// Measured on three MSVC games against their PDBs (INTERFACE.md section 5):
///
/// - a slot one of whose implementations is proven `void` (`proven_void`: it returns with
///   what `rax` held anyway on some path) is `void` in all of them. With `agree`, the others
///   are told so (the third result) and their demand is `Unused` unless a direct caller reads
///   the register;
/// - otherwise an implementation that prints its value whatever its callers do (`prints`), or a
///   call site through the slot that stores, tests or passes on the result, is a `likely` use for the
///   implementations that belong to this slot alone (a function folded into several slots says
///   nothing about any one).
///
/// A site that only returns the call's result is not followed: its caller's demand says nothing
/// about the slot (measured: 1 of 10 such implementations returns a value).
#[allow(clippy::type_complexity)]
pub(crate) fn compute(
    program: &Program,
    image: &Image,
    records: &[Option<&DemandRecord>],
    prints: &dyn Fn(usize) -> bool,
    proven_void: &dyn Fn(usize) -> bool,
    agree: bool,
    slots: &[SlotFamily],
) -> (Vec<ResultDemands>, Vec<bool>, Vec<bool>) {
    let n = program.num_functions();
    // Both fixpoints below are of monotone systems: the order of the edges changes only how many
    // passes they take, not the result.
    let (complete, mut levels, mut edges) = callers(program, image, records);
    let node = |family: usize| FuncId::from_u32((n + family) as u32);
    for level in levels.iter_mut().filter(|level| !level.is_empty()) {
        level.resize(n + slots.len(), Use::None);
    }
    let mut families_of = vec![0u8; n];
    for slot in slots {
        for member in &slot.members {
            if let Some(count) = families_of.get_mut(member.index()) {
                *count = count.saturating_add(1);
            }
        }
    }
    let mut slot_void = vec![false; n];
    for (family, slot) in slots.iter().enumerate() {
        if slot.members.iter().any(|m| proven_void(m.index())) {
            for member in &slot.members {
                if let Some(void) = slot_void.get_mut(member.index()) {
                    *void = agree;
                }
            }
            continue;
        }
        for &(_, uses) in &slot.uses {
            for (class, &use_) in uses.iter().enumerate() {
                if use_ == Use::Semantic {
                    levels[class][n + family] = Use::Likely;
                }
            }
        }
        if slot.members.iter().any(|m| prints(m.index())) {
            levels[0][n + family] = Use::Likely;
        }
        // What reaches a slot reaches the implementations that are its alone.
        for &member in &slot.members {
            if families_of.get(member.index()) == Some(&1) {
                edges.push((member, node(family), 0));
                edges.push((member, node(family), 1));
            }
        }
    }
    let mut per_class: [Vec<ResultDemand>; 3] = Default::default();
    for (class, level) in levels.iter_mut().enumerate().filter(|(_, level)| !level.is_empty()) {
        if class == 0 {
            for &(callee, caller, c) in &edges {
                if c == 0
                    && caller.index() < n
                    && prints(caller.index())
                    && level[callee.index()] < Use::Likely
                {
                    level[callee.index()] = Use::Likely;
                }
            }
        }
        // Uses, to a fixpoint: a forwarding caller passes its own demand on.
        loop {
            let mut changed = false;
            for &(callee, caller, c) in &edges {
                if c == class && level[caller.index()] > level[callee.index()] {
                    level[callee.index()] = level[caller.index()];
                    changed = true;
                }
            }
            if !changed {
                break;
            }
        }
        // Unused: no use, complete callers, and every forwarding caller unused (greatest
        // fixpoint).
        let mut unused: Vec<bool> =
            (0..n + slots.len()).map(|f| level[f] == Use::None && f < n && complete[f]).collect();
        loop {
            let mut changed = false;
            for &(callee, caller, c) in &edges {
                if c == class && unused[callee.index()] && !unused[caller.index()] {
                    unused[callee.index()] = false;
                    changed = true;
                }
            }
            if !changed {
                break;
            }
        }
        per_class[class] = (0..n)
            .map(|f| match level[f] {
                Use::Semantic => ResultDemand::UsedProven,
                Use::Likely => ResultDemand::Used,
                _ if unused[f] => ResultDemand::Unused,
                _ => ResultDemand::Unknown,
            })
            .collect();
    }
    let demands = (0..n)
        .map(|f| {
            let int = match per_class[0][f] {
                ResultDemand::Unknown if slot_void[f] => ResultDemand::Unused,
                other => other,
            };
            ResultDemands {
                int,
                vec: per_class[1][f],
                high: per_class[2].get(f).copied().unwrap_or_default(),
            }
        })
        .collect();
    (demands, complete, slot_void)
}

/// IA-32 pairs established by a caller's use of the high word, and by forwarding those pairs.
/// Resolve before rendering any caller so its projections agree with the callee's declaration.
pub(crate) fn return_pairs(
    program: &Program,
    summaries: &[std::sync::OnceLock<Summary>],
    records: &[Option<&DemandRecord>],
    demands: &[ResultDemands],
) -> Vec<bool> {
    let mut pairs = vec![false; summaries.len()];
    let mut work = Vec::new();
    for (f, summary) in summaries.iter().enumerate() {
        if summary.get().is_some_and(|s| {
            s.result.high.is_some()
                || (s.result.pair_candidate && demands[f].high == ResultDemand::UsedProven)
        }) {
            pairs[f] = true;
            work.push(f);
        }
    }
    let mut remaining = vec![0; summaries.len()];
    let mut dependents = vec![Vec::new(); summaries.len()];
    for (f, record) in records.iter().enumerate() {
        let Some(record) = record.filter(|_| !pairs[f]) else { continue };
        remaining[f] = record.pair_dependencies.len();
        for &target in &record.pair_dependencies {
            if let Some(callee) = program.function_at(target) {
                dependents[callee.index()].push(f);
            }
        }
    }
    // Each established pair unlocks its dependents once. Missing targets and unseeded
    // cycles leave their dependency count above zero.
    while let Some(callee) = work.pop() {
        for &dependent in &dependents[callee] {
            remaining[dependent] -= 1;
            if remaining[dependent] == 0 {
                pairs[dependent] = true;
                work.push(dependent);
            }
        }
    }
    pairs
}

/// Passed-on parameters (INTERFACE.md section 3): per function, the argument slots its summary
/// reads beyond its parameter list that its direct calls and tail calls show to be arguments,
/// taken in the ABI's order from the first slot after its parameters, without a gap. `likely`
/// parameters: the callers' setting them is the evidence. A function with no direct caller
/// gets none.
///
/// Per slot, every call must set it for the call or hold a constant in it, and one call at
/// least must set it. `callers_apart` (the program's compiler compiles a function for
/// callers it cannot see, and its callers for callees they cannot see: MSVC without
/// link-time code generation, `Session::keeps_unread_results`) widens what counts, because
/// such code keeps no value of its own in an argument register across a call (gcc and clang
/// do, between the functions of one unit, and the wider rule gave SQLite's gcc builds 10 to
/// 16 parameters too many): a value set again after the last change of the register sets
/// the slot, any other value the caller made (no leftover of the register) is no evidence
/// against it, and a call that moved the caller's own entry value there sets it once that
/// register is a parameter of the caller. A caller that moved its entry value into the slot
/// of a callee that gained it takes its own register as a passed-on parameter in turn
/// (`GetString(result, id)` handing `id` to a callee whose callers all set it). All of it
/// to a fixpoint: the sets only grow. `gained` holds the slots found so far (by an earlier
/// call, by `forwarded_params`) and takes the new ones.
pub(crate) fn passed_on_params(
    abi: &fd_ir::AbiDesc,
    summaries: &[std::sync::OnceLock<Summary>],
    records: &[Option<&DemandRecord>],
    callers_apart: bool,
    gained: &mut [u16],
) {
    let n = summaries.len().min(gained.len());
    let ints = abi.int_args.len().min(8);
    // Per function: direct call sites, and per slot the sites that set it, those that only
    // hold a constant in it, and those that hold another value of the caller's making.
    let mut sites = vec![0u32; n];
    let mut counts: Vec<[[u32; 3]; 8]> = vec![[[0; 3]; 8]; n];
    // Sites that hold the caller's own entry value: (callee, caller, callee slot, caller slot,
    // whether the site counts above already, whether the caller moved the value).
    let mut forwards: Vec<(u32, u32, u8, u8, bool)> = Vec::new();
    for (caller, record) in records.iter().enumerate().take(n.min(gained.len())) {
        let Some(record) = record else { continue };
        for &(callee, _) in record.uses.iter() {
            if let Some(c) = sites.get_mut(callee.index()) {
                *c += 1;
            }
        }
        for &(callee, [set, constants, prepared, again, low, high]) in record.extra.iter() {
            // Evidence of code compiled apart only.
            let (set, prepared) = if callers_apart { (set | again, prepared) } else { (set, 0) };
            let Some(counts) = counts.get_mut(callee.index()) else { continue };
            let moved = u32::from(low) | u32::from(high) << 16;
            for (k, count) in counts.iter_mut().enumerate().take(ints) {
                let from = (moved >> (4 * k)) & 0xf;
                let strong = from & 7 != 0 && from & 8 == 0;
                if set & (1 << k) != 0 {
                    count[0] += 1;
                } else if constants & (1 << k) != 0 {
                    count[1] += 1;
                } else if prepared & (1 << k) != 0 && !strong {
                    count[2] += 1;
                }
                if strong {
                    let counted = (set | constants) & (1 << k) != 0;
                    forwards.push((
                        callee.index() as u32,
                        caller as u32,
                        k as u8,
                        (from & 7) as u8 - 1,
                        counted,
                    ));
                }
            }
        }
    }
    let shape_of = |f: usize| summaries.get(f).and_then(|s| s.get()).map(|s| s.params);
    // Whether slot `j` is a parameter of `f` (Win64: its position's).
    let holds = |f: usize, j: usize, gained: &[u16]| {
        shape_of(f).is_some_and(|shape| {
            let present = shape.present | gained.get(f).copied().unwrap_or(0);
            present & (1 << j) != 0
                || (abi.args_share_positions
                    && abi.int_args.len() + j < 16
                    && present & (1 << (abi.int_args.len() + j)) != 0)
        })
    };
    let mut passed = vec![[0u32; 8]; n];
    for _ in 0..MAX_PASSED_ROUNDS {
        // Sites that pass their caller's own parameter on.
        for p in passed.iter_mut() {
            *p = [0; 8];
        }
        for &(callee, caller, k, j, counted) in &forwards {
            if callers_apart && !counted && holds(caller as usize, usize::from(j), gained) {
                passed[callee as usize][usize::from(k)] += 1;
            }
        }
        let mut changed = false;
        for f in 0..n {
            let Some(shape) = shape_of(f) else { continue };
            // One call says little; in code compiled apart, a call that sets the slot does.
            if shape.extra == 0 || shape.variadic || sites[f] < if callers_apart { 1 } else { 2 } {
                continue;
            }
            // A constant counts as set only after a call that changes the register
            // (`set_again`: the IR places a shared constant at its first use, so the caller's
            // own `xor ecx, ecx` before its first call looks like a constant `rep stos` left).
            let all = |k: usize| {
                let [set, constant, prepared] = counts[f][k];
                let passed = passed[f][k];
                set + passed >= 1 && set + constant + prepared + passed == sites[f]
            };
            // The integer slots after the last parameter (Win64: the positions), in order.
            let present = |k: usize| holds(f, k, gained);
            let start = (0..ints).rev().find(|&k| present(k)).map_or(0, |k| k + 1);
            for k in start..ints {
                if shape.extra & (1 << k) == 0 || !all(k) {
                    break;
                }
                gained[f] |= 1 << k;
                changed = true;
            }
        }
        // A caller that moved its own entry value into a gained slot.
        for &(callee, caller, k, j, _) in &forwards {
            let (callee, caller, j) = (callee as usize, caller as usize, usize::from(j));
            if gained[callee] & (1 << k) != 0
                && !holds(caller, j, gained)
                && shape_of(caller).is_some_and(|s| s.extra & (1 << j) != 0 && !s.variadic)
            {
                gained[caller] |= 1 << j;
                changed = true;
            }
        }
        if !changed {
            break;
        }
    }
}

/// Rounds of the passed-on parameters' fixpoint (each adds a slot somewhere; chains of
/// forwarding functions are short).
const MAX_PASSED_ROUNDS: usize = 16;

/// Passed-on parameters through calls inside a call-graph component (INTERFACE.md section 3): a
/// function that hands its own entry value of an integer argument register, unchanged, to a member
/// of its component that reads that slot as a proven parameter, takes it as a `likely`
/// parameter. The analysis could not see it (the callee's summary was computed beside the
/// function's: premise P1 made the call read every argument register, and the entry value was only
/// a guessed argument). Added to `extra` (per function, the slots `passed_on_params` gave). A
/// callee's `likely` parameters are no evidence: following them made `vdbeMemAddTerminator` of
/// `sqlite-clang-O2` take `sqlite3VdbeMemGrow`'s guessed fourth one, and vector registers left
/// untouched take any vector parameter.
pub(crate) fn forwarded_params(
    abi: &fd_ir::AbiDesc,
    schedule: &crate::schedule::Schedule,
    summaries: &[std::sync::OnceLock<Summary>],
    records: &[Option<&DemandRecord>],
    extra: &mut [u16],
) {
    let n = summaries.len().min(records.len()).min(extra.len());
    let ints = abi.int_args.len().min(16);
    let int_slots = ((1u32 << ints) - 1) as u16;
    let known = |f: usize| summaries[f].get().filter(|s| s.known);
    for f in 0..n {
        let (Some(record), Some(summary)) = (records[f], known(f)) else { continue };
        let shape = summary.params;
        let mut open = shape.extra & !extra[f] & int_slots;
        if shape.variadic || open == 0 {
            continue;
        }
        if abi.args_share_positions {
            // Win64: a position the list takes (integer or vector) holds no further one.
            for p in 0..ints.min(16 - ints) {
                if shape.present & (1u16 << p | 1u16 << (ints + p)) != 0 {
                    open &= !(1u16 << p);
                }
            }
        }
        let own = schedule.component_of(FuncId::from_u32(f as u32));
        for &(g, _, forwarded, _, _, _) in record.guesses.iter() {
            if g.index() >= n || own.is_none() || schedule.component_of(g) != own {
                continue;
            }
            let Some(callee) = known(g.index()) else { continue };
            let mut read = 0u16;
            for k in 0..ints {
                if abi.int_args.get(k).is_some_and(|&r| callee.reads.contains(r)) {
                    read |= 1 << k;
                }
            }
            let gain = forwarded & callee.params.present & !callee.params.likely & read & open;
            extra[f] |= gain;
            open &= !gain;
        }
    }
}

/// Per function, whether a call inside its own call-graph component that its first text could
/// not present (the callee's summary was not published yet when the function was analysed) prints
/// otherwise once presented: the second pass processes it again. Where the two lists are the same
/// the texts are the same (`present.rs`, `presented_args`), so the last text of every function
/// presents every such call, whatever order the threads processed the component in.
pub(crate) fn presented_reruns(
    abi: &fd_ir::AbiDesc,
    schedule: &crate::schedule::Schedule,
    summaries: &[std::sync::OnceLock<Summary>],
    records: &[Option<&DemandRecord>],
    extra: &[u16],
) -> Vec<bool> {
    (0..summaries.len())
        .map(|f| {
            let Some(record) = records.get(f).copied().flatten() else { return false };
            let own = schedule.component_of(FuncId::from_u32(f as u32));
            record.guesses.iter().any(|&(g, guessed, _, set, stack, presented)| {
                if presented || own.is_none() || schedule.component_of(g) != own {
                    return false;
                }
                let Some(callee) = summaries.get(g.index()).and_then(|s| s.get()) else { return false };
                if !callee.known || callee.params.variadic {
                    return false;
                }
                let gained = extra.get(g.index()).copied().unwrap_or(0);
                presented_differs(abi, callee, gained, guessed, set, stack)
            })
        })
        .collect()
}

/// Whether a call whose guessed list holds the register slots `guessed` and `stack` stack
/// arguments prints another list with its callee presented (`present.rs`, `presented_args`):
/// the callee's parameters (and those `gained` in the second pass), a position the callee does
/// not read printed only when the call sets it (`set`), and after the list the integer slots the
/// call sets, in order.
fn presented_differs(
    abi: &fd_ir::AbiDesc,
    callee: &Summary,
    gained: u16,
    guessed: u16,
    set: u16,
    stack: u8,
) -> bool {
    let shape = callee.params;
    let present = shape.present | gained;
    if stack != shape.stack_slots || shape.custom_gprs != 0 {
        return true;
    }
    for k in 0..16 {
        if present & guessed & (1 << k) != 0
            && let Some(reg) = ParamShape::slot_reg(abi, k)
            && !callee.reads.contains(reg)
            && set & (1 << k) == 0
        {
            // No value where the guess may print one.
            return true;
        }
    }
    let mut shown = present;
    if !abi.args_share_positions && shape.stack_slots == 0 {
        let ints = abi.int_args.len().min(16);
        let top = (0..ints).rev().find(|&k| present & (1 << k) != 0).map_or(0, |k| k + 1);
        for k in top..ints {
            if set & (1 << k) == 0 {
                break;
            }
            shown |= 1 << k;
        }
    }
    shown != guessed
}

/// The part of `demand` the function's own evidence left open: the result when its kind is
/// undecided (an integer register's pointer-width value), the parameter slots of undecided kind.
pub(crate) fn new_kinds(abi: &fd_ir::AbiDesc, summary: &Summary, demand: KindDemand) -> KindDemand {
    use fd_analysis::types::Kind;
    let shape = &summary.types;
    let result = summary.result;
    let result_ptr = demand.result_ptr
        && shape.result == Kind::Unknown
        && result.kind == ResultKind::Value
        && result.high.is_none()
        && u32::from(result.bits) == abi.return_address_bytes * 8
        && result.reg.is_some_and(|reg| abi.int_results.contains(&reg));
    let mut param_ptr = 0u16;
    for slot in 0..abi.int_args.len().min(16) {
        if demand.param_ptr & (1 << slot) != 0
            && summary.params.present & (1 << slot) != 0
            && shape.kind(slot) == Kind::Unknown
        {
            param_ptr |= 1 << slot;
        }
    }
    KindDemand { result_ptr, param_ptr }
}

#[cfg(test)]
mod tests {
    use std::sync::OnceLock;

    use super::*;

    /// A function whose list holds `present` and whose summary reads `extra` beyond it.
    fn summary(present: u16, extra: u16) -> OnceLock<Summary> {
        let cell = OnceLock::new();
        let params = ParamShape { present, extra, ..ParamShape::default() };
        let _ = cell.set(Summary { known: true, params, ..Summary::default() });
        cell
    }

    /// A caller's record: per call the callee and what the call holds in the callee's extra
    /// slots (set, constant, prepared, set again, forwards).
    fn record(calls: &[(u32, [u16; 4], u32)]) -> DemandRecord {
        let uses = calls.iter().map(|c| (FuncId::from_u32(c.0), [Use::None; 3])).collect();
        let extra = calls
            .iter()
            .map(|&(callee, [set, constant, prepared, again], forwards)| {
                let masks = [set, constant, prepared, again, forwards as u16, (forwards >> 16) as u16];
                (FuncId::from_u32(callee), masks)
            })
            .collect();
        DemandRecord { uses, extra, ..DemandRecord::default() }
    }

    fn passed(summaries: &[OnceLock<Summary>], records: &[Option<DemandRecord>], apart: bool) -> Vec<u16> {
        let records: Vec<Option<&DemandRecord>> = records.iter().map(Option::as_ref).collect();
        let mut gained = vec![0u16; summaries.len()];
        passed_on_params(&fd_x86::WIN64, summaries, &records, apart, &mut gained);
        gained
    }

    /// Function 0 reads `rdx`, `r8` and `r9` beyond its one parameter; its callers are 1 and 2.
    fn three() -> Vec<OnceLock<Summary>> {
        vec![summary(0b0001, 0b1110), summary(0b0001, 0), summary(0b0001, 0)]
    }

    #[test]
    fn every_call_sets_the_slot_or_holds_a_constant_and_one_sets_it() {
        let records = [
            None,
            Some(record(&[(0, [0b0110, 0, 0, 0], 0)])),
            Some(record(&[(0, [0b0010, 0b1100, 0, 0], 0)])),
        ];
        // rdx: set twice. r8: set once, a constant once. r9: a constant once, nothing once.
        assert_eq!(passed(&three(), &records, false), [0b0110, 0, 0]);
        // No gap: a slot nobody sets ends the list although a later one is set.
        let records =
            [None, Some(record(&[(0, [0b1100, 0, 0, 0], 0)])), Some(record(&[(0, [0b1100, 0, 0, 0], 0)]))];
        assert_eq!(passed(&three(), &records, true), [0, 0, 0]);
        // Constants alone are no evidence.
        let records =
            [None, Some(record(&[(0, [0, 0b0010, 0, 0], 0)])), Some(record(&[(0, [0, 0b0010, 0, 0], 0)]))];
        assert_eq!(passed(&three(), &records, true), [0, 0, 0]);
    }

    /// What counts only in code whose compiler compiles every function apart (MSVC): a value
    /// set again after a change of the register sets the slot, another value of the caller's
    /// making is no evidence against it, and one call that sets the slot is enough.
    #[test]
    fn code_compiled_apart_counts_more() {
        let records =
            [None, Some(record(&[(0, [0, 0, 0, 0b0010], 0)])), Some(record(&[(0, [0, 0, 0b0010, 0], 0)]))];
        assert_eq!(passed(&three(), &records, true), [0b0010, 0, 0]);
        assert_eq!(passed(&three(), &records, false), [0, 0, 0]);
        let one = [None, Some(record(&[(0, [0b0010, 0, 0, 0], 0)])), None];
        assert_eq!(passed(&three(), &one, true), [0b0010, 0, 0]);
        assert_eq!(passed(&three(), &one, false), [0, 0, 0]);
        // A call that holds a leftover (none of the masks) is evidence against the slot.
        let leftover =
            [None, Some(record(&[(0, [0b0010, 0, 0, 0], 0)])), Some(record(&[(0, [0, 0, 0, 0], 0)]))];
        assert_eq!(passed(&three(), &leftover, true), [0, 0, 0]);
    }

    /// A caller that moved its own entry value of `rdx` into a slot its callee gained takes
    /// `rdx` as a passed-on parameter in turn (and its own callers then print it); an entry
    /// value that never left its register gives nothing.
    #[test]
    fn a_moved_entry_value_follows_the_callees_gain() {
        // 0: the callee. 1: sets rdx for it. 2: moved its own rdx there (slot 1, from slot 1),
        // and reads rdx beyond its own list. 3 calls 2.
        let summaries =
            vec![summary(0b0001, 0b0010), summary(0b0001, 0), summary(0b0001, 0b0010), summary(0, 0)];
        let moved = 2 << 4;
        let records = [
            None,
            Some(record(&[(0, [0b0010, 0, 0, 0], 0)])),
            Some(record(&[(0, [0b0010, 0, 0, 0], moved)])),
            Some(record(&[(2, [0, 0, 0, 0], 0)])),
        ];
        for apart in [false, true] {
            assert_eq!(passed(&summaries, &records, apart), [0b0010, 0, 0b0010, 0], "{apart}");
        }
        let untouched = (2 | 8) << 4;
        let records = [
            None,
            Some(record(&[(0, [0b0010, 0, 0, 0], 0)])),
            Some(record(&[(0, [0b0010, 0, 0, 0], untouched)])),
            Some(record(&[(2, [0, 0, 0, 0], 0)])),
        ];
        assert_eq!(passed(&summaries, &records, true), [0b0010, 0, 0, 0]);
    }
}
