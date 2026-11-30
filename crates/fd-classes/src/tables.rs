//! Vtables found from the machine code, before the function phase: what an image without RTTI
//! and without symbols (an MSVC `/GR-` build) has instead of metadata.
//!
//! A *candidate* is a word of a run of function pointers in read-only data that the metadata
//! does not explain (`fd_data::Vtables::candidate_words`). The code is searched for references
//! to candidates (`code::prescan`), the referring functions are walked (`code::walk`), and what
//! they do with the address decides:
//!
//! - **installed** (`code` evidence): stored as 8 bytes into the first word of an object
//!   (`this + 0`, the result of a call + 0, or `[r]` through any register but the stack
//!   pointer), or a secondary table (below). A table stored only at other offsets (a member
//!   object's vptr whose class is never stored at offset 0, but also a pointer member set to a
//!   constant array of callbacks: OpenTTD stores 18 such arrays at `this + 0xe8`) is not;
//! - **referenced** only (loaded into a register, passed, compared, indexed, stored into a
//!   global or the stack): no evidence, but the run is split there, because the address starts
//!   another table (MSVC writes `/GR-` vftables back to back, with no header between them);
//! - **secondary**: a table stored at `this + k` (k > 0) is the table of a base subobject at
//!   `k` of the class whose table the same function stores at offset 0, when it is never
//!   stored at offset 0 itself, every function that stores it at a non-zero offset agrees, and
//!   it holds a thunk adjusting `this` by `-k` (to an override of the complete class, its
//!   destructor: a member object's vtable or an array of callbacks holds none).
//!
//! Refused, by construction: a table of callbacks stored into a global, a jump table (indexed,
//! and its targets are no function entries), a function pointer member set from a constant
//! array (a load, not the array's address), member-function pointer tables (indexed), anything
//! only passed to a function. See `docs/internals/CLASSES.md` section 4 and `docs/internals/DATA.md`.

use fd_data::{CodeUse, Evidence, View, Vtables};
use fd_discover::{FuncId, Program};
use fd_image::{Format, Image};
use iced_x86::Register;

use crate::code::{self, Base, Event};

/// What [`add_code_evidence`] found.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct CodeStats {
    /// Words of runs without metadata evidence.
    pub candidates: u64,
    /// Functions whose bytes refer to a candidate, and those walked.
    pub functions: u64,
    pub walked: u64,
    /// Candidate words the walked code refers to, installed ones, secondary tables.
    pub referenced: u64,
    pub installed: u64,
    pub secondary: u64,
}

/// The code evidence of `vtables`' runs: splits and `code` evidence (see the module
/// documentation). Runs on the current rayon pool; deterministic.
pub fn add_code_evidence(
    view: &View<'_>,
    program: &Program,
    image: &Image,
    vtables: &mut Vtables,
) -> CodeStats {
    let mut stats = CodeStats::default();
    if image.arch() != fd_image::Arch::X86_64 {
        return stats;
    }
    let candidates = vtables.candidate_words(view);
    stats.candidates = candidates.len() as u64;
    if candidates.is_empty() {
        return stats;
    }
    let (conv, this) =
        if image.format() == Format::Pe { (code::WIN64, Register::RCX) } else { (code::SYSV, Register::RDI) };
    // The walk tracks the address points metadata gives as well: a table stored beside one.
    let mut aps = candidates.clone();
    aps.extend(vtables.tables.iter().filter(|t| t.evidence.intersects(Evidence::METADATA)).map(|t| t.va));
    aps.sort_unstable();
    aps.dedup();
    let is_candidate = |k: u32| candidates.binary_search(&aps[k as usize]).is_ok();
    let t = fd_core::phase!("classes.code.prescan");
    let hits = code::prescan(view, program, &aps);
    let mut functions: Vec<FuncId> = hits.iter().filter(|h| is_candidate(h.1)).map(|h| h.0).collect();
    functions.dedup();
    stats.functions = functions.len() as u64;
    drop(t);
    let t = fd_core::phase!("classes.code.walk");
    let facts = code::walk(view, program, &aps, conv, &functions);
    stats.walked = facts.functions.len() as u64;
    drop(t);
    let _t = fd_core::phase!("classes.code.decide");

    // Per address point: referenced; stored at offset 0; (primary, offset) pairs of its
    // stores beside a table at offset 0 (`None`: stored at a non-zero offset without one).
    #[derive(Default, Clone)]
    struct Seen {
        referenced: bool,
        at_zero: bool,
        beside: Vec<Option<(u32, i32)>>,
    }
    let mut seen: Vec<Seen> = vec![Seen::default(); aps.len()];
    for &(_, first, len) in &facts.functions {
        let events = &facts.events[first as usize..(first + len) as usize];
        // The table each object gets last at offset 0.
        let at_zero = |base: Base| {
            events.iter().rev().find_map(|e| match *e {
                Event::Store { base: b, offset: 0, table, .. } if b == base => Some(table),
                _ => None,
            })
        };
        for e in events {
            match *e {
                Event::Ref { table } => seen[table as usize].referenced = true,
                Event::Store { base, offset, table, .. } => {
                    let s = &mut seen[table as usize];
                    s.referenced = true;
                    if offset == 0 {
                        s.at_zero = true;
                    } else if base != Base::Other {
                        s.beside.push(at_zero(base).map(|p| (p, offset)));
                    }
                }
                _ => {}
            }
        }
    }
    // Referenced candidate words split their runs: a table's entries end at the next one.
    let referenced: Vec<u64> =
        (0..aps.len() as u32).filter(|&k| seen[k as usize].referenced).map(|k| aps[k as usize]).collect();
    let entries = |va: u64| -> Vec<u64> { table_entries(vtables, &referenced, va) };
    let mut uses: Vec<CodeUse> = Vec::new();
    for (k, s) in seen.iter().enumerate() {
        let va = aps[k];
        // Tables the metadata gives need nothing from here.
        if !s.referenced || candidates.binary_search(&va).is_err() {
            continue;
        }
        let mut secondary = None;
        if let (false, Some(Some((p, offset)))) = (s.at_zero, s.beside.first())
            && *offset > 0
            && s.beside.iter().all(|b| *b == s.beside[0])
        {
            let primary = aps[*p as usize];
            let adjusts = entries(va).iter().any(|&f| {
                code::this_thunk(view, program, this, f)
                    .is_some_and(|(_, adjust)| adjust == -i64::from(*offset))
            });
            if adjusts {
                secondary = Some((primary, i64::from(*offset)));
            }
        }
        let installed = s.at_zero || secondary.is_some();
        stats.referenced += 1;
        stats.installed += u64::from(installed);
        stats.secondary += u64::from(secondary.is_some());
        uses.push(CodeUse { va, installed, secondary });
    }
    vtables.add_code_evidence(&uses);
    stats
}

/// The functions of the table at `va` once the runs are split at `referenced` (sorted): its run
/// from `va` up to the next referenced address.
fn table_entries(vtables: &Vtables, referenced: &[u64], va: u64) -> Vec<u64> {
    let i = vtables.tables.partition_point(|t| t.va <= va);
    // Null slots in front of a run (`Vtables::candidate_words`) open it.
    if let Some(t) = vtables.tables.get(i)
        && t.va - va <= 16
    {
        let nulls = ((t.va - va) / 8) as usize;
        let mut out = vec![0; nulls];
        out.extend(table_entries(vtables, referenced, t.va));
        return out;
    }
    let Some(t) = i.checked_sub(1).map(|i| &vtables.tables[i]) else { return Vec::new() };
    let end = t.va + 8 * u64::from(t.len);
    if va >= end {
        return Vec::new();
    }
    let next = referenced.partition_point(|&r| r <= va);
    let stop = referenced.get(next).copied().filter(|&r| r < end).unwrap_or(end);
    let skip = ((va - t.va) / 8) as usize;
    let len = ((stop - va) / 8) as usize;
    vtables.entries_of(t).iter().skip(skip).take(len).map(|e| e.function).collect()
}
