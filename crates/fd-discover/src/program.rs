//! [`Program`]: what discovery found in one image. See `docs/internals/DISCOVERY.md`.

use fd_core::{
    BlockEnd, CallSite, Diagnostic, EdgeKind, FgTable, FuncGraph, FuncGraphBuilder, FuncGraphError, Va,
    define_id,
};

use fd_image::FuncletKind;

use crate::code::NONE;
use crate::data::{Block, Call, IMPORT_TAG, Kind, TableRec};

define_id! {
    /// A function of a [`Program`]. Ids follow entry-address order.
    pub struct FuncId = "fn";
}

/// The strongest evidence that an address starts a function, strongest first.
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Debug)]
#[repr(u8)]
pub enum Source {
    /// An entry point of the image (program entry, initialisers, TLS callbacks).
    EntryPoint,
    /// An address given in `Options::extra_entries`.
    User,
    /// A function of the image's debug information (`Options::debug_entries`: PDB procedures
    /// and code publics, DWARF subprograms).
    Debug,
    Export,
    /// A function symbol.
    Symbol,
    /// An unwind or function-start record: PE `.pdata` and PE32 C++ unwind transfers,
    /// ELF `.eh_frame`, Mach-O function starts, control-flow-guard tables, ifunc resolvers.
    UnwindHint,
    /// An import stub the image declares (ELF PLT entry).
    ImportStub,
    /// The target of a direct call.
    CallTarget,
    /// The target of a jump that leaves with the stack at the jumper's entry depth, at an
    /// aligned address behind the int3 fill between functions. Heuristic.
    TailTarget,
    /// Code reached by jumps from two or more functions.
    SharedTail,
    /// An address stored in data (a relocated pointer, or an aligned word of an image without
    /// relocations) that decodes cleanly. Heuristic.
    Pointer,
    /// An address the code materialises (`lea reg, [rip+x]`) that decodes cleanly. Heuristic.
    CodeRef,
    /// Unclaimed executable bytes that decode cleanly. Heuristic, lowest confidence.
    GapScan,
}

impl Source {
    pub const ALL: [Source; 13] = [
        Source::EntryPoint,
        Source::User,
        Source::Debug,
        Source::Export,
        Source::Symbol,
        Source::UnwindHint,
        Source::ImportStub,
        Source::CallTarget,
        Source::TailTarget,
        Source::SharedTail,
        Source::Pointer,
        Source::CodeRef,
        Source::GapScan,
    ];

    pub const fn name(self) -> &'static str {
        match self {
            Source::EntryPoint => "entry-point",
            Source::User => "user",
            Source::Debug => "debug-info",
            Source::Export => "export",
            Source::Symbol => "symbol",
            Source::UnwindHint => "unwind-hint",
            Source::ImportStub => "import-stub",
            Source::CallTarget => "call-target",
            Source::TailTarget => "tail-target",
            Source::SharedTail => "shared-tail",
            Source::Pointer => "pointer",
            Source::CodeRef => "code-ref",
            Source::GapScan => "gap-scan",
        }
    }
}

/// How much the existence and start of a function can be trusted.
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Debug)]
pub enum Confidence {
    /// Found by gap scanning, or only called from code that was later cut away.
    Low,
    /// Found through a pointer or a code reference, or called only from such functions.
    Medium,
    /// Named by the image, or reached by a direct call from such a function.
    High,
}

/// A call-graph edge: the function at the other end and whether the transfer is a tail call
/// (a jump, conditional jump or fall-through into the other function).
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Debug)]
pub struct CallEdge(pub(crate) u32);

impl CallEdge {
    const TAIL: u32 = 1 << 31;

    pub(crate) fn new(function: u32, tail: bool) -> CallEdge {
        CallEdge(function | if tail { Self::TAIL } else { 0 })
    }

    pub fn function(self) -> FuncId {
        FuncId::from_u32(self.0 & !Self::TAIL)
    }

    pub fn is_tail(self) -> bool {
        self.0 & Self::TAIL != 0
    }
}

/// Function flags, see the accessors of [`Function`].
pub(crate) mod fflag {
    pub const NORETURN: u16 = 1 << 0;
    pub const INVALID: u16 = 1 << 1;
    pub const UNKNOWN: u16 = 1 << 2;
    pub const UNRESOLVED: u16 = 1 << 3;
    pub const DANGLING: u16 = 1 << 4;
    pub const TRUNCATED_TABLE: u16 = 1 << 5;
    pub const OVERLAP: u16 = 1 << 6;
    pub const ORPHAN: u16 = 1 << 7;
    pub const STRONG: u16 = 1 << 8;
}

#[derive(Clone, PartialEq, Eq, Debug)]
pub(crate) struct FuncRec {
    pub entry: u32,
    /// Start of the function's records in the program-wide arrays; the next function's start
    /// (or the array length) ends them.
    pub blocks: u32,
    pub calls: u32,
    pub tables: u32,
    pub targets: u32,
    pub name: (u32, u32),
    pub source: Source,
    /// 1: named seeds and what they call; 2: pointer candidates; 3: gap scan.
    pub stage: u8,
    pub flags: u16,
    /// Import index when the function is an import thunk, else `NONE`.
    pub thunk: u32,
    pub insns: u32,
}

/// Counters of one discovery run.
#[derive(Clone, Default, PartialEq, Eq, Debug)]
pub struct Stats {
    pub functions: usize,
    /// Functions per [`Source`], indexed by `Source as usize`.
    pub by_source: [usize; Source::ALL.len()],
    pub noreturn_functions: usize,
    pub import_thunks: usize,
    pub blocks: u64,
    /// Instructions in the final function graphs.
    pub instructions: u64,
    /// Instructions decoded in total, including explorations that were redone or rejected.
    pub instructions_decoded: u64,
    /// Function explorations run in total.
    pub explorations: u64,
    pub call_sites: u64,
    /// Call sites and tail jumps that go through an import slot or to an import stub.
    pub import_sites: u64,
    /// File-backed executable bytes of the image.
    pub code_bytes: u64,
    pub bytes_in_functions: u64,
    /// Unclaimed bytes that are padding (trap fill, no-ops, zeros).
    pub bytes_padding: u64,
    /// Known data inside executable ranges (image data ranges, recovered jump tables).
    pub bytes_data: u64,
    /// Unclaimed code inside the address range an unwind record or sized symbol gives to a
    /// known function: part of that function, but reached by none of its static paths
    /// (exception landing pads, code after calls that do not return, cases of an unresolved
    /// jump table). No function is made of it.
    pub bytes_unreached: u64,
    /// Unclaimed code outside such ranges that directly follows a call proven not to return.
    pub bytes_unreachable: u64,
    /// Unclaimed bytes of linker stub sections (the lazy-binding part of an ELF PLT).
    pub bytes_linker_stubs: u64,
    /// Unclaimed bytes that are none of these: undecodable, or code that was rejected.
    pub bytes_unexplained: u64,
    pub jump_tables: u64,
    /// Tables whose selector bound the code does not prove: their extent is where plausible
    /// entries end (heuristic, flagged and diagnosed).
    pub jump_tables_unproven: u64,
    /// Indirect jumps left unresolved although an indexed load feeds them (missed tables).
    pub unresolved_table_like: u64,
    /// Other unresolved indirect jumps (taken with a frame on the stack, at an unknown depth, or
    /// through a target that is not only a code pointer).
    pub unresolved_other: u64,
    /// Indirect jumps proven to be tail calls of an import.
    pub import_tail_jumps: u64,
    /// Jumps, conditional jumps and fall-ins to another function (or to an address that is no
    /// entry).
    pub tail_exits: u64,
    /// Indirect jumps classified as tail calls through a code pointer (`TailCall { target:
    /// None }`): the target has the shape of a pointer and the frame is released.
    pub indirect_tail_calls: u64,
    /// Exits (tail calls, fall-ins, unresolved indirect jumps) at a stack depth discovery does
    /// not know, and at a known depth other than zero; counted in the functions whose depths
    /// are computed (those where a rule can use them, see `docs/internals/DISCOVERY.md`).
    pub exits_depth_unknown: u64,
    pub exits_on_frame: u64,
    /// Calls taken not to return because what follows them runs into another function with a
    /// frame on the stack (`heuristic` diagnostic), not counting callees proven noreturn.
    pub calls_cut: u64,
    pub invalid_blocks: u64,
    pub unknown_blocks: u64,
    /// Fragments with their own weak hint that were merged into the one function jumping to them.
    pub merged_fragments: u64,
    /// Direct calls from pointer- or gap-found functions into the middle of an earlier
    /// function; they create no function.
    pub interior_calls: u64,
    /// Candidate starts tried and rejected (pointer targets, code references, gap bytes).
    pub rejected_candidates: u64,
}

/// Everything discovery found in one image. Plain data: no reference to the image is kept.
#[derive(Clone, PartialEq, Eq, Debug)]
pub struct Program {
    pub(crate) image_base: u64,
    pub(crate) funcs: Vec<FuncRec>,
    pub(crate) blocks: Vec<Block>,
    pub(crate) calls: Vec<Call>,
    pub(crate) tables: Vec<TableRec>,
    pub(crate) table_targets: Vec<u32>,
    pub(crate) names: String,
    /// CSR call graph: `callees[callee_start[f]..callee_start[f + 1]]`.
    pub(crate) callee_start: Vec<u32>,
    pub(crate) callees: Vec<CallEdge>,
    pub(crate) caller_start: Vec<u32>,
    pub(crate) callers: Vec<CallEdge>,
    /// `(site RVA, import index)`, sorted by site.
    pub(crate) import_sites: Vec<(u32, u32)>,
    /// Lookup tables over `funcs`' entries and `import_sites`' sites (filled by `index`).
    pub(crate) func_index: KeyIndex,
    pub(crate) site_index: KeyIndex,
    /// `(function, parent, kind)` for the functions that are funclets, sorted by function.
    pub(crate) funclets: Vec<(u32, u32, FuncletKind)>,
    /// `(function, thunk)` for the functions that only forward to another, sorted by function.
    pub(crate) thunks: Vec<(u32, Thunk)>,
    pub(crate) diagnostics: Vec<Diagnostic>,
    pub(crate) stats: Stats,
}

/// A function that only forwards to another (DISCOVERY.md, *Roles*).
#[derive(Clone, Copy, PartialEq, Eq, Hash, Debug)]
pub enum Thunk {
    /// `jmp target`.
    Jump { target: Va },
    /// `add` or `sub` of an immediate to RCX (x86-64) or ECX (Win32), or `lea rcx, [rcx + delta]`,
    /// followed by `jmp target`. The instruction delta does not establish a calling convention
    /// or an RTTI base offset.
    ThisAdjust { target: Va, delta: i32 },
    /// `mov rax, [rcx]; jmp [rax + offset]`: calls the virtual function in slot `offset / 8`
    /// of the object's vtable (MSVC's `vcall` thunk, the target of a pointer to a virtual
    /// member function).
    VirtualCall { offset: u32 },
    /// `jmp rax`: forwards to the address its caller put in `rax`. MSVC's Control Flow Guard
    /// dispatch without the check (`_guard_dispatch_icall_nop`), which an image built with
    /// `/guard:cf` objects but linked without guard tables calls through
    /// `__guard_dispatch_icall_fptr` for every indirect call.
    JumpRax,
}

/// One function of a [`Program`].
#[derive(Clone, Copy)]
pub struct Function<'p> {
    program: &'p Program,
    id: FuncId,
}

impl Program {
    pub fn image_base(&self) -> Va {
        Va(self.image_base)
    }

    pub fn num_functions(&self) -> usize {
        self.funcs.len()
    }

    /// The functions by increasing entry address.
    pub fn functions(&self) -> impl ExactSizeIterator<Item = Function<'_>> + DoubleEndedIterator + Clone {
        (0..self.funcs.len() as u32).map(|i| Function { program: self, id: FuncId::from_u32(i) })
    }

    /// The function with this id. Panics on an id of another program.
    pub fn function(&self, id: FuncId) -> Function<'_> {
        assert!(id.index() < self.funcs.len(), "function id out of range");
        Function { program: self, id }
    }

    /// The function whose entry is `va`.
    pub fn function_at(&self, va: Va) -> Option<FuncId> {
        let rva = u32::try_from(va.0.checked_sub(self.image_base)?).ok()?;
        self.id_of(rva).map(FuncId::from_u32)
    }

    pub(crate) fn id_of(&self, entry: u32) -> Option<u32> {
        self.func_index.find(entry)
    }

    /// Builds the lookup tables of `function_at` and `import_at`.
    pub(crate) fn index(&mut self) {
        self.func_index = KeyIndex::new(self.funcs.iter().map(|f| f.entry));
        self.site_index = KeyIndex::new(self.import_sites.iter().map(|s| s.0));
    }

    /// The functions `id` calls or tail-calls directly, sorted, each once per kind of transfer.
    pub fn callees(&self, id: FuncId) -> &[CallEdge] {
        csr(&self.callee_start, &self.callees, id.index())
    }

    /// The functions that call or tail-call `id` directly.
    pub fn callers(&self, id: FuncId) -> &[CallEdge] {
        csr(&self.caller_start, &self.callers, id.index())
    }

    /// The import (index into `Image::imports()`) that the call or jump instruction at `site`
    /// goes to: through an import slot, through a register proven to hold its loaded value,
    /// or directly to an import stub.
    pub fn import_at(&self, site: Va) -> Option<u32> {
        let rva = u32::try_from(site.0.checked_sub(self.image_base)?).ok()?;
        let at = self.site_index.find(rva)?;
        Some(self.import_sites[at as usize].1)
    }

    /// Every `(call or jump instruction, import index)` pair, by address.
    pub fn import_sites(&self) -> impl ExactSizeIterator<Item = (Va, u32)> + '_ {
        self.import_sites.iter().map(|&(site, import)| (Va(self.image_base + u64::from(site)), import))
    }

    /// Diagnostics of the whole run, by address.
    pub fn diagnostics(&self) -> &[Diagnostic] {
        &self.diagnostics
    }

    pub fn stats(&self) -> &Stats {
        &self.stats
    }

    /// A 64-bit digest of the whole program (every function, block, edge, call, table, name,
    /// call-graph edge and diagnostic address). Equal programs have equal fingerprints; it is
    /// what `discover_stats` prints to compare runs with different thread counts.
    pub fn fingerprint(&self) -> u64 {
        let mut h = Digest(0x243F_6A88_85A3_08D3);
        h.add(self.image_base);
        for f in &self.funcs {
            for v in [f.entry, f.blocks, f.calls, f.tables, f.targets, f.name.0, f.name.1, f.thunk, f.insns] {
                h.add(u64::from(v));
            }
            h.add(u64::from(f.source as u8) | u64::from(f.stage) << 8 | u64::from(f.flags) << 16);
        }
        for b in &self.blocks {
            h.add(u64::from(b.start) | u64::from(b.end()) << 32);
            h.add(u64::from(b.kind() as u8) | u64::from(b.payload) << 8 | u64::from(b.calls_end) << 40);
        }
        for c in &self.calls {
            h.add(u64::from(c.va) | u64::from(c.target) << 32);
        }
        for t in &self.tables {
            h.add(t.table_va);
            h.add(t.entry.base.0);
            let encoding =
                u64::from(t.entry.size) | u64::from(t.entry.signed) << 8 | u64::from(t.entry.shift) << 16;
            h.add(encoding | u64::from(t.truncated) << 24 | u64::from(t.load_va) << 32);
            h.add(u64::from(t.targets_start) | u64::from(t.targets_len) << 32);
            h.add(u64::from(t.jump));
        }
        self.table_targets.iter().for_each(|&t| h.add(u64::from(t)));
        for &(f, parent, kind) in &self.funclets {
            h.add(u64::from(f) | u64::from(parent) << 32);
            h.add(kind as u64);
        }
        for (f, thunk) in &self.thunks {
            let (kind, a, b) = match *thunk {
                Thunk::Jump { target } => (1, target.0, 0),
                Thunk::ThisAdjust { target, delta } => (2, target.0, delta as u64),
                Thunk::VirtualCall { offset } => (3, u64::from(offset), 0),
                Thunk::JumpRax => (4, 0, 0),
            };
            h.add(u64::from(*f) | kind << 32);
            h.add(a);
            h.add(b);
        }
        self.names.bytes().for_each(|b| h.add(u64::from(b)));
        for list in [&self.callee_start, &self.caller_start] {
            list.iter().for_each(|&v| h.add(u64::from(v)));
        }
        for list in [&self.callees, &self.callers] {
            list.iter().for_each(|e| h.add(u64::from(e.0)));
        }
        self.import_sites.iter().for_each(|&(site, import)| h.add(u64::from(site) | u64::from(import) << 32));
        for d in &self.diagnostics {
            h.add(d.va.map_or(u64::MAX, |va| va.0));
            d.code.name().bytes().for_each(|b| h.add(u64::from(b)));
        }
        h.0
    }

    fn va(&self, rva: u32) -> Va {
        Va(self.image_base + u64::from(rva))
    }
}

struct Digest(u64);

impl Digest {
    fn add(&mut self, value: u64) {
        self.0 = (self.0.rotate_left(5) ^ value).wrapping_mul(0x517C_C1B7_2722_0A95);
    }
}

fn csr<'a, T>(starts: &[u32], items: &'a [T], index: usize) -> &'a [T] {
    let start = starts.get(index).copied().unwrap_or(0) as usize;
    let end = starts.get(index + 1).copied().unwrap_or(start as u32) as usize;
    items.get(start..end).unwrap_or(&[])
}

impl<'p> Function<'p> {
    fn rec(&self) -> &'p FuncRec {
        &self.program.funcs[self.id.index()]
    }

    fn next(&self) -> Option<&'p FuncRec> {
        self.program.funcs.get(self.id.index() + 1)
    }

    pub(crate) fn blocks(&self) -> &'p [Block] {
        let end = self.next().map_or(self.program.blocks.len(), |n| n.blocks as usize);
        &self.program.blocks[self.rec().blocks as usize..end]
    }

    pub(crate) fn calls(&self) -> &'p [Call] {
        let end = self.next().map_or(self.program.calls.len(), |n| n.calls as usize);
        &self.program.calls[self.rec().calls as usize..end]
    }

    pub(crate) fn tables(&self) -> &'p [TableRec] {
        let end = self.next().map_or(self.program.tables.len(), |n| n.tables as usize);
        &self.program.tables[self.rec().tables as usize..end]
    }

    fn table_targets(&self, table: &TableRec) -> &'p [u32] {
        let start = self.rec().targets as usize + table.targets_start as usize;
        &self.program.table_targets[start..start + table.targets_len as usize]
    }

    pub fn id(&self) -> FuncId {
        self.id
    }

    pub fn entry(&self) -> Va {
        self.program.va(self.rec().entry)
    }

    /// The raw symbol or export name at the entry, when the image has one. A consumer prints
    /// `sub_<hex>` otherwise.
    pub fn name(&self) -> Option<&'p str> {
        let (start, len) = self.rec().name;
        (len != 0).then(|| &self.program.names[start as usize..(start + len) as usize])
    }

    pub fn source(&self) -> Source {
        self.rec().source
    }

    /// 1 for functions found from the image's own evidence and direct calls, 2 for pointer and
    /// code-reference candidates and what they call, 3 for the gap scan.
    pub fn stage(&self) -> u8 {
        self.rec().stage
    }

    pub fn confidence(&self) -> Confidence {
        let rec = self.rec();
        if rec.stage >= 3 || rec.flags & fflag::ORPHAN != 0 {
            Confidence::Low
        } else if rec.stage == 2 || matches!(rec.source, Source::SharedTail | Source::TailTarget) {
            Confidence::Medium
        } else {
            Confidence::High
        }
    }

    fn has(&self, flag: u16) -> bool {
        self.rec().flags & flag != 0
    }

    /// No path from the entry returns to the caller.
    pub fn is_noreturn(&self) -> bool {
        self.has(fflag::NORETURN)
    }

    /// When the image's exception-handling data lists this function as a funclet: its parent
    /// (the function whose frame it runs on, with that frame's address in `rdx`) and its kind.
    pub fn funclet(&self) -> Option<(FuncId, FuncletKind)> {
        let list = &self.program.funclets;
        let at = list.partition_point(|f| f.0 < self.id.as_u32());
        list.get(at).filter(|f| f.0 == self.id.as_u32()).map(|f| (FuncId::from_u32(f.1), f.2))
    }

    /// When the function only forwards to another (a jump, an adjustor or a `vcall` thunk).
    /// Import thunks are [`Function::thunk_import`].
    pub fn thunk(&self) -> Option<Thunk> {
        let list = &self.program.thunks;
        let at = list.partition_point(|t| t.0 < self.id.as_u32());
        list.get(at).filter(|t| t.0 == self.id.as_u32()).map(|t| t.1)
    }

    /// The import (index into `Image::imports()`) this function forwards to, when the whole
    /// function is one jump through an import slot.
    pub fn thunk_import(&self) -> Option<u32> {
        (self.rec().thunk != NONE).then_some(self.rec().thunk)
    }

    /// A block ends in bytes that do not decode.
    pub fn has_invalid_code(&self) -> bool {
        self.has(fflag::INVALID)
    }

    /// A block ends where control flow could not be followed.
    pub fn has_unknown_flow(&self) -> bool {
        self.has(fflag::UNKNOWN)
    }

    /// An indirect jump is unresolved: the graph may lack blocks.
    pub fn has_unresolved_jump(&self) -> bool {
        self.has(fflag::UNRESOLVED)
    }

    /// A jump leaves the function to an address that is no function entry.
    pub fn has_dangling_exit(&self) -> bool {
        self.has(fflag::DANGLING)
    }

    /// A jump table of the function has a selector bound that the code does not prove; its
    /// extent is a heuristic (`JumpTable::bound_proven` is false in the graph).
    pub fn has_unproven_table(&self) -> bool {
        self.has(fflag::TRUNCATED_TABLE)
    }

    /// Instructions of this function overlap instructions of another one at different
    /// boundaries.
    pub fn overlaps_other(&self) -> bool {
        self.has(fflag::OVERLAP)
    }

    /// The evidence says "function start" whatever jumps lead here (see `docs/internals/DISCOVERY.md`).
    pub fn is_strong(&self) -> bool {
        self.has(fflag::STRONG)
    }

    pub fn num_blocks(&self) -> usize {
        self.blocks().len()
    }

    pub fn num_instructions(&self) -> u32 {
        self.rec().insns
    }

    /// Bytes of code in the function's blocks.
    pub fn code_size(&self) -> u64 {
        self.blocks().iter().map(|b| u64::from(b.end() - b.start)).sum()
    }

    /// The address ranges of the blocks, by address. Adjacent blocks are not merged.
    pub fn block_ranges(&self) -> impl ExactSizeIterator<Item = (Va, Va)> + 'p {
        let program = self.program;
        self.blocks().iter().map(move |b| (program.va(b.start), program.va(b.end())))
    }

    /// Call sites as `(instruction, direct target)`, by address.
    pub fn call_sites(&self) -> impl ExactSizeIterator<Item = (Va, Option<Va>)> + 'p {
        let program = self.program;
        self.calls().iter().map(move |c| (program.va(c.va), c.direct().map(|t| program.va(t))))
    }

    pub fn num_jump_tables(&self) -> usize {
        self.tables().len()
    }

    /// Builds the function's [`FuncGraph`] into `graph`, using `builder` as scratch. Both are
    /// meant to be reused across functions.
    pub fn graph(&self, builder: &mut FuncGraphBuilder, graph: &mut FuncGraph) -> Result<(), FuncGraphError> {
        let program = self.program;
        let va = |rva: u32| program.va(rva);
        builder.begin(self.entry());
        for table in self.tables() {
            let targets: Vec<Va> = self.table_targets(table).iter().map(|&t| va(t)).collect();
            let id = builder.jump_table(Va(table.table_va), table.entry, va(table.load_va), &targets);
            if table.truncated {
                builder.bound_not_proven(id);
            }
        }
        let calls = self.calls();
        let mut call = 0;
        for block in self.blocks() {
            let exit = |payload: u32| (payload != NONE && payload & IMPORT_TAG == 0).then(|| va(payload));
            let end_kind = match block.kind() {
                Kind::Fallthrough => BlockEnd::Fallthrough,
                Kind::Jump => BlockEnd::Jump,
                Kind::CondJump => BlockEnd::CondJump,
                Kind::CondTail => BlockEnd::CondTailCall { target: va(block.payload) },
                Kind::Switch => BlockEnd::Switch { table: FgTable::from_u32(block.payload) },
                Kind::Return => BlockEnd::Return,
                Kind::TailCall => BlockEnd::TailCall { target: exit(block.payload) },
                Kind::FallInto => BlockEnd::FallOut { target: va(block.end()) },
                Kind::CondFallOut => BlockEnd::CondFallOut { target: va(block.end()) },
                Kind::IndirectJump => BlockEnd::IndirectJump,
                Kind::TrapUndefined | Kind::TrapBreak => BlockEnd::Trap,
                Kind::NoReturnCall => BlockEnd::NoReturnCall,
                Kind::Invalid => BlockEnd::Invalid,
                Kind::Unknown | Kind::CondOut => BlockEnd::Unknown,
            };
            let pending = builder.block(va(block.start), va(block.end()), end_kind);
            match block.kind() {
                Kind::Fallthrough => builder.edge(pending, EdgeKind::Fallthrough, va(block.end())),
                Kind::Jump => builder.edge(pending, EdgeKind::Jump, va(block.payload)),
                Kind::CondJump => {
                    builder.edge(pending, EdgeKind::CondTaken, va(block.payload));
                    builder.edge(pending, EdgeKind::CondNotTaken, va(block.end()));
                }
                Kind::CondTail => builder.edge(pending, EdgeKind::CondNotTaken, va(block.end())),
                Kind::CondFallOut => builder.edge(pending, EdgeKind::CondTaken, va(block.payload)),
                Kind::Switch => {
                    if let Some(table) = self.tables().get(block.payload as usize) {
                        for (i, &target) in self.table_targets(table).iter().enumerate() {
                            builder.edge(pending, EdgeKind::SwitchCase(i as u32), va(target));
                        }
                    }
                }
                _ => {}
            }
            let last = block.calls_end as usize;
            while call < last {
                let site = calls[call];
                let noreturn = block.kind() == Kind::NoReturnCall && call + 1 == last;
                builder.call(pending, CallSite { va: va(site.va), target: site.direct().map(va), noreturn });
                call += 1;
            }
        }
        builder.finish(graph)
    }
}

impl std::fmt::Debug for Function<'_> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Function")
            .field("id", &self.id)
            .field("entry", &self.entry())
            .field("name", &self.name())
            .field("source", &self.source())
            .finish_non_exhaustive()
    }
}

/// Exact lookup of a sorted list of distinct `u32` keys (function entries, call sites): the keys
/// in a dense array, and per 4 KiB page of keys the index of its first key, so that a lookup is
/// one table read and a search among the few keys of one page instead of a binary search over
/// the whole program (`function_at` and `import_at` run several times per call site).
#[derive(Clone, Default, PartialEq, Eq, Debug)]
pub(crate) struct KeyIndex {
    keys: Vec<u32>,
    /// `pages[p]`: the index of the first key `>= p << PAGE_BITS`; one more entry at the end.
    pages: Vec<u32>,
}

const PAGE_BITS: u32 = 12;

impl KeyIndex {
    /// `keys` must be sorted and distinct.
    fn new(keys: impl Iterator<Item = u32>) -> KeyIndex {
        let keys: Vec<u32> = keys.collect();
        debug_assert!(keys.windows(2).all(|w| w[0] < w[1]));
        let pages_needed = keys.last().map_or(0, |&last| (last >> PAGE_BITS) as usize + 1);
        let mut pages = Vec::with_capacity(pages_needed + 1);
        let mut at = 0usize;
        for page in 0..=pages_needed {
            let start = (page as u64) << PAGE_BITS;
            while at < keys.len() && u64::from(keys[at]) < start {
                at += 1;
            }
            pages.push(at as u32);
        }
        KeyIndex { keys, pages }
    }

    /// The index of `key`, if it is one of the keys.
    #[inline]
    fn find(&self, key: u32) -> Option<u32> {
        let page = (key >> PAGE_BITS) as usize;
        let (&start, &end) = (self.pages.get(page)?, self.pages.get(page + 1)?);
        let keys = self.keys.get(start as usize..end as usize)?;
        keys.binary_search(&key).ok().map(|i| start + i as u32)
    }
}

#[cfg(test)]
mod key_index_tests {
    use super::KeyIndex;

    #[test]
    fn finds_exactly_the_keys() {
        let keys = [0u32, 5, 4095, 4096, 4097, 20_000, 1 << 20, u32::MAX - 1, u32::MAX];
        let index = KeyIndex::new(keys.iter().copied());
        for (i, &k) in keys.iter().enumerate() {
            assert_eq!(index.find(k), Some(i as u32), "key {k}");
        }
        for k in [1u32, 4094, 4098, 19_999, 20_001, 1 << 21, u32::MAX - 2] {
            assert_eq!(index.find(k), None, "non-key {k}");
        }
        assert_eq!(KeyIndex::new([].into_iter()).find(0), None);
    }
}
