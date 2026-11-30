//! Function interfaces: what a function's callers may assume about it (the sound [`Summary`]) and
//! what to print (the [`Interface`]: parameters, per-call arguments, results). `docs/internals/INTERFACE.md`
//! is the description; it states which facts are proven and which are heuristics (`likely`).
//!
//! The two parts have different standards:
//!
//! - the **summary** over-approximates: `reads` contains every register whose entry value the
//!   function may use, a register outside `writes ∪ clobbers` is proven to hold its entry value at
//!   every return. Callers are lifted with it (through the pipeline's call resolver), so it changes
//!   their IR and must be true;
//! - the **interface** is presentation: it changes no IR and no summary set. Each list says whether
//!   it is proven or `likely`.

mod check;
mod exits;
mod format;
mod narrow;
mod present;
mod reads;

pub use check::check_summary;
pub(crate) use present::snapshot_value;

use fd_core::Va;
use fd_ir::{AbiDesc, Cfg, Function, Inst, IsaDesc, Op, RegClass, RegId, RegSet};

use crate::stack::FrameInfo;

/// How a presentation fact is known.
#[derive(Clone, Copy, PartialEq, Eq, Debug, Default)]
pub enum Evidence {
    /// From the code (or from a library prototype bound by the import's identity).
    #[default]
    Proven,
    /// A heuristic, or name-only evidence: printed with a `likely` mark, never used to change IR.
    Likely,
}

impl Evidence {
    pub fn and(self, other: Evidence) -> Evidence {
        if self == Evidence::Proven && other == Evidence::Proven {
            Evidence::Proven
        } else {
            Evidence::Likely
        }
    }

    pub fn name(self) -> &'static str {
        match self {
            Evidence::Proven => "proven",
            Evidence::Likely => "likely",
        }
    }
}

/// The parameter registers of a function in a compact form, over the ABI's *argument slots*: slot
/// `k` is `abi.int_args[k]` for `k < int_args.len()`, then `abi.vec_args[k - int_args.len()]`.
/// (System V: 6 integer and 8 vector slots; Win64: 4 and 4, sharing positions.)
#[derive(Clone, Copy, PartialEq, Eq, Debug, Default)]
pub struct ParamShape {
    /// Slots that are parameters (including unused ones before a used one of the same sequence).
    pub present: u16,
    /// Present slots that are only `likely` parameters.
    pub likely: u16,
    /// Present slots whose value is used only through its low 32 bits (integer), or as a `float`
    /// (vector).
    pub narrow: u16,
    /// Vector slots used as a `double`.
    pub double: u16,
    /// Incoming stack argument slots of `AbiDesc::stack_slot_bytes` bytes (positions after the register arguments).
    pub stack_slots: u8,
    /// The first IA-32 stack word is presented from a path-local read, not a complete stack list.
    pub first_stack_witness: bool,
    /// Proven IA-32 inputs outside the ABI slots. Bit indices are the IA-32 GPR ids.
    pub custom_gprs: u8,
    /// Stack slots of the list (bit `k`: the slot `k` after the register positions) the function
    /// does not read: unused slots below a read one. A call passes nothing there unless it
    /// stores a value for it.
    pub stack_unread: u32,
    /// The function is variadic: the present slots are its fixed parameters, followed by `...`.
    pub variadic: bool,
    /// Variadic (System V): the function reads the vector argument registers only when `al` is
    /// not zero (its `va_start` saves them under that test, and nothing else uses them).
    pub al_guarded: bool,
    /// Argument slots the summary reads that the list leaves out (passed on unchanged to code
    /// without a summary): the list is "at least these" (`Interface::params_extra`).
    pub extra: u16,
    /// Present integer slots (2 bits at `2k`, the code of [`INT_READ_WIDTHS`]; 0: all): how many
    /// low bits of the parameter the presented list uses (`Param::bits`). Presentation, like the
    /// list: unlike `Summary::read_widths` it does not count what a call without a summary may
    /// read of a register passed on to it. See [`likely_read_bits`].
    pub int_widths: u32,
    /// Present slots whose entry value the function does not use (a position before a used one).
    pub unused: u16,
}

impl ParamShape {
    /// The register of slot `k`.
    pub fn slot_reg(abi: &AbiDesc, k: usize) -> Option<RegId> {
        let ints = abi.int_args.len();
        if k < ints { abi.int_args.get(k).copied() } else { abi.vec_args.get(k - ints).copied() }
    }

    /// The registers of the present slots and the proven custom inputs.
    pub fn registers(&self, abi: &AbiDesc) -> RegSet {
        let mut regs = RegSet::EMPTY;
        for reg in self.custom_registers() {
            regs.insert(reg);
        }
        for k in 0..16 {
            if self.present & (1 << k) != 0
                && let Some(reg) = Self::slot_reg(abi, k)
            {
                regs.insert(reg);
            }
        }
        regs
    }

    /// Physical inputs in register-id order, not source parameter order.
    pub fn custom_registers(&self) -> impl Iterator<Item = RegId> + use<> {
        let mut mask = self.custom_gprs;
        core::iter::from_fn(move || {
            if mask == 0 {
                return None;
            }
            let reg = RegId(mask.trailing_zeros() as u16);
            mask &= mask - 1;
            Some(reg)
        })
    }

    /// The slot of register `reg`, if it is an argument register.
    pub fn slot_of(abi: &AbiDesc, reg: RegId) -> Option<usize> {
        if let Some(k) = abi.int_args.iter().position(|&r| r == reg) {
            return Some(k);
        }
        abi.vec_args.iter().position(|&r| r == reg).map(|k| k + abi.int_args.len())
    }

    /// The present slots in parameter order: System V integer slots then vector slots; Win64 by
    /// position (the integer register of a position before its vector register).
    pub fn ordered(&self, abi: &AbiDesc, out: &mut Vec<usize>) {
        out.clear();
        let ints = abi.int_args.len();
        let has = |k: usize| self.present & (1 << k) != 0;
        if abi.args_share_positions {
            for pos in 0..ints.max(abi.vec_args.len()) {
                if has(pos) {
                    out.push(pos);
                } else if has(ints + pos) {
                    out.push(ints + pos);
                }
            }
        } else {
            out.extend((0..ints + abi.vec_args.len()).filter(|&k| has(k)));
        }
    }

    pub fn count(&self) -> u32 {
        self.present.count_ones() + self.custom_gprs.count_ones() + u32::from(self.stack_slots)
    }
}

/// Whether a physical register input lies outside the ABI's positional arguments.
pub fn is_custom_gpr(isa: &IsaDesc, abi: &AbiDesc, reg: RegId) -> bool {
    isa.ptr_bits == 32
        && isa.name == "x86"
        && reg.index() < 8
        && reg != abi.sp
        && isa.reg(reg).is_some_and(|desc| desc.class == RegClass::Gpr)
        && ParamShape::slot_of(abi, reg).is_none()
}

/// What the function returns, in compact form (for its callers' presentation).
#[derive(Clone, Copy, PartialEq, Eq, Debug, Default)]
pub enum ResultKind {
    /// Not decided (no returning exit, or the exits disagree in a way no rule settles).
    #[default]
    Unknown,
    /// Returns nothing: the primary result registers hold their entry value or a clobbered value
    /// at some returning exit (proven), or a prototype says `void`.
    Void,
    /// Returns the value of `reg`.
    Value,
}

#[derive(Clone, Copy, PartialEq, Eq, Debug, Default)]
pub struct ResultShape {
    pub kind: ResultKind,
    /// The primary result register (`Value`).
    pub reg: Option<RegId>,
    /// The high word of an IA-32 register-pair result, not a scalar type claim.
    pub high: Option<RegId>,
    /// Both IA-32 words are available at every exit; caller use may establish a pair.
    pub pair_candidate: bool,
    /// Width in bits of the returned value (8, 16, 32, 64; 32/64 for a float in a vector register;
    /// the register's width when not narrower).
    pub bits: u16,
    pub evidence: Evidence,
    /// At some exit the result register holds a value another call returned (`return g()`, or a
    /// tail call): a value the callers may not use, the classic false result. Return demand
    /// decides these.
    pub forwarded: bool,
    /// `Value`, `likely`: the register holds a value at every returning exit, but nothing in
    /// the function shows that it was put there for the caller (every exit leaves there a
    /// callee's result or a value the function uses for something else). A candidate only: the
    /// function prints `void` unless a caller reads the register (INTERFACE.md section 3, "The
    /// function's result").
    pub weak: bool,
}

/// What a caller may assume about one function. `Summary::default()` (not `known`) means nothing:
/// callers use the ABI's defaults. Kept small (half a million live at once on a game binary).
#[derive(Clone, Copy, PartialEq, Eq, Debug, Default)]
pub struct Summary {
    pub known: bool,
    /// Registers whose entry value the function may use (the stack pointer is always read and not
    /// listed). Sound: a superset.
    pub reads: RegSet,
    /// Registers that may hold a meaningful new value at a return (results, and anything not
    /// provably preserved or clobbered).
    pub writes: RegSet,
    /// Registers left holding nothing meaningful at every return (premise P1 made a fact).
    pub clobbers: RegSet,
    pub noreturn: bool,
    /// Every returning exit is proven balanced.
    pub balanced: bool,
    /// Presentation-only subset of `writes`: IA-32 callee-saved outputs whose changes are
    /// modeled only because of return loads depending on unknown call stack cleanup.
    /// Bits index the ABI's callee-saved register list in register-id order.
    pub stack_dependent_writes: u8,
    /// Proven bytes the callee pops in addition to the return address. `None` if no
    /// returning exit was proven, or the exits do not establish one common cleanup.
    pub stack_cleanup: Option<u16>,
    /// IA-32 only: a balanced, zero-pop leaf with no escaping stack address, no accesses
    /// through its stack pointer outside its locals, and no other stores or opaque effects.
    pub stack_neutral_leaf: bool,
    /// Bytes of incoming stack arguments the function reads, from the first argument position
    /// (above the return address and the shadow space).
    pub stack_bytes: u32,
    /// Per argument slot ([`ParamShape`] numbering: integer registers, then vector registers;
    /// 2 bits at `2k`): how many low bits of the register's entry value the function may use,
    /// by the code of [`INT_READ_WIDTHS`] / [`VEC_READ_WIDTHS`] (0: all). Sound, like `reads`: the
    /// bit-precise marking proves the other bits matter to nothing a caller can observe. See
    /// [`Summary::read_bits`].
    pub read_widths: u32,
    /// Presentation: the parameter list (`proven` unless marked in `likely`).
    pub params: ParamShape,
    /// Presentation: the result.
    pub result: ResultShape,
    /// Presentation: the kinds of the parameters and the result, and the structures their
    /// pointers reach (`docs/internals/TYPES.md`).
    pub types: crate::types::TypeShape,
}

/// The widths [`Summary::read_widths`] encodes for an integer argument register, by code.
pub const INT_READ_WIDTHS: [u16; 4] = [64, 32, 16, 8];
/// The same for a vector argument register (a `double` or a `float` in the low lane).
pub const VEC_READ_WIDTHS: [u16; 4] = [128, 64, 32, 32];

impl Summary {
    /// Registers the function provably preserves, among `of`.
    pub fn preserved(&self, of: RegSet) -> RegSet {
        of.difference(self.writes).difference(self.clobbers)
    }

    /// Callee-saved outputs retained because their return loads depend on unknown call ESP.
    pub fn stack_dependent_writes(&self, abi: &AbiDesc) -> impl Iterator<Item = RegId> {
        let mask = self.stack_dependent_writes;
        abi.callee_saved
            .iter()
            .take(8)
            .enumerate()
            .filter_map(move |(i, reg)| ((mask >> i) & 1 != 0).then_some(reg))
    }

    /// How many low bits of the entry value of the argument register `reg` the function may use
    /// (the ABI word width for non-argument registers and as the integer upper bound).
    pub fn read_bits(&self, abi: &AbiDesc, reg: RegId) -> u16 {
        let code = |k: usize| if k < 16 { ((self.read_widths >> (2 * k)) & 3) as usize } else { 0 };
        let word = (abi.stack_slot_bytes * 8) as u16;
        match ParamShape::slot_of(abi, reg) {
            Some(k) if k < abi.int_args.len() => INT_READ_WIDTHS[code(k)].min(word),
            Some(k) => VEC_READ_WIDTHS[code(k)],
            None => word,
        }
    }
}

/// The sound sets of code nothing is known about, as the target of a tail call: it may read
/// every register a call may change or must preserve (the stack pointer and the status flags
/// aside: compiled code reads no flag it did not set), and it may leave each register a call may
/// change holding a new value. It preserves the callee-saved registers (premise P1, as an
/// unknown callee) and the state no call changes (`df`, `mxcsr`, the segment bases: premises
/// P2, P3); the status flags are clobbered.
pub fn opaque_summary(isa: &IsaDesc, abi: &AbiDesc) -> Summary {
    let mut reads = abi.call_clobbers.union(abi.callee_saved);
    reads.remove(abi.sp);
    let mut flags = RegSet::EMPTY;
    for reg in reads.iter() {
        if isa.reg(reg).is_some_and(|d| d.class == RegClass::Flag) {
            flags.insert(reg);
        }
    }
    let reads = reads.difference(flags);
    let writes = abi.call_clobbers.difference(flags);
    Summary { known: true, reads, writes, clobbers: flags, ..Summary::default() }
}

/// The first assumption of a tail cycle's fixpoint about each member (INTERFACE.md section 2):
/// it reads nothing, preserves everything and reads as few bits as can be said. Every round
/// only adds to it.
pub fn bottom_summary(noreturn: bool) -> Summary {
    Summary { known: true, noreturn, read_widths: u32::MAX, ..Summary::default() }
}

/// The read-width code of an argument register (`vector` or integer) of which the bits in `mask`
/// matter.
pub(crate) fn width_code(mask: u128, vector: bool) -> u32 {
    let top = 128 - mask.leading_zeros();
    if vector {
        return match top {
            0..=32 => 2,
            33..=64 => 1,
            _ => 0,
        };
    }
    match top {
        0..=8 => 3,
        9..=16 => 2,
        17..=32 => 1,
        _ => 0,
    }
}

/// How many low bits of the integer argument register `reg` the callee of a call likely reads,
/// when that is fewer than its sound width (`Arg::bits` is 0) says: the callee's presented
/// parameter there (`ParamShape::int_widths`: its body uses no more, whatever an unknown callee
/// it passes the register on to may read), or, for a callee nothing is known about and for a
/// parameter its body does not use (a position before a stack parameter, passed on), `prepared`,
/// the width the call site wrote of the register (MSVC's `mov r9b, 1` before a call whose
/// parameter is a `bool`). Presentation only: the argument prints as the low part of its value
/// on a call whose list is itself a decision (likely, or "at least these"), which the
/// likely-facts check takes back.
pub fn likely_read_bits(abi: &AbiDesc, callee: &Callee, reg: RegId, prepared: Option<u16>) -> Option<u16> {
    let k = abi.int_args.iter().position(|&r| r == reg)?;
    match callee {
        Callee::Summary(s, _) if s.known => {
            if s.params.present & (1 << k) == 0 {
                return None;
            }
            if s.params.unused & (1 << k) != 0 {
                return prepared.filter(|&b| matches!(b, 8 | 16));
            }
            // 8 or 16 bits: a 32-bit write zero-extends, so only a byte or a word written leaves
            // other bits of the register in the argument.
            let bits = INT_READ_WIDTHS[((s.params.int_widths >> (2 * k)) & 3) as usize];
            matches!(bits, 8 | 16).then_some(bits)
        }
        Callee::Unknown => prepared.filter(|&b| matches!(b, 8 | 16)),
        _ => None,
    }
}

/// Where an argument or parameter lives.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Loc {
    Reg(RegId),
    /// On the stack: this byte offset from the callee's entry stack pointer.
    Stack(i64),
}

/// The class of a value, as far as the presentation knows it.
#[derive(Clone, Copy, PartialEq, Eq, Debug, Default)]
pub enum ValueClass {
    #[default]
    Int,
    Pointer,
    Float,
}

/// One parameter of a library prototype at its ABI location.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct ProtoParam {
    pub loc: Loc,
    pub bits: u16,
    pub class: ValueClass,
    pub name: &'static str,
}

/// The rule that describes the variadic arguments of a prototype.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum VarRule {
    /// Parameter `.0` is a `printf` format.
    Printf(u8),
    /// Parameter `.0` is a `scanf` format.
    Scanf(u8),
    /// Parameter `.0` is `open`'s flags: with `mask` set, one more integer argument follows.
    OpenFlags(u8, u64),
}

/// A library prototype placed on the ABI, with the register sets of a call to it.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct Proto<'a> {
    pub name: &'static str,
    pub params: &'a [ProtoParam],
    pub variadic: bool,
    pub rule: Option<VarRule>,
    /// The result register and its width and class; `None` for `void`.
    pub result: Option<(RegId, u16, ValueClass)>,
    pub noreturn: bool,
    /// The lifter used this prototype's sets for the call (identity-bound, or a runtime helper);
    /// a name-only prototype serves the presentation only.
    pub lifted: bool,
    /// The sets the call was lifted with (reads without the stack pointer).
    pub reads: RegSet,
    pub writes: RegSet,
    pub clobbers: RegSet,
}

/// What is known about the callee of one call or tail call.
#[derive(Clone, Copy, Debug)]
pub enum Callee<'a> {
    /// Nothing: an indirect call, a member of the caller's own call-graph cycle, an import without
    /// prototype. The call was lifted with the ABI's defaults.
    Unknown,
    /// A function of the image whose summary is published (or a runtime helper with a known
    /// convention). `evidence` is `Likely` when the summary is a name-only assumption.
    Summary(&'a Summary, Evidence),
    /// An import with a prototype (identity of the import), or a runtime helper by name.
    Proto(Proto<'a>, Evidence),
    /// Code of the image whose own summary the function cannot have (INTERFACE.md section 2,
    /// "Exits to code without a summary"): a tail call to a member of the function's own tail
    /// cycle, to a function whose processing failed, or to an address that is no function
    /// entry. The summary gives the sound sets only: an assumption of the cycle's fixpoint
    /// round, or [`opaque_summary`]. The presentation treats the callee as unknown.
    Opaque(&'a Summary),
}

/// The pipeline's answer to "what is called here".
/// Whether the call `call` hands `reg` to a callee that does not read it: a position of its list
/// it does not use, lifted so that the text can show what the caller sets there. The function's
/// own entry value of that register there is no read of it (the sound marking and the summary's
/// check leave it out).
pub fn unread_entry(
    callees: Option<&dyn CalleeFacts>,
    abi: &AbiDesc,
    func: &fd_ir::Function,
    call: Inst,
    reg: RegId,
) -> bool {
    let Some(callees) = callees else { return false };
    if func.op(call) != fd_ir::Op::Call {
        return false;
    }
    let target = func.site(func.inst(call).site()).target;
    match callees.callee(func.inst_va(call), target, false) {
        Callee::Summary(s, _) if s.known => !s.reads.contains(reg) && s.params.registers(abi).contains(reg),
        _ => false,
    }
}

pub trait CalleeFacts {
    /// The callee of the call (`tail`: the tail call) whose instruction is at `site`, with
    /// static target `target`. Must agree with what the call was lifted with.
    fn callee(&self, site: Va, target: Option<Va>, tail: bool) -> Callee<'_>;

    /// Presentation only: for a direct call the facts answer [`Callee::Unknown`] for (the callee
    /// is a member of the caller's own call-graph component, whose summary is computed beside
    /// the caller's), the callee's summary once it is known (a second pass over the program).
    /// The call was lifted with the ABI's defaults and stays so; the summary's parameters say
    /// which of its registers the text shows.
    fn presented(&self, site: Va, target: Va) -> Option<&Summary> {
        let _ = (site, target);
        None
    }
}

/// String literals of the image.
pub trait Strings {
    /// The bytes (without the terminator) of a NUL-terminated string literal in read-only memory
    /// at `va`.
    fn string_at(&self, va: u64) -> Option<&[u8]>;

    /// A bounded, file-backed narrow printf format in nonwritable data. Called only after a
    /// reaching store supplies the address in the prototype's fixed format slot.
    fn printf_format_at(&self, _va: u64) -> Option<&[u8]> {
        None
    }
}

/// What the interface stage is told about the image and the function.
#[derive(Clone, Copy, Default)]
pub struct InterfaceContext<'a> {
    pub callees: Option<&'a dyn CalleeFacts>,
    /// Presentation only: the argument slots (`ParamShape` numbering) to print for the virtual
    /// call at a site, by site (the union of the parameters of the functions it can reach,
    /// CLASSES.md part 2), instead of the prepared-register guess. Changes no sound fact.
    pub virtual_args: &'a [(Va, u16)],
    /// The function's own prototype (its symbol name has one), with how it is bound.
    pub own: Option<(Proto<'a>, Evidence)>,
    /// Discovery proved that the function does not return.
    pub noreturn: bool,
    /// The bytes of a NUL-terminated string literal in read-only memory at an address.
    pub strings: Option<&'a dyn Strings>,
    /// The write and clobber sets the lifter gives a call to an unknown callee (`None`:
    /// `abi.call_site_sets()`).
    pub unknown_call: Option<(RegSet, RegSet)>,
    /// The registers the function's register-form IR may write ([`written_registers`]); a
    /// register outside it holds its entry value everywhere. `None`: not known.
    pub written: Option<RegSet>,
    /// What the callers do with the result registers (a second pass over the program supplies
    /// it).
    pub result_demand: ResultDemands,
    /// The program's compiler keeps a result no caller reads (MSVC without link-time code
    /// generation cannot change a function's interface; gcc and clang drop the computation of
    /// a local function's unused result). Set by the pipeline by the program's compiler family
    /// (`fd_image::Toolchain`), not by its ABI: gcc code on Win64 (mingw) takes the other rule. When set, a
    /// value set for the caller stays the result although every known caller ignores it, and a
    /// weak candidate ([`ResultShape::weak`]) whose callers are not all known prints `void`;
    /// when not, a `likely` value no caller can read prints `void` and a weak candidate with
    /// unknown callers prints its value. Both measured (INTERFACE.md section 5).
    pub weak_unread_void: bool,
    /// Argument slots (`ParamShape` numbering) that every direct caller sets for the function
    /// although the function only passes them on to code without a summary (a second pass over
    /// the program supplies it): `likely` parameters (INTERFACE.md section 3, "Passed-on
    /// parameters").
    pub extra_params: u16,
    /// Run [`check_summary`] on the function as the summary describes it (after the call
    /// snapshots are narrowed, before the returns are); the result is `Interface::check`.
    pub verify: bool,
}

/// The registers a register-form function may change: every `SetReg` target and every register a
/// call or unknown effect writes or clobbers. A register outside this set is never changed by the
/// function itself (its tail callees and unresolved continuations aside).
pub fn written_registers(func: &Function) -> RegSet {
    let mut set = RegSet::EMPTY;
    for block in func.blocks() {
        for inst in func.block_insts(block) {
            let data = func.inst(inst);
            match data.op {
                fd_ir::Op::SetReg => {
                    set.insert(data.reg());
                }
                fd_ir::Op::Call | fd_ir::Op::Unknown => {
                    let site = func.site(data.site());
                    set = set.union(site.writes).union(site.clobbers);
                }
                _ => {}
            }
        }
    }
    set
}

/// One parameter of the function.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct Param {
    pub loc: Loc,
    pub bits: u16,
    pub class: ValueClass,
    pub evidence: Evidence,
    /// The entry value has a use (a parameter can be present and unused: a later one is used).
    pub used: bool,
    pub name: Option<&'static str>,
}

/// A stack argument read from memory at the call rather than from a reaching store's value.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum StackArgLoad {
    /// A frame object (or incoming parameter), at an entry-relative offset.
    Frame { offset: i64, size: u32 },
    /// An IA-32 word at an offset from the call's ESP snapshot.
    CallSpWord { offset: i64 },
}

/// One argument of a call.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct Arg {
    pub loc: Loc,
    /// The value passed: a snapshot operand, or the stored value of a prepared stack argument.
    /// `None`: use `stack_load` if present; otherwise the location is unknown, or the callee
    /// does not read it and the call sets nothing there (printed `__noarg`).
    pub value: Option<Inst>,
    /// A stack slot of the callee's list that the callee does not read.
    pub unread: bool,
    pub stack_load: Option<StackArgLoad>,
    /// The prepared stack-argument store this argument claims.
    pub store: Option<Inst>,
    /// The store may be left out of the statement list (see INTERFACE.md, "Prepared stores").
    pub store_removable: bool,
    pub name: Option<&'static str>,
    /// How many low bits of the register the callee may read ([`Summary::read_bits`]); 0 when
    /// nothing narrower than the register is proven, and for stack arguments.
    pub bits: u16,
    /// When `bits` is 0: how many it likely reads ([`likely_read_bits`]); 0 when nothing
    /// narrower is likely either.
    pub likely_bits: u16,
}

/// What the callee of a call is, for the presentation.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum CalleeKind {
    Summary,
    Proto,
    Unknown,
}

/// The arguments and results of one call or tail call.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct CallArgs {
    pub call: Inst,
    pub tail: bool,
    pub target: Option<Va>,
    pub callee: CalleeKind,
    /// `Interface::args[args.0 .. args.0 + args.1]`: the arguments every analysis reads.
    pub args: (u32, u32),
    /// The arguments the text shows: `args`, or for a `presented` call its callee's parameters
    /// (`Interface::shown_args`). `evidence` and `open` describe these.
    pub shown: (u32, u32),
    /// Index of the first variadic argument, when the callee is variadic.
    pub variadic_from: Option<u32>,
    pub evidence: Evidence,
    /// Result registers the function uses (`x = f(...)`), primary first. A known IA-32
    /// register-pair result records both registers, even when a word is unused.
    pub results: [Option<RegId>; 2],
    /// Result registers whose value is used other than by being returned unchanged.
    pub semantic: RegSet,
    /// Those of `semantic` used only as `likely` arguments of other calls.
    pub likely_use: RegSet,
    /// The call's result flows to this function's own result (`return f(...)`, a tail call).
    pub forwards_result: bool,
    /// What the function does with each of the callee's possible result registers (the ABI's
    /// first integer, first vector and IA-32 second integer register, in that order), whatever the callee's
    /// printed result is: return demand reads these, so that a caller that reads `xmm0` after
    /// a call is a use of the callee's `double` even when the callee prints `rax`.
    pub result_use: [ResultUse; 3],
    /// Argument slots the callee reads beyond its printed parameters (its list is "at least
    /// these") that this call sets for it: a value defined only for this call (a constant, or a
    /// value whose only use is this snapshot). Printed as `likely` arguments; return demand's
    /// second pass makes such a slot a parameter of the callee when every direct call sets it.
    pub extra_passed: u16,
    /// Of the same slots, those the call holds a constant in that `extra_passed` cannot place
    /// after a change of the register (the caller's own `xor ecx, ecx` before its first call
    /// looks like this, and so does a constant still there from `rep stos`). Return demand
    /// counts such a call as setting the slot when another direct call sets it.
    pub extra_constant: u16,
    /// Of the same slots, those that hold a value (no constant) the code put there again after
    /// the last call or effect that changed the register, without the call being its only use
    /// (`lea rdx, [rbp+0x17]` of an address an earlier call took too).
    pub extra_set_again: u16,
    /// Of the same slots, those that hold none of these: a value the function made (no leftover of
    /// the register: not its entry value, nor what a call left there) that the two rules above
    /// cannot tie to this call (a value with other uses, one made in another block). Return
    /// demand takes such a call as no evidence against the slot where the program's compiler
    /// compiles each function for callers it cannot see (`demand::passed_on_params`).
    pub extra_prepared: u16,
    /// Of the same slots (the integer ones), those that hold the function's own entry value of
    /// an integer argument register, unchanged or through copies of its low bits (`mov ebx,
    /// edx` … `mov edx, ebx`): four bits per slot, the function's slot plus one in the low three
    /// (zero for none), the fourth set when the value never left its own register.
    /// A callee that gains the slot as a passed-on parameter gives the function its own
    /// (`demand::passed_on_params`, to a fixpoint).
    pub extra_forwards: u32,
    /// The callee's list is "at least these" (`ParamShape::extra`): it may read argument
    /// registers this call does not print. Also set for a `presented` call (lifted with the
    /// ABI's defaults), or for an IA-32 prototype whose variadic stack tail is unknown.
    pub open: bool,
    /// For a direct call of an unknown callee: the integer argument slots the call sets for it (a
    /// constant that is no leftover, or a value made for the call alone): what a presented list
    /// adds after the callee's parameters (`demand::presented_differs` reads it).
    pub set_slots: u16,
    /// The text shows the callee's parameters from its summary ([`CalleeFacts::presented`]);
    /// the call was lifted without it (`callee` is `Unknown`, `args` the guessed list).
    pub presented: bool,
    /// The list is the prepared-prefix guess of a callee nothing is known about.
    pub guessed: bool,
}

/// What a caller does with one result register of a callee after the call, strongest last.
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Debug, Default)]
pub enum ResultUse {
    /// Nothing reads it.
    #[default]
    None,
    /// Returned unchanged (in the same register), or a tail call: the caller's callers decide.
    Forwarded,
    /// Something may read it, but no instruction of the caller computes with it: a `likely`
    /// argument, or a snapshot entry of a call whose callee may read it (premise P1: an unknown
    /// callee reads every argument register).
    Likely,
    /// Computed with, stored, tested, passed as a proven argument.
    Semantic,
}

/// The function's result as printed.
#[derive(Clone, Copy, PartialEq, Eq, Debug, Default)]
pub struct FuncResult {
    pub shape: ResultShape,
    /// On IA-32, every modeled return writes through the incoming first stack word and
    /// leaves that same pointer in EAX. This describes storage flow, not a source signature.
    pub returns_written_stack_pointer: bool,
    /// The decision came from the function's own prototype.
    pub from_prototype: bool,
    /// Return demand changed the decision (`InterfaceContext::result_demand`).
    pub by_demand: bool,
    /// A second result register that holds a value computed for the result, printed alongside
    /// the first (presentation only; the summary's shape names one).
    pub also: Option<RegId>,
    /// The function prints `void` (`likely`) although `candidate.reg` holds a value at every
    /// returning exit: a weak candidate ([`ResultShape::weak`]) that no known caller reads.
    /// Callers see the candidate (`Summary::result`): one that reads the register prints the
    /// value, and return demand then prints it here too.
    pub candidate: Option<ResultShape>,
    /// The printed `likely` value rests on a constant beside a call's result: return demand
    /// prints `void` when every caller is known and none reads the register.
    pub unused_voids: bool,
}

/// Return demand of the ABI's primary integer and vector result registers and, on IA-32,
/// the high word of an integer result pair.
#[derive(Clone, Copy, PartialEq, Eq, Debug, Default)]
pub struct ResultDemands {
    pub int: ResultDemand,
    pub vec: ResultDemand,
    pub high: ResultDemand,
}

/// What the callers do with a function's result register (INTERFACE.md, "Return demand"): known
/// only once every caller has been analysed.
#[derive(Clone, Copy, PartialEq, Eq, Debug, Default)]
pub enum ResultDemand {
    /// Not computed, or some callers are not known (exported, address taken, indirect calls).
    #[default]
    Unknown,
    /// Every caller is known and none uses the result register after the call (passing it on
    /// unchanged as its own result counts as the use its own callers make).
    Unused,
    /// Some caller uses it, as far as `likely` arguments go.
    Used,
    /// Some caller uses it in its own computation.
    UsedProven,
}

/// `Interface::params_extra_why`: an indirect call.
pub const EXTRA_INDIRECT_CALL: u8 = 1;
/// A direct call of a function without a summary (in the caller's own call-graph cycle, an
/// import without a prototype).
pub const EXTRA_CALL: u8 = 2;
/// A tail call (through a pointer, or of code without a summary).
pub const EXTRA_TAIL_CALL: u8 = 4;
/// An unresolved jump.
pub const EXTRA_JUMP: u8 = 8;
/// Anything else (through a merge the analysis does not follow).
pub const EXTRA_OTHER: u8 = 16;

/// Everything the presentation knows about one function. Reused across functions.
#[derive(Clone, Debug, Default)]
pub struct Interface {
    pub params: Vec<Param>,
    pub variadic: bool,
    /// See [`ParamShape::al_guarded`].
    pub al_guarded: bool,
    /// Evidence for the parameter list as a whole: proven when no parameter is `likely` and no
    /// register the function reads could be a parameter the rules did not prove or exclude.
    pub params_evidence: Evidence,
    /// The argument registers the summary reads that the list leaves out (not a variadic
    /// function's): the list is complete only when this is empty. They reach code without a
    /// summary unchanged (`params_extra_why`).
    pub params_extra: RegSet,
    /// Where the registers of `params_extra` go: `EXTRA_*` bits.
    pub params_extra_why: u8,
    pub result: FuncResult,
    /// Callees not yet known to return a pair. If all do, this function returns a pair too.
    pub pair_dependencies: Vec<Va>,
    /// By instruction id (the order of the walk over the blocks).
    pub calls: Vec<CallArgs>,
    pub args: Vec<Arg>,
    /// Snapshot registers a callee with stack-dependent outputs may read, separate from its parameters.
    pub call_register_inputs: Vec<(Inst, RegSet)>,
    /// Notes for the header (rule decisions worth showing).
    pub notes: Vec<&'static str>,
    /// With `InterfaceContext::verify`: the first violation [`check_summary`] found.
    pub check: Option<String>,
    /// Constants of pointer width used as values (stored, passed, returned, compared), not as
    /// a call target or a memory address: sorted, distinct. The pipeline takes those that are
    /// function entries as address-taken functions (their callers are not all known).
    pub addresses: Vec<u64>,
}

impl Interface {
    pub fn clear(&mut self) {
        self.params.clear();
        self.variadic = false;
        self.al_guarded = false;
        self.params_evidence = Evidence::Proven;
        self.params_extra = RegSet::EMPTY;
        self.params_extra_why = 0;
        self.result = FuncResult::default();
        self.pair_dependencies.clear();
        self.calls.clear();
        self.args.clear();
        self.call_register_inputs.clear();
        self.notes.clear();
        self.check = None;
        self.addresses.clear();
    }

    /// The arguments the text shows of `call` (`CallArgs::shown`).
    pub fn shown_args(&self, call: &CallArgs) -> &[Arg] {
        let (start, len) = (call.shown.0 as usize, call.shown.1 as usize);
        self.args.get(start..start + len).unwrap_or(&[])
    }

    pub fn call_args(&self, call: &CallArgs) -> &[Arg] {
        let (start, len) = (call.args.0 as usize, call.args.1 as usize);
        self.args.get(start..start + len).unwrap_or(&[])
    }

    pub fn call(&self, inst: Inst) -> Option<&CallArgs> {
        self.calls.iter().find(|c| c.call == inst)
    }

    /// Re-reads the argument values after a simplification of `func` (which may have replaced a
    /// snapshot operand by an equal value); drops calls that are gone. `frame` must be up to date.
    pub fn refresh(&mut self, func: &Function, frame: &FrameInfo) {
        self.calls.retain(|call| func.inst_block(call.call).is_some());
        self.call_register_inputs.retain(|&(call, _)| func.inst_block(call).is_some());
        for call in &self.calls {
            let (start, len) = (call.args.0 as usize, call.args.1 as usize);
            for arg in self.args.get_mut(start..start + len).unwrap_or(&mut []) {
                arg.value = match (arg.loc, arg.store) {
                    // (A position the callee does not read that the call does not set stays
                    // without a value.)
                    (Loc::Reg(_), _) if arg.unread && arg.value.is_none() => None,
                    (Loc::Reg(reg), _) => present::snapshot_value(func, call.call, reg),
                    (Loc::Stack(_), Some(store)) => {
                        frame.stack_args.iter().find(|a| a.store == store).map(|a| a.value)
                    }
                    // (A tail call's slot the function did not write: its own entry load.)
                    (Loc::Stack(_), None) => arg.value.filter(|&v| func.inst_block(v).is_some()),
                };
            }
        }
    }
}

/// Counters of one run.
#[derive(Clone, Copy, PartialEq, Eq, Debug, Default)]
pub struct InterfaceStats {
    /// Return-snapshot operands removed (registers preserved or clobbered by the summary).
    pub return_operands_removed: u32,
    /// Call-snapshot operands removed at calls of variadic callees (`al`, format strings).
    pub variadic_operands_removed: u32,
    /// Tail-call snapshot operands removed: registers the tail callee overwrites unread.
    pub tail_operands_removed: u32,
    pub calls: u32,
    pub calls_summary: u32,
    pub calls_proto: u32,
    pub calls_unknown: u32,
    /// Calls whose argument list is proven.
    pub calls_proven: u32,
    pub changed: bool,
}

/// Reusable buffers: one per worker thread.
#[derive(Default)]
pub struct InterfaceScratch {
    pub(crate) cfg: Cfg,
    exits: exits::ExitScratch,
    reads: reads::Relevance,
    present: present::PresentScratch,
    narrow: narrow::NarrowScratch,
    dead: crate::dead::DeadScratch,
}

impl InterfaceScratch {
    pub fn new() -> Self {
        Self::default()
    }
}

/// Computes the summary and the interface of `func` (SSA form, after the stack stage), then
/// narrows its `Return` snapshots to the registers the summary says a caller can read (`writes`,
/// and the stack pointer where it was kept).
pub fn analyze_interface(
    func: &mut Function,
    abi: &AbiDesc,
    ctx: &InterfaceContext,
    frame: &FrameInfo,
    summary: &mut Summary,
    out: &mut Interface,
    scratch: &mut InterfaceScratch,
) -> InterfaceStats {
    out.clear();
    *summary = Summary::default();
    let mut stats = InterfaceStats::default();
    if func.terminator(func.entry()).is_none() {
        return stats;
    }
    let s = scratch;
    let t = fd_core::phase!("interface.cfg");
    s.cfg.compute(func);
    drop(t);
    let t = fd_core::phase!("interface.variadic");
    stats.variadic_operands_removed = narrow::narrow_variadic_calls(func, &s.cfg, abi, ctx, &mut s.narrow);
    drop(t);
    let t = fd_core::phase!("interface.tails");
    stats.tail_operands_removed = narrow::narrow_tail_calls(func, &s.cfg, abi, ctx, &mut s.narrow);
    if stats.tail_operands_removed > 0 {
        crate::dead::remove_dead_values(func, &s.cfg, &mut s.dead);
    }
    drop(t);
    let t = fd_core::phase!("interface.exits");
    let exits = exits::classify(func, &s.cfg, abi, ctx, frame, &mut s.exits);
    drop(t);
    summary.known = true;
    summary.writes = exits.writes;
    if !exits.stack_dependent_writes.is_empty() {
        for (i, reg) in abi.callee_saved.iter().take(8).enumerate() {
            if exits.stack_dependent_writes.contains(reg) {
                summary.stack_dependent_writes |= 1 << i;
            }
        }
    }
    summary.clobbers = exits.clobbers;
    summary.noreturn = ctx.noreturn;
    summary.balanced = frame.balanced;
    summary.stack_cleanup = stack_cleanup(func, ctx, &exits, frame);
    summary.stack_neutral_leaf =
        frame.local_stack_leaf && summary.balanced && summary.stack_cleanup == Some(0);
    summary.stack_bytes = stack_bytes(abi, frame);
    let t = fd_core::phase!("interface.reads");
    s.reads.sound(func, &s.cfg, abi, ctx, summary.writes, exits.has_ijump);
    summary.reads =
        s.reads.read_set(func, abi, exits.has_ijump).union(reads::passed_on_unchanged(func, abi, ctx, frame));
    if !exits.has_ijump {
        summary.read_widths = s.reads.read_widths(func, abi);
    }
    drop(t);
    let t = fd_core::phase!("interface.present");
    present::present(
        func,
        &s.cfg,
        abi,
        ctx,
        frame,
        &exits,
        summary,
        out,
        &mut s.reads,
        &mut s.present,
        &mut stats,
    );
    drop(t);
    let _t = fd_core::phase!("interface.rest");
    if ctx.verify {
        out.check = check_summary(func, abi, ctx, frame, summary).err();
    }
    value_addresses(func, &mut out.addresses);
    stats.return_operands_removed =
        narrow::narrow_returns(func, &s.exits.exits, summary.writes, abi.sp, &mut s.narrow);
    stats.changed =
        stats.return_operands_removed + stats.variadic_operands_removed + stats.tail_operands_removed > 0;
    stats
}

/// See [`Interface::addresses`].
fn value_addresses(func: &Function, out: &mut Vec<u64>) {
    let ptr = func.isa().ptr_ty();
    for block in func.blocks() {
        for inst in func.block_insts(block) {
            let op = func.op(inst);
            let mut note = |i: usize, arg: Inst| {
                let as_target = matches!(op, Op::Call | Op::TailCall | Op::IndirectJump) && i == 0;
                // The checked write has only an address, binary32 bits, and a predicate.
                let as_address = matches!(op, Op::Load | Op::StoreCheckedIf) || (op == Op::Store && i == 0);
                if as_target || as_address || func.ty(arg) != ptr {
                    return;
                }
                if let Some(c) = func.const_u64(arg)
                    && c != 0
                {
                    out.push(c);
                }
            };
            for (i, &arg) in func.args(inst).iter().enumerate() {
                note(i, arg);
            }
        }
        // The block arguments of the terminator's edges.
        for edge in func.block_succs(block) {
            for &arg in func.edge_args(edge) {
                if func.ty(arg) == ptr
                    && let Some(c) = func.const_u64(arg)
                    && c != 0
                {
                    out.push(c);
                }
            }
        }
    }
    out.sort_unstable();
    out.dedup();
}

/// Join cleanup over every returning exit. The stack stage proves the post-return height
/// for each `ret`, and proves the pre-transfer height is the entry height for each tail call.
fn stack_cleanup(
    func: &Function,
    ctx: &InterfaceContext,
    exits: &exits::Exits,
    frame: &FrameInfo,
) -> Option<u16> {
    if exits.has_ijump {
        return None;
    }
    let mut count = 0;
    let mut cleanup = None;
    for exit in frame.exits.iter().filter(|exit| func.inst_block(exit.inst).is_some()) {
        let site = func.site(func.inst(exit.inst).site());
        let pop = if exit.tail_call {
            if func.isa().ptr_bits != 32 || site.target.is_none() {
                return None;
            }
            // Only a published machine summary can prove cleanup here, not a prototype
            // or the Opaque assumption for an unpublished target (including a tail cycle).
            let Callee::Summary(callee, Evidence::Proven) =
                ctx.callees?.callee(func.inst_va(exit.inst), site.target, true)
            else {
                return None;
            };
            if !callee.known {
                return None;
            }
            if callee.noreturn {
                continue;
            }
            callee.stack_cleanup?
        } else {
            site.return_pop
        };
        if exit.balance != crate::stack::Balance::Balanced {
            return None;
        }
        count += 1;
        if cleanup.replace(pop).is_some_and(|other| other != pop) {
            return None;
        }
    }
    if count == exits.returning { cleanup } else { None }
}

/// Bytes of incoming stack arguments read: from the first argument position to the end of the
/// highest input.
fn stack_bytes(abi: &AbiDesc, frame: &FrameInfo) -> u32 {
    let first = i64::from(abi.return_address_bytes) + i64::from(abi.shadow_space);
    frame
        .inputs
        .iter()
        .filter(|input| input.offset >= first)
        .map(|input| input.offset + i64::from(input.size) - first)
        .max()
        .map_or(0, |end| end.clamp(0, i64::from(u32::MAX)) as u32)
}
