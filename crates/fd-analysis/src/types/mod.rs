//! Type recovery: what each value of a function is (an integer, a pointer, a float), which
//! structures its pointers reach and where their fields are. `docs/internals/TYPES.md` is the description.
//!
//! Everything here is **presentation**: it changes no IR and no sound summary set. The emitter
//! keeps the text exact whatever the types say (it prints the conversions a declared type needs),
//! and a structure field prints as `p->field` only where the declaration makes it byte-exact.
//! Evidence is kept as in the interface stage: a kind read from the code (a value used as an
//! address, an operand of float operations) or from a prototype bound by identity is proven; a
//! name-only prototype gives `likely` kinds; a recovered structure layout is always `likely`.
//!
//! - [`analyze_types`]: one function, after the interface stage; fills [`Types`] and the compact
//!   [`TypeShape`] of the function's [`Summary`](crate::interface::Summary) that its callers read.
//! - [`unify`]: the whole-program pass that merges the structures of connected functions.

mod flow;
mod infer;
mod shapes;
pub mod unify;
mod vcalls;

use fd_core::Va;
use fd_ir::Inst;

use crate::interface::Evidence;

pub use infer::{TypeScratch, analyze_types};

/// What a value is, as far as the code shows.
#[derive(Clone, Copy, PartialEq, Eq, Debug, Default, PartialOrd, Ord, Hash)]
#[repr(u8)]
pub enum Kind {
    /// Nothing is known (no use says anything, or the uses disagree).
    #[default]
    Unknown = 0,
    /// An integer: used in integer operations only, or a conflict resolved to the integer type.
    Int = 1,
    /// An address: used as the address of a memory access (directly, or as the base of pointer
    /// arithmetic), or passed where a pointer is expected.
    Ptr = 2,
    /// A float of the value's width (32 or 64 bits).
    Float = 3,
}

impl Kind {
    fn from_bits(bits: u32) -> Kind {
        match bits & 3 {
            1 => Kind::Int,
            2 => Kind::Ptr,
            3 => Kind::Float,
            _ => Kind::Unknown,
        }
    }

    pub fn name(self) -> &'static str {
        match self {
            Kind::Unknown => "unknown",
            Kind::Int => "int",
            Kind::Ptr => "pointer",
            Kind::Float => "float",
        }
    }
}

/// The identity of a recovered structure: the function that first saw it (its *owner*, by entry
/// address) and an index within that function: the argument slot of a parameter (0..16),
/// [`Tag::RESULT_INDEX`] for its result, [`Tag::LOCAL_BASE`]` + n` for the `n`-th other base.
/// A tag whose owner is 0 names the library record of that index in [`Records`].
/// Deterministic for any thread count, and stable under changes elsewhere in the program.
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Debug, Default)]
pub struct Tag(pub u64);

impl Tag {
    pub const NONE: Tag = Tag(0);
    pub const RESULT_INDEX: u16 = 16;
    pub const LOCAL_BASE: u16 = 32;

    /// `None` when the address does not fit 48 bits (no x86-64 or AArch64 image address does).
    pub fn new(owner: Va, index: u16) -> Option<Tag> {
        (owner.0 != 0 && owner.0 < 1 << 48).then_some(Tag(owner.0 << 16 | u64::from(index)))
    }

    pub fn library(record: u32) -> Tag {
        Tag(u64::from(record) + 1)
    }

    /// The layout of C++ class number `class` of the class model (`fd-classes`): every method,
    /// constructor and destructor of the class describes it (CLASSES.md part 2). No function or
    /// library tag has bit 63 set.
    pub fn class(class: u32) -> Tag {
        Tag(1 << 63 | u64::from(class))
    }

    /// The class this tag names, for a [`Tag::class`] tag.
    pub fn class_id(self) -> Option<u32> {
        (self.0 >> 63 == 1).then_some(self.0 as u32)
    }

    pub fn is_none(self) -> bool {
        self.0 == 0
    }

    /// The owner function (0 for a library record or a class).
    pub fn owner(self) -> Va {
        if self.class_id().is_some() { Va(0) } else { Va(self.0 >> 16) }
    }

    pub fn index(self) -> u16 {
        self.0 as u16
    }

    /// The library record this tag names.
    pub fn record(self) -> Option<u32> {
        (self.0 != 0 && self.0 >> 16 == 0).then(|| (self.0 - 1) as u32)
    }

    /// A tag of a structure some function owns (neither a library record nor a class).
    pub fn is_local(self) -> bool {
        self.0 >> 16 != 0 && self.class_id().is_none()
    }
}

/// The type facts a function publishes for its callers (part of its `Summary`), over the ABI's
/// argument slots (`ParamShape` numbering: the integer argument registers, then the vector ones).
#[derive(Clone, Copy, PartialEq, Eq, Debug, Default)]
pub struct TypeShape {
    /// Two bits per slot: the [`Kind`] of the parameter in that slot.
    pub kinds: u32,
    /// Slots whose integer parameter is used as a signed number.
    pub signed: u16,
    /// Slots whose kind is only `likely` (name evidence).
    pub likely: u16,
    pub result: Kind,
    pub result_signed: bool,
    pub result_likely: bool,
    /// Integer slots whose pointee the function reads or writes pointer-sized values in (at constant
    /// offsets, itself or through the callees it passes the pointer to): for the class flow,
    /// what a caller's frame slot, field or global passed there may receive or give.
    pub points: u8,
    /// Of them, the slots whose pointee it writes (a callee storing there gives its callers'
    /// cells what it stores).
    pub writes: u8,
    /// The structure a pointer parameter in integer slot `k` points to (`Tag::NONE`: none).
    pub tags: [Tag; 6],
    /// The structure a pointer result points to.
    pub result_tag: Tag,
}

impl TypeShape {
    pub fn kind(&self, slot: usize) -> Kind {
        if slot >= 16 { Kind::Unknown } else { Kind::from_bits(self.kinds >> (2 * slot)) }
    }

    pub fn set_kind(&mut self, slot: usize, kind: Kind) {
        if slot < 16 {
            self.kinds = (self.kinds & !(3 << (2 * slot))) | ((kind as u32) << (2 * slot));
        }
    }

    pub fn tag(&self, slot: usize) -> Tag {
        self.tags.get(slot).copied().unwrap_or(Tag::NONE)
    }
}

/// The type of one value (or parameter, or result).
#[derive(Clone, Copy, PartialEq, Eq, Debug, Default)]
pub struct ValueType {
    pub kind: Kind,
    /// An integer read as signed by its uses.
    pub signed: bool,
    pub evidence: Evidence,
    /// A pointer to the structure `Types::views[pointee]`.
    pub pointee: Option<u32>,
}

impl ValueType {
    pub const UNKNOWN: ValueType =
        ValueType { kind: Kind::Unknown, signed: false, evidence: Evidence::Proven, pointee: None };
}

/// One field of a recovered structure: an access of `bits` bits at `offset`.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct Field {
    pub offset: u32,
    pub bits: u16,
    /// What every access reads or writes there (`Unknown` when they disagree or say nothing).
    pub kind: Kind,
    pub read: bool,
    pub written: bool,
    /// The field holds a pointer to the structure `Types::views[pointee]`.
    pub pointee: Option<u32>,
    /// The library record's name for the field.
    pub name: Option<&'static str>,
}

/// A run of elements indexed at run time through a base: `base + i * stride + offset`.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct ArrayAccess {
    pub offset: i64,
    pub stride: u32,
    pub bits: u16,
}

/// The structure a pointer reaches, as one function sees it (its *view*): the fields this
/// function accesses. Other functions add theirs to the same tag ([`unify`]).
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct StructView {
    pub tag: Tag,
    /// `Types::fields[fields.0 .. fields.0 + fields.1]`, sorted by offset, then width.
    pub fields: (u32, u32),
    /// `Types::arrays[..]`, sorted.
    pub arrays: (u32, u32),
    /// Size in bytes when known (a library record), else 0.
    pub size: u32,
}

/// A connection the whole-program pass resolves: the structure `tag` is what parameter `slot`
/// (or the result, `slot == RESULT_SLOT`) of the function at `callee` points to. Recorded where
/// the callee's facts were not known (a call inside the caller's own call-graph cycle).
#[derive(Clone, Copy, PartialEq, Eq, Debug, PartialOrd, Ord)]
pub struct Link {
    pub tag: Tag,
    pub callee: Va,
    pub slot: u8,
}

pub const RESULT_SLOT: u8 = 0xff;

/// The function stores to at least two fields of its first parameter's structure and reads
/// none of them.
pub const FIRST_WRITE_ONLY: u8 = 1;
/// The function's result has the structure of its first parameter (it returns the object).
pub const FIRST_RETURNED: u8 = 2;

/// The object a function passes as the first argument of a direct call, named so that the
/// whole-program pass can tell when two callees receive the same object (TYPES.md section 3b).
#[derive(Clone, Copy, PartialEq, Eq, Debug, PartialOrd, Ord, Hash)]
pub enum ObjectKey {
    /// The object at this offset from the entry stack pointer in the function's own frame.
    Frame(i32),
    /// The object at `offset` (not 0) inside the structure `tag`.
    Member { tag: Tag, offset: u32 },
    /// The object at this address of the image.
    Global(Va),
    /// What a pointer with the structure `tag` points to (recorded where the callee's own
    /// parameter has no structure, or its facts were not known).
    Struct(Tag),
}

/// `key` is passed as the first argument of a direct call of the function at `callee`.
#[derive(Clone, Copy, PartialEq, Eq, Debug, PartialOrd, Ord)]
pub struct ObjectPass {
    pub key: ObjectKey,
    pub callee: Va,
}

/// Counters of one function.
#[derive(Clone, Copy, PartialEq, Eq, Debug, Default)]
pub struct TypeStats {
    pub pointer_values: u32,
    pub float_values: u32,
    pub signed_values: u32,
    /// Classes with conflicting evidence resolved to integers.
    pub conflicts: u32,
    pub views: u32,
    pub fields: u32,
    /// Views whose tag came from a callee (bottom-up unification).
    pub adopted: u32,
    pub library_views: u32,
    /// Steensgaard rounds that changed something.
    pub field_rounds: u32,
    /// `this` has its class's layout (by the function's roles); views of a class layout.
    pub this_typed: u32,
    pub class_views: u32,
    /// Virtual calls, those whose receiver's class is known, and those with a proven receiver.
    pub vcalls: u32,
    pub vcalls_class: u32,
    pub vcalls_exact: u32,
    /// Views whose class the whole-program flow gave (`TypeContext::flow`).
    pub flow_views: u32,
    /// The virtual calls whose object has no class, by where the object comes from
    /// ([`Origin`]).
    pub untyped_receivers: [u32; Origin::COUNT],
}

/// Where a value comes from, as the counters of untyped virtual call receivers say it.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Origin {
    Parameter,
    /// A block parameter (a merge of values, a loop variable).
    Merge,
    DirectResult,
    VirtualResult,
    IndirectResult,
    /// A load from a constant address.
    Global,
    /// A load from the frame.
    Stack,
    /// A load at a computed address (an array element, a container's slot).
    Element,
    /// A load at a constant offset of an object with a structure view, or without one.
    FieldOfTyped,
    Field,
    Other,
}

impl Origin {
    pub const COUNT: usize = 11;
    pub const ALL: [Origin; Origin::COUNT] = [
        Origin::Parameter,
        Origin::Merge,
        Origin::DirectResult,
        Origin::VirtualResult,
        Origin::IndirectResult,
        Origin::Global,
        Origin::Stack,
        Origin::Element,
        Origin::FieldOfTyped,
        Origin::Field,
        Origin::Other,
    ];

    pub fn name(self) -> &'static str {
        match self {
            Origin::Parameter => "parameter",
            Origin::Merge => "merge",
            Origin::DirectResult => "direct-call result",
            Origin::VirtualResult => "virtual-call result",
            Origin::IndirectResult => "indirect-call result",
            Origin::Global => "global",
            Origin::Stack => "stack slot",
            Origin::Element => "computed address",
            Origin::FieldOfTyped => "field of a structure",
            Origin::Field => "field of an untyped object",
            Origin::Other => "other",
        }
    }
}

/// Everything the type stage found in one function. Instruction ids refer to the function after
/// `analyze`. Reused across functions.
#[derive(Clone, Debug, Default)]
pub struct Types {
    /// Values with a type worth printing (pointers, floats, signed integers), sorted by id.
    pub values: Vec<(Inst, ValueType)>,
    /// One per `Interface::params` entry, in order.
    pub params: Vec<ValueType>,
    pub result: ValueType,
    /// The sign evidence of the returned integer values: `Some(true)` signed, `Some(false)`
    /// unsigned (or both), `None` none either way.
    pub result_sign: Option<bool>,
    pub views: Vec<StructView>,
    pub fields: Vec<Field>,
    pub arrays: Vec<ArrayAccess>,
    /// Pairs of tags this function found to be one structure (a value that reaches two callees'
    /// structures); the first is the one it prints.
    pub merges: Vec<(Tag, Tag)>,
    pub links: Vec<Link>,
    /// The objects passed as first arguments of direct calls, sorted.
    pub passes: Vec<ObjectPass>,
    /// What the function does with the structure of its first parameter ([`FIRST_WRITE_ONLY`],
    /// [`FIRST_RETURNED`]).
    pub first_role: u8,
    /// Per direct call: the kinds of what the function passes and of how it uses the result,
    /// for the callee's kind demand (TYPES.md section 3a).
    pub calls: Vec<CallKinds>,
    /// The virtual calls, in instruction order of the blocks.
    pub vcalls: Vec<VirtualCall>,
    /// PE32 dispatches with a physical receiver at pre-call ESP: (call, slot index).
    /// These label the physical call operand only; they do not participate in class flow.
    pub stack_vcalls: Vec<(Inst, u32)>,
    /// The register `this` arrives in (`TypeContext::this_class`).
    pub this_reg: Option<fd_ir::RegId>,
    /// The class of the result's structure, when it is a class layout.
    pub result_class: Option<u32>,
    /// The function's evidence for the whole-program class flow (CLASSES.md part 2): the
    /// values that may hold an object, sorted by value, and where their class comes from and
    /// goes to, sorted by value.
    pub flow_locals: Vec<FlowLocal>,
    pub flow: Vec<FlowFact>,
    pub stats: TypeStats,
}

/// A value of the function that may hold a C++ object, for the class flow: a class of the
/// lattice (its smallest instruction id; in a second pass the same value is in the class of the
/// same instruction).
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct FlowLocal {
    pub value: Inst,
    /// The class the function's own evidence gives it (its view's class layout), if any.
    pub class: Option<u32>,
    /// `this` by the function's roles: its class is fixed, whatever flows in.
    pub this: bool,
    /// The text shows its class: it has a structure view, is a parameter or the result, or is
    /// the object of a virtual call.
    pub printed: bool,
    /// It is a parameter's entry value or the function's result (the signature shows it).
    pub signature: bool,
    /// The end of its furthest constant-offset access (bytes from the object's start), and one
    /// more than the largest slot of a virtual call through its vtable pointer at offset 0: a
    /// class smaller than this is no class of the object (a downcast the code makes).
    pub extent: u32,
    pub slots: u32,
    /// The virtual calls through it.
    pub vcalls: u32,
}

/// One fact of the class flow about the value `value` (a [`FlowLocal`]).
#[derive(Clone, Copy, PartialEq, Eq, Debug, PartialOrd, Ord)]
pub struct FlowFact {
    pub value: Inst,
    pub kind: FlowKind,
}

/// Where a value's class comes from and where it goes. Memory holding objects is named by
/// *cells*: a field of an object (`base`, `offset`), a frame slot of the function (an offset
/// from the entry stack pointer), a global (its address), and what a parameter points to
/// (a load or store through a value that is a parameter's entry value). The `…Other` facts
/// say that something else reaches a parameter, a cell or the result (a constant, a number,
/// an address): no class there.
#[derive(Clone, Copy, PartialEq, Eq, Debug, PartialOrd, Ord)]
pub enum FlowKind {
    /// The entry value of the parameter in this slot of the flow: the integer argument
    /// registers (`ParamShape` numbering, 0 to 5), then the first [`FLOW_STACK_SLOTS`] stack
    /// arguments (6, 7).
    Param(u8),
    /// The primary result of a call through the code pointer held by the global at this
    /// address (a factory registered in a global: `RendererCompositor::_create_func`).
    CodeResult(Va),
    /// A library function's result: memory of no class of the image yet (fresh memory gets
    /// its class from the constructor called on it), no evidence either way.
    Fresh,
    /// A pointer-sized load from the frame whose reaching store (in the function, on its one path to
    /// the load) stored this local: it holds what the local holds.
    Copy(Inst),
    /// The primary result of a direct call of the function at this address.
    Result(Va),
    /// The result of a virtual call through slot `slot` of the vtable at `offset` of `object`.
    VResult {
        object: Inst,
        offset: i32,
        slot: u32,
    },
    /// A pointer-sized load at constant `offset` from the object `base` (a [`FlowLocal`]).
    Load {
        base: Inst,
        offset: u32,
    },
    /// A pointer-sized load from the function's frame at this offset from the entry stack pointer.
    FrameLoad(i32),
    /// A pointer-sized load from a constant address.
    GlobalLoad(Va),
    /// A value that may hold an object of unknown class (a load from memory no cell names,
    /// the result of an indirect call, a register's entry value): no class for the local. Why
    /// (one of the `UNKNOWN_…` constants: for the statistics only).
    Unknown(u8),
    /// An object known to be of this class: built here (its vtable pointer stored, passed as
    /// `this` to a constructor candidate of the class) or a `dynamic_cast` to it.
    Built(u32),
    /// Passed in the slot (the flow's slots: [`FLOW_SLOTS`]) of a direct call (or tail call).
    Arg {
        callee: Va,
        slot: u8,
    },
    /// Passed in integer argument slot `arg` of a virtual call (`VResult`'s operands).
    VArg {
        object: Inst,
        offset: i32,
        slot: u32,
        arg: u8,
    },
    /// Something other than an object passed there (`value` is the call).
    VArgOther {
        object: Inst,
        offset: i32,
        slot: u32,
        arg: u8,
    },
    /// `value + offset` (`offset` not 0) passed in the slot: the address of a field of the
    /// object `value` (what the callee reads and writes through that parameter is there).
    ArgField {
        callee: Va,
        slot: u8,
        offset: u32,
    },
    /// The address of the frame slot at this offset passed in the slot (`value` is the call).
    ArgFrame {
        callee: Va,
        slot: u8,
        offset: i32,
        /// The callee writes through the address (else it only reads).
        writes: bool,
    },
    /// A constant address passed in the slot (`value` is the call).
    ArgGlobal {
        callee: Va,
        slot: u8,
        address: Va,
    },
    /// Something other than an object passed in the slot (`value` is the call).
    ArgOther {
        callee: Va,
        slot: u8,
    },
    /// Stored (pointer-sized) at constant `offset` into the object `base`.
    Store {
        base: Inst,
        offset: u32,
    },
    /// Something other than an object stored there (`value` is what is stored).
    StoreOther {
        base: Inst,
        offset: u32,
    },
    /// Stored (pointer-sized) into the frame slot at this offset.
    FrameStore(i32),
    FrameStoreOther(i32),
    /// Stored (pointer-sized) at a constant address.
    GlobalStore(Va),
    GlobalStoreOther(Va),
    /// A constant other than 0 stored at the address `global` (`value` is the store): a code
    /// pointer when it is a function's entry, else something other than an object.
    GlobalStoreConst {
        global: Va,
        constant: Va,
    },
    /// Returned as the function's result.
    Return,
    /// Something other than an object returned (`value` is what is returned).
    ReturnOther,
    /// The function's result is the result of a tail call of this function (`value` is the
    /// tail call).
    Forward(Va),
}

/// Why a value's origin is unknown ([`FlowKind::Unknown`]): a load at a computed address (an
/// array or container element), from the caller's part of the frame, another load no cell
/// names, a field of an object whose own class has no source, the result of an indirect call,
/// another call result, a register's entry value that is no parameter.
pub const UNKNOWN_ELEMENT: u8 = 0;
/// The parameter slots of the class flow: the integer argument registers (`ParamShape`
/// numbering), then this many stack arguments.
pub const FLOW_SLOTS: usize = 8;
pub const FLOW_STACK_SLOTS: usize = 2;
pub const UNKNOWN_CALLER_FRAME: u8 = 1;
pub const UNKNOWN_LOAD: u8 = 2;
pub const UNKNOWN_FIELD: u8 = 3;
pub const UNKNOWN_INDIRECT: u8 = 4;
pub const UNKNOWN_CALL: u8 = 5;
pub const UNKNOWN_ENTRY: u8 = 6;

impl FlowKind {
    /// The fact's `value` is no local of the function (it names the call or the instruction).
    pub fn without_local(self) -> bool {
        matches!(
            self,
            FlowKind::Forward(_)
                | FlowKind::ArgFrame { .. }
                | FlowKind::ArgGlobal { .. }
                | FlowKind::ArgOther { .. }
                | FlowKind::VArgOther { .. }
                | FlowKind::StoreOther { .. }
                | FlowKind::FrameStoreOther(_)
                | FlowKind::GlobalStoreOther(_)
                | FlowKind::GlobalStoreConst { .. }
                | FlowKind::ReturnOther
        )
    }

    /// The object (a [`FlowLocal`]) whose field or vtable the fact names, or the local a frame
    /// load copies.
    pub fn object(self) -> Option<Inst> {
        match self {
            FlowKind::Load { base, .. }
            | FlowKind::Store { base, .. }
            | FlowKind::StoreOther { base, .. } => Some(base),
            FlowKind::VResult { object, .. }
            | FlowKind::VArg { object, .. }
            | FlowKind::VArgOther { object, .. } => Some(object),
            FlowKind::Copy(from) => Some(from),
            _ => None,
        }
    }

    /// Where the value's class may come from.
    pub fn is_source(self) -> bool {
        matches!(
            self,
            FlowKind::Param(_)
                | FlowKind::Result(_)
                | FlowKind::VResult { .. }
                | FlowKind::Load { .. }
                | FlowKind::FrameLoad(_)
                | FlowKind::GlobalLoad(_)
                | FlowKind::Built(_)
                | FlowKind::Copy(_)
                | FlowKind::CodeResult(_)
                | FlowKind::Fresh
                | FlowKind::Unknown(_)
        )
    }

    /// Where the value goes (a local's facts that are neither sources nor sinks: none).
    pub fn is_sink(self) -> bool {
        !self.is_source() && !self.without_local()
    }
}

/// A call through a vtable slot (CLASSES.md part 2): `load(load(object + offset) + pointer_bytes * slot)`
/// with the object, or a pointer into it, as the first argument.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct VirtualCall {
    pub call: Inst,
    /// The first argument (the object or a pointer into it).
    pub receiver: Inst,
    pub object: Inst,
    /// Where the vtable pointer is in the object (the subobject whose table is used).
    pub offset: i64,
    pub slot: u32,
    /// The object's class: its structure is a class layout ([`Tag::class`]).
    pub class: Option<u32>,
    /// The address point this function stored into that vtable pointer just before (same
    /// block, nothing in between that can change it): the object's dynamic type is proven.
    pub exact: Option<u64>,
}

/// What one direct call passes and how its result is used, by the caller's own evidence.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct CallKinds {
    pub target: Va,
    /// Argument slots (`ParamShape` numbering) passed a value with proven pointer evidence...
    pub ptr_args: u16,
    /// ... and passed a value the caller decides is an integer or a float.
    pub other_args: u16,
    /// The primary result as the caller uses it: `Some(true)` as a proven pointer, `Some(false)`
    /// as an integer or a float, `None` unused or undecided.
    pub result: Option<bool>,
}

/// What every caller of a function shows about its result and parameters (TYPES.md section 3a):
/// computed after the bottom-up pass; presentation evidence (`likely`).
#[derive(Clone, Copy, PartialEq, Eq, Debug, Default)]
pub struct KindDemand {
    /// Every caller that uses the result uses it as a pointer, and some does.
    pub result_ptr: bool,
    /// Argument slots every caller passes a pointer in.
    pub param_ptr: u16,
}

impl Types {
    pub fn clear(&mut self) {
        self.values.clear();
        self.params.clear();
        self.result = ValueType::UNKNOWN;
        self.result_sign = None;
        self.views.clear();
        self.fields.clear();
        self.arrays.clear();
        self.merges.clear();
        self.links.clear();
        self.passes.clear();
        self.first_role = 0;
        self.calls.clear();
        self.vcalls.clear();
        self.stack_vcalls.clear();
        self.this_reg = None;
        self.result_class = None;
        self.flow_locals.clear();
        self.flow.clear();
        self.stats = TypeStats::default();
    }

    pub fn value(&self, inst: Inst) -> Option<ValueType> {
        let at = self.values.binary_search_by_key(&inst, |v| v.0).ok()?;
        self.values.get(at).map(|v| v.1)
    }

    pub fn view_fields(&self, view: &StructView) -> &[Field] {
        let (start, len) = (view.fields.0 as usize, view.fields.1 as usize);
        self.fields.get(start..start + len).unwrap_or(&[])
    }

    pub fn view_arrays(&self, view: &StructView) -> &[ArrayAccess] {
        let (start, len) = (view.arrays.0 as usize, view.arrays.1 as usize);
        self.arrays.get(start..start + len).unwrap_or(&[])
    }
}

/// A C type of a library prototype, as the type stage uses it.
#[derive(Clone, Copy, PartialEq, Eq, Debug, Default)]
pub struct CType {
    pub kind: Kind,
    pub signed: bool,
    /// A pointer to this record of [`Records`].
    pub record: Option<u32>,
}

/// The C types of one prototype's parameters (in prototype order) and result.
#[derive(Clone, Copy, Debug)]
pub struct ProtoTypes<'a> {
    pub params: &'a [CType],
    pub result: Option<CType>,
}

/// Record layouts of the library, copied into the analysis's own store (one per session).
#[derive(Clone, Debug, Default)]
pub struct Records {
    pub records: Vec<Record>,
    pub fields: Vec<RecordField>,
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct Record {
    /// The C name: `struct stat`, `FILE` (a typedef of a record).
    pub name: &'static str,
    pub size: u32,
    /// `Records::fields[..]`, sorted by offset.
    pub fields: (u32, u32),
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct RecordField {
    pub name: &'static str,
    pub offset: u32,
    /// Width of a scalar member (0 for an array or a nested record).
    pub bits: u16,
}

impl Records {
    pub fn get(&self, record: u32) -> Option<&Record> {
        self.records.get(record as usize)
    }

    pub fn fields(&self, record: &Record) -> &[RecordField] {
        let (start, len) = (record.fields.0 as usize, record.fields.1 as usize);
        self.fields.get(start..start + len).unwrap_or(&[])
    }
}

/// The pipeline's answer to "what C types does the callee here declare".
pub trait TypeFacts {
    /// The prototype types of the import called (or tail-called) at `site`, as the interface
    /// stage's `CalleeFacts::callee` resolved it.
    fn call_types(&self, site: Va, target: Option<Va>) -> Option<ProtoTypes<'_>>;
}

/// What the class model says (CLASSES.md part 2), for the type stage.
pub trait ClassFacts {
    /// The class whose vtable for its own (offset 0) subobject has its address point at
    /// `address`: an object whose vtable pointer gets that value is (being built as) one.
    fn vtable_class(&self, address: u64) -> Option<u32>;
    /// `derived` is `base`, or derives from it with `base` at offset 0.
    fn derives(&self, derived: u32, base: u32) -> bool;
    /// The object size of the class, when the class model knows it (`likely`).
    fn size(&self, class: u32) -> Option<u32>;
    /// The class the function at `entry` is a constructor candidate of: an object passed to it
    /// as `this` is built as one (an allocation site, CLASSES.md part 2). The default: none.
    fn constructs(&self, entry: Va) -> Option<u32> {
        let _ = entry;
        None
    }
    /// The function at `entry` is an allocation function of the image (`operator new`,
    /// Godot's `Memory::alloc_static`): its result is fresh memory, like a library
    /// allocator's. The default: none.
    fn allocates(&self, entry: Va) -> bool {
        let _ = entry;
        false
    }
    /// The class whose RTTI record (Itanium `type_info`, MSVC type descriptor) is at `address`:
    /// a call passing two of them and getting an object back is a `dynamic_cast` to the second
    /// (`__dynamic_cast(p, &typeid(From), &typeid(To), hint)`, `__RTDynamicCast(p, delta,
    /// &From, &To, is_reference)`). The default: none.
    fn type_info_class(&self, address: u64) -> Option<u32> {
        let _ = address;
        None
    }
}

/// What the type stage is told about the image and the function.
#[derive(Clone, Copy, Default)]
pub struct TypeContext<'a> {
    pub facts: Option<&'a dyn TypeFacts>,
    pub records: Option<&'a Records>,
    /// The function's own prototype types (its symbol name has one; name evidence).
    pub own: Option<ProtoTypes<'a>>,
    /// Skip the stage (the summary's type shape stays empty).
    pub disabled: bool,
    /// Whether the constant `value`, made by the machine instruction at the address given, is
    /// an address of the image (`lea` of a global, a folded load of a pointer slot): a stored
    /// constant address makes the field a pointer field (a vtable pointer at offset 0).
    pub address: Option<&'a dyn Fn(Va, u64) -> bool>,
    /// What the callers show about the result and the parameters (a second pass supplies it).
    pub demand: KindDemand,
    /// The class the function's first integer argument points to, from its roles in the class
    /// model (a virtual method, a constructor or destructor candidate: CLASSES.md part 2):
    /// `likely` pointer evidence for the entry value, and its structure is the class's layout
    /// ([`Tag::class`]).
    pub this_class: Option<u32>,
    /// The ABI passes a method's hidden return slot before `this` (Itanium: System V and
    /// mingw): a method that returns its first argument's entry value has `this` in the second.
    pub return_slot_first: bool,
    /// The class model, for the classes of objects whose vtable pointer the function stores.
    pub classes: Option<&'a dyn ClassFacts>,
    /// The classes the whole-program class flow gives values of this function (a second pass
    /// supplies them, CLASSES.md part 2): (a value of the first pass's [`Types::flow_locals`],
    /// class), sorted. `likely` pointer evidence, and the value's structure is the class's
    /// layout unless the function's own code says what the object is (`this`, a stored vtable).
    /// An entry for `Inst::NONE` (last) is the class of the result: the returned objects'
    /// classes all derive from it (`make()` returning a `Rect` or a `Circle` returns a `Shape`).
    pub flow: &'a [(Inst, u32)],
}

/// The field name the text uses for an access of `bits` at `offset`: a function of the two
/// only, so that every function's view of one structure agrees with every other's, and the same
/// form for every field: `f0x<offset>_<bits>` (`p->f0x20_64`, `p->f0x0_32`, `p->f0x2e_8`).
pub fn field_name(out: &mut String, offset: u32, bits: u16) {
    use core::fmt::Write;
    let _ = write!(out, "f0x{offset:x}_{bits}");
}

/// The tie between the integer and the vector result register (INTERFACE.md section 3): every
/// `Return` gives `reg` a float value (a float operation's result in the low lane, a constant or
/// a loaded value), and at least one of them is computed by a float operation. A callee's
/// result is no evidence: a call leaves something in `xmm0` whether it returns a float or not. Measured on SQLite: the functions that return a
/// `double` while `rax` holds a leftover (TYPES.md); `likely`.
pub fn float_at_every_exit(func: &fd_ir::Function, reg: fd_ir::RegId) -> bool {
    use fd_ir::Op;
    let mut float = false;
    // A bounded stack (no allocation: this runs inside the interface stage).
    let mut stack = [(Inst::NONE, 0u32); 64];
    let mut len;
    for block in func.blocks() {
        let Some(term) = func.terminator(block) else { continue };
        if func.op(term) != Op::Return {
            continue;
        }
        let regs = func.site_reads(func.inst(term).site());
        let args = func.args(term);
        let head = args.len() - regs.len();
        let Some(value) = regs.iter().position(|&r| r == reg).and_then(|i| args.get(head + i)) else {
            return false;
        };
        stack[0] = (*value, 0);
        len = 1;
        while len > 0 {
            len -= 1;
            let (v, depth) = stack[len];
            if depth > 16 {
                return false;
            }
            let data = func.inst(v);
            match data.op {
                Op::ZExt | Op::Insert if len < stack.len() => {
                    let from = if data.op == Op::ZExt { func.args(v)[0] } else { func.args(v)[1] };
                    if data.op == Op::Insert && data.aux() != 0 {
                        return false;
                    }
                    stack[len] = (from, depth + 1);
                    len += 1;
                }
                Op::Const | Op::ConstWide | Op::Load => {}
                Op::FAdd
                | Op::FSub
                | Op::FMul
                | Op::FDiv
                | Op::FSqrt
                | Op::FNeg
                | Op::FAbs
                | Op::FMin
                | Op::FMax
                | Op::FRound
                | Op::FMulAdd
                | Op::FConvert
                | Op::SIToF
                | Op::UIToF
                    if data.lane().is_scalar() =>
                {
                    float = true
                }
                Op::Param => {
                    let Some(block) = func.inst_block(v) else { return false };
                    let Some(index) = func.block_params(block).position(|p| p == v) else { return false };
                    // The arguments of every edge into the block (a scan: rare and bounded).
                    for pred in func.blocks() {
                        for edge in func.block_succs(pred) {
                            if func.edge_target(edge) == block
                                && let Some(&arg) = func.edge_args(edge).get(index)
                            {
                                if len == stack.len() {
                                    return false;
                                }
                                stack[len] = (arg, depth + 1);
                                len += 1;
                            }
                        }
                    }
                }
                _ => return false,
            }
        }
    }
    float
}

/// At every `Return`, `reg` holds a value nothing but the returns reads (a leftover in `rax`
/// next to a `double` in `xmm0`; not a constant: `return 0;` is a result).
pub fn leftover_at_every_exit(func: &fd_ir::Function, reg: fd_ir::RegId) -> bool {
    use fd_ir::Op;
    // The values of at most 16 exits (no allocation: this runs inside the interface stage).
    let mut values = [Inst::NONE; 16];
    let mut n = 0;
    for block in func.blocks() {
        let Some(term) = func.terminator(block) else { continue };
        if func.op(term) != Op::Return {
            continue;
        }
        let regs = func.site_reads(func.inst(term).site());
        let args = func.args(term);
        let head = args.len() - regs.len();
        match regs.iter().position(|&r| r == reg).and_then(|i| args.get(head + i)) {
            Some(&v) if func.const_u64(v).is_none() && n < values.len() => {
                values[n] = v;
                n += 1;
            }
            _ => return false,
        }
    }
    let values = &values[..n];
    if values.is_empty() {
        return false;
    }
    for block in func.blocks() {
        for inst in func.block_insts(block) {
            if func.op(inst) == Op::Return {
                continue;
            }
            if func.args(inst).iter().any(|a| values.contains(a)) {
                return false;
            }
        }
        for edge in func.block_succs(block) {
            if func.edge_args(edge).iter().any(|a| values.contains(a)) {
                return false;
            }
        }
    }
    true
}
