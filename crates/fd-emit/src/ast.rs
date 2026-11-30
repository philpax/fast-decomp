//! The statement/expression tree the emitter lowers a function into, and prints.
//!
//! The tree is index-based: nodes live in the vectors of one [`Ast`], which is cleared and reused
//! for every function. Its meaning is that of the C-like text printed from it, with one
//! difference that makes it checkable: an expression node keeps the IR operation and the bit
//! width it computes, so [`AstInterp`](crate::AstInterp) evaluates it with `fd_ir::eval`
//! and the trace of a run can be compared with the IR interpreter's. `docs/internals/EMIT.md` describes
//! every node.

use fd_core::{IdxVec, ListRef, Va, define_id};
use fd_ir::{Block, MemEffect, Op, RegId, RegSet, Sub, TrapKind, Ty, UndefReason, UnknownReason, Value};

define_id! {
    /// An expression node.
    pub struct ExprId = "x";
}

define_id! {
    /// A statement node.
    pub struct StmtId = "t";
}

define_id! {
    /// A variable.
    pub struct VarId = "var";
}

define_id! {
    /// A call, unknown effect or exit with its register lists.
    pub struct EffectId = "fx";
}

/// The register id of an argument that belongs to no register (a stack argument named by a fact).
pub const NO_REG: RegId = RegId(u16::MAX);

/// An expression. Every node has a type (a bit width) in its [`ExprNode`]; evaluation yields a
/// value of exactly that width.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Expr {
    /// A constant of at most 64 bits.
    Const(u64),
    /// A wider constant: the index of its first limb in [`Ast::wide`].
    ConstWide(u32),
    Var(VarId),
    /// The stack pointer at function entry plus a byte offset: the address of a frame location.
    FrameAddr(i64),
    /// A pure IR operation on `op.shape()` operands (unused slots are `NONE`), evaluated by
    /// `fd_ir::eval`. `aux` is the bit offset of `Extract`/`Insert`, or the start of the lane
    /// table of a `Shuffle` in [`Ast::tables`]. `Select` evaluates only the chosen arm.
    Op {
        op: Op,
        sub: Sub,
        aux: u32,
        args: [ExprId; 3],
    },
    /// Little-endian read of the node's type at an address.
    Load(ExprId),
    /// Some value: architecturally undefined or unmodelled. `site` indexes [`Ast::undefs`].
    Undef(u32),
    /// A pure intrinsic of the ISA with one result.
    Intrinsic {
        id: u32,
        args: ListRef,
    },
    /// The call `effect`, executed here; its value is the call's primary output.
    Call(EffectId),
    /// Logical negation of a 1-bit value.
    Not(ExprId),
    /// Short-circuit conjunction and disjunction of 1-bit values (C `&&`, `||`).
    And(ExprId, ExprId),
    Or(ExprId, ExprId),
    /// `(v1 = e1, v2 = e2, .., value)`: the assignments in [`Ast::seq_assigns`], in order, then
    /// the value. Used where a block is evaluated inside a condition.
    Seq {
        assigns: ListRef,
        value: ExprId,
    },
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct ExprNode {
    pub ty: Ty,
    pub expr: Expr,
}

/// A statement. Bodies are singly linked lists: a body is named by its first statement
/// ([`StmtId::NONE`] when empty) and continues through [`StmtNode::next`].
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Stmt {
    Assign {
        var: VarId,
        value: ExprId,
    },
    /// Little-endian write of `value` (its type gives the width) at `addr`.
    Store {
        addr: ExprId,
        value: ExprId,
    },
    /// Check all four destination bytes for write permission; store only if `commit` is true.
    StoreCheckedIf {
        addr: ExprId,
        value: ExprId,
        commit: ExprId,
    },
    /// A call or an unknown effect, with the variables it defines.
    Effect(EffectId),
    /// An intrinsic that is impure or has several results. `outs` are (result index, variable)
    /// pairs in [`Ast::outs`], the index stored as a register id.
    Intrinsic {
        id: u32,
        args: ListRef,
        outs: ListRef,
    },
    /// An expression evaluated for its trap alone (a division whose result is unused).
    Eval(ExprId),
    TrapIf {
        cond: ExprId,
        kind: TrapKind,
    },
    If {
        cond: ExprId,
        then_body: StmtId,
        else_body: StmtId,
    },
    /// `for (;;) { body }`.
    Loop {
        body: StmtId,
    },
    While {
        cond: ExprId,
        body: StmtId,
    },
    DoWhile {
        body: StmtId,
        cond: ExprId,
    },
    /// `for (init; cond; step) { body }`; `init` and `step` are lists of assignments.
    For {
        init: StmtId,
        cond: ExprId,
        step: StmtId,
        body: StmtId,
    },
    /// `cases` is a range of [`Ast::cases`]. A case body that completes continues into the next
    /// case, as in C; a `Break` leaves the switch.
    Switch {
        value: ExprId,
        cases: ListRef,
    },
    Break,
    Continue,
    Goto(Block),
    /// The target of the `Goto`s that name the same block.
    Label(Block),
    /// `Return`, `TailCall` or `IndirectJump`: control leaves the function.
    Exit(EffectId),
    Trap(TrapKind),
    Unreachable,
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct StmtNode {
    pub stmt: Stmt,
    pub next: StmtId,
    /// Address of the machine instruction the statement comes from, or `SYNTHETIC`.
    pub va: Va,
}

/// One `case` group of a switch.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct Case {
    /// The case values, ascending, in [`Ast::case_values`].
    pub values: ListRef,
    /// The group also holds `default:`.
    pub default: bool,
    pub body: StmtId,
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum EffectKind {
    Call,
    Unknown,
    Return,
    TailCall,
    IndirectJump,
}

/// A call, an unknown effect or an exit: what it reads, what it defines, and the facts of its
/// site that the trace of a run records.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct Effect {
    pub kind: EffectKind,
    /// The target address (`Call`, `TailCall`, `IndirectJump`), else `NONE`.
    pub target: ExprId,
    /// The statically known callee.
    pub direct: Option<Va>,
    pub mem: MemEffect,
    pub reason: UnknownReason,
    pub noreturn: bool,
    /// `Return`: immediate cleanup in addition to the return address.
    pub return_pop: u16,
    /// Every register the instruction may change (the oracle is asked for each).
    pub writes: RegSet,
    /// The register snapshot in site order, then arguments that only a fact names; a range of
    /// [`Ast::args`].
    pub args: ListRef,
    /// The arguments the text shows, in printed order: indices into `args`, in
    /// [`Ast::shown`].
    pub shown: ListRef,
    /// The registers read after the effect and their variables; a range of [`Ast::outs`].
    pub outs: ListRef,
    /// The output printed as the value of the call (`v = f(..)`): an index into `outs`.
    pub primary: Option<u32>,
    /// The argument list comes from a fact, not from the register snapshot.
    pub from_fact: bool,
    /// The fact used is a heuristic and prints with a visible mark.
    pub likely: bool,
    /// A fact says the caller uses no result of the call (never set for a tail call: its
    /// callee's result is the function's own).
    pub void_result: bool,
    /// A callee presented as returning the IA-32 integer register pair.
    pub result_pair: Option<[RegId; 2]>,
    /// Provenance, for the unknown-effect mnemonic lookup.
    pub va: Va,
    /// A virtual call (from the call's fact).
    pub vcall: Option<crate::facts::VcallFact>,
    /// The class the callee's first parameter points to (from the call's fact).
    pub this_cast: Option<u32>,
}

/// An operand of an [`Effect`].
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct Arg {
    /// The snapshot register the value is read from, or [`NO_REG`].
    pub reg: RegId,
    /// This snapshot value is printed separately from the fact-backed argument list.
    pub register_input: bool,
    pub value: ExprId,
}

/// A register (or intrinsic result) a statement defines.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct Out {
    /// The register; for an intrinsic the result index.
    pub reg: RegId,
    pub var: VarId,
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum VarKind {
    /// Assigned by statements.
    Local,
    /// Holds the value of a register at function entry (and may be assigned later).
    Input(RegId),
    /// Introduced to break a cycle of parallel copies.
    Temp,
}

/// How the bits of a variable are declared in C. Chosen per variable from its uses and from
/// type facts; the printer converts at every use that needs another reading.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum VarClass {
    Unsigned,
    Signed,
    Float,
    /// A pointer; the payload is the index of the pointee [`StructFact`](crate::StructFact), or
    /// `u32::MAX` for an untyped pointee, or [`CODE`] for code (`fn_t`).
    Pointer(u32),
}

/// The pointee of a [`VarClass::Pointer`] that is code: a value the text only calls (`fn_t`).
pub const CODE: u32 = u32::MAX - 1;

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct Var {
    pub ty: Ty,
    pub kind: VarKind,
    pub class: VarClass,
    /// Index of the [`ValueFact`](crate::ValueFact) that names or types the variable.
    pub fact: Option<u32>,
    /// The structure the variable's pointer values point to (an index in `Facts::structs`;
    /// `u32::MAX` when they point to unrelated classes): the join over every value the
    /// variable holds, not the first one's. `None`: no value has a structure.
    pub pointee: Option<u32>,
    /// Position in the printed parameter list.
    pub param: Option<u32>,
}

/// A piece of the stack frame the function accesses directly or takes the address of.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct FrameObject {
    /// Offset of its first byte from the stack pointer at entry.
    pub offset: i64,
    /// Bytes.
    pub size: u32,
    /// Every direct access covers the whole object with one width: it is declared as an integer
    /// of that width and accessed by name. Otherwise it is a byte array.
    pub scalar: bool,
    /// Index of the parameter fact that names it (an incoming stack argument).
    pub param: Option<u32>,
}

/// What an `Undef` leaf asks the oracle.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct UndefSite {
    pub va: Va,
    pub reason: UndefReason,
    /// The register of an `undef.clobber`: the value it holds after a call or unknown effect
    /// that clobbers it.
    pub reg: RegId,
    /// A call argument the analysis did not find written: where it is passed, and whether the
    /// callee does not read it (`__noarg`).
    pub unset: Option<(crate::ParamLoc, bool)>,
}

/// Kinds of the jumps to a label (`Ast::label_kinds`), or-ed together.
pub const LABEL_PLAIN: u8 = 1;
pub const LABEL_BREAK: u8 = 2;
pub const LABEL_CONTINUE: u8 = 4;

/// The lowered function. See the module documentation.
#[derive(Debug)]
pub struct Ast {
    pub exprs: IdxVec<ExprId, ExprNode>,
    pub stmts: IdxVec<StmtId, StmtNode>,
    pub vars: IdxVec<VarId, Var>,
    pub effects: IdxVec<EffectId, Effect>,
    pub args: Vec<Arg>,
    pub shown: Vec<u32>,
    pub outs: Vec<Out>,
    pub cases: Vec<Case>,
    pub case_values: Vec<u64>,
    /// Operand lists of `Expr::Intrinsic` and `Stmt::Intrinsic`.
    pub expr_lists: Vec<ExprId>,
    pub seq_assigns: Vec<(VarId, ExprId)>,
    pub wide: Vec<u64>,
    pub tables: Vec<u8>,
    pub undefs: Vec<UndefSite>,
    /// Sorted by offset, disjoint.
    pub frame: Vec<FrameObject>,
    /// Number of `Goto`s per block id: a `Label` nobody jumps to is not printed.
    pub label_refs: Vec<u32>,
    /// Per block id: what the `Goto`s to it stand for (`LABEL_BREAK`, `LABEL_CONTINUE`, both
    /// or `LABEL_PLAIN`), which names the label.
    pub label_kinds: Vec<u8>,
    /// The function body, then the blocks the entry does not reach.
    pub body: StmtId,
    pub unreachable_body: StmtId,
    /// Variables that hold a register at entry, in the order they are declared.
    pub inputs: Vec<VarId>,
}

impl Default for Ast {
    fn default() -> Ast {
        Ast::new()
    }
}

impl Ast {
    pub fn new() -> Ast {
        Ast {
            exprs: IdxVec::new(),
            stmts: IdxVec::new(),
            vars: IdxVec::new(),
            effects: IdxVec::new(),
            args: Vec::new(),
            shown: Vec::new(),
            outs: Vec::new(),
            cases: Vec::new(),
            case_values: Vec::new(),
            expr_lists: Vec::new(),
            seq_assigns: Vec::new(),
            wide: Vec::new(),
            tables: Vec::new(),
            undefs: Vec::new(),
            frame: Vec::new(),
            label_refs: Vec::new(),
            label_kinds: Vec::new(),
            body: StmtId::NONE,
            unreachable_body: StmtId::NONE,
            inputs: Vec::new(),
        }
    }

    /// Empties the tree and keeps every allocation.
    pub fn clear(&mut self) {
        self.exprs.clear();
        self.stmts.clear();
        self.vars.clear();
        self.effects.clear();
        self.args.clear();
        self.shown.clear();
        self.outs.clear();
        self.cases.clear();
        self.case_values.clear();
        self.expr_lists.clear();
        self.seq_assigns.clear();
        self.wide.clear();
        self.tables.clear();
        self.undefs.clear();
        self.frame.clear();
        self.label_refs.clear();
        self.label_kinds.clear();
        self.body = StmtId::NONE;
        self.unreachable_body = StmtId::NONE;
        self.inputs.clear();
    }

    #[inline]
    pub fn expr(&self, id: ExprId) -> Expr {
        self.exprs[id].expr
    }

    #[inline]
    pub fn ty(&self, id: ExprId) -> Ty {
        self.exprs[id].ty
    }

    #[inline]
    pub fn stmt(&self, id: StmtId) -> Stmt {
        self.stmts[id].stmt
    }

    /// The statements of the body that starts at `first`.
    pub fn body(&self, first: StmtId) -> impl Iterator<Item = StmtId> + '_ {
        let mut at = first;
        core::iter::from_fn(move || {
            let stmt = at.expand()?;
            at = self.stmts[stmt].next;
            Some(stmt)
        })
    }

    pub fn effect_args(&self, effect: &Effect) -> &[Arg] {
        list(&self.args, effect.args)
    }

    pub fn effect_shown(&self, effect: &Effect) -> &[u32] {
        list(&self.shown, effect.shown)
    }

    pub fn effect_outs(&self, effect: &Effect) -> &[Out] {
        list(&self.outs, effect.outs)
    }

    pub fn out_list(&self, outs: ListRef) -> &[Out] {
        list(&self.outs, outs)
    }

    pub fn expr_list(&self, exprs: ListRef) -> &[ExprId] {
        list(&self.expr_lists, exprs)
    }

    pub fn seq(&self, assigns: ListRef) -> &[(VarId, ExprId)] {
        list(&self.seq_assigns, assigns)
    }

    pub fn case_list(&self, cases: ListRef) -> &[Case] {
        list(&self.cases, cases)
    }

    pub fn case_value_list(&self, values: ListRef) -> &[u64] {
        list(&self.case_values, values)
    }

    /// The value of a constant node.
    pub fn const_value(&self, id: ExprId) -> Option<Value> {
        let node = self.exprs[id];
        match node.expr {
            Expr::Const(imm) => Some(Value::new(node.ty, imm)),
            Expr::ConstWide(start) => {
                let limbs = self.wide.get(start as usize..)?.get(..node.ty.bits().div_ceil(64) as usize)?;
                Some(Value::from_limbs(node.ty, limbs))
            }
            _ => None,
        }
    }

    /// The lane table of a `Shuffle` node.
    pub fn shuffle_table(&self, id: ExprId) -> &[u8] {
        let node = self.exprs[id];
        match node.expr {
            Expr::Op { op: Op::Shuffle, sub, aux, .. } if sub.lane().bits() != 0 => {
                let lanes = (node.ty.bits() / sub.lane().bits()) as usize;
                self.tables.get(aux as usize..).and_then(|t| t.get(..lanes)).unwrap_or(&[])
            }
            _ => &[],
        }
    }

    /// The frame object that contains the byte at `offset`.
    pub fn frame_object(&self, offset: i64) -> Option<&FrameObject> {
        let index = self.frame.partition_point(|object| object.offset <= offset).checked_sub(1)?;
        let object = &self.frame[index];
        (offset < object.offset + i64::from(object.size)).then_some(object)
    }

    pub fn label_is_used(&self, block: Block) -> bool {
        self.label_refs.get(block.index()).is_some_and(|&count| count != 0)
    }

    /// What every `Goto` to `block` stands for: `LABEL_BREAK` (a `break` out of more than the
    /// innermost loop or switch), `LABEL_CONTINUE` (a `continue` C cannot write), or 0 when
    /// some are plain jumps.
    pub fn label_kind(&self, block: Block) -> u8 {
        match self.label_kinds.get(block.index()).copied().unwrap_or(LABEL_PLAIN) {
            kind @ (LABEL_BREAK | LABEL_CONTINUE) => kind,
            _ => 0,
        }
    }

    // ---- construction ----

    pub(crate) fn push_expr(&mut self, ty: Ty, expr: Expr) -> ExprId {
        self.exprs.push(ExprNode { ty, expr })
    }

    pub(crate) fn push_stmt(&mut self, stmt: Stmt, va: Va) -> StmtId {
        self.stmts.push(StmtNode { stmt, next: StmtId::NONE, va })
    }
}

fn list<T>(pool: &[T], range: ListRef) -> &[T] {
    pool.get(range.start as usize..range.start as usize + range.len()).unwrap_or(&[])
}

/// Number of value operands of a pure IR op as an expression node.
pub(crate) fn op_arity(op: Op) -> usize {
    match op.shape() {
        fd_ir::Shape::Fixed(n) => n as usize,
        _ => 0,
    }
}

/// Appends statements to a body.
#[derive(Clone, Copy, Debug)]
pub(crate) struct Body {
    pub first: StmtId,
    last: StmtId,
    before_last: StmtId,
}

impl Body {
    pub fn new() -> Body {
        Body { first: StmtId::NONE, last: StmtId::NONE, before_last: StmtId::NONE }
    }

    pub fn is_empty(&self) -> bool {
        self.first.is_none()
    }

    pub fn last(&self) -> Option<StmtId> {
        self.last.expand()
    }

    pub fn push(&mut self, ast: &mut Ast, stmt: StmtId) {
        match self.last.expand() {
            Some(last) => ast.stmts[last].next = stmt,
            None => self.first = stmt,
        }
        self.before_last = self.last;
        self.last = stmt;
    }

    /// Removes the first statement.
    pub fn pop_front(&mut self, ast: &Ast) -> Option<StmtId> {
        let first = self.first.expand()?;
        if self.last == first {
            *self = Body::new();
        } else {
            self.first = ast.stmts[first].next;
            if self.before_last == first {
                self.before_last = StmtId::NONE;
            }
        }
        Some(first)
    }

    /// Removes the statement pushed last. Works once after a `push` (the list keeps one
    /// back link).
    pub fn pop(&mut self, ast: &mut Ast) -> Option<StmtId> {
        let last = self.last.expand()?;
        match self.before_last.expand() {
            Some(before) => {
                ast.stmts[before].next = StmtId::NONE;
                self.last = before;
                self.before_last = StmtId::NONE;
            }
            None if self.first == last => {
                self.first = StmtId::NONE;
                self.last = StmtId::NONE;
            }
            None => return None,
        }
        Some(last)
    }
}
