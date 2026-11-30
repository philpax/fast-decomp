//! The closed set of operations and their sub-kinds. Semantics are specified in `docs/internals/IR.md`
//! and implemented by [`eval`](crate::eval) (pure ops) and the interpreter (the rest).

use core::fmt;

/// How an instruction stores its operands (see `InstData`).
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Shape {
    /// No value operand. An aux word may be present; `Const` holds a 64-bit immediate instead.
    Nullary,
    /// One to three value operands stored inline. With one or two, an aux word may be present.
    Fixed(u8),
    /// Any number of value operands in the operand pool, plus an aux word.
    Variadic,
    /// One successor edge.
    Jump,
    /// A condition operand and two successor edges (taken, not taken).
    Branch,
    /// A selector operand and a run of successor edges (the cases, then the default).
    Switch,
}

/// Which enum an op's sub-kind byte holds.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum SubKind {
    None,
    IntCC,
    FloatCC,
    MinMax,
    Round,
    FToI,
    Trap,
    Undef,
}

const P: u8 = 1; // pure: the result depends on the operands only, no state is read or changed
const L: u8 = 2; // may be lane-wise
const T: u8 = 4; // terminator
const S: u8 = 8; // carries a site
const V: u8 = 16; // produces no value

macro_rules! ops {
    ($($variant:ident $name:literal $shape:expr, $kind:ident, $flags:expr;)*) => {
        /// An operation. `docs/internals/IR.md` lists operand types, result type and semantics of each.
        #[derive(Clone, Copy, PartialEq, Eq, Hash, Debug)]
        #[repr(u8)]
        pub enum Op {
            $($variant),*
        }

        impl Op {
            /// Every op, in declaration order.
            pub const ALL: &'static [Op] = &[$(Op::$variant),*];

            const COUNT: usize = Self::ALL.len();

            // One small table per property, indexed by the op: `args` reads one byte per call.
            const NAMES: [&'static str; Self::COUNT] = [$($name),*];
            const SHAPES: [Shape; Self::COUNT] = [$($shape),*];
            const SUB_KINDS: [SubKind; Self::COUNT] = [$(SubKind::$kind),*];
            const FLAGS: [u8; Self::COUNT] = [$($flags),*];
            const INLINE_ARGS: [u8; Self::COUNT] = [$(inline_args($shape)),*];
        }
    };
}

use Shape::{Fixed, Nullary, Variadic};

ops! {
    // Tombstone of a removed instruction; never in a block.
    Nop "nop" Nullary, None, V;

    Const "const" Nullary, None, P;
    ConstWide "const" Nullary, None, P;
    Undef "undef" Nullary, Undef, P;
    Param "param" Nullary, None, 0;
    GetReg "getreg" Nullary, None, 0;
    EntryReg "entryreg" Nullary, None, P;

    Add "add" Fixed(2), None, P | L;
    Sub "sub" Fixed(2), None, P | L;
    Mul "mul" Fixed(2), None, P | L;
    MulHiU "mulhiu" Fixed(2), None, P | L;
    MulHiS "mulhis" Fixed(2), None, P | L;
    UDiv "udiv" Fixed(2), None, P;
    SDiv "sdiv" Fixed(2), None, P;
    URem "urem" Fixed(2), None, P;
    SRem "srem" Fixed(2), None, P;
    And "and" Fixed(2), None, P | L;
    Or "or" Fixed(2), None, P | L;
    Xor "xor" Fixed(2), None, P | L;
    Shl "shl" Fixed(2), None, P | L;
    LShr "lshr" Fixed(2), None, P | L;
    AShr "ashr" Fixed(2), None, P | L;
    Rol "rol" Fixed(2), None, P | L;
    Ror "ror" Fixed(2), None, P | L;
    UMin "umin" Fixed(2), None, P | L;
    UMax "umax" Fixed(2), None, P | L;
    SMin "smin" Fixed(2), None, P | L;
    SMax "smax" Fixed(2), None, P | L;
    AddSatU "addsatu" Fixed(2), None, P | L;
    AddSatS "addsats" Fixed(2), None, P | L;
    SubSatU "subsatu" Fixed(2), None, P | L;
    SubSatS "subsats" Fixed(2), None, P | L;

    Not "not" Fixed(1), None, P | L;
    Neg "neg" Fixed(1), None, P | L;
    Clz "clz" Fixed(1), None, P | L;
    Ctz "ctz" Fixed(1), None, P | L;
    Popcnt "popcnt" Fixed(1), None, P | L;
    Bswap "bswap" Fixed(1), None, P | L;
    Parity "parity" Fixed(1), None, P;

    AddCarry "addcarry" Fixed(3), None, P;
    AddOverflow "addoverflow" Fixed(3), None, P;
    SubBorrow "subborrow" Fixed(3), None, P;
    SubOverflow "suboverflow" Fixed(3), None, P;

    ICmp "icmp" Fixed(2), IntCC, P | L;

    ZExt "zext" Fixed(1), None, P | L;
    SExt "sext" Fixed(1), None, P | L;
    Trunc "trunc" Fixed(1), None, P | L;
    TruncSatU "truncsatu" Fixed(1), None, P | L;
    TruncSatS "truncsats" Fixed(1), None, P | L;
    TruncSatSU "truncsatsu" Fixed(1), None, P | L;
    Extract "extract" Fixed(1), None, P;
    Insert "insert" Fixed(2), None, P;
    Concat "concat" Fixed(2), None, P;
    Select "select" Fixed(3), None, P | L;

    FAdd "fadd" Fixed(2), None, P | L;
    FSub "fsub" Fixed(2), None, P | L;
    FMul "fmul" Fixed(2), None, P | L;
    FDiv "fdiv" Fixed(2), None, P | L;
    FMin "fmin" Fixed(2), MinMax, P | L;
    FMax "fmax" Fixed(2), MinMax, P | L;
    FSqrt "fsqrt" Fixed(1), None, P | L;
    FNeg "fneg" Fixed(1), None, P | L;
    FAbs "fabs" Fixed(1), None, P | L;
    FRound "fround" Fixed(1), Round, P | L;
    FMulAdd "fmuladd" Fixed(3), None, P | L;
    FCmp "fcmp" Fixed(2), FloatCC, P | L;
    FConvert "fconvert" Fixed(1), None, P | L;
    SIToF "sitof" Fixed(1), None, P | L;
    UIToF "uitof" Fixed(1), None, P | L;
    FToSI "ftosi" Fixed(1), FToI, P | L;
    FToUI "ftoui" Fixed(1), FToI, P | L;

    X87StoreM32 "x87storem32" Fixed(3), None, P;
    X87MulM32 "x87mulm32" Fixed(3), None, P;
    X87AddM32 "x87addm32" Fixed(3), None, P;

    Shuffle "shuffle" Fixed(2), None, P | L;

    Load "load" Fixed(1), None, 0;
    Store "store" Fixed(2), None, V;
    StoreCheckedIf "storecheckedif" Fixed(3), None, V;
    SetReg "setreg" Fixed(1), None, V;
    Call "call" Variadic, None, S | V;
    CallDef "calldef" Fixed(1), None, 0;
    Unknown "unknown" Variadic, None, S | V;
    EffectDef "effectdef" Fixed(1), None, 0;
    Intrinsic "intrinsic" Variadic, None, V;
    Result "result" Fixed(1), None, 0;
    TrapIf "trapif" Fixed(1), Trap, V;

    Jump "jump" Shape::Jump, None, T | V;
    Branch "branch" Shape::Branch, None, T | V;
    Switch "switch" Shape::Switch, None, T | V;
    Return "return" Variadic, None, T | S | V;
    TailCall "tailcall" Variadic, None, T | S | V;
    IndirectJump "ijump" Variadic, None, T | S | V;
    Trap "trap" Nullary, Trap, T | V;
    Unreachable "unreachable" Nullary, None, T | V;
}

/// [`Op::inline_args`] of an op stored in the operand pool.
pub(crate) const VARIADIC_ARGS: u8 = u8::MAX;

/// How many value operands an instruction of `shape` stores inline, or [`VARIADIC_ARGS`].
const fn inline_args(shape: Shape) -> u8 {
    match shape {
        Shape::Nullary | Shape::Jump => 0,
        Shape::Fixed(n) => n,
        Shape::Branch | Shape::Switch => 1,
        Shape::Variadic => VARIADIC_ARGS,
    }
}

impl Op {
    #[inline]
    fn flags(self) -> u8 {
        Self::FLAGS[self as usize]
    }

    /// The mnemonic of the text form.
    #[inline]
    pub fn name(self) -> &'static str {
        Self::NAMES[self as usize]
    }

    #[inline]
    pub fn shape(self) -> Shape {
        Self::SHAPES[self as usize]
    }

    /// The number of value operands stored in the instruction itself (0 to 3), or
    /// [`VARIADIC_ARGS`] when they are in the operand pool: what [`Shape`] says about operands,
    /// in one byte.
    #[inline]
    pub(crate) fn inline_args(self) -> u8 {
        Self::INLINE_ARGS[self as usize]
    }

    #[inline]
    pub fn sub_kind(self) -> SubKind {
        Self::SUB_KINDS[self as usize]
    }

    /// The result is a function of the operands only: no machine state is read or changed. A pure
    /// instruction whose value is unused may be removed unless it [`may_trap`](Self::may_trap).
    #[inline]
    pub fn is_pure(self) -> bool {
        self.flags() & P != 0
    }

    /// The op accepts a lane width (lane-wise evaluation).
    #[inline]
    pub fn is_lane_capable(self) -> bool {
        self.flags() & L != 0
    }

    #[inline]
    pub fn is_terminator(self) -> bool {
        self.flags() & T != 0
    }

    /// The instruction's aux word names a site (`Call`, `Unknown`, `Return`, `TailCall`,
    /// `IndirectJump`).
    #[inline]
    pub fn has_site(self) -> bool {
        self.flags() & S != 0
    }

    /// The instruction produces no value (its type is `Ty::VOID`).
    #[inline]
    pub fn is_void(self) -> bool {
        self.flags() & V != 0
    }

    /// A pure op that can trap (integer division). `TrapIf`, `Trap` and `StoreCheckedIf` can
    /// also trap but are not pure.
    #[inline]
    pub fn may_trap(self) -> bool {
        matches!(self, Op::UDiv | Op::SDiv | Op::URem | Op::SRem)
    }

    /// A projection of the effect instruction that is its operand (`CallDef`, `EffectDef`,
    /// `Result`).
    #[inline]
    pub fn is_projection(self) -> bool {
        matches!(self, Op::CallDef | Op::EffectDef | Op::Result)
    }
}

macro_rules! kind_enum {
    ($(#[$meta:meta])* $name:ident { $($(#[$vmeta:meta])* $variant:ident = $text:literal),* $(,)? }) => {
        $(#[$meta])*
        #[derive(Clone, Copy, PartialEq, Eq, Hash, Debug)]
        #[repr(u8)]
        pub enum $name {
            $($(#[$vmeta])* $variant),*
        }

        impl $name {
            pub const ALL: &'static [$name] = &[$($name::$variant),*];

            /// The name used in the text form.
            pub const fn name(self) -> &'static str {
                match self {
                    $($name::$variant => $text),*
                }
            }

            pub fn from_name(name: &str) -> Option<$name> {
                Self::ALL.iter().copied().find(|k| k.name() == name)
            }

            /// The kind stored as sub-kind byte `raw`.
            pub fn from_raw(raw: u8) -> Option<$name> {
                Self::ALL.get(raw as usize).copied()
            }
        }

        impl fmt::Display for $name {
            fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                f.write_str(self.name())
            }
        }
    };
}

kind_enum! {
    /// Integer comparison predicate.
    IntCC {
        Eq = "eq", Ne = "ne",
        Ult = "ult", Ule = "ule", Ugt = "ugt", Uge = "uge",
        Slt = "slt", Sle = "sle", Sgt = "sgt", Sge = "sge",
    }
}

impl IntCC {
    /// The predicate that is true exactly when `self` is false.
    pub const fn inverse(self) -> IntCC {
        match self {
            IntCC::Eq => IntCC::Ne,
            IntCC::Ne => IntCC::Eq,
            IntCC::Ult => IntCC::Uge,
            IntCC::Ule => IntCC::Ugt,
            IntCC::Ugt => IntCC::Ule,
            IntCC::Uge => IntCC::Ult,
            IntCC::Slt => IntCC::Sge,
            IntCC::Sle => IntCC::Sgt,
            IntCC::Sgt => IntCC::Sle,
            IntCC::Sge => IntCC::Slt,
        }
    }

    /// The predicate `p'` with `p'(b, a) == self(a, b)`.
    pub const fn swapped(self) -> IntCC {
        match self {
            IntCC::Eq => IntCC::Eq,
            IntCC::Ne => IntCC::Ne,
            IntCC::Ult => IntCC::Ugt,
            IntCC::Ule => IntCC::Uge,
            IntCC::Ugt => IntCC::Ult,
            IntCC::Uge => IntCC::Ule,
            IntCC::Slt => IntCC::Sgt,
            IntCC::Sle => IntCC::Sge,
            IntCC::Sgt => IntCC::Slt,
            IntCC::Sge => IntCC::Sle,
        }
    }
}

kind_enum! {
    /// Float comparison predicate. `O*` predicates are false when either operand is a NaN, `U*`
    /// predicates are true.
    FloatCC {
        Oeq = "oeq", Ogt = "ogt", Oge = "oge", Olt = "olt", Ole = "ole", One = "one", Ord = "ord",
        Uno = "uno", Ueq = "ueq", Ugt = "ugt", Uge = "uge", Ult = "ult", Ule = "ule", Une = "une",
    }
}

impl FloatCC {
    /// The predicate that is true exactly when `self` is false.
    pub const fn inverse(self) -> FloatCC {
        match self {
            FloatCC::Oeq => FloatCC::Une,
            FloatCC::Ogt => FloatCC::Ule,
            FloatCC::Oge => FloatCC::Ult,
            FloatCC::Olt => FloatCC::Uge,
            FloatCC::Ole => FloatCC::Ugt,
            FloatCC::One => FloatCC::Ueq,
            FloatCC::Ord => FloatCC::Uno,
            FloatCC::Uno => FloatCC::Ord,
            FloatCC::Ueq => FloatCC::One,
            FloatCC::Ugt => FloatCC::Ole,
            FloatCC::Uge => FloatCC::Olt,
            FloatCC::Ult => FloatCC::Oge,
            FloatCC::Ule => FloatCC::Ogt,
            FloatCC::Une => FloatCC::Oeq,
        }
    }
}

kind_enum! {
    /// Which float minimum/maximum.
    MinMaxKind {
        /// x86 `MINSS`/`MAXSS`: `a < b ? a : b` (`a > b ? a : b`); the second operand when either
        /// is a NaN or both are zeros.
        X86 = "x86",
        /// AArch64 `FMIN`/`FMAX`: a NaN operand gives a NaN; `-0 < +0`.
        Ieee = "ieee",
        /// AArch64 `FMINNM`/`FMAXNM`: a single quiet NaN operand is ignored; `-0 < +0`.
        Num = "num",
    }
}

kind_enum! {
    /// Rounding direction of `FRound` and of the float-to-integer conversions.
    RoundMode {
        /// To nearest, ties to even (the default environment's mode, premise P2).
        NearestEven = "rne",
        TowardZero = "rtz",
        Down = "rdn",
        Up = "rup",
        /// To nearest, ties away from zero.
        NearestAway = "rna",
    }
}

/// Mode of a float-to-integer conversion: rounding, and what an unrepresentable input gives.
#[derive(Clone, Copy, PartialEq, Eq, Hash, Debug)]
pub struct FToIMode {
    pub round: RoundMode,
    /// `true`: saturate, NaN gives 0 (AArch64). `false`: every unrepresentable input gives the
    /// "integer indefinite" value (x86): the minimum signed value for `FToSI`, all ones for `FToUI`.
    pub saturate: bool,
}

impl FToIMode {
    const NAMES: [&'static str; 10] =
        ["rne", "rtz", "rdn", "rup", "rna", "rne.sat", "rtz.sat", "rdn.sat", "rup.sat", "rna.sat"];

    pub const fn new(round: RoundMode, saturate: bool) -> FToIMode {
        FToIMode { round, saturate }
    }

    pub const fn raw(self) -> u8 {
        self.round as u8 + if self.saturate { 5 } else { 0 }
    }

    pub fn from_raw(raw: u8) -> Option<FToIMode> {
        if raw >= 10 {
            return None;
        }
        Some(FToIMode { round: RoundMode::from_raw(raw % 5)?, saturate: raw >= 5 })
    }

    pub const fn name(self) -> &'static str {
        Self::NAMES[self.raw() as usize]
    }

    pub fn from_name(name: &str) -> Option<FToIMode> {
        Self::NAMES.iter().position(|&n| n == name).and_then(|i| Self::from_raw(i as u8))
    }
}

kind_enum! {
    /// Why execution traps.
    TrapKind {
        /// Integer division by zero or quotient overflow (x86 `#DE`).
        DivideError = "de",
        Breakpoint = "bp",
        /// An instruction defined to fault (`ud2`).
        InvalidOpcode = "ud",
        Overflow = "of",
        BoundRange = "br",
        /// A deliberate process abort (`int 0x29` fast-fail, `brk` aborts).
        Abort = "abort",
        Halt = "hlt",
        Other = "other",
        /// Pending unmasked x87 floating-point exception (x86 `#MF`).
        X87FloatingPoint = "mf",
    }
}

kind_enum! {
    /// Why a value is undefined.
    UndefReason {
        /// A flag the instruction leaves architecturally undefined.
        Flag = "flag",
        /// A result the instruction leaves architecturally undefined (`bsf` of zero).
        Value = "value",
        /// State that was never initialised.
        Uninit = "uninit",
        Other = "other",
        /// A register after a call or unknown effect that clobbers it (`SiteData::clobbers`):
        /// the register is the aux word. Within one execution of the function the value
        /// depends only on the register, so two of them for one register are interchangeable.
        Clobber = "clobber",
    }
}

kind_enum! {
    /// Why an effect is unknown.
    UnknownReason {
        /// A decoded instruction without lifted semantics.
        Unlifted = "unlifted",
        Syscall = "syscall",
        Privileged = "privileged",
        Io = "io",
        Other = "other",
    }
}

kind_enum! {
    /// What a call or an unknown effect may do to memory.
    MemEffect {
        None = "none",
        Read = "read",
        ReadWrite = "rw",
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn op_table_is_consistent() {
        assert_eq!(Op::ALL.len(), Op::COUNT);
        for (i, &op) in Op::ALL.iter().enumerate() {
            assert_eq!(op as usize, i);
            if op.is_terminator() || op.has_site() {
                assert!(op.is_void(), "{op:?}");
            }
            if op.is_pure() {
                assert!(!op.is_void() && !op.is_terminator(), "{op:?}");
            }
            if op.may_trap() {
                assert!(op.is_pure() && !op.is_lane_capable(), "{op:?}");
            }
            if let Shape::Fixed(n) = op.shape() {
                assert!((1..=3).contains(&n));
            }
        }
        // Mnemonics are unique except for the two constant ops.
        let mut names: Vec<_> =
            Op::ALL.iter().filter(|&&op| op != Op::ConstWide).map(|op| op.name()).collect();
        names.sort_unstable();
        let total = names.len();
        names.dedup();
        assert_eq!(names.len(), total);
    }

    #[test]
    fn kinds_round_trip() {
        for &cc in IntCC::ALL {
            assert_eq!(IntCC::from_name(cc.name()), Some(cc));
            assert_eq!(IntCC::from_raw(cc as u8), Some(cc));
            assert_eq!(cc.inverse().inverse(), cc);
            assert_eq!(cc.swapped().swapped(), cc);
        }
        for &cc in FloatCC::ALL {
            assert_eq!(FloatCC::from_name(cc.name()), Some(cc));
            assert_eq!(cc.inverse().inverse(), cc);
        }
        assert_eq!(IntCC::from_raw(10), None);
        assert_eq!(TrapKind::from_name("de"), Some(TrapKind::DivideError));
        assert_eq!(TrapKind::from_raw(7), Some(TrapKind::Other));
        assert_eq!(TrapKind::from_raw(8), Some(TrapKind::X87FloatingPoint));
        assert_eq!(TrapKind::from_name("mf"), Some(TrapKind::X87FloatingPoint));
        assert_eq!(TrapKind::from_name("nope"), None);
        assert_eq!(MemEffect::ReadWrite.to_string(), "rw");
        for raw in 0..10 {
            let mode = FToIMode::from_raw(raw).unwrap();
            assert_eq!(mode.raw(), raw);
            assert_eq!(FToIMode::from_name(mode.name()), Some(mode));
        }
        assert_eq!(FToIMode::from_raw(10), None);
        assert_eq!(FToIMode::new(RoundMode::TowardZero, true).name(), "rtz.sat");
    }
}
