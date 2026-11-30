//! Instruction-set descriptors: plain data an ISA crate supplies. The IR itself is ISA-neutral.

use core::fmt;

use fd_core::FixedBitSet;

use crate::Ty;

/// A root register: an index into [`IsaDesc::regs`]. At most [`RegSet::CAPACITY`] registers.
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
#[repr(transparent)]
pub struct RegId(pub u16);

impl RegId {
    #[inline]
    pub const fn index(self) -> usize {
        self.0 as usize
    }
}

impl fmt::Debug for RegId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "reg{}", self.0)
    }
}

/// What kind of state a register holds. Informative: the IR treats every register as a bit vector.
#[derive(Clone, Copy, PartialEq, Eq, Hash, Debug)]
pub enum RegClass {
    /// General-purpose integer register (the stack pointer included).
    Gpr,
    /// A single status flag (1 bit).
    Flag,
    /// A vector register or a part of one.
    Vector,
    /// Legacy floating-point state (x87).
    Float,
    /// Floating-point or other control/status state (MXCSR, FPCR).
    Control,
    /// A segment or thread base (FS/GS base, TPIDR).
    Segment,
    Other,
}

/// One root register. Sub-registers do not exist in the IR: a lifter expands them into
/// `extract`/`insert` on the root.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct RegDesc {
    pub name: &'static str,
    pub bits: u16,
    pub class: RegClass,
}

impl RegDesc {
    pub const fn new(name: &'static str, bits: u16, class: RegClass) -> Self {
        RegDesc { name, bits, class }
    }

    #[inline]
    pub const fn ty(&self) -> Ty {
        Ty::bits_of(self.bits as u32)
    }
}

/// A named opaque operation (`cpuid`, `rdtsc`, `aesenc`, ...): its operand and result types.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct IntrinsicDesc {
    pub name: &'static str,
    pub params: &'static [Ty],
    pub results: &'static [Ty],
    /// The results are a function of the operands and nothing else is read or changed. A pure
    /// intrinsic may be removed when its results are unused, and leaves no trace event.
    pub pure: bool,
}

/// An instruction set as the IR sees it. ISA crates define one `static` instance; functions,
/// the printer, the parser and the interpreter refer to it.
#[derive(Debug)]
pub struct IsaDesc {
    pub name: &'static str,
    /// Width of an address (the type `load`/`store` addresses and jump targets must have).
    pub ptr_bits: u16,
    pub regs: &'static [RegDesc],
    pub intrinsics: &'static [IntrinsicDesc],
}

impl IsaDesc {
    #[inline]
    pub fn reg(&self, reg: RegId) -> Option<&RegDesc> {
        self.regs.get(reg.index()).filter(|r| !r.name.is_empty())
    }

    /// The register's type; `None` for an id outside the table.
    #[inline]
    pub fn reg_ty(&self, reg: RegId) -> Option<Ty> {
        self.reg(reg).map(RegDesc::ty)
    }

    /// The register's name, or `"?"` for an id outside the table.
    pub fn reg_name(&self, reg: RegId) -> &'static str {
        self.reg(reg).map_or("?", |d| d.name)
    }

    pub fn reg_by_name(&self, name: &str) -> Option<RegId> {
        self.regs.iter().position(|d| !d.name.is_empty() && d.name == name).map(|i| RegId(i as u16))
    }

    pub fn intrinsic_by_name(&self, name: &str) -> Option<u32> {
        self.intrinsics.iter().position(|d| d.name == name).map(|i| i as u32)
    }

    #[inline]
    pub const fn ptr_ty(&self) -> Ty {
        Ty::bits_of(self.ptr_bits as u32)
    }
}

/// A set of registers. `Copy`, 32 bytes, usable in `const` tables.
#[derive(Clone, Copy, PartialEq, Eq, Hash, Default)]
pub struct RegSet(FixedBitSet<4>);

impl RegSet {
    pub const EMPTY: RegSet = RegSet(FixedBitSet::EMPTY);
    /// The largest number of registers an ISA table may have.
    pub const CAPACITY: usize = 256;

    pub const fn new() -> RegSet {
        Self::EMPTY
    }

    /// The set of the given registers (for `const` ABI tables). Ids must be below `CAPACITY`.
    pub const fn from_regs(regs: &[RegId]) -> RegSet {
        let mut set = FixedBitSet::EMPTY;
        let mut i = 0;
        while i < regs.len() {
            set = set.with(regs[i].index());
            i += 1;
        }
        RegSet(set)
    }

    /// Adds `reg`; returns `true` when it was not present. Panics for an id of 256 or more.
    #[inline]
    pub fn insert(&mut self, reg: RegId) -> bool {
        self.0.insert(reg.index())
    }

    #[inline]
    pub fn remove(&mut self, reg: RegId) -> bool {
        self.0.remove(reg.index())
    }

    #[inline]
    pub const fn contains(&self, reg: RegId) -> bool {
        self.0.contains(reg.index())
    }

    pub const fn is_empty(&self) -> bool {
        self.0.is_empty()
    }

    pub const fn len(&self) -> usize {
        self.0.count()
    }

    pub const fn union(self, other: RegSet) -> RegSet {
        RegSet(self.0.union(other.0))
    }

    pub const fn intersection(self, other: RegSet) -> RegSet {
        RegSet(self.0.intersection(other.0))
    }

    pub const fn difference(self, other: RegSet) -> RegSet {
        RegSet(self.0.difference(other.0))
    }

    pub const fn is_subset(&self, other: &RegSet) -> bool {
        self.0.is_subset(&other.0)
    }

    /// Members by increasing id.
    pub fn iter(&self) -> impl Iterator<Item = RegId> + use<> {
        self.0.iter().map(|i| RegId(i as u16))
    }
}

impl fmt::Debug for RegSet {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_set().entries(self.iter()).finish()
    }
}

impl FromIterator<RegId> for RegSet {
    fn from_iter<It: IntoIterator<Item = RegId>>(iter: It) -> Self {
        let mut set = RegSet::EMPTY;
        for reg in iter {
            set.insert(reg);
        }
        set
    }
}

/// A calling convention as plain data over the registers of one [`IsaDesc`].
#[derive(Clone, Copy, Debug)]
pub struct AbiDesc {
    pub name: &'static str,
    /// Integer/pointer argument registers, in argument order.
    pub int_args: &'static [RegId],
    /// Floating-point/vector argument registers, in argument order.
    pub vec_args: &'static [RegId],
    /// Argument `i` uses `int_args[i]` or `vec_args[i]` and consumes both positions (Win64).
    /// Otherwise the two sequences are consumed independently (SysV, AAPCS64).
    pub args_share_positions: bool,
    /// Integer result registers, in order (low part first).
    pub int_results: &'static [RegId],
    /// Floating-point/vector result registers, in order.
    pub vec_results: &'static [RegId],
    /// Registers a conforming callee leaves unchanged (the stack pointer excluded).
    pub callee_saved: RegSet,
    pub sp: RegId,
    /// Bytes the caller reserves above the return address for the callee's use (Win64: 32).
    pub shadow_space: u32,
    /// Bytes below the stack pointer a leaf function may use without adjusting it (SysV: 128).
    pub red_zone: u32,
    /// Registers an unknown callee may change. Disjoint from `callee_saved` and `sp`.
    pub call_clobbers: RegSet,
    /// Stack alignment at a call instruction, in bytes.
    pub stack_align: u32,
    /// Granularity of ordinary stack argument placement, in bytes.
    pub stack_slot_bytes: u32,
    /// Size of the return address the call instruction pushes (x86-64: 8; 0 with a link register).
    pub return_address_bytes: u32,
    /// The register that holds the return address at function entry (AArch64 `x30`), if any.
    pub link: Option<RegId>,
    /// Registers the convention gives a fixed value at function entry and at every call: a
    /// conforming caller sets them before it calls and a callee returns with them unchanged, so
    /// their value after a call is the one before it. A premise, not a fact of the code: SSA
    /// construction reads such a register's entry value as the constant (x86-64: `df` = 0,
    /// premise P3), and the code's own writes (`std`) still flow.
    pub entry_values: &'static [(RegId, u64)],
}

impl AbiDesc {
    /// The result registers, integer and vector: what a call to an unknown callee writes.
    pub const fn call_results(&self) -> RegSet {
        RegSet::from_regs(self.int_results).union(RegSet::from_regs(self.vec_results))
    }

    /// The write and clobber sets of a call to an unknown callee: the result registers, and the
    /// other registers the callee may change (premise P1: they hold nothing meaningful after
    /// the call).
    pub const fn call_site_sets(&self) -> (RegSet, RegSet) {
        let writes = self.call_results().intersection(self.call_clobbers);
        (writes, self.call_clobbers.difference(writes))
    }

    /// The registers a call's snapshot lists by default: every candidate argument register in
    /// argument order (integer, then vector), then the stack pointer.
    pub fn call_reads(&self, out: &mut Vec<RegId>) {
        out.clear();
        out.extend_from_slice(self.int_args);
        out.extend_from_slice(self.vec_args);
        out.push(self.sp);
    }

    /// The registers a return's snapshot lists by default: candidate result registers, the
    /// callee-saved registers by increasing id, then the stack pointer.
    pub fn return_reads(&self, out: &mut Vec<RegId>) {
        out.clear();
        out.extend_from_slice(self.int_results);
        out.extend_from_slice(self.vec_results);
        out.extend(self.callee_saved.iter());
        out.push(self.sp);
    }

    /// The registers a tail call's snapshot lists by default: candidate argument registers, the
    /// callee-saved registers by increasing id, then the stack pointer.
    pub fn tail_call_reads(&self, out: &mut Vec<RegId>) {
        out.clear();
        out.extend_from_slice(self.int_args);
        out.extend_from_slice(self.vec_args);
        out.extend(self.callee_saved.iter());
        out.push(self.sp);
    }
}

/// A small made-up instruction set for tests of ISA-neutral code.
///
/// Registers: `r0`..`r7` and `sp` (64 bits), flags `zf cf sf of` (1 bit), `v0`..`v3` (128 bits),
/// `fpcr` (32 bits). Intrinsics: `cpuid(32, 32) -> (32, 32, 32, 32)`, impure `rdtsc() -> (64)`,
/// pure `crc32(32, 8) -> (32)`.
pub mod test_isa {
    use super::*;

    macro_rules! regs {
        ($($index:literal $konst:ident $name:literal $bits:literal $class:ident;)*) => {
            $(pub const $konst: RegId = RegId($index);)*
            pub static REGS: &[RegDesc] = &[$(RegDesc::new($name, $bits, RegClass::$class)),*];
        };
    }

    regs! {
        0 R0 "r0" 64 Gpr; 1 R1 "r1" 64 Gpr; 2 R2 "r2" 64 Gpr; 3 R3 "r3" 64 Gpr;
        4 R4 "r4" 64 Gpr; 5 R5 "r5" 64 Gpr; 6 R6 "r6" 64 Gpr; 7 R7 "r7" 64 Gpr;
        8 SP "sp" 64 Gpr;
        9 ZF "zf" 1 Flag; 10 CF "cf" 1 Flag; 11 SF "sf" 1 Flag; 12 OF "of" 1 Flag;
        13 V0 "v0" 128 Vector; 14 V1 "v1" 128 Vector; 15 V2 "v2" 128 Vector; 16 V3 "v3" 128 Vector;
        17 FPCR "fpcr" 32 Control;
    }

    pub const CPUID: u32 = 0;
    pub const RDTSC: u32 = 1;
    pub const CRC32: u32 = 2;

    pub static INTRINSICS: &[IntrinsicDesc] = &[
        IntrinsicDesc { name: "cpuid", params: &[Ty::I32, Ty::I32], results: &[Ty::I32; 4], pure: false },
        IntrinsicDesc { name: "rdtsc", params: &[], results: &[Ty::I64], pure: false },
        IntrinsicDesc { name: "crc32", params: &[Ty::I32, Ty::I8], results: &[Ty::I32], pure: true },
    ];

    pub static ISA: IsaDesc = IsaDesc { name: "test", ptr_bits: 64, regs: REGS, intrinsics: INTRINSICS };

    /// Arguments in `r1 r2 r3` / `v0 v1`, results in `r0` / `v0`, `r4`..`r7` callee-saved.
    pub static ABI: AbiDesc = AbiDesc {
        name: "test",
        int_args: &[R1, R2, R3],
        vec_args: &[V0, V1],
        args_share_positions: false,
        int_results: &[R0],
        vec_results: &[V0],
        callee_saved: RegSet::from_regs(&[R4, R5, R6, R7]),
        sp: SP,
        shadow_space: 0,
        red_zone: 0,
        call_clobbers: RegSet::from_regs(&[R0, R1, R2, R3, ZF, CF, SF, OF, V0, V1, V2, V3]),
        stack_align: 16,
        stack_slot_bytes: 8,
        return_address_bytes: 8,
        link: None,
        entry_values: &[],
    };
}

#[cfg(test)]
mod tests {
    use super::test_isa::*;
    use super::*;

    #[test]
    fn isa_lookups() {
        assert_eq!(ISA.reg_by_name("sp"), Some(SP));
        assert_eq!(ISA.reg_by_name("nope"), None);
        assert_eq!(ISA.reg_ty(ZF), Some(Ty::I1));
        assert_eq!(ISA.reg_ty(RegId(999)), None);
        assert_eq!(ISA.reg_name(V3), "v3");
        assert_eq!(ISA.reg_name(RegId(999)), "?");
        assert_eq!(ISA.intrinsic_by_name("rdtsc"), Some(RDTSC));
        assert_eq!(ISA.ptr_ty(), Ty::I64);
    }

    #[test]
    fn reg_sets() {
        let mut set = RegSet::from_regs(&[R1, V0]);
        assert!(set.contains(R1) && set.contains(V0) && !set.contains(R0));
        assert!(set.insert(R0) && !set.insert(R0));
        assert_eq!(set.iter().collect::<Vec<_>>(), [R0, R1, V0]);
        assert_eq!(set.len(), 3);
        assert!(set.remove(V0) && !set.remove(V0));
        assert!(set.is_subset(&ABI.call_clobbers));
        assert!(ABI.call_clobbers.intersection(ABI.callee_saved).is_empty());
        assert_eq!(set.difference(RegSet::from_regs(&[R0])).iter().collect::<Vec<_>>(), [R1]);
        assert_eq!(set.union(RegSet::from_regs(&[SP])).len(), 3);
        assert_eq!([R2, R2, R3].into_iter().collect::<RegSet>().len(), 2);
        assert!(!RegSet::EMPTY.contains(RegId(4000)));
    }

    #[test]
    fn abi_default_snapshots() {
        let mut regs = Vec::new();
        ABI.call_reads(&mut regs);
        assert_eq!(regs, [R1, R2, R3, V0, V1, SP]);
        assert_eq!(ABI.call_results(), RegSet::from_regs(&[R0, V0]));
        let (writes, clobbers) = ABI.call_site_sets();
        assert_eq!(writes, RegSet::from_regs(&[R0, V0]));
        assert_eq!(clobbers, RegSet::from_regs(&[R1, R2, R3, ZF, CF, SF, OF, V1, V2, V3]));
        ABI.return_reads(&mut regs);
        assert_eq!(regs, [R0, V0, R4, R5, R6, R7, SP]);
        ABI.tail_call_reads(&mut regs);
        assert_eq!(regs, [R1, R2, R3, V0, V1, R4, R5, R6, R7, SP]);
    }
}
