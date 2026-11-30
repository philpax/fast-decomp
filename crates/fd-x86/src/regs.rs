//! The x86-64 register model: the root registers of the IR and how iced's registers map to them.
//!
//! Roots are disjoint pieces of machine state. Sub-registers (`eax`, `ax`, `al`, `ah`) are not
//! roots: the lifter expands them into `trunc` / `extract` / `insert` on the 64-bit root.

use fd_ir::{IsaDesc, RegClass, RegDesc, RegId, RegSet};
use iced_x86::Register;

use crate::intrinsics::INTRINSICS;

macro_rules! regs {
    ($($index:literal $konst:ident $name:literal $bits:literal $class:ident;)*) => {
        $(pub const $konst: RegId = RegId($index);)*
        pub static REGS: &[RegDesc] = &[$(RegDesc::new($name, $bits, RegClass::$class)),*];
    };
}

regs! {
    // General-purpose registers, in hardware encoding order.
    0 RAX "rax" 64 Gpr; 1 RCX "rcx" 64 Gpr; 2 RDX "rdx" 64 Gpr; 3 RBX "rbx" 64 Gpr;
    4 RSP "rsp" 64 Gpr; 5 RBP "rbp" 64 Gpr; 6 RSI "rsi" 64 Gpr; 7 RDI "rdi" 64 Gpr;
    8 R8 "r8" 64 Gpr; 9 R9 "r9" 64 Gpr; 10 R10 "r10" 64 Gpr; 11 R11 "r11" 64 Gpr;
    12 R12 "r12" 64 Gpr; 13 R13 "r13" 64 Gpr; 14 R14 "r14" 64 Gpr; 15 R15 "r15" 64 Gpr;
    // Status flags and the direction flag, one bit each.
    16 CF "cf" 1 Flag; 17 PF "pf" 1 Flag; 18 AF "af" 1 Flag; 19 ZF "zf" 1 Flag;
    20 SF "sf" 1 Flag; 21 OF "of" 1 Flag; 22 DF "df" 1 Flag;
    // Bits 0..128 of the vector registers.
    23 XMM0 "xmm0" 128 Vector; 24 XMM1 "xmm1" 128 Vector; 25 XMM2 "xmm2" 128 Vector;
    26 XMM3 "xmm3" 128 Vector; 27 XMM4 "xmm4" 128 Vector; 28 XMM5 "xmm5" 128 Vector;
    29 XMM6 "xmm6" 128 Vector; 30 XMM7 "xmm7" 128 Vector; 31 XMM8 "xmm8" 128 Vector;
    32 XMM9 "xmm9" 128 Vector; 33 XMM10 "xmm10" 128 Vector; 34 XMM11 "xmm11" 128 Vector;
    35 XMM12 "xmm12" 128 Vector; 36 XMM13 "xmm13" 128 Vector; 37 XMM14 "xmm14" 128 Vector;
    38 XMM15 "xmm15" 128 Vector;
    // Bits 128..256 of the vector registers (the upper YMM halves).
    39 YMM0H "ymm0h" 128 Vector; 40 YMM1H "ymm1h" 128 Vector; 41 YMM2H "ymm2h" 128 Vector;
    42 YMM3H "ymm3h" 128 Vector; 43 YMM4H "ymm4h" 128 Vector; 44 YMM5H "ymm5h" 128 Vector;
    45 YMM6H "ymm6h" 128 Vector; 46 YMM7H "ymm7h" 128 Vector; 47 YMM8H "ymm8h" 128 Vector;
    48 YMM9H "ymm9h" 128 Vector; 49 YMM10H "ymm10h" 128 Vector; 50 YMM11H "ymm11h" 128 Vector;
    51 YMM12H "ymm12h" 128 Vector; 52 YMM13H "ymm13h" 128 Vector; 53 YMM14H "ymm14h" 128 Vector;
    54 YMM15H "ymm15h" 128 Vector;
    // SSE control and status. Only the control bits are modelled (see docs/internals/X86.md).
    55 MXCSR "mxcsr" 32 Control;
    56 FS_BASE "fs_base" 64 Segment; 57 GS_BASE "gs_base" 64 Segment;
    // x87 / MMX state, coarse: the eight physical data registers (MMn is the low half of
    // physical register n), control, status (with the stack top) and tag words.
    58 FPR0 "fpr0" 80 Float; 59 FPR1 "fpr1" 80 Float; 60 FPR2 "fpr2" 80 Float; 61 FPR3 "fpr3" 80 Float;
    62 FPR4 "fpr4" 80 Float; 63 FPR5 "fpr5" 80 Float; 64 FPR6 "fpr6" 80 Float; 65 FPR7 "fpr7" 80 Float;
    66 FPCW "fpcw" 16 Control; 67 FPSW "fpsw" 16 Control; 68 FPTW "fptw" 16 Control;
    // Everything only AVX-512 can touch (bits 256..512 of ZMM0-15, ZMM16-31, K0-7), as one
    // opaque root that bounds the effects of unlifted EVEX instructions.
    69 AVX512 "avx512" 64 Other;
}

/// Number of root registers.
pub const NUM_REGS: usize = 70;

/// The x86-64 instruction set as the IR sees it.
pub static ISA: IsaDesc = IsaDesc { name: "x86-64", ptr_bits: 64, regs: REGS, intrinsics: INTRINSICS };

/// IA-32 shares register indices with long mode. Empty names reserve inactive indices.
const REGS32: [RegDesc; NUM_REGS] = {
    let mut regs = [RegDesc::new("", 1, RegClass::Other); NUM_REGS];
    let names = ["eax", "ecx", "edx", "ebx", "esp", "ebp", "esi", "edi"];
    let mut i = 0;
    while i < NUM_REGS {
        if i < names.len() {
            regs[i] = RegDesc::new(names[i], 32, RegClass::Gpr);
        } else if i == FS_BASE.index() || i == GS_BASE.index() {
            regs[i] = RegDesc::new(REGS[i].name, 32, RegClass::Segment);
        } else if !((i >= 8 && i < 16)
            || (i >= XMM8.index() && i <= XMM15.index())
            || (i >= YMM8H.index() && i <= YMM15H.index()))
        {
            regs[i] = REGS[i];
        }
        i += 1;
    }
    regs
};

pub static ISA32: IsaDesc = IsaDesc { name: "x86", ptr_bits: 32, regs: &REGS32, intrinsics: INTRINSICS };

/// The root of general-purpose register number `n` (hardware encoding, 0..16).
#[inline]
pub const fn gpr(n: u32) -> RegId {
    RegId((n & 15) as u16)
}

/// Bits 0..128 of vector register `n` (0..16).
#[inline]
pub const fn xmm(n: u32) -> RegId {
    RegId(XMM0.0 + (n & 15) as u16)
}

/// Bits 128..256 of vector register `n` (0..16).
#[inline]
pub const fn ymm_hi(n: u32) -> RegId {
    RegId(YMM0H.0 + (n & 15) as u16)
}

/// Physical x87 data register `n` (0..8).
#[inline]
pub const fn fpr(n: u32) -> RegId {
    RegId(FPR0.0 + (n & 7) as u16)
}

/// The six status flags, in the order of the lifter's flag masks.
pub const STATUS_FLAGS: [RegId; 6] = [CF, PF, AF, ZF, SF, OF];

pub const ALL_GPRS: [RegId; 16] =
    [RAX, RCX, RDX, RBX, RSP, RBP, RSI, RDI, R8, R9, R10, R11, R12, R13, R14, R15];

const fn range_set(first: RegId, count: u16) -> RegSet {
    let mut regs = [first; 16];
    let mut i = 0;
    while i < count {
        regs[i as usize] = RegId(first.0 + i);
        i += 1;
    }
    RegSet::from_regs(&regs)
}

pub const XMM32: RegSet = range_set(XMM0, 8);
pub const YMM_HI32: RegSet = range_set(YMM0H, 8);
pub const XMM_ALL: RegSet = range_set(XMM0, 16);
pub const YMM_HI_ALL: RegSet = range_set(YMM0H, 16);
pub const FPR_ALL: RegSet = range_set(FPR0, 8);
/// Physical roots needed to recover an x87 stack slot: payloads, TOP/status and tags.
pub(crate) const X87_STACK: RegSet = FPR_ALL.union(RegSet::from_regs(&[FPSW, FPTW]));
/// The x87 state an unlifted x87 instruction may read or write.
pub const X87_ALL: RegSet = X87_STACK.union(RegSet::from_regs(&[FPCW]));
pub const STATUS_FLAG_SET: RegSet = RegSet::from_regs(&STATUS_FLAGS);

/// A general-purpose register as a slice of its root.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct GprLoc {
    pub root: RegId,
    /// First bit inside the root: 8 for `ah`..`bh`, 0 otherwise.
    pub lo: u8,
    pub bits: u8,
}

/// Where general-purpose register `reg` (any width) lives; `None` for every other register.
#[inline]
pub fn gpr_loc(reg: Register) -> Option<GprLoc> {
    let r = reg as u32;
    let loc = |first: Register, bits: u8| GprLoc { root: gpr(r - first as u32), lo: 0, bits };
    if reg.is_gpr64() {
        Some(loc(Register::RAX, 64))
    } else if reg.is_gpr32() {
        Some(loc(Register::EAX, 32))
    } else if reg.is_gpr16() {
        Some(loc(Register::AX, 16))
    } else if reg.is_gpr8() {
        // AL CL DL BL, then AH CH DH BH, then SPL BPL SIL DIL R8L..R15L.
        let n = r - Register::AL as u32;
        Some(match n {
            0..=3 => GprLoc { root: gpr(n), lo: 0, bits: 8 },
            4..=7 => GprLoc { root: gpr(n - 4), lo: 8, bits: 8 },
            _ => GprLoc { root: gpr(n - 4), lo: 0, bits: 8 },
        })
    } else {
        None
    }
}

/// Vector register number and width in bits (128 or 256) of `xmm0`..`xmm15` / `ymm0`..`ymm15`.
/// `None` for anything else, including the registers only EVEX can name.
#[inline]
pub fn vec_loc(reg: Register) -> Option<(u32, u32)> {
    let r = reg as u32;
    if reg.is_xmm() {
        let n = r - Register::XMM0 as u32;
        (n < 16).then_some((n, 128))
    } else if reg.is_ymm() {
        let n = r - Register::YMM0 as u32;
        (n < 16).then_some((n, 256))
    } else {
        None
    }
}

/// Adds the roots that hold any part of `reg` to `set`. Registers without a root (segment
/// selectors other than FS/GS, control and debug registers, RIP) add nothing.
pub fn add_roots(reg: Register, set: &mut RegSet) {
    let r = reg as u32;
    if let Some(loc) = gpr_loc(reg) {
        set.insert(loc.root);
    } else if reg.is_xmm() || reg.is_ymm() || reg.is_zmm() {
        let (first, wide, widest) = if reg.is_xmm() {
            (Register::XMM0, false, false)
        } else if reg.is_ymm() {
            (Register::YMM0, true, false)
        } else {
            (Register::ZMM0, true, true)
        };
        let n = r - first as u32;
        if n < 16 {
            set.insert(xmm(n));
            if wide {
                set.insert(ymm_hi(n));
            }
        }
        if n >= 16 || widest {
            set.insert(AVX512);
        }
    } else if reg.is_k() {
        set.insert(AVX512);
    } else if reg.is_st() {
        // ST(i) is relative to the stack top, which is not tracked: any data register.
        *set = set.union(FPR_ALL);
    } else if reg.is_mm() {
        set.insert(fpr(r - Register::MM0 as u32));
    } else if reg == Register::FS {
        set.insert(FS_BASE);
    } else if reg == Register::GS {
        set.insert(GS_BASE);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn table_matches_the_constants() {
        assert_eq!(REGS.len(), NUM_REGS);
        assert_eq!(ISA.reg_by_name("r15"), Some(R15));
        assert_eq!(ISA.reg_by_name("df"), Some(DF));
        assert_eq!(ISA.reg_by_name("xmm15"), Some(XMM15));
        assert_eq!(ISA.reg_by_name("ymm15h"), Some(YMM15H));
        assert_eq!(ISA.reg_by_name("fpr7"), Some(FPR7));
        assert_eq!(ISA.reg_by_name("avx512"), Some(AVX512));
        assert_eq!(xmm(9), XMM9);
        assert_eq!(ymm_hi(3), YMM3H);
        assert_eq!(fpr(7), FPR7);
        assert_eq!(XMM_ALL.len(), 16);
        assert_eq!(X87_ALL.len(), 11);
        let mut names: Vec<_> = REGS.iter().map(|r| r.name).collect();
        names.sort_unstable();
        names.dedup();
        assert_eq!(names.len(), NUM_REGS);
    }

    #[test]
    fn sub_registers_are_slices_of_their_root() {
        let loc = |reg| gpr_loc(reg).unwrap();
        assert_eq!(loc(Register::RAX), GprLoc { root: RAX, lo: 0, bits: 64 });
        assert_eq!(loc(Register::R15), GprLoc { root: R15, lo: 0, bits: 64 });
        assert_eq!(loc(Register::ESP), GprLoc { root: RSP, lo: 0, bits: 32 });
        assert_eq!(loc(Register::R9D), GprLoc { root: R9, lo: 0, bits: 32 });
        assert_eq!(loc(Register::BP), GprLoc { root: RBP, lo: 0, bits: 16 });
        assert_eq!(loc(Register::R12W), GprLoc { root: R12, lo: 0, bits: 16 });
        assert_eq!(loc(Register::BL), GprLoc { root: RBX, lo: 0, bits: 8 });
        assert_eq!(loc(Register::AH), GprLoc { root: RAX, lo: 8, bits: 8 });
        assert_eq!(loc(Register::BH), GprLoc { root: RBX, lo: 8, bits: 8 });
        assert_eq!(loc(Register::SPL), GprLoc { root: RSP, lo: 0, bits: 8 });
        assert_eq!(loc(Register::DIL), GprLoc { root: RDI, lo: 0, bits: 8 });
        assert_eq!(loc(Register::R8L), GprLoc { root: R8, lo: 0, bits: 8 });
        assert_eq!(loc(Register::R15L), GprLoc { root: R15, lo: 0, bits: 8 });
        assert_eq!(gpr_loc(Register::XMM0), None);
        assert_eq!(gpr_loc(Register::RIP), None);
        assert_eq!(gpr_loc(Register::None), None);
    }

    #[test]
    fn vector_registers() {
        assert_eq!(vec_loc(Register::XMM0), Some((0, 128)));
        assert_eq!(vec_loc(Register::XMM15), Some((15, 128)));
        assert_eq!(vec_loc(Register::YMM7), Some((7, 256)));
        assert_eq!(vec_loc(Register::XMM16), None);
        assert_eq!(vec_loc(Register::ZMM0), None);
        assert_eq!(vec_loc(Register::MM0), None);
    }

    #[test]
    fn roots_of_any_register() {
        let roots = |reg| {
            let mut set = RegSet::EMPTY;
            add_roots(reg, &mut set);
            set.iter().collect::<Vec<_>>()
        };
        assert_eq!(roots(Register::AH), [RAX]);
        assert_eq!(roots(Register::XMM3), [XMM3]);
        assert_eq!(roots(Register::YMM3), [XMM3, YMM3H]);
        assert_eq!(roots(Register::ZMM3), [XMM3, YMM3H, AVX512]);
        assert_eq!(roots(Register::XMM20), [AVX512]);
        assert_eq!(roots(Register::K1), [AVX512]);
        assert_eq!(roots(Register::MM5), [FPR5]);
        assert_eq!(roots(Register::ST0).len(), 8);
        assert_eq!(roots(Register::FS), [FS_BASE]);
        assert_eq!(roots(Register::DS), []);
        assert_eq!(roots(Register::CR0), []);
        assert_eq!(roots(Register::RIP), []);
    }
}
