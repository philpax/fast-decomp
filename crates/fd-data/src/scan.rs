//! The addresses one function's IR uses, and how: the per-function input of the data index.
//!
//! One walk over the instructions of the final IR of a function (no lifting, no decoding here):
//!
//! | IR | Recorded |
//! | --- | --- |
//! | `load c` / `store c, v` | `c` read / written, with the access width |
//! | `load (c + x)` / `store (c + x), v` | the same for `c`, marked indexed (an array or a field of `c`) |
//! | `store p, c` | `c` stored into memory (a vtable installed into an object, a pointer kept) |
//! | `call c`, `tailcall c` | `c` called / tail-called |
//! | `c` in a call's snapshot | `c` passed as an argument |
//! | `c` as any other operand or block argument | `c` used as a value (address taken) |
//!
//! Only constants inside the image count (`in_image`). A constant used as a *value* counts only
//! when the caller's `is_address(provenance, c)` says the machine instruction it comes from
//! materialises an address (a RIP-relative `lea`, a relocated immediate): a PIE is mapped at
//! small addresses, where any integer could otherwise pass for one. A constant the simplifier
//! made from such an address and a displacement (`lea r13, [table]` then `[r13 + rax*8 + 8]`
//! is `rax*8 + (table + 8)`) counts too: when `c - d` is an address the function uses by the
//! rules above, `d` being a displacement or immediate of the instruction `c` comes from
//! (`derived(provenance, c)` gives the candidates `c - d`); so does one within 64 bytes of such
//! an address (the end of a string a loop compares its cursor with, after the simplifier moved
//! the increment into the constant).

use fd_core::Va;
use fd_ir::{Function, Inst, Op};

/// How a function uses an address (a set).
#[derive(Clone, Copy, PartialEq, Eq, Hash, Default, PartialOrd, Ord)]
pub struct RefKinds(pub u8);

impl RefKinds {
    pub const READ: RefKinds = RefKinds(1);
    pub const WRITE: RefKinds = RefKinds(2);
    /// Used as a value: the address is taken.
    pub const ADDRESS: RefKinds = RefKinds(4);
    /// Passed in a call's snapshot (an argument).
    pub const ARG: RefKinds = RefKinds(8);
    /// Stored into memory.
    pub const STORED: RefKinds = RefKinds(16);
    pub const CALL: RefKinds = RefKinds(32);
    pub const TAIL: RefKinds = RefKinds(64);
    /// A read or write at an offset computed at run time from this address.
    pub const INDEXED: RefKinds = RefKinds(128);

    pub const NAMES: [(RefKinds, &'static str); 8] = [
        (RefKinds::READ, "read"),
        (RefKinds::WRITE, "write"),
        (RefKinds::ADDRESS, "addr"),
        (RefKinds::ARG, "arg"),
        (RefKinds::STORED, "stored"),
        (RefKinds::CALL, "call"),
        (RefKinds::TAIL, "tail"),
        (RefKinds::INDEXED, "indexed"),
    ];

    pub const fn union(self, other: RefKinds) -> RefKinds {
        RefKinds(self.0 | other.0)
    }

    pub const fn contains(self, other: RefKinds) -> bool {
        self.0 & other.0 == other.0
    }

    pub const fn intersects(self, other: RefKinds) -> bool {
        self.0 & other.0 != 0
    }

    pub const fn is_empty(self) -> bool {
        self.0 == 0
    }

    /// The names of the kinds, in [`NAMES`](Self::NAMES) order.
    pub fn names(self) -> impl Iterator<Item = &'static str> {
        Self::NAMES.into_iter().filter(move |&(k, _)| self.contains(k)).map(|(_, name)| name)
    }
}

impl core::fmt::Debug for RefKinds {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        let mut first = true;
        for name in self.names() {
            f.write_str(if first { "" } else { "|" })?;
            f.write_str(name)?;
            first = false;
        }
        Ok(())
    }
}

/// How far (in bytes) from an address a function uses a constant without other evidence may lie
/// and still count as an address into the same object.
const NEAR: u64 = 64;

/// One address a function uses: the kinds and the access widths (bit `k`: accesses of `2^k`
/// bytes, `k` up to 6).
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct Use {
    pub va: u64,
    pub kinds: RefKinds,
    pub widths: u8,
}

/// The width bit of an access of `bits` bits.
pub fn width_bit(bits: u32) -> u8 {
    let bytes = (bits / 8).max(1);
    1 << bytes.next_power_of_two().trailing_zeros().min(6)
}

/// The access widths of a width mask, in bytes, ascending.
pub fn widths(mask: u8) -> impl Iterator<Item = u32> {
    (0..7).filter(move |k| mask & (1 << k) != 0).map(|k| 1u32 << k)
}

/// Fills `out` with the addresses `func` uses (see the module documentation), sorted by address,
/// one record per address.
pub fn scan_function(
    func: &Function,
    in_image: &dyn Fn(u64) -> bool,
    is_address: &dyn Fn(Va, u64) -> bool,
    derived: &dyn Fn(Va, u64) -> [u64; 2],
    out: &mut Vec<Use>,
) {
    out.clear();
    let ptr_bits = func.isa().ptr_ty().bits();
    let mut walker =
        Walker { func, in_image, is_address, derived, ptr_bits, out, known: None, rejected: false };
    walker.walk();
    // Constants made from an address the function uses and a displacement: a second walk
    // against the addresses the first one found.
    if walker.rejected && !walker.out.is_empty() {
        merge(walker.out);
        walker.known = Some(walker.out.len());
        walker.walk();
    }
    merge(out);
}

/// Sorts `uses` by address, one record per address.
fn merge(uses: &mut Vec<Use>) {
    uses.sort_unstable_by_key(|u| u.va);
    uses.dedup_by(|later, kept| {
        if later.va != kept.va {
            return false;
        }
        kept.kinds = kept.kinds.union(later.kinds);
        kept.widths |= later.widths;
        true
    });
}

struct Walker<'a, 'f> {
    func: &'f Function,
    in_image: &'a dyn Fn(u64) -> bool,
    is_address: &'a dyn Fn(Va, u64) -> bool,
    derived: &'a dyn Fn(Va, u64) -> [u64; 2],
    ptr_bits: u32,
    out: &'a mut Vec<Use>,
    /// In the second walk: the first walk's uses are `out[..known]`, merged; only
    /// constants derived from one of them are recorded.
    known: Option<usize>,
    /// The first walk met a constant in the image without evidence.
    rejected: bool,
}

impl Walker<'_, '_> {
    fn walk(&mut self) {
        let func = self.func;
        for block in func.blocks() {
            for inst in func.block_insts(block) {
                self.inst(inst);
            }
        }
    }

    fn inst(&mut self, inst: Inst) {
        let func = self.func;
        let args = func.args(inst);
        match func.op(inst) {
            Op::Const | Op::ConstWide => {}
            Op::Load => self.access(args[0], RefKinds::READ, func.ty(inst).bits()),
            Op::Store => {
                self.access(args[0], RefKinds::WRITE, func.ty(args[1]).bits());
                self.value(args[1], RefKinds::STORED);
            }
            Op::StoreCheckedIf => self.access(args[0], RefKinds::WRITE, 32),
            op @ (Op::Call | Op::TailCall) => {
                let kind = if op == Op::Call { RefKinds::CALL } else { RefKinds::TAIL };
                if let Some(target) = self.constant(args[0])
                    && (self.in_image)(target)
                    && self.known.is_none()
                {
                    self.out.push(Use { va: target, kinds: kind, widths: 0 });
                }
                for &arg in &args[1..] {
                    self.value(arg, RefKinds::ARG);
                }
            }
            // The base of an address computed with an index scaled past one byte is a table of
            // wider elements (`(i << 5) + table`), whatever reads the elements later.
            Op::Add if self.known.is_none() && func.inst(inst).lane().is_scalar() => {
                for (base, index) in [(args[0], args[1]), (args[1], args[0])] {
                    let kind = if self.scaled(index) {
                        RefKinds::ADDRESS.union(RefKinds::INDEXED)
                    } else {
                        RefKinds::ADDRESS
                    };
                    self.value(base, kind);
                }
            }
            _ => {
                for &arg in args {
                    self.value(arg, RefKinds::ADDRESS);
                }
            }
        }
        if func.op(inst).is_terminator() {
            for edge in func.succ_edges(inst) {
                for &arg in func.edge_args(edge) {
                    self.value(arg, RefKinds::ADDRESS);
                }
            }
        }
    }

    /// `value` is an index scaled by a constant above one: `x << k` (`k >= 1`) or `x * k` (`k >=
    /// 2`), extended or not.
    fn scaled(&self, value: Inst) -> bool {
        let func = self.func;
        let mut value = value;
        if matches!(func.op(value), Op::ZExt | Op::SExt) {
            value = func.args(value)[0];
        }
        let args = func.args(value);
        match func.op(value) {
            Op::Shl => func.const_u64(args[1]).is_some_and(|k| k >= 1) && func.const_u64(args[0]).is_none(),
            Op::Mul => {
                let k = func.const_u64(args[1]).or_else(|| func.const_u64(args[0]));
                k.is_some_and(|k| k >= 2)
                    && !(func.const_u64(args[0]).is_some() && func.const_u64(args[1]).is_some())
            }
            _ => false,
        }
    }

    /// A pointer-sized constant.
    fn constant(&self, value: Inst) -> Option<u64> {
        if self.func.op(value) != Op::Const || self.func.ty(value).bits() != self.ptr_bits {
            return None;
        }
        self.func.const_u64(value)
    }

    /// A constant that the instruction it comes from materialises as an address (first walk),
    /// or one made from such an address and a displacement (second walk).
    fn address(&mut self, value: Inst) -> Option<u64> {
        let c = self.constant(value)?;
        if c == 0 || !(self.in_image)(c) {
            return None;
        }
        let at = self.func.inst_va(value);
        let Some(known) = self.known else {
            let evident = (self.is_address)(at, c);
            self.rejected |= !evident;
            return evident.then_some(c);
        };
        // A constant with evidence of its own is among the first walk's uses (and is near
        // itself below): no decode for it here, and one at most for the others.
        let known = &self.out[..known];
        // A function's entry is no object to point into.
        let data = |u: &Use| u.kinds.0 & !RefKinds::CALL.union(RefKinds::TAIL).0 != 0;
        let used = |base: u64| {
            base != 0 && known.binary_search_by_key(&base, |u| u.va).is_ok_and(|i| data(&known[i]))
        };
        // Within a few bytes of an address the function uses: the same object (the end of a
        // string a loop compares its cursor with, after the simplifier moved the increment).
        let at_or_after = known.partition_point(|u| u.va < c);
        let near = |u: &Use| u.va.abs_diff(c) <= NEAR && data(u);
        let close = known.get(at_or_after).is_some_and(near)
            || at_or_after.checked_sub(1).and_then(|i| known.get(i)).is_some_and(near);
        (close || (self.derived)(at, c).into_iter().any(used)).then_some(c)
    }

    fn value(&mut self, value: Inst, kind: RefKinds) {
        if let Some(c) = self.address(value) {
            self.out.push(Use { va: c, kinds: kind, widths: 0 });
        }
    }

    fn access(&mut self, address: Inst, kind: RefKinds, bits: u32) {
        let widths = width_bit(bits);
        if let Some(c) = self.constant(address) {
            if (self.in_image)(c) && self.known.is_none() {
                self.out.push(Use { va: c, kinds: kind, widths });
            }
            return;
        }
        // The constant term of an address computed at run time is an address by that use, like
        // a constant address loaded from: a table in the image indexed by the other term.
        if self.func.op(address) == Op::Add && self.known.is_none() {
            let args = self.func.args(address);
            let table = |arg: Inst, index: Inst| {
                self.constant(index)
                    .is_none()
                    .then(|| self.constant(arg))
                    .flatten()
                    .filter(|&c| c != 0 && (self.in_image)(c))
            };
            if let Some(c) = table(args[0], args[1]).or_else(|| table(args[1], args[0])) {
                self.out.push(Use { va: c, kinds: kind.union(RefKinds::INDEXED), widths });
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use fd_ir::{parse, test_isa};

    use super::*;

    fn uses(body: &str) -> Vec<(u64, String, u8)> {
        let text = format!("func @0x0 isa=test form=ssa {{\nb0:\n{}\n}}\n", body.replace('|', "\n"));
        let func = parse(&text, &test_isa::ISA).unwrap_or_else(|e| panic!("{e}\n{text}"));
        let mut out = Vec::new();
        // The image is [0x1000, 0x2000); every constant whose instruction has provenance 0x10
        // is an address.
        // Provenance 0x30 has a displacement of 8.
        scan_function(
            &func,
            &|c| (0x1000..0x2000).contains(&c),
            &|va, _| va == Va(0x10),
            &|va, c| if va == Va(0x30) { [c.wrapping_sub(8), 0] } else { [0; 2] },
            &mut out,
        );
        out.into_iter().map(|u| (u.va, format!("{:?}", u.kinds), u.widths)).collect()
    }

    #[test]
    fn loads_stores_calls_and_values() {
        let body = "v0:64 = const 0x1008 ; @0x10 | v1:32 = load v0 | v2:64 = const 0x1100 ; @0x10 | \
                    store v2, v1 | v3:64 = const 0x1200 ; @0x10 | v4:64 = entryreg r1 | store v4, v3 | \
                    v5:64 = const 0x1300 ; @0x10 | v6:64 = entryreg sp | v7 = call v5 [r1=v3, sp=v6] -> {} | \
                    v8:64 = const 0x1400 ; @0x10 | v9:64 = add v4, v8 | v10:64 = const 0x1500 ; @0x10 | \
                    v11:64 = add v4, v10 | v12:16 = load v11 | v13:64 = zext v12 | v14:64 = add v9, v13 | return [r0=v14]";
        assert_eq!(
            uses(body),
            vec![
                (0x1008, "read".into(), 4),
                (0x1100, "write".into(), 4),
                (0x1200, "arg|stored".into(), 0),
                (0x1300, "call".into(), 0),
                (0x1400, "addr".into(), 0),
                (0x1500, "read|addr|indexed".into(), 2),
            ]
        );
    }

    #[test]
    fn integers_outside_the_image_or_without_address_evidence_do_not_count() {
        // 0x1800 comes from an instruction that does not materialise an address (provenance 0x20).
        let body = "v0:64 = const 0x1800 ; @0x20 | v1:64 = const 0x3000 ; @0x10 | v2:64 = add v0, v1 | \
                    v3:32 = const 0x1008 ; @0x10 | v4:32 = load v2 | return [r0=v2]";
        assert_eq!(uses(body), vec![]);
        // A load of a constant address needs no evidence: it is an access.
        assert_eq!(
            uses("v0:64 = const 0x1800 ; @0x20 | v1:8 = load v0 | v2:64 = zext v1 | return [r0=v2]"),
            vec![(0x1800, "read".into(), 1)]
        );
    }

    #[test]
    fn constants_made_from_an_address_and_a_displacement() {
        // 0x1188 comes from an instruction with displacement 8 (provenance 0x30): 0x1180 is an
        // address the function uses, so 0x1188 is one too; 0x1308 is not (0x1300 is unused), nor
        // is 0x1408 from an instruction without that displacement; 0x1140 is near 0x1180.
        let body = "v0:64 = const 0x1180 ; @0x10 | v1:64 = entryreg r1 | store v1, v0 | \
                    v2:64 = const 0x1188 ; @0x30 | v3:64 = add v1, v2 | v4:8 = load v3 | \
                    v5:64 = const 0x1308 ; @0x30 | v6:64 = const 0x1408 ; @0x20 | v7:64 = add v5, v6 | \
                    v10:64 = const 0x1140 ; @0x20 | v11:1 = eq v1, v10 | v12:64 = zext v11 | \
                    v8:64 = zext v4 | v9:64 = add v7, v8 | v13:64 = add v9, v12 | return [r0=v13]";
        assert_eq!(
            uses(body),
            vec![
                (0x1140, "addr".into(), 0),
                (0x1180, "stored".into(), 0),
                (0x1188, "read|addr|indexed".into(), 1)
            ]
        );
    }

    #[test]
    fn a_base_with_a_scaled_index_is_indexed() {
        // `(i << 5) + 0x1400`: a table of 32-byte elements; `i + 0x1500`: no stride.
        let body = "v0:64 = entryreg r1 | v1:8 = const 5 | v2:64 = shl v0, v1 | v3:64 = const 0x1400 ; @0x10 | \
                    v4:64 = add v2, v3 | v5:64 = const 0x1500 ; @0x10 | v6:64 = add v0, v5 | \
                    v7:64 = add v4, v6 | return [r0=v7]";
        assert_eq!(uses(body), vec![(0x1400, "addr|indexed".into(), 0), (0x1500, "addr".into(), 0)]);
    }

    #[test]
    fn width_bits() {
        assert_eq!(width_bit(8), 1);
        assert_eq!(width_bit(64), 8);
        assert_eq!(width_bit(128), 16);
        assert_eq!(width_bit(80), 16);
        assert_eq!(widths(1 | 4 | 16).collect::<Vec<_>>(), vec![1, 4, 16]);
    }
}
