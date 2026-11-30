//! Slot liveness. STACK.md section 3.
//!
//! Two runs. The first counts only loads as uses: it gives, per call, the slots live after it,
//! hence the possible argument area (`area_end`) and the slots live across the call below its stack
//! pointer or in its shadow space. The second also counts every site that can read a slot (a call
//! for its possible argument area, a tail call for its arguments, an unresolved jump for all) as a
//! use: it decides where promotion needs block parameters, so that a store reaching such a site
//! through a merge is seen there.

use fd_ir::{Block, Cfg, Function, Inst, Op};

use super::slots::{Access, Decision, Scan, SiteKind, SiteRec, SpAt};

/// Liveness keeps three bitsets per block over the slots; past this many words in total it is not
/// computed and the conservative answers are used (`Liveness::cut_off`).
const MAX_WORDS: usize = 1 << 22;

/// What liveness says about one call.
#[derive(Clone, Copy, Debug)]
pub(crate) struct CallBound {
    /// Index of the call in `Scan::sites`.
    pub(crate) site: u32,
    /// Exclusive upper end of the possible argument area (entry offset, at most 0).
    pub(crate) area_end: i64,
}

/// The entry-offset range `[lo, hi)` of slots site `site` can read, and whether that includes the
/// saved-register slots (P8(b): only an unresolved jump). `None`: none (a return).
pub(crate) fn observed(
    site: &SiteRec,
    area_end: Option<i64>,
    shadow: i64,
    rab: i64,
) -> Option<(i64, i64, bool)> {
    let range = match (site.kind, site.sp) {
        (SiteKind::IndirectJump, _) => (i64::MIN, i64::MAX, true),
        (SiteKind::Return, _) => return None,
        (SiteKind::TailCall, SpAt::Known { lo, .. }) => (lo + rab + shadow, i64::MAX, false),
        (SiteKind::Call { .. }, SpAt::Known { lo, .. }) => (lo + shadow, area_end.unwrap_or(0), false),
        (SiteKind::TailCall | SiteKind::Call { .. }, _) => (i64::MIN, i64::MAX, false),
    };
    (range.0 < range.1).then_some(range)
}

#[derive(Default)]
pub(crate) struct Liveness {
    words: usize,
    live_in: Vec<u64>,
    gen_rows: Vec<u64>,
    kill_rows: Vec<u64>,
    work: Vec<u64>,
    site_of: Vec<u32>,
    pub(crate) calls: Vec<CallBound>,
    /// Per slot: live after some call while (partly) below its stack pointer plus shadow space
    /// (every slot live after a call whose stack pointer is not provable).
    pub(crate) below_shadow: Vec<bool>,
    /// Per slot: live after some call while (partly) below the highest offset its stack pointer
    /// is proven to have.
    pub(crate) below_known_sp: Vec<bool>,
    pub(crate) cut_off: bool,
}

impl Liveness {
    /// Whether slot `slot` is live on entry to `block` (after the second run: including reads by
    /// sites).
    pub(crate) fn live_in(&self, block: Block, slot: u32) -> bool {
        if self.cut_off {
            return true;
        }
        let word = block.index() * self.words + slot as usize / 64;
        self.live_in.get(word).is_some_and(|w| w >> (slot % 64) & 1 != 0)
    }

    /// The index in `Scan::sites` of the site instruction `inst`.
    pub(crate) fn site_index(&self, inst: Inst) -> Option<u32> {
        self.site_of.get(inst.index()).copied().filter(|&i| i != u32::MAX)
    }

    /// The end of the possible argument area of call `inst` (`None` for a call without a bound:
    /// a `noreturn` call, whose area may reach up to 0).
    pub(crate) fn area_end(&self, inst: Inst) -> Option<i64> {
        let site = self.site_index(inst)?;
        let i = self.calls.binary_search_by_key(&site, |c| c.site).ok()?;
        Some(self.calls[i].area_end)
    }

    /// The first run: loads only; fills `calls`, `below_known_sp` and `below_shadow`.
    pub(crate) fn run(&mut self, func: &Function, cfg: &Cfg, scan: &Scan, shadow: i64) {
        let slots = scan.slots.len();
        self.words = slots.div_ceil(64);
        self.calls.clear();
        for zone in [&mut self.below_shadow, &mut self.below_known_sp] {
            zone.clear();
            zone.resize(slots, false);
        }
        self.site_of.clear();
        self.site_of.resize(func.num_insts(), u32::MAX);
        for (i, site) in scan.sites.iter().enumerate() {
            self.site_of[site.inst.index()] = i as u32;
        }
        self.cut_off = 3 * self.words * func.num_blocks() > MAX_WORDS;
        if self.cut_off {
            // Without liveness every slot may be live after every call: no argument area is
            // bounded, and a slot below a call's stack pointer is taken as live across it.
            for (i, site) in scan.sites.iter().enumerate() {
                if let SiteKind::Call { noreturn: false } = site.kind {
                    self.calls.push(CallBound { site: i as u32, area_end: 0 });
                    if site.sp.upper().is_some() {
                        mark_zone(scan, site.sp, 0, 0..slots, &mut self.below_known_sp);
                    }
                    mark_zone(scan, site.sp, shadow, 0..slots, &mut self.below_shadow);
                }
            }
            return;
        }
        self.solve(func, cfg, scan, None);
        // One more walk per block, instruction by instruction, for the calls.
        for &block in cfg.rpo() {
            self.live_out(func, block);
            let mut cursor = func.terminator(block);
            while let Some(inst) = cursor {
                cursor = func.prev_inst(inst);
                match func.op(inst) {
                    Op::Load | Op::Store | Op::StoreCheckedIf => {
                        if let Some(access) = scan.access(inst) {
                            let (word, bit) = (access.slot as usize / 64, 1u64 << (access.slot % 64));
                            if kills(scan, access) {
                                self.work[word] &= !bit;
                            } else if !access.store {
                                self.work[word] |= bit;
                            }
                        }
                    }
                    Op::Call => {
                        let site = self.site_of[inst.index()];
                        let Some(rec) = scan.sites.get(site as usize) else { continue };
                        if rec.kind == (SiteKind::Call { noreturn: true }) {
                            continue;
                        }
                        let area_end = area_end(scan, rec.sp, shadow, &self.work);
                        self.calls.push(CallBound { site, area_end });
                        if rec.sp.upper().is_some() {
                            mark_zone(scan, rec.sp, 0, live_slots(&self.work), &mut self.below_known_sp);
                        }
                        mark_zone(scan, rec.sp, shadow, live_slots(&self.work), &mut self.below_shadow);
                    }
                    _ => {}
                }
            }
        }
        self.calls.sort_unstable_by_key(|c| c.site);
    }

    /// The second run: sites read what `observed` says, except saved-register slots where it says
    /// so. Uses the decisions of `scan.slots` and the call bounds of the first run.
    pub(crate) fn run_with_sites(&mut self, func: &Function, cfg: &Cfg, scan: &Scan, shadow: i64, rab: i64) {
        if !self.cut_off {
            self.solve(func, cfg, scan, Some((shadow, rab)));
        }
    }

    /// Per-block gen/kill sets (with the sites' reads when `sites` is given), then the backward
    /// dataflow in postorder until stable.
    fn solve(&mut self, func: &Function, cfg: &Cfg, scan: &Scan, sites: Option<(i64, i64)>) {
        let (words, rows) = (self.words, self.words * func.num_blocks());
        for row in [&mut self.live_in, &mut self.gen_rows, &mut self.kill_rows] {
            row.clear();
            row.resize(rows, 0);
        }
        let (site_of, calls) = (&self.site_of, &self.calls);
        for &block in cfg.rpo() {
            let start = block.index() * words;
            let gen_row = &mut self.gen_rows[start..start + words];
            let kill_row = &mut self.kill_rows[start..start + words];
            let mut cursor = func.terminator(block);
            while let Some(inst) = cursor {
                cursor = func.prev_inst(inst);
                if let Some(access) = scan.access(inst) {
                    let (word, bit) = (access.slot as usize / 64, 1u64 << (access.slot % 64));
                    if kills(scan, access) {
                        gen_row[word] &= !bit;
                        kill_row[word] |= bit;
                    } else if !access.store {
                        gen_row[word] |= bit;
                    }
                    continue;
                }
                let Some((shadow, rab)) = sites else { continue };
                let Some(&index) = site_of.get(inst.index()).filter(|&&i| i != u32::MAX) else { continue };
                let Some(site) = scan.sites.get(index as usize) else { continue };
                let area = calls.binary_search_by_key(&index, |c| c.site).ok().map(|i| calls[i].area_end);
                let Some((lo, hi, saved_too)) = observed(site, area, shadow, rab) else { continue };
                let first = scan.slots.partition_point(|s| s.hi <= lo);
                for (i, slot) in scan.slots.iter().enumerate().skip(first) {
                    if slot.lo >= hi {
                        break;
                    }
                    if saved_too || !matches!(slot.decision, Decision::Saved(_)) {
                        gen_row[i / 64] |= 1 << (i % 64);
                    }
                }
            }
        }
        let mut changed = true;
        while changed {
            changed = false;
            for &block in cfg.rpo().iter().rev() {
                self.live_out(func, block);
                let start = block.index() * words;
                let mut differs = false;
                for w in 0..words {
                    let value = self.gen_rows[start + w] | (self.work[w] & !self.kill_rows[start + w]);
                    differs |= value != self.live_in[start + w];
                    self.live_in[start + w] = value;
                }
                changed |= differs;
            }
        }
    }

    /// `work` = the union of the successors' live-in sets.
    fn live_out(&mut self, func: &Function, block: Block) {
        self.work.clear();
        self.work.resize(self.words, 0);
        for edge in func.block_succs(block) {
            let start = func.edge_target(edge).index() * self.words;
            for (w, &x) in self.work.iter_mut().zip(&self.live_in[start..start + self.words]) {
                *w |= x;
            }
        }
    }
}

/// A partial store does not kill bytes a wider load may read.
fn kills(scan: &Scan, access: &Access) -> bool {
    let slot = &scan.slots[access.slot as usize];
    access.store && !access.checked_write && access.lo <= slot.lo && access.hi >= slot.hi
}

fn live_slots(set: &[u64]) -> impl Iterator<Item = usize> + '_ {
    set.iter().enumerate().flat_map(|(w, &bits)| {
        let mut bits = bits;
        core::iter::from_fn(move || {
            (bits != 0).then(|| {
                let bit = bits.trailing_zeros() as usize;
                bits &= bits - 1;
                w * 64 + bit
            })
        })
    })
}

/// The first live byte at or above `sp + shadow` (exact slots on the entry base only), capped at
/// 0; 0 when the stack pointer is not exact.
fn area_end(scan: &Scan, sp: SpAt, shadow: i64, live: &[u64]) -> i64 {
    let Some(sp) = sp.exact() else { return 0 };
    let start = sp + shadow;
    // Slots are sorted by position, so the first qualifying live slot is the lowest.
    live_slots(live)
        .map(|i| &scan.slots[i])
        .find(|slot| slot.base == Some(0) && slot.hi > start)
        .map_or(0, |slot| slot.lo.max(start).min(0))
}

/// Marks the live slots that reach below `sp + shadow` (all live slots when `sp` is unknown).
fn mark_zone(scan: &Scan, sp: SpAt, shadow: i64, live: impl Iterator<Item = usize>, below: &mut [bool]) {
    let limit = sp.upper().map(|hi| hi + shadow);
    for i in live {
        if limit.is_none_or(|limit| scan.slots[i].lo < limit) {
            below[i] = true;
        }
    }
}
