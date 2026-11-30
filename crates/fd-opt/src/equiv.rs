//! Equivalence checking by execution: validity check V3 of `docs/ARCHITECTURE.md`.
//!
//! Two versions of a function (before and after a pass, in either form) are run by the reference
//! interpreter on the same register states, the same unknown memory and the same oracle, and
//! their traces of observable events are compared. A difference is a counterexample: the pass
//! changed what the function does. Agreement on every run is evidence, not proof.
//!
//! The module is public so that every crate with a pass can use it in its tests:
//!
//! ```
//! use fd_ir::{parse, test_isa};
//! use fd_opt::equiv::{EquivChecker, EquivOptions};
//!
//! let text = "func @0x0 isa=test form=reg {\nb0:\n  v0:64 = getreg r1\n  setreg r0, v0\n  return [r0]\n}\n";
//! let before = parse(text, &test_isa::ISA).unwrap();
//! let mut after = before.clone();
//! fd_opt::build_ssa(&mut after, &mut fd_opt::SsaScratch::new());
//! EquivChecker::new().check(&before, &after, &EquivOptions::default()).unwrap();
//! ```

use core::fmt;

use fd_ir::{
    EventKind, Function, HashOracle, Interp, IsaDesc, Memory, RegId, RegSet, RegState, Trace, TraceCompare,
    Ty, Value,
};

/// SplitMix64: the generator behind every random choice of this crate's test support.
#[derive(Clone, Debug)]
pub struct Rng(pub u64);

impl Rng {
    pub fn next_u64(&mut self) -> u64 {
        self.0 = self.0.wrapping_add(0x9e37_79b9_7f4a_7c15);
        let mut z = self.0;
        z = (z ^ (z >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
        z ^ (z >> 31)
    }

    /// A value in `0..n` (0 when `n` is 0).
    pub fn below(&mut self, n: usize) -> usize {
        (self.next_u64() % n.max(1) as u64) as usize
    }

    /// `true` with probability `percent` / 100.
    pub fn chance(&mut self, percent: u32) -> bool {
        self.next_u64() % 100 < u64::from(percent)
    }

    pub fn pick<T: Copy>(&mut self, items: &[T]) -> T {
        items[self.below(items.len())]
    }

    /// A 64-bit value biased to the edges of the integer ranges: 0, 1, -1, sign bits, maxima of
    /// the 8/16/32/64-bit types, small numbers, and uniformly random values.
    pub fn edge_u64(&mut self) -> u64 {
        const EDGES: [u64; 20] = [
            0,
            1,
            2,
            u64::MAX,
            u64::MAX - 1,
            1 << 63,
            (1 << 63) - 1,
            (1 << 63) + 1,
            0x7f,
            0x80,
            0xff,
            0x100,
            0x7fff,
            0x8000,
            0xffff,
            0x7fff_ffff,
            0x8000_0000,
            0xffff_ffff,
            0x1_0000_0000,
            0xffff_ffff_8000_0000,
        ];
        match self.below(10) {
            0..=3 => EDGES[self.below(EDGES.len())],
            4 => self.next_u64() % 64,
            5 => (self.next_u64() % 64).wrapping_neg(),
            6 => 1u64 << self.below(64),
            _ => self.next_u64(),
        }
    }
}

/// A register state for run `seed`: each register an edge-biased value, and with some
/// probability the value of an earlier register of the same width, so that comparisons of two
/// registers come out equal more often than chance.
///
/// One state in six draws every register from a handful of extreme values only (0, 1, -1 and
/// the signed minimum and maximum, as 64- and 32-bit numbers), which makes rare pairs such as
/// "minimum divided by -1" or "divisor is zero" common.
pub fn edge_biased_state(isa: &IsaDesc, seed: u64) -> RegState {
    const EXTREMES: [u64; 9] = [
        0,
        1,
        u64::MAX,
        1 << 63,
        (1 << 63) - 1,
        0xffff_ffff,
        0x8000_0000,
        0x7fff_ffff,
        0xffff_ffff_8000_0000,
    ];
    let mut rng = Rng(seed ^ 0x5bd1_e995_9d2c_4f1b);
    let extremes_only = rng.below(6) == 0;
    let mut state = RegState::zeroed(isa);
    for (index, desc) in isa.regs.iter().enumerate() {
        let reg = RegId(index as u16);
        if index > 0 && rng.chance(15) {
            let other = RegId(rng.below(index) as u16);
            if isa.regs[other.index()].bits == desc.bits {
                state.set(reg, state.get(other));
                continue;
            }
        }
        let mut limbs = [0u64; 8];
        for limb in limbs.iter_mut().take(usize::from(desc.bits).div_ceil(64)) {
            *limb = if extremes_only { rng.pick(&EXTREMES) } else { rng.edge_u64() };
        }
        state.set(reg, Value::from_limbs(Ty::I512, &limbs));
    }
    state
}

/// How [`EquivChecker::check`] runs and compares.
#[derive(Clone, Debug)]
pub struct EquivOptions {
    /// Number of register states tried. Odd-numbered runs use a scribbling oracle (calls write
    /// through their pointer-sized snapshot values).
    pub runs: u32,
    /// Seed of the first run; run `i` derives its register state, memory and oracle from it.
    pub seed: u64,
    /// Instructions each side may execute per run. When both sides stop at the limit, only the
    /// events both produced are compared (the two versions take different numbers of steps for
    /// the same work). When one side ends and the other stops at the limit, the other runs again
    /// with room for being slower ([`one_sided_limit`]); if it still does not end, the run is a
    /// difference.
    pub step_limit: u64,
    /// Relaxations for passes that narrow snapshots or remove stack stores. Whatever is set
    /// here, a register of a call's snapshot that only `before` lists is accepted when it holds
    /// its clobbered value (`TraceCompare::dropped_clobbers`, the simplifier's P1 rule).
    pub compare: TraceCompare,
    /// Registers whose snapshot value a scribbling oracle must not write through (the stack
    /// pointer).
    pub scribble_skip: RegSet,
    /// Registers both sides enter with a fixed value instead of a random one: the calling
    /// convention's `AbiDesc::entry_values` when `after` was built with them (premise P3, the
    /// direction flag clear). Calls change them on neither side (they are in no call's write
    /// or clobber set), so after a call they keep what they held before it.
    pub entry_values: &'static [(RegId, u64)],
}

impl Default for EquivOptions {
    fn default() -> Self {
        EquivOptions {
            runs: 32,
            seed: 1,
            step_limit: 20_000,
            compare: TraceCompare::default(),
            scribble_skip: RegSet::EMPTY,
            entry_values: &[],
        }
    }
}

/// A run on which the two functions behaved differently.
#[derive(Clone, Debug)]
pub struct Mismatch {
    pub run: u32,
    /// The seed of the failing run: `check_run` with it reproduces the difference.
    pub seed: u64,
    pub scribble: bool,
    /// What differs, as [`Trace::first_difference`] describes it.
    pub difference: String,
}

impl fmt::Display for Mismatch {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "run {} (seed {:#x}, scribble {}): {}", self.run, self.seed, self.scribble, self.difference)
    }
}

impl std::error::Error for Mismatch {}

/// What a successful check covered.
#[derive(Clone, Copy, PartialEq, Eq, Debug, Default)]
pub struct EquivStats {
    pub runs: u32,
    /// Events compared, over all runs.
    pub events: u64,
    /// Runs in which a side stopped at the step limit.
    pub step_limited: u32,
}

/// Bytes at fixed addresses that both sides of a check read and nothing changes: the memory a
/// [`ConstMemory`](crate::ConstMemory) folded loads from (premise P5). They are installed as
/// read-only after each reset so neither explicit stores nor a scribbling oracle can change them.
#[derive(Clone, Debug, Default)]
pub struct FixedMemory {
    /// (address, start in `bytes`, length).
    ranges: Vec<(u64, u32, u32)>,
    bytes: Vec<u8>,
}

impl FixedMemory {
    pub fn clear(&mut self) {
        self.ranges.clear();
        self.bytes.clear();
    }

    pub fn is_empty(&self) -> bool {
        self.ranges.is_empty()
    }

    /// `bytes` are at `va`. A later range that overlaps an earlier one wins where they overlap.
    pub fn add(&mut self, va: u64, bytes: &[u8]) {
        self.ranges.push((va, self.bytes.len() as u32, bytes.len() as u32));
        self.bytes.extend_from_slice(bytes);
    }

    fn apply(&self, memory: &mut Memory) {
        for &(va, start, len) in &self.ranges {
            memory.set_read_only(va, &self.bytes[start as usize..(start + len) as usize]);
        }
    }
}

/// Reusable interpreter, memory and trace buffers for equivalence checks.
#[derive(Default)]
pub struct EquivChecker {
    interp: Interp,
    memory: Option<Memory>,
    before: Trace,
    after: Trace,
    fixed: FixedMemory,
}

impl EquivChecker {
    pub fn new() -> Self {
        Self::default()
    }

    /// The fixed memory every later run sees (empty unless the caller fills it): what the
    /// optimised function may have read as constants. Fill it with the true bytes, not with what
    /// the folding rule produced, so that a wrong fold shows as a difference.
    pub fn fixed_memory(&mut self) -> &mut FixedMemory {
        &mut self.fixed
    }

    /// Runs both functions on `options.runs` register states and compares the traces.
    pub fn check(
        &mut self,
        before: &Function,
        after: &Function,
        options: &EquivOptions,
    ) -> Result<EquivStats, Mismatch> {
        let mut stats = EquivStats::default();
        let mut seeds = Rng(options.seed);
        for run in 0..options.runs {
            let seed = if run == 0 { options.seed } else { seeds.next_u64() };
            let scribble = run % 2 == 1;
            match self.check_run(before, after, seed, scribble, options) {
                Ok((events, limited)) => {
                    stats.runs += 1;
                    stats.events += events;
                    stats.step_limited += u32::from(limited);
                }
                Err(difference) => return Err(Mismatch { run, seed, scribble, difference }),
            }
        }
        Ok(stats)
    }

    /// One run: the register state, the memory background and the oracle all derive from `seed`.
    /// Returns the number of events compared and whether a side hit the step limit.
    pub fn check_run(
        &mut self,
        before: &Function,
        after: &Function,
        seed: u64,
        scribble: bool,
        options: &EquivOptions,
    ) -> Result<(u64, bool), String> {
        let isa = before.isa();
        if !core::ptr::eq(isa, after.isa()) {
            return Err("the functions are written against different instruction sets".to_string());
        }
        let mut regs = edge_biased_state(isa, seed);
        for &(reg, value) in options.entry_values {
            regs.set_u64(reg, value);
        }
        let steps_before = self.run_side(before, false, &regs, seed, scribble, options, options.step_limit);
        let steps_after = self.run_side(after, true, &regs, seed, scribble, options, options.step_limit);
        let limited =
            |trace: &Trace| matches!(trace.events.last().map(|e| &e.kind), Some(EventKind::StepLimit));
        // One side ended and the other ran out of steps: the other may just be slower, so it runs
        // again with room for that. Still running then, it does not end where the first does: a
        // difference, not an inconclusive run (an endless cycle a pass made would otherwise pass
        // every check).
        let mut endless = None;
        for (rerun_after, ended_steps) in [(false, steps_after), (true, steps_before)] {
            let (cut, other) =
                if rerun_after { (&self.after, &self.before) } else { (&self.before, &self.after) };
            if !limited(cut) || limited(other) {
                continue;
            }
            let func = if rerun_after { after } else { before };
            let limit = one_sided_limit(ended_steps, func, options.step_limit);
            self.run_side(func, rerun_after, &regs, seed, scribble, options, limit);
            let (cut, other) =
                if rerun_after { (&self.after, &self.before) } else { (&self.before, &self.after) };
            if limited(cut) {
                let (ended, running) = if rerun_after { ("before", "after") } else { ("after", "before") };
                let end = other.events.last().map_or("ends", |event| end_name(&event.kind));
                endless = Some(format!(
                    "{ended} {end} after {ended_steps} steps, {running} does not end within {limit} steps"
                ));
                // The events before that end are compared like those of a cut run.
                if rerun_after {
                    self.before.events.pop()
                } else {
                    self.after.events.pop()
                };
            }
        }
        let step_limited = limited(&self.before) || limited(&self.after);
        if step_limited {
            // Compare what both sides got to: everything before the first side ran out.
            let common = [&self.before, &self.after]
                .iter()
                .map(|trace| trace.events.len() - usize::from(limited(trace)))
                .min()
                .unwrap_or(0);
            self.before.events.truncate(common);
            self.after.events.truncate(common);
        }
        // Premise P1: a clobbered register dropped from a call's snapshot is no difference.
        let compare = TraceCompare { dropped_clobbers: Some(seed), ..options.compare.clone() };
        match (self.before.first_difference(&self.after, &compare, isa), endless) {
            (Some(difference), _) | (None, Some(difference)) => Err(difference),
            (None, None) => Ok((self.before.events.len() as u64, step_limited)),
        }
    }

    /// Runs `func` into the trace of its side (`after` or before) with `limit` steps; returns
    /// the steps it took.
    #[allow(clippy::too_many_arguments)]
    fn run_side(
        &mut self,
        func: &Function,
        after: bool,
        regs: &RegState,
        seed: u64,
        scribble: bool,
        options: &EquivOptions,
        limit: u64,
    ) -> u64 {
        let memory = self.memory.get_or_insert_with(|| Memory::new(seed));
        memory.reset(seed);
        self.fixed.apply(memory);
        let mut oracle = HashOracle::new(seed);
        oracle.scribble = scribble;
        oracle.scribble_skip = options.scribble_skip;
        let trace = if after { &mut self.after } else { &mut self.before };
        self.interp.run(func, regs, memory, &mut oracle, limit, trace).steps
    }
}

/// How a run ended, for a message.
fn end_name(kind: &EventKind) -> &'static str {
    match kind {
        EventKind::Return { .. } => "returns",
        EventKind::TailCall { .. } => "tail-calls",
        EventKind::IndirectJump { .. } => "reaches an unresolved jump",
        EventKind::Trap(_) => "traps",
        EventKind::NoReturn => "calls a function that does not return",
        EventKind::Unreachable => "reaches `unreachable`",
        EventKind::Malformed => "stops at malformed IR",
        _ => "ends",
    }
}

/// The steps `func` may take, when the other side of a run ended after `ended_steps`, before the
/// run is a difference: [`ONE_SIDED_FACTOR`] times those steps, plus twice the instructions of
/// `func`, plus the step limit. A pass checked here adds at most a test block of a few dozen
/// instructions per block executed (un-threading), or removes instructions (the simplifier: a
/// lifted chain of thousands of constant comparisons folds to a few steps, bun's
/// `0x5753050`), which straight-line code executes once each.
pub fn one_sided_limit(ended_steps: u64, func: &Function, step_limit: u64) -> u64 {
    ended_steps
        .saturating_mul(ONE_SIDED_FACTOR)
        .saturating_add((func.num_live_insts() as u64).saturating_mul(2))
        .saturating_add(step_limit)
}

/// See [`one_sided_limit`].
pub const ONE_SIDED_FACTOR: u64 = 32;
