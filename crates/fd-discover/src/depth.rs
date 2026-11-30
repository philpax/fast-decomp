//! Stack depth: how many bytes the stack has grown since the function entry, at the end of
//! every block, by a forward analysis over the blocks of one function.
//!
//! The facts come from the instructions that move the stack pointer or set the frame register
//! ([`StackOp`], recorded while the function was decoded, so the analysis decodes nothing). A
//! long-mode call leaves the depth as it was (premise P4); an IA-32 call may perform callee
//! cleanup, so its stack effect is unknown here. Where paths with different depths meet, or an
//! instruction sets the stack pointer in a way that is not followed, the depth is unknown; a
//! frame register set from the stack pointer brings it back (`mov rsp, rbp`, `leave`).
//!
//! The use is evidence about function boundaries: control leaves a function for the entry of
//! another one only with the depth at zero (everything pushed is popped, the frame released),
//! and code entered at a function entry cannot release more than it allocated.

use crate::data::Block;
use crate::isa::StackOp;

/// A depth that is not known.
pub(crate) const UNKNOWN: i32 = i32::MIN;

/// Bytes the stack grew since the entry (the return address not counted) and the same for
/// the address the frame register holds; [`UNKNOWN`] when not known.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
struct State {
    sp: i32,
    fp: i32,
    /// The scratch register (`StackOp::SetScratch`), followed within one block only.
    scratch: i32,
}

/// `depth + n`, or unknown.
fn grow(depth: i32, n: i32) -> i32 {
    if depth == UNKNOWN { UNKNOWN } else { depth.checked_add(n).unwrap_or(UNKNOWN) }
}

/// `depth - n`, or unknown.
fn shrink(depth: i32, n: i32) -> i32 {
    if depth == UNKNOWN { UNKNOWN } else { depth.checked_sub(n).unwrap_or(UNKNOWN) }
}

impl State {
    fn apply(&mut self, op: StackOp) {
        match op {
            StackOp::Grow(n) => self.sp = grow(self.sp, n),
            StackOp::PopFrame(n) => (self.sp, self.fp) = (grow(self.sp, n), UNKNOWN),
            // Frame register = stack pointer + n: it lies n bytes higher, at a smaller depth.
            StackOp::SetFrame(n) => self.fp = shrink(self.sp, n),
            StackOp::FromFrame(n) => self.sp = shrink(self.fp, n),
            StackOp::Leave(n) => (self.sp, self.fp) = (shrink(self.fp, n), UNKNOWN),
            StackOp::Enter { pushed, allocated } => {
                let frame = grow(self.sp, i32::from(pushed));
                (self.sp, self.fp) = (grow(frame, i32::from(allocated)), frame);
            }
            StackOp::ClobberFrame => self.fp = UNKNOWN,
            StackOp::SetScratch(n) => self.scratch = shrink(self.sp, n),
            StackOp::FromScratch => self.sp = self.scratch,
            StackOp::ClobberScratch => self.scratch = UNKNOWN,
            // An unfollowed write of the stack pointer may be an exchange with the scratch
            // register too.
            StackOp::Lost => (self.sp, self.scratch) = (UNKNOWN, UNKNOWN),
            StackOp::LostFrame => (self.sp, self.fp, self.scratch) = (UNKNOWN, UNKNOWN, UNKNOWN),
            // The tables fill in what the code does not say; where both say something they
            // must agree.
            StackOp::Anchor(n) if self.sp == UNKNOWN => self.sp = n,
            StackOp::Anchor(n) => {
                if self.sp != n {
                    self.sp = UNKNOWN;
                }
            }
        }
    }

    fn meet(self, other: State) -> State {
        let one = |a: i32, b: i32| if a == b { a } else { UNKNOWN };
        State { sp: one(self.sp, other.sp), fp: one(self.fp, other.fp), scratch: UNKNOWN }
    }
}

/// What the analysis found for one function.
#[derive(Default)]
pub(crate) struct Depths {
    /// Per block: the depth at its end; [`UNKNOWN`] also for blocks the entry does not reach.
    pub at_end: Vec<i32>,
    /// Some instruction on a path from the entry leaves the stack pointer above its value at
    /// the entry: the code releases a frame it did not allocate.
    pub underflow: bool,
    /// The analysis ran (it was given an entry block).
    pub computed: bool,
    states: Vec<Option<State>>,
    /// Per block, as of its last visit: some instruction left a known negative depth.
    below: Vec<bool>,
    work: Vec<usize>,
    /// Per block, the index of its first operation in `ops`, and one past the last block's.
    first_op: Vec<u32>,
}

impl Depths {
    /// Runs the analysis from the entry block (`None`: every depth is unknown). `ops` are the
    /// stack operations of the function's instructions, sorted by address; `blocks` are sorted
    /// and disjoint, and every block is reached from the entry; `succs(b, f)` calls `f` with
    /// every successor of block `b` inside the function.
    pub fn analyze(
        &mut self,
        blocks: &[Block],
        entry: Option<usize>,
        entry_depth: i32,
        ops: &[(u32, StackOp)],
        succs: impl Fn(usize, &mut dyn FnMut(usize)),
    ) {
        self.at_end.clear();
        self.underflow = false;
        self.computed = entry.is_some();
        let Some(entry) = entry else {
            self.at_end.resize(blocks.len(), UNKNOWN);
            return;
        };
        if ops.is_empty() {
            // Nothing moves the stack pointer: every block is at the entry depth.
            self.at_end.resize(blocks.len(), entry_depth);
            return;
        }
        self.at_end.resize(blocks.len(), UNKNOWN);
        self.states.clear();
        self.states.resize(blocks.len(), None);
        self.below.clear();
        self.below.resize(blocks.len(), false);
        self.work.clear();
        // Blocks and operations are both sorted by address, and every operation is in a block.
        self.first_op.clear();
        let mut at = 0;
        for block in blocks {
            while ops.get(at).is_some_and(|op| op.0 < block.start) {
                at += 1;
            }
            self.first_op.push(at as u32);
        }
        self.first_op.push(ops.len() as u32);
        self.states[entry] = Some(State { sp: entry_depth, fp: UNKNOWN, scratch: UNKNOWN });
        self.work.push(entry);
        // A block's state at its start only loses facts, and every change visits it again: its
        // last visit is the one with the final state.
        while let Some(index) = self.work.pop() {
            let Some(mut state) = self.states[index] else { continue };
            // A jump into the block may come with any value in the scratch register.
            state.scratch = UNKNOWN;
            let (from, to) = (self.first_op[index] as usize, self.first_op[index + 1] as usize);
            let end = blocks[index].end();
            let mut below = false;
            for &(_, op) in ops[from..to].iter().take_while(|op| op.0 < end) {
                state.apply(op);
                below |= state.sp < 0 && state.sp != UNKNOWN;
            }
            self.at_end[index] = state.sp;
            self.below[index] = below;
            let (states, work) = (&mut self.states, &mut self.work);
            state.scratch = UNKNOWN;
            succs(index, &mut |succ| {
                let merged = states[succ].map_or(state, |old| old.meet(state));
                if states[succ] != Some(merged) {
                    states[succ] = Some(merged);
                    work.push(succ);
                }
            });
        }
        self.underflow = self.below.contains(&true);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::data::Kind;
    use StackOp::*;

    fn depths(blocks: &[(u32, u32)], edges: &[(usize, usize)], ops: &[(u32, StackOp)]) -> (Vec<i32>, bool) {
        let blocks: Vec<Block> =
            blocks.iter().map(|&(start, end)| Block::new(start, end, Kind::Fallthrough, 0, 0)).collect();
        let succs = |b: usize, f: &mut dyn FnMut(usize)| {
            edges.iter().filter(|e| e.0 == b).for_each(|e| f(e.1));
        };
        let mut d = Depths::default();
        d.analyze(&blocks, Some(0), 0, ops, succs);
        (d.at_end.clone(), d.underflow)
    }

    #[test]
    fn push_sub_and_release() {
        // push rbx; sub rsp, 0x20 | add rsp, 0x20; pop rbx
        let ops = [(0, Grow(8)), (1, Grow(0x20)), (10, Grow(-0x20)), (14, Grow(-8))];
        assert_eq!(depths(&[(0, 10), (10, 20)], &[(0, 1)], &ops), (vec![0x28, 0], false));
    }

    #[test]
    fn frame_pointer_restores_a_lost_depth() {
        // push rbp; mov rbp, rsp; and rsp, -32 (lost) | leave
        let ops = [(0, Grow(8)), (1, SetFrame(0)), (4, Lost), (10, Leave(8))];
        assert_eq!(depths(&[(0, 10), (10, 12)], &[(0, 1)], &ops), (vec![UNKNOWN, 0], false));
        // push rbp; sub rsp, 0x100; lea rbp, [rsp+0x80] | lea rsp, [rbp+0x80]; pop rbp
        let ops =
            [(0, Grow(8)), (1, Grow(0x100)), (2, SetFrame(0x80)), (10, FromFrame(0x80)), (11, PopFrame(-8))];
        assert_eq!(depths(&[(0, 10), (10, 12)], &[(0, 1)], &ops), (vec![0x108, 0], false));
    }

    #[test]
    fn different_depths_meet_as_unknown() {
        // 0 -> 1 (push), 0 -> 2, 1 -> 2
        let ops = [(10, Grow(8))];
        let (at_end, _) = depths(&[(0, 10), (10, 20), (20, 30)], &[(0, 1), (0, 2), (1, 2)], &ops);
        assert_eq!(at_end, vec![0, 8, UNKNOWN]);
        // Equal depths stay known; a clobbered frame register stays unknown.
        let ops = [(10, Grow(8)), (15, Grow(-8)), (16, ClobberFrame), (20, FromFrame(0))];
        let (at_end, _) = depths(&[(0, 10), (10, 20), (20, 30)], &[(0, 1), (0, 2), (1, 2)], &ops);
        assert_eq!(at_end, vec![0, 0, UNKNOWN]);
    }

    #[test]
    fn releasing_a_frame_not_allocated_is_underflow() {
        // add rsp, 0x28; pop rbx; ret
        let ops = [(0, Grow(-0x28)), (4, Grow(-8))];
        assert_eq!(depths(&[(0, 6)], &[], &ops), (vec![-0x30], true));
        // Lost first: nothing known, no underflow.
        let ops = [(0, Lost), (4, Grow(-8))];
        assert_eq!(depths(&[(0, 6)], &[], &ops), (vec![UNKNOWN], false));
    }

    #[test]
    fn anchors_fill_in_unknown_depths_and_must_agree_with_known_ones() {
        // sub rsp, rax (lost) | anchor 0x1008 | add rsp, 0x1000; pop rbx
        let ops = [(0, Lost), (4, Anchor(0x1008)), (4, Grow(-0x1000)), (8, Grow(-8))];
        assert_eq!(depths(&[(0, 10)], &[], &ops), (vec![0], false));
        // A known depth that disagrees with the anchor becomes unknown.
        let ops = [(0, Grow(8)), (4, Anchor(0x10)), (6, Grow(-8))];
        assert_eq!(depths(&[(0, 10)], &[], &ops), (vec![UNKNOWN], false));
        let ops = [(0, Grow(8)), (4, Anchor(8)), (6, Grow(-8))];
        assert_eq!(depths(&[(0, 10)], &[], &ops), (vec![0], false));
    }

    #[test]
    fn the_scratch_register_restores_the_stack_pointer_within_a_block() {
        // MSVC: push rdi; sub rsp, 0x50 | lea r11, [rsp+0x50]; mov rbx, [r11+0x10]; mov rsp, r11;
        // pop rdi
        let ops = [(0, Grow(8)), (1, Grow(0x50)), (10, SetScratch(0x50)), (20, FromScratch), (23, Grow(-8))];
        assert_eq!(depths(&[(0, 10), (10, 24)], &[(0, 1)], &ops), (vec![0x58, 0], false));
        // Clobbered (a call between), or set in another block: not followed.
        let ops = [(0, Grow(0x50)), (10, SetScratch(0x50)), (12, ClobberScratch), (20, FromScratch)];
        assert_eq!(depths(&[(0, 10), (10, 24)], &[(0, 1)], &ops), (vec![0x50, UNKNOWN], false));
        let ops = [(0, Grow(0x50)), (5, SetScratch(0x50)), (20, FromScratch)];
        assert_eq!(depths(&[(0, 10), (10, 24)], &[(0, 1)], &ops), (vec![0x50, UNKNOWN], false));
    }

    #[test]
    fn loops_terminate_and_unreached_blocks_are_unknown() {
        // 0 -> 1 -> 1 (a loop that pushes) ; block 2 unreached
        let ops = [(10, Grow(8))];
        let (at_end, _) = depths(&[(0, 10), (10, 20), (20, 30)], &[(0, 1), (1, 1)], &ops);
        assert_eq!(at_end, vec![0, UNKNOWN, UNKNOWN]);
        // enter 0x20, 0 | leave
        let ops = [(0, Enter { pushed: 8, allocated: 0x20 }), (10, Leave(8))];
        assert_eq!(depths(&[(0, 10), (10, 12)], &[(0, 1)], &ops), (vec![0x28, 0], false));
    }
}
