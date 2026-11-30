//! A stand-in for discovery, for tests and measurements only: the `FuncGraph` of a byte range,
//! from a linear sweep. Blocks are split at the targets of direct jumps that stay inside the
//! range and after every instruction that leaves the fall-through path. Jumps out of the range
//! are tail calls, indirect jumps stay unresolved, no jump table is recovered.

#![allow(dead_code)]

use fd_core::{BlockEnd, CallSite, EdgeKind, FuncGraph, FuncGraphBuilder, Va};
use iced_x86::{Code, Decoder, DecoderOptions, FlowControl, Instruction, Mnemonic, OpKind};

#[derive(Clone, Copy, PartialEq, Eq)]
enum Flow {
    /// Continues at the next instruction (calls included).
    Next,
    Call(Option<u64>),
    Cond(u64),
    Jump(u64),
    IndirectJump,
    Return,
    Trap,
    /// Leaves in a way the graph cannot describe (far transfers).
    Other,
}

#[derive(Clone, Copy)]
struct Decoded {
    ip: u64,
    next: u64,
    flow: Flow,
}

fn flow_of(ins: &Instruction) -> Flow {
    let near = matches!(ins.op0_kind(), OpKind::NearBranch16 | OpKind::NearBranch32 | OpKind::NearBranch64);
    match ins.flow_control() {
        FlowControl::ConditionalBranch if near => Flow::Cond(ins.near_branch_target()),
        _ if ins.is_jmp_short_or_near() => Flow::Jump(ins.near_branch_target()),
        _ if ins.is_jmp_near_indirect() => Flow::IndirectJump,
        _ if matches!(ins.code(), Code::Retnd | Code::Retnd_imm16 | Code::Retnq | Code::Retnq_imm16) => {
            Flow::Return
        }
        _ if matches!(ins.code(), Code::Call_rel16 | Code::Call_rm16) => Flow::Other,
        _ if ins.is_call_near() && ins.near_branch_target() != ins.next_ip() => {
            Flow::Call(Some(ins.near_branch_target()))
        }
        _ if ins.is_call_near_indirect() => Flow::Call(None),
        _ if matches!(
            ins.mnemonic(),
            Mnemonic::Ud0 | Mnemonic::Ud1 | Mnemonic::Ud2 | Mnemonic::Int3 | Mnemonic::Int1 | Mnemonic::Hlt
        ) =>
        {
            Flow::Trap
        }
        FlowControl::UnconditionalBranch | FlowControl::IndirectBranch | FlowControl::Return => Flow::Other,
        _ => Flow::Next,
    }
}

/// The byte ranges to treat as functions: one per distinct start among the image's hints that
/// have an end (ELF function symbols and `.eh_frame`, PE `.pdata`), sorted, without overlaps.
pub fn function_ranges(image: &fd_image::Image) -> Vec<(u64, u64)> {
    let hints = image.function_hints().iter();
    let mut ranges: Vec<(u64, u64)> =
        hints.filter_map(|h| Some((h.start, h.end()?))).filter(|r| r.1 > r.0).collect();
    ranges.sort_unstable();
    ranges.dedup_by_key(|r| r.0);
    let mut end = 0;
    ranges.retain(|r| {
        let keep = r.0 >= end;
        if keep {
            end = r.1;
        }
        keep
    });
    ranges
}

#[derive(Default)]
pub struct Sweep {
    builder: FuncGraphBuilder,
    insts: Vec<Decoded>,
    leaders: Vec<u64>,
}

impl Sweep {
    pub fn new() -> Self {
        Self::default()
    }

    /// Builds the graph of the code `bytes` at `start`. Returns the number of instructions the
    /// graph covers, or `None` when not even one decodes.
    pub fn build(&mut self, start: u64, bytes: &[u8], graph: &mut FuncGraph) -> Option<usize> {
        self.build_in_mode(64, start, bytes, graph)
    }

    pub fn build_in_mode(
        &mut self,
        bitness: u32,
        start: u64,
        bytes: &[u8],
        graph: &mut FuncGraph,
    ) -> Option<usize> {
        self.insts.clear();
        let mut decoder = Decoder::with_ip(bitness, bytes, start, DecoderOptions::NONE);
        let mut ins = Instruction::default();
        let mut invalid_at = None;
        while decoder.can_decode() {
            let ip = decoder.ip();
            decoder.decode_out(&mut ins);
            if ins.is_invalid() {
                invalid_at = Some(ip);
                break;
            }
            self.insts.push(Decoded { ip, next: ins.next_ip(), flow: flow_of(&ins) });
        }
        let end = self.insts.last()?.next;
        let is_boundary = |insts: &[Decoded], va: u64| insts.binary_search_by_key(&va, |d| d.ip).is_ok();
        self.leaders.clear();
        self.leaders.push(start);
        for d in &self.insts {
            if let Flow::Cond(target) | Flow::Jump(target) = d.flow
                && is_boundary(&self.insts, target)
            {
                self.leaders.push(target);
            }
            if !matches!(d.flow, Flow::Next | Flow::Call(_)) && d.next < end {
                self.leaders.push(d.next);
            }
        }
        self.leaders.sort_unstable();
        self.leaders.dedup();
        let is_leader = |leaders: &[u64], va: u64| leaders.binary_search(&va).is_ok();

        let b = &mut self.builder;
        b.begin(Va(start));
        let mut block_start = start;
        let mut calls: Vec<CallSite> = Vec::new();
        for d in &self.insts {
            if let Flow::Call(target) = d.flow {
                calls.push(CallSite { va: Va(d.ip), target: target.map(Va), noreturn: false });
            }
            let has_next = d.next < end;
            let inside = |target: u64| is_leader(&self.leaders, target);
            let (kind, edges): (BlockEnd, [Option<(EdgeKind, u64)>; 2]) = match d.flow {
                Flow::Cond(target) if has_next && inside(target) => (
                    BlockEnd::CondJump,
                    [Some((EdgeKind::CondTaken, target)), Some((EdgeKind::CondNotTaken, d.next))],
                ),
                Flow::Cond(target) if has_next => (
                    BlockEnd::CondTailCall { target: Va(target) },
                    [Some((EdgeKind::CondNotTaken, d.next)), None],
                ),
                Flow::Cond(_) => (BlockEnd::Unknown, [None, None]),
                Flow::Jump(target) if inside(target) => {
                    (BlockEnd::Jump, [Some((EdgeKind::Jump, target)), None])
                }
                Flow::Jump(target) => (BlockEnd::TailCall { target: Some(Va(target)) }, [None, None]),
                Flow::IndirectJump => (BlockEnd::IndirectJump, [None, None]),
                Flow::Return => (BlockEnd::Return, [None, None]),
                Flow::Trap => (BlockEnd::Trap, [None, None]),
                Flow::Other => (BlockEnd::Unknown, [None, None]),
                Flow::Next | Flow::Call(_) if has_next && is_leader(&self.leaders, d.next) => {
                    (BlockEnd::Fallthrough, [Some((EdgeKind::Fallthrough, d.next)), None])
                }
                Flow::Next | Flow::Call(_) if has_next => continue,
                Flow::Next | Flow::Call(_) if invalid_at == Some(d.next) => (BlockEnd::Invalid, [None, None]),
                Flow::Next | Flow::Call(_) => (BlockEnd::Unknown, [None, None]),
            };
            let block = b.block(Va(block_start), Va(d.next), kind);
            for (edge_kind, target) in edges.into_iter().flatten() {
                b.edge(block, edge_kind, Va(target));
            }
            for site in calls.drain(..) {
                b.call(block, site);
            }
            block_start = d.next;
        }
        b.finish(graph).ok()?;
        Some(self.insts.len())
    }
}
