//! A bounded normal-path proof for the VC8 PE32 split SEH frame. The helpers do not have
//! ordinary call/return stack effects; only these matched call sites may replay them.

use fd_core::{BlockEnd, CallSite, FgBlock, FuncGraph, Va};
use iced_x86::{Code, FlowControl, Instruction, Mnemonic, OpKind, Register};

use crate::flags::BlockFlags;

use crate::lift::CodeSource;

// Exact helper bodies, including each final RET. Only the handler and cookie addresses vary.
const PROLOGUE: &[u8] = &[
    0x68, 0, 0, 0, 0, // push handler
    0x64, 0xff, 0x35, 0, 0, 0, 0, // push fs:[0]
    0x8b, 0x44, 0x24, 0x10, // mov eax,[esp+16] (L)
    0x89, 0x6c, 0x24, 0x10, // mov [esp+16],ebp
    0x8d, 0x6c, 0x24, 0x10, // lea ebp,[esp+16]
    0x2b, 0xe0, // sub esp,eax
    0x53, 0x56, 0x57, // push ebx; push esi; push edi
    0xa1, 0, 0, 0, 0, // mov eax,[cookie]
    0x31, 0x45, 0xfc, // xor [ebp-4],eax
    0x33, 0xc5, // xor eax,ebp
    0x50, // push eax
    0x89, 0x65, 0xe8, // mov [ebp-24],esp
    0xff, 0x75, 0xf8, // push [ebp-8] (actual call continuation)
    0x8b, 0x45, 0xfc, // mov eax,[ebp-4]
    0xc7, 0x45, 0xfc, 0xfe, 0xff, 0xff, 0xff, // mov [ebp-4],-2
    0x89, 0x45, 0xf8, // mov [ebp-8],eax
    0x8d, 0x45, 0xf0, // lea eax,[ebp-16]
    0x64, 0xa3, 0, 0, 0, 0, // mov fs:[0],eax
    0xc3,
];
const HANDLER_ADDRESS: core::ops::Range<usize> = 1..5;
const COOKIE_ADDRESS: core::ops::Range<usize> = 30..34;
const EPILOGUE: &[u8] = &[
    0x8b, 0x4d, 0xf0, // mov ecx,[ebp-16]
    0x64, 0x89, 0x0d, 0, 0, 0, 0, // mov fs:[0],ecx
    0x59, 0x5f, 0x5f, 0x5e, 0x5b, // pop ecx (continuation); discard cookie; pop edi,esi,ebx
    0x8b, 0xe5, 0x5d, // mov esp,ebp; pop ebp
    0x51, 0xc3, // push ecx; ret
];

#[derive(Clone, Copy)]
pub(crate) struct SplitFrame<'c> {
    enter_site: u64,
    leave_site: u64,
    prologue: &'c [u8],
    anchored: bool,
}

pub(crate) enum FrameCall<'c> {
    Replay(&'c [u8]),
    OpaqueLeave,
}

impl<'c> SplitFrame<'c> {
    pub(crate) fn recognize(
        graph: &FuncGraph,
        code: &impl CodeSource<'c>,
        insts: &[Instruction],
        blocks: &[BlockFlags],
        is_executable: &dyn Fn(Va, usize) -> bool,
    ) -> Option<Self> {
        let entry = graph.entry_block()?;
        let decoded = |id: FgBlock| {
            let info = blocks[id.index()];
            &insts[info.first as usize..(info.first + info.count) as usize]
        };
        let [size, scope, enter, ..] = decoded(entry) else { return None };
        if !has_bounded_frame_size(size) || scope.code() != Code::Pushd_imm32 {
            return None;
        }
        let enter_target = direct_call(enter, graph.calls(entry).first()?)?;
        // Only accept the normal CFG: entry executes the setup once, all edges agree with
        // the bytes, and the sole normal return immediately follows the matched leave call.
        graph.validate().ok()?;
        let mut leave = None;
        let mut anchored = true;
        for id in graph.blocks().ids() {
            let ins = decoded(id);
            let end_before_terminator = ins.len() - terminator_len(graph, id, ins.last()?)?;
            let mut end = end_before_terminator;
            if graph.block(id).end_kind == BlockEnd::Return {
                end = end.checked_sub(1)?;
                let call = &ins[end];
                let target = direct_call(call, graph.calls(id).last()?)?;
                if leave.replace((call.ip(), target)).is_some() {
                    return None;
                }
            }
            let start = if id == entry { 3 } else { 0 };
            anchored &= ins.get(start..end)?.iter().all(preserves_anchor);
            let mut calls = graph.calls(id).iter();
            for i in &ins[..end_before_terminator] {
                match i.flow_control() {
                    FlowControl::Next => (),
                    FlowControl::Call | FlowControl::IndirectCall => {
                        let site = calls.next()?;
                        if site.va.0 != i.ip()
                            || !match i.code() {
                                Code::Call_rel32_32 => direct_call(i, site).is_some(),
                                Code::Call_rm32 => true,
                                _ => false,
                            }
                        {
                            return None;
                        }
                    }
                    // No undeclared branch, return or exception-transfer inside a block.
                    _ => return None,
                }
            }
            if calls.next().is_some() || graph.succs(id).iter().any(|edge| edge.target == entry) {
                return None;
            }
        }
        let (leave_site, leave_target) = leave?;
        if !all_reachable(graph, entry)
            || graph.all_calls().iter().any(|site| {
                (site.target == Some(enter_target) && site.va.0 != enter.ip())
                    || (site.target == Some(leave_target) && site.va.0 != leave_site)
            })
        {
            return None;
        }
        for (start, len) in [(enter_target, PROLOGUE.len()), (leave_target, EPILOGUE.len())] {
            let end = Va(start.0.checked_add(len as u64)?);
            if !is_executable(start, len)
                || graph.blocks().iter().any(|block| start < block.end && block.start < end)
            {
                return None;
            }
        }
        let prologue = code.code(enter_target, PROLOGUE.len())?;
        if prologue.len() != PROLOGUE.len()
            || prologue.iter().zip(PROLOGUE).enumerate().any(|(i, (actual, expected))| {
                actual != expected && !HANDLER_ADDRESS.contains(&i) && !COOKIE_ADDRESS.contains(&i)
            })
            || code.code(leave_target, EPILOGUE.len())? != EPILOGUE
        {
            return None;
        }
        // Normal Win32 paths: FS:[0] is the thread's SEH head, disjoint from the flat stack.
        // Without this premise the prologue's final FS store could overwrite the copy of its
        // call PC, or the epilogue's FS store could overwrite the PC before its first POP.
        // With entry ESP=S and frame size L, the prologue copies [S-0xc] to [S-0x28-L]
        // before replacing [S-0xc]. RET consumes the copy and leaves ESP=S-0x24-L, EBP=S-4.
        // The epilogue independently pops its *own* newly pushed call PC into ECX, leaves ECX
        // untouched through the pops/reset, then pushes ECX for RET. This PC argument alone
        // says nothing about the height or the saved values at the enclosing function's RET.
        // If both anchors and the saved words survive the body, the pops see the original save
        // slots, including old EBP at [S-4], and the helper leaves ESP=S and [S] intact.
        // Neither the ABI's EBP default nor a call's purge proves that a callee leaves the
        // saved storage intact. Only replay this restore when every body path proves it.
        Some(Self { enter_site: enter.ip(), leave_site, prologue, anchored })
    }

    pub(crate) fn call_at(self, ip: u64) -> Option<FrameCall<'c>> {
        if ip == self.enter_site {
            Some(FrameCall::Replay(self.prologue))
        } else if ip == self.leave_site {
            Some(if self.anchored { FrameCall::Replay(EPILOGUE) } else { FrameCall::OpaqueLeave })
        } else {
            None
        }
    }

    pub(crate) fn is_leave(self, ip: u64) -> bool {
        ip == self.leave_site
    }
}

fn terminator_len(graph: &FuncGraph, id: FgBlock, last: &Instruction) -> Option<usize> {
    // Structural validation checks fallthrough addresses and edge kinds; check branch bytes too.
    let target = |index: usize| graph.block(graph.succs(id)[index].target).start.0;
    if last.next_ip() != graph.block(id).end.0 {
        return None;
    }
    match graph.block(id).end_kind {
        BlockEnd::Fallthrough => Some(0),
        BlockEnd::Jump
            if last.is_jmp_short_or_near()
                && last.op0_kind() == OpKind::NearBranch32
                && last.near_branch_target() == target(0) =>
        {
            Some(1)
        }
        BlockEnd::CondJump
            if last.is_jcc_short_or_near()
                && last.op0_kind() == OpKind::NearBranch32
                && last.near_branch_target() == target(0) =>
        {
            Some(1)
        }
        BlockEnd::Return if matches!(last.code(), Code::Retnd | Code::Retnd_imm16) => Some(1),
        _ => None,
    }
}

fn all_reachable(graph: &FuncGraph, entry: FgBlock) -> bool {
    let mut seen = vec![false; graph.num_blocks()];
    let mut pending = vec![entry];
    seen[entry.index()] = true;
    while let Some(block) = pending.pop() {
        for edge in graph.succs(block) {
            if !core::mem::replace(&mut seen[edge.target.index()], true) {
                pending.push(edge.target);
            }
        }
    }
    seen.into_iter().all(|seen| seen)
}

fn direct_call(ins: &Instruction, site: &CallSite) -> Option<Va> {
    let target = Va(ins.near_branch_target());
    (ins.code() == Code::Call_rel32_32
        && target != Va(ins.next_ip())
        && !site.noreturn
        && site.va == Va(ins.ip())
        && site.target == Some(target))
    .then_some(target)
}

fn has_bounded_frame_size(ins: &Instruction) -> bool {
    let size = match ins.code() {
        Code::Pushd_imm8 => ins.immediate8to32() as u32,
        Code::Pushd_imm32 => ins.immediate32(),
        _ => return false,
    };
    // Keep the register saves below the fixed SEH slots and bound this to ordinary frames.
    (8..=0x10000).contains(&size) && size.is_multiple_of(4)
}

fn preserves_anchor(ins: &Instruction) -> bool {
    if matches!(ins.mnemonic(), Mnemonic::Test | Mnemonic::Cmp | Mnemonic::Nop) {
        // These neither change GPRs nor store, regardless of their operands.
        return true;
    }
    ins.mnemonic() == Mnemonic::Mov
        && ins.op0_kind() == OpKind::Register
        && ins.op0_register().is_gpr32()
        && !matches!(ins.op0_register(), Register::ESP | Register::EBP)
        && match ins.op1_kind() {
            OpKind::Immediate32 => true,
            OpKind::Register => ins.op1_register().is_gpr32(),
            OpKind::Memory => {
                ins.memory_base() == Register::EBP
                    && ins.memory_index() == Register::None
                    && ins.segment_prefix() == Register::None
            }
            _ => false,
        }
}
