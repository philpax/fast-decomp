//! Conditional logical ST(0) evidence from the decoded IA-32 instructions. This is text only:
//! the call and RET snapshots still describe the physical payloads, TOP, tags and status.

use std::fmt::Write;

use fd_core::{FuncGraph, Va};
use fd_discover::Function;
use fd_image::{Bytes, Image};
use iced_x86::{Code, Decoder, DecoderOptions};

use crate::Session;

pub(crate) fn write(out: &mut String, session: &Session, graph: &FuncGraph) {
    if session.mode() != fd_x86::Mode::Ia32 {
        return;
    }
    let image = session.image();
    let program = session.program();
    if let Some(load) =
        program.function_at(graph.entry()).and_then(|id| return_load(image, program.function(id)))
    {
        let _ = writeln!(
            out,
            " *   x87 ST(0) result (conditional): FLD m32 at {load} supplies a new value at RET; exit TOP selects (entry TOP - 1) & 7, with a nonempty tag."
        );
        out.push_str(
            " *     Requires a successful operand read, an empty destination tag, no pending #MF and no unmasked invalid/denormal operand exception.\n",
        );
        out.push_str(
            " *     Masked stack overflow can supply the indefinite; a deferred exception can prevent the push.\n",
        );
        out.push_str(" *     The C signature does not represent this conditional x87 result.\n");
    }
    for call in graph.all_calls() {
        let Some(target) = call.target.filter(|_| !call.noreturn && program.import_at(call.va).is_none())
        else {
            continue;
        };
        let Some(id) = program.function_at(target) else { continue };
        let Some(store) = next_store(image, graph, call.va, target) else { continue };
        let Some(load) = return_load(image, program.function(id)) else { continue };
        let _ = writeln!(
            out,
            " *   x87 ST(0) use (conditional): FSTP m32 at {store} stores and pops the result of CALL at {} to {target} (FLD m32 at {load}).",
            call.va,
        );
        out.push_str(" *     Requires FLD to supply the value (empty destination tag, successful read, no pending or unmasked load exception).\n");
        out.push_str(" *     FSTP also requires no pending #MF, a writable destination and no store exception that suppresses the write/pop.\n");
    }
}

/// One fully decoded straight-line body, one FLD m32, and a near RET. The allowlist rules out
/// other x87 effects (including operations that change status without changing stack depth),
/// calls and alternate paths. This makes the TOP before FLD the entry TOP of the function.
fn return_load(image: &Image, function: Function<'_>) -> Option<Va> {
    if function.num_blocks() != 1 || function.is_noreturn() || function.call_sites().len() != 0 {
        return None;
    }
    let (start, end) = function.block_ranges().next()?;
    if start != function.entry() {
        return None;
    }
    let mut load = None;
    for ins in decode(image, start, end)? {
        match ins.code() {
            Code::Fld_m32fp if load.is_none() => load = Some(Va(ins.ip())),
            Code::Retnd if ins.next_ip() == end.0 => return load,
            Code::Push_r32
            | Code::Pop_r32
            | Code::Mov_r32_rm32
            | Code::Mov_rm32_r32
            | Code::Add_rm32_imm8
            | Code::Sub_rm32_imm8
            | Code::And_rm32_imm8
            | Code::Movaps_xmm_xmmm128
            | Code::Movss_xmmm32_xmm => (),
            _ => return None,
        }
    }
    None
}

/// Only an adjacent FSTP in the call's block is evidence of consumption here. In particular,
/// status reads (even of the same call) and writes to stale physical slots do not qualify.
fn next_store(image: &Image, graph: &FuncGraph, site: Va, target: Va) -> Option<Va> {
    let block = graph.block(graph.block_containing(site)?);
    let mut decoder = decode(image, site, block.end)?;
    let call = decoder.decode();
    if call.code() != Code::Call_rel32_32 || call.near_branch_target() != target.0 {
        return None;
    }
    let store = decoder.decode();
    (store.code() == Code::Fstp_m32fp).then(|| Va(store.ip()))
}

fn decode(image: &Image, start: Va, end: Va) -> Option<Decoder<'_>> {
    let Bytes::Mapped(bytes) = image.bytes_at(start.0, end.checked_offset_from(start)?) else { return None };
    Some(Decoder::with_ip(32, bytes, start.0, DecoderOptions::NONE))
}
