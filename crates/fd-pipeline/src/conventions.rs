//! Win32 convention display. A machine summary supplies evidence, never the other way round.

use fd_analysis::interface::{Callee, CalleeFacts, CalleeKind, Evidence, Summary, is_custom_gpr};
use fd_core::Va;
use fd_discover::FuncId;
use fd_emit::ConventionLabel;
use fd_image::Abi;
use fd_ir::RegClass;
use fd_project::ctype::CallingConvention;
use fd_x86::regs::{RCX, RDX};

use crate::Session;

#[derive(Debug, Default)]
pub(crate) struct Conventions {
    pub signature: Option<ConventionLabel>,
    calls: Vec<((Va, Va), ConventionLabel)>,
}

impl Conventions {
    pub(crate) fn clear(&mut self) {
        self.signature = None;
        self.calls.clear();
    }

    pub(crate) fn fill(
        &mut self,
        session: &Session,
        func: &fd_ir::Function,
        facts: &fd_analysis::Facts,
        resolver: &impl CalleeFacts,
    ) {
        if session.image().abi() != Abi::Win32 {
            return;
        }
        let program = session.program();
        let Some(caller) = program.function_at(func.va) else { return };
        self.signature = asserted(session, caller).or_else(|| likely(session, &facts.summary));
        let callees = program.callees(caller);
        for call in &facts.interface.calls {
            let Some(target) = call.target else { continue };
            let Some(id) = program.function_at(target) else { continue };
            // Use discovered call edges, also used to invalidate the caller after an assertion changes.
            if callees
                .binary_search_by_key(&(call.tail, id), |edge| (edge.is_tail(), edge.function()))
                .is_err()
            {
                continue;
            }
            let site = func.inst_va(call.call);
            // Neither import identity nor a name substituted for a thunk is a local declaration.
            let callee = program.function(id);
            if program.import_at(site).is_some()
                || callee.thunk_import().is_some()
                || matches!(callee.thunk(), Some(fd_discover::Thunk::Jump { .. }))
            {
                continue;
            }
            let label = asserted(session, id).or_else(|| {
                if call.callee != CalleeKind::Summary {
                    return None;
                }
                let Callee::Summary(summary, Evidence::Proven) =
                    resolver.callee(site, Some(target), call.tail)
                else {
                    return None;
                };
                likely(session, summary)
            });
            if let Some(label) = label {
                self.calls.push(((site, target), label));
            }
        }
        self.calls.sort_unstable_by_key(|&(key, _)| key);
    }

    pub(crate) fn call(&self, site: Va, target: Va) -> Option<ConventionLabel> {
        self.calls.binary_search_by_key(&(site, target), |&(key, _)| key).ok().map(|at| self.calls[at].1)
    }
}

fn asserted(session: &Session, id: FuncId) -> Option<ConventionLabel> {
    declared(session.project()?.func(id)?).map(|convention| ConventionLabel::Asserted(convention.keyword()))
}

pub(crate) fn declared(user: &crate::project::UserFunc) -> Option<CallingConvention> {
    user.sig.as_ref()?.sig.convention
}

fn likely(session: &Session, summary: &Summary) -> Option<ConventionLabel> {
    let abi = session.abi();
    let purge = summary.stack_cleanup?;
    let isa = session.isa();
    let params = summary.params;
    if !summary.known
        || params.variadic
        || params.extra != 0
        || params.likely != 0
        || params.unused != 0
        || params.first_stack_witness
        || summary.reads.iter().any(|reg| {
            is_custom_gpr(isa, abi, reg)
                || isa.reg(reg).is_some_and(|desc| {
                    !matches!(desc.class, RegClass::Gpr | RegClass::Control | RegClass::Segment)
                })
        })
        || !u32::from(purge).is_multiple_of(abi.stack_slot_bytes)
        || (purge != 0 && summary.stack_bytes > u32::from(purge))
    {
        return None;
    }
    let reads = (summary.reads.contains(RCX), summary.reads.contains(RDX));
    let regs = params.registers(abi);
    if reads != (regs.contains(RCX), regs.contains(RDX)) {
        return None;
    }
    let convention = match reads {
        (false, false) if summary.stack_bytes > 0 && purge == 0 => CallingConvention::Cdecl,
        (false, false) if summary.stack_bytes > 0 => CallingConvention::Stdcall,
        (true, true) if purge > 0 || summary.stack_bytes == 0 => CallingConvention::Fastcall,
        // No stack reads with a plain ret, or ECX alone, do not distinguish the source
        // conventions. Even a vtable role cannot separate thiscall from fastcall with an
        // unused EDX argument or an aggregate passed on the stack.
        _ => return None,
    };
    Some(ConventionLabel::Likely { keyword: convention.keyword(), proven_purge: purge })
}
