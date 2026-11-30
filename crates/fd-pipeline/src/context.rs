//! What the per-function analysis is told about the image, gathered once per session: the
//! stack-protector canary sources and the check functions (`docs/internals/STACK.md` section 7).

use fd_analysis::Context;
use fd_analysis::stack::{CanaryFacts, CanarySource, EscapeRule, StackContext};
use fd_core::Va;
use fd_discover::Program;
use fd_image::{Abi, Image};
use iced_x86::{Code, Decoder, DecoderOptions, FlowControl, OpKind, Register};
use rustc_hash::FxHashSet;

/// Functions a failed stack-protector check calls (gcc, clang, mingw: `__stack_chk_fail`; MSVC:
/// `__security_check_cookie`, which ends in `__report_gsfailure`).
const CHECK_FUNCTIONS: [&str; 4] =
    ["__stack_chk_fail", "__stack_chk_fail_local", "__security_check_cookie", "__report_gsfailure"];

/// The image facts of [`fd_analysis::Context`], owned.
#[derive(Debug, Default)]
pub(crate) struct AnalysisFacts {
    sources: Vec<CanarySource>,
    /// Entries of check functions and of import stubs of them, sorted.
    checks: Vec<Va>,
    /// Static `__security_check_cookie` entries recognised by their code, for call effects.
    cookie_checks: Vec<Va>,
}

impl AnalysisFacts {
    pub(crate) fn new(image: &Image, program: &Program) -> AnalysisFacts {
        let mut sources = Vec::new();
        // System V thread control block's `stack_guard`.
        match image.abi() {
            Abi::SysV => sources.push(CanarySource::Tls { base: fd_x86::regs::FS_BASE, offset: 0x28 }),
            Abi::SysV32 => sources.push(CanarySource::Tls { base: fd_x86::regs::GS_BASE, offset: 0x14 }),
            _ => {}
        }
        // The PE32 cookie identity is used for call effects only, not canary removal.
        if image.abi() != Abi::Win32
            && let Some(cookie) = image.security_cookie()
        {
            sources.push(CanarySource::Global(cookie));
        }
        for symbol in image.symbols() {
            let source = match symbol.name {
                "__security_cookie" | "__stack_chk_guard" => CanarySource::Global(symbol.va),
                ".refptr.__stack_chk_guard" => CanarySource::Indirect(symbol.va),
                _ => continue,
            };
            if !sources.contains(&source) {
                sources.push(source);
            }
        }
        let mut checks: Vec<Va> = image
            .import_stubs()
            .filter(|(_, import)| CHECK_FUNCTIONS.contains(&import.name))
            .map(|(stub, _)| Va(stub))
            .collect();
        for function in program.functions() {
            let thunk = function.thunk_import().and_then(|index| image.import_by_index(index));
            if function.name().is_some_and(|name| CHECK_FUNCTIONS.contains(&name))
                || thunk.is_some_and(|import| CHECK_FUNCTIONS.contains(&import.name))
            {
                checks.push(function.entry());
            }
        }
        let mut cookie_checks = Vec::new();
        // A statically linked `__security_check_cookie` has no name. MSVC's (gs_support, amd64)
        // starts by comparing its argument with the cookie: `cmp rcx, [__security_cookie]`.
        if image.abi() == Abi::Win64
            && let Some(cookie) = image.security_cookie()
        {
            for function in program.functions() {
                let entry = function.entry();
                let Some(bytes) = image.bytes_from(entry.0) else { continue };
                let mut decoder = Decoder::with_ip(64, bytes, entry.0, DecoderOptions::NONE);
                let first = decoder.decode();
                if first.code() == Code::Cmp_r64_rm64
                    && first.op0_register() == Register::RCX
                    && first.is_ip_rel_memory_operand()
                    && first.ip_rel_memory_address() == cookie
                {
                    cookie_checks.push(entry);
                }
            }
        }
        checks.extend_from_slice(&cookie_checks);
        if image.abi() == Abi::Win32
            && let Some(cookie) = image.security_cookie().filter(|&cookie| image.read_u32(cookie).is_some())
        {
            cookie_checks.extend(
                program
                    .functions()
                    .map(|function| function.entry())
                    .filter(|&entry| win32_cookie_check(image, entry.0, cookie)),
            );
        }
        checks.sort_unstable();
        checks.dedup();
        AnalysisFacts { sources, checks, cookie_checks }
    }

    pub(crate) fn cookie_checks(&self) -> &[Va] {
        &self.cookie_checks
    }

    pub(crate) fn sources(&self) -> &[CanarySource] {
        &self.sources
    }

    /// Whether a static call target is a stack-protector check function.
    pub(crate) fn is_check(&self, va: Va) -> bool {
        self.checks.binary_search(&va).is_ok()
    }

    /// The analysis context, borrowing `is_check` (a closure over [`Self::is_check`]).
    pub(crate) fn context<'a>(&'a self, is_check: &'a dyn Fn(Va) -> bool) -> Context<'a> {
        Context {
            stack: StackContext {
                canary: CanaryFacts { sources: &self.sources, is_check: Some(is_check) },
                escape_rule: EscapeRule::WholeFrame,
            },
            interface: Default::default(),
            types: Default::default(),
        }
    }
}

/// The exact passing body: `cmp ecx, dword ptr [cookie]; jne failure; [rep] ret`.
fn win32_cookie_check(image: &Image, entry: u64, cookie: u64) -> bool {
    let Some(bytes) = image.bytes_from(entry) else { return false };
    // Require an unprefixed 32-bit DS absolute load, not a segmented or indexed operand.
    let Some([0x3b, 0x0d, addr @ ..]) = bytes.get(..6) else { return false };
    if absolute_va(addr) != cookie {
        return false;
    }
    let branch_bytes = &bytes[6..];
    let branch_len = match branch_bytes {
        [0x75, _, ..] => 2,
        [0x0f, 0x85, _, _, _, _, ..] => 6,
        _ => return false,
    };
    let ret_len = match &branch_bytes[branch_len..] {
        [0xc3, ..] => 1,
        [0xf3, 0xc3, ..] => 2,
        _ => return false,
    };
    let branch = Decoder::with_ip(32, branch_bytes, entry + 6, DecoderOptions::NONE).decode();
    let failure = branch.near_branch_target();
    failure >= branch.next_ip() + ret_len && win32_cookie_failure(image, failure)
}

/// Every mismatch path must reach the verified termination sequence. Follow only a small,
/// forward-only CFG, with normal calls returning to the next instruction (P4). This does not
/// trust a function name, discovery's inferred noreturn, or a call to TerminateProcess alone.
fn win32_cookie_failure(image: &Image, entry: u64) -> bool {
    let mut pending = vec![entry];
    let mut seen = FxHashSet::default();
    while let Some(va) = pending.pop() {
        if !seen.insert(va) {
            continue;
        }
        if seen.len() > 128 || u32::try_from(va).is_err() || !image.is_executable(va) {
            return false;
        }
        let Some(bytes) = image.bytes_from(va) else { return false };
        if terminates_current_process(image, bytes) {
            continue;
        }
        let inst = Decoder::with_ip(32, bytes, va, DecoderOptions::NONE).decode();
        let next = inst.next_ip();
        if inst.is_invalid() || u32::try_from(next).is_err() {
            return false;
        }
        if inst.is_jcc_short_or_near() || inst.is_jmp_short_or_near() {
            let target = inst.near_branch_target();
            if inst.op0_kind() != OpKind::NearBranch32 || target < next {
                return false;
            }
            pending.push(target);
            if inst.is_jcc_short_or_near() {
                pending.push(next);
            }
        } else if inst.flow_control() == FlowControl::Next
            || inst.code() == Code::Call_rel32_32 && inst.near_branch_target() != next
            || win32_slot_call(image, bytes).is_some()
        {
            pending.push(next);
        } else {
            return false;
        }
    }
    true
}

/// `push exit_code; call [GetCurrentProcess]; push eax; call [TerminateProcess]`.
/// The fresh pushes are the two Win32 stack arguments; no edge into the middle of
/// this sequence inherits its proof. P4 documents termination with this pseudo handle.
fn terminates_current_process(image: &Image, bytes: &[u8]) -> bool {
    let suffix = match bytes {
        [0x6a, _, suffix @ ..] | [0x68, _, _, _, _, suffix @ ..] => suffix,
        _ => return false,
    };
    let Some([0x50, terminate @ ..]) = suffix.get(6..) else { return false };
    let kernel32 = |bytes, name| {
        win32_slot_call(image, bytes)
            .is_some_and(|import| import.name == name && import.library.eq_ignore_ascii_case("KERNEL32.dll"))
    };
    kernel32(suffix, "GetCurrentProcess") && kernel32(terminate, "TerminateProcess")
}

fn win32_slot_call<'a>(image: &'a Image, bytes: &[u8]) -> Option<fd_image::Import<'a>> {
    let [0xff, 0x15, slot @ ..] = bytes.get(..6)? else { return None };
    image.import_by_slot(absolute_va(slot)).filter(|import| !import.data_copy && !import.delay)
}

fn absolute_va(bytes: &[u8]) -> u64 {
    u64::from(u32::from_le_bytes(bytes.try_into().expect("disp32")))
}
