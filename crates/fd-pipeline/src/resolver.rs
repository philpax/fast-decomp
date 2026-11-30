//! What a call site is known to call: the facts the lifter gets through `fd_x86::CallResolver`
//! and the interface stage through `fd_analysis::interface::CalleeFacts`, from one source so that
//! the two agree (INTERFACE.md section 4).
//!
//! - an import (a call through its slot, of its stub or thunk) with a prototype bound by the
//!   import's identity: the ABI locations of its parameters, its result register, `noreturn`;
//! - a few runtime helpers with their own conventions, by import name (an assumption, marked)
//!   or by an exact instruction sequence;
//! - a function of the image whose summary is published, called from outside its call-graph
//!   component or tail-called from outside its unit: its summary;
//! - a tail-call target without a summary for the caller (a member of its own tail cycle, a
//!   function whose processing failed, an address that is no function entry): the sound sets
//!   of a fixpoint round or of [`opaque_summary`], lifted with a read list to match;
//! - anything else: nothing (the ABI's defaults).

use fd_analysis::interface::{
    Callee, CalleeFacts, Evidence, Loc, ParamShape, Proto, ProtoParam, Summary, ValueClass, VarRule,
    bottom_summary, opaque_summary,
};
use fd_analysis::types::{CType, Kind, ProtoTypes, Record, RecordField, Records, TypeFacts};
use std::cell::RefCell;

use fd_core::{BlockEnd, FuncGraph, Va};
use fd_discover::{FuncId, Program};
use fd_image::{Abi, Arch, Bytes, Format, Image};
use fd_ir::{AbiDesc, RegId, RegSet};
use fd_libdata::{ArgRuleKind, Library, Prototype, Scalar, Type, TypeId, TypeTable};
use fd_x86::regs::{R10, R11, RAX, RCX, RSP, STATUS_FLAG_SET};
use fd_x86::{CallNormalReturn, CallResolver, CallSpec};
use rustc_hash::FxHashMap;

use crate::fixpoint::Assume;
use crate::schedule::Pass;
use crate::session::Session;
use crate::worker::Callees;

/// One import's call facts.
#[derive(Clone, Copy, Debug)]
struct ImportSpec {
    name: &'static str,
    /// `ImportSpecs::params[params.0 .. params.0 + params.1]`.
    params: (u32, u32),
    /// `ImportSpecs::reads[...]`: the call's read list (without the stack pointer).
    reads: (u32, u32),
    read_set: RegSet,
    writes: RegSet,
    clobbers: RegSet,
    noreturn: bool,
    variadic: bool,
    rule: Option<VarRule>,
    result: Option<(RegId, u16, ValueClass)>,
    /// IA-32 callee purge, when the imported calling convention is known.
    stack_cleanup: Option<u16>,
    /// Proven when bound by identity (a library or symbol version says which library it is);
    /// name evidence otherwise.
    evidence: Evidence,
    /// The lifter uses these sets: an identity-bound prototype, or a runtime helper (an assumption
    /// by name, recorded as such). A name-only prototype serves the presentation only.
    lift: bool,
    /// `ImportSpecs::ctypes[..]`: the C types of the parameters, as the type stage reads them.
    ctypes: (u32, u32),
    ret_ctype: Option<CType>,
}

/// The call facts of every import of the image, built once per session.
#[derive(Default)]
pub struct ImportSpecs {
    specs: Vec<Option<ImportSpec>>,
    own: Vec<ImportSpec>,
    /// The functions library recognition named whose prototype `own` holds: (function, index
    /// into `own`), sorted. A call of one gets the prototype's C types, as an import's does.
    recognised: Vec<(FuncId, u32)>,
    /// Functions of the image recognised as runtime helpers, sorted by function.
    helpers: Vec<(FuncId, ImportSpec)>,
    pe32_stack_probe: Option<ImportSpec>,
    params: Vec<ProtoParam>,
    reads: Vec<RegId>,
    ctypes: Vec<CType>,
    /// The library records the prototypes' pointers reach, copied (`TYPES.md`).
    records: Records,
}

/// Runtime helpers with their own register conventions, by import name: (name, reads, clobbers
/// besides the status flags, noreturn). Everything else is preserved and nothing is written.
const HELPERS: &[(&str, &[RegId], &[RegId], bool)] = &[
    // Stack probes: the size in `rax`; MSVC's uses `r10` and `r11`, mingw's saves what it uses.
    ("__chkstk", &[RAX], &[R10, R11], false),
    ("___chkstk_ms", &[RAX], &[R10, R11], false),
    ("__chkstk_ms", &[RAX], &[R10, R11], false),
    ("_alloca_probe", &[RAX], &[R10, R11], false),
    ("__alloca_probe", &[RAX], &[R10, R11], false),
    // MSVC's cookie check: the cookie in `rcx`, which it rotates; it fails into a noreturn report.
    ("__security_check_cookie", &[RCX], &[RCX], false),
    ("__stack_chk_fail", &[], &[], true),
];

/// The complete VC8 IA-32 allocating probe and its relocated return. Keep it a real call:
/// the loop reads pages in descending order and can fault, and the final store can fault
/// independently of the reads. Plain IR loads do not preserve unused reads or their faults.
const PE32_VC8_STACK_PROBE: &[u8] = &[
    0x51, 0x8d, 0x4c, 0x24, 0x04, // push ecx; lea ecx,[esp+4] (old return slot)
    0x2b, 0xc8, 0x1b, 0xc0, 0xf7, 0xd0, 0x23, 0xc8, // ecx = saturating_sub(ecx, size in eax)
    0x8b, 0xc4, 0x25, 0x00, 0xf0, 0xff, 0xff, // align eax = esp down to a page
    0x3b, 0xc8, 0x72, 0x0a, // compare destination; jump to probe if still below eax
    0x8b, 0xc1, 0x59, 0x94, // mov eax,ecx; pop ecx; xchg eax,esp
    0x8b, 0x00, 0x89, 0x04, 0x24, 0xc3, // relocate return address and ret
    0x2d, 0x00, 0x10, 0x00, 0x00, 0x85, 0x00, 0xeb, 0xe9, // step down, read, and check again
];

const MSVCP80_STRING_ASSIGN: &str =
    "??4?$basic_string@DU?$char_traits@D@std@@V?$allocator@D@2@@std@@QAEAAV01@PBD@Z";

/// Win32 declarations whose fixed stack arguments are each one word. Bind both the DLL
/// and export name; the x86-64 library's prototypes don't specify the x86 convention.
fn win32_import(import: fd_image::Import<'_>) -> Option<Win32Import> {
    use ValueClass::{Int, Pointer};
    use Win32Convention::{Cdecl, CdeclPrintf, Stdcall, Thiscall};

    let in_library = |name| import.library.eq_ignore_ascii_case(name);
    let (name, stack_params, result, convention): (_, &[_], _, _) = match import.name {
        // WINAPI in securitybaseapi.h (Advapi32) and synchapi.h (Kernel32).
        "InitializeSecurityDescriptor" if in_library("ADVAPI32.dll") => {
            ("InitializeSecurityDescriptor", &[Pointer, Int], Some(Int), Stdcall)
        }
        "SetSecurityDescriptorDacl" if in_library("ADVAPI32.dll") => {
            ("SetSecurityDescriptorDacl", &[Pointer, Int, Pointer, Int], Some(Int), Stdcall)
        }
        "CreateEventA" if in_library("KERNEL32.dll") => {
            ("CreateEventA", &[Pointer, Int, Int, Pointer], Some(Pointer), Stdcall)
        }
        // VOID WINAPI (LPCRITICAL_SECTION) in synchapi.h.
        "EnterCriticalSection" if in_library("KERNEL32.dll") => {
            ("EnterCriticalSection", &[Pointer], None, Stdcall)
        }
        "LeaveCriticalSection" if in_library("KERNEL32.dll") => {
            ("LeaveCriticalSection", &[Pointer], None, Stdcall)
        }
        // The x86 export (InterlockedIncrement@4), not the compiler intrinsic.
        "InterlockedIncrement" if in_library("KERNEL32.dll") => {
            ("InterlockedIncrement", &[Pointer], Some(Int), Stdcall)
        }
        // BOOL WINAPI (LARGE_INTEGER *) in profileapi.h.
        "QueryPerformanceFrequency" if in_library("KERNEL32.dll") => {
            ("QueryPerformanceFrequency", &[Pointer], Some(Int), Stdcall)
        }
        "QueryPerformanceCounter" if in_library("KERNEL32.dll") => {
            ("QueryPerformanceCounter", &[Pointer], Some(Int), Stdcall)
        }
        // The VC8 heap declarations in stdlib.h and malloc.h are __cdecl.
        "free" if in_library("MSVCR80.dll") => ("free", &[Pointer], None, Cdecl),
        "malloc" if in_library("MSVCR80.dll") => ("malloc", &[Int], Some(Pointer), Cdecl),
        "_aligned_malloc" if in_library("MSVCR80.dll") => {
            ("_aligned_malloc", &[Int, Int], Some(Pointer), Cdecl)
        }
        // VC8 stdio.h: vsprintf_s takes a va_list as its fixed fourth parameter.
        "_snprintf" if in_library("MSVCR80.dll") => {
            ("_snprintf", &[Pointer, Int, Pointer], Some(Int), CdeclPrintf(2))
        }
        "sprintf" if in_library("MSVCR80.dll") => ("sprintf", &[Pointer, Pointer], Some(Int), CdeclPrintf(1)),
        "vsprintf_s" if in_library("MSVCR80.dll") => {
            ("vsprintf_s", &[Pointer, Int, Pointer, Pointer], Some(Int), Cdecl)
        }
        // VC8's exit registration uses these cdecl CRT entry points.
        "_decode_pointer" if in_library("MSVCR80.dll") => {
            ("_decode_pointer", &[Pointer], Some(Pointer), Cdecl)
        }
        "_encode_pointer" if in_library("MSVCR80.dll") => {
            ("_encode_pointer", &[Pointer], Some(Pointer), Cdecl)
        }
        "_onexit" if in_library("MSVCR80.dll") => ("_onexit", &[Pointer], Some(Pointer), Cdecl),
        "__dllonexit" if in_library("MSVCR80.dll") => {
            ("__dllonexit", &[Pointer, Pointer, Pointer], Some(Pointer), Cdecl)
        }
        "_lock" if in_library("MSVCR80.dll") => ("_lock", &[Int], None, Cdecl),
        "_unlock" if in_library("MSVCR80.dll") => ("_unlock", &[Int], None, Cdecl),
        // An installed invalid-parameter handler can return.
        "_invalid_parameter_noinfo" if in_library("MSVCR80.dll") => {
            ("_invalid_parameter_noinfo", &[], None, Cdecl)
        }
        // VC8 basic_string<char>::operator=(char const*): __thiscall, reference result in EAX.
        MSVCP80_STRING_ASSIGN if in_library("MSVCP80.dll") => {
            (MSVCP80_STRING_ASSIGN, &[Pointer], Some(Pointer), Thiscall)
        }
        // VC8 string.h: returns the destination pointer.
        "memset" if in_library("MSVCR80.dll") => ("memset", &[Pointer, Int, Int], Some(Pointer), Cdecl),
        _ => return None,
    };
    Some(Win32Import { name, stack_params, result, convention })
}

pub(crate) fn win32_import_preserves_nonvolatile(import: fd_image::Import<'_>) -> bool {
    win32_import(import).is_some_and(|decl| {
        matches!(
            decl.name,
            "_invalid_parameter_noinfo" | "_decode_pointer" | "_encode_pointer" | "_lock" | "__dllonexit"
        )
    })
}

enum Win32Convention {
    Stdcall,
    Thiscall,
    Cdecl,
    CdeclPrintf(u8),
}

struct Win32Import {
    name: &'static str,
    stack_params: &'static [ValueClass],
    result: Option<ValueClass>,
    convention: Win32Convention,
}

impl ImportSpecs {
    pub fn build(image: &Image, library: Option<&'static Library>, abi: &AbiDesc) -> ImportSpecs {
        let mut out = ImportSpecs::default();
        if image.abi() == Abi::Win32 {
            if image.format() == Format::Pe {
                out.pe32_stack_probe = Some(out.place_pe32_stack_probe());
            }
            for import in image.imports() {
                let spec = win32_import(import).map(|decl| out.place_win32(decl, abi));
                out.specs.push(spec);
            }
            return out;
        }
        // The general library placements and private runtime conventions below are x86-64.
        if image.arch() != Arch::X86_64 {
            return out;
        }
        let (dflt_writes, dflt_clobbers) = fd_x86::call_sets(abi);
        for import in image.imports() {
            let name = import.name.strip_prefix("__imp_").unwrap_or(import.name);
            let helper = HELPERS.iter().find(|h| h.0 == name);
            let spec = if let Some(helper) = helper {
                Some(out.helper_spec(helper, abi))
            } else {
                let lib = (!import.library.is_empty()).then_some(import.library);
                let versioned;
                let lookup_name = if import.version.is_empty() {
                    import.name
                } else {
                    versioned = format!("{}@{}", import.name, import.version);
                    versioned.as_str()
                };
                let identity = lib.is_some() || !import.version.is_empty();
                library.and_then(|library| {
                    let proto = library.lookup(lookup_name, lib)?;
                    out.place(library, proto, abi, identity, (dflt_writes, dflt_clobbers))
                })
            };
            out.specs.push(spec);
        }
        out
    }

    fn place_win32(&mut self, decl: Win32Import, abi: &AbiDesc) -> ImportSpec {
        let start = self.params.len() as u32;
        let reads_start = self.reads.len();
        let stride = abi.stack_slot_bytes as u16;
        if matches!(decl.convention, Win32Convention::Thiscall) {
            self.reads.push(RCX);
            self.params.push(ProtoParam {
                loc: Loc::Reg(RCX),
                bits: 32,
                class: ValueClass::Pointer,
                name: "",
            });
        }
        for (i, &class) in decl.stack_params.iter().enumerate() {
            let off = i64::from(abi.return_address_bytes) + i as i64 * i64::from(stride);
            self.params.push(ProtoParam { loc: Loc::Stack(off), bits: 32, class, name: "" });
        }
        let reads = &self.reads[reads_start..];
        let result = decl.result.map(|class| (RAX, 32, class));
        let writes = result.map_or(RegSet::EMPTY, |_| RegSet::from_regs(&[RAX]));
        let (cleanup, rule) = match decl.convention {
            Win32Convention::Stdcall | Win32Convention::Thiscall => {
                (stride * decl.stack_params.len() as u16, None)
            }
            Win32Convention::Cdecl => (0, None),
            Win32Convention::CdeclPrintf(format) => (0, Some(VarRule::Printf(format))),
        };
        ImportSpec {
            name: decl.name,
            params: (start, self.params.len() as u32 - start),
            reads: (reads_start as u32, reads.len() as u32),
            read_set: RegSet::from_regs(reads),
            writes,
            clobbers: abi.call_clobbers.difference(writes),
            noreturn: false,
            variadic: rule.is_some(),
            rule,
            result,
            stack_cleanup: Some(cleanup),
            evidence: Evidence::Proven,
            lift: true,
            ctypes: (0, 0),
            ret_ctype: None,
        }
    }

    /// Identifies a direct call of the exact allocating probe, returning its pushed continuation.
    pub(crate) fn pe32_stack_probe_continuation(
        &self,
        image: &Image,
        program: &Program,
        site: Va,
        target: Va,
    ) -> Option<Va> {
        self.pe32_stack_probe.as_ref()?;
        let executable = |va: Va, len: usize| {
            image.mapping_at(va.0).is_some_and(|m| m.perm.executable() && (len as u64) <= m.end() - va.0)
        };
        if !matches!(image.bytes_at(target.0, PE32_VC8_STACK_PROBE.len() as u64), Bytes::Mapped(body) if body == PE32_VC8_STACK_PROBE)
            || !executable(target, PE32_VC8_STACK_PROBE.len())
        {
            return None;
        }
        let Bytes::Mapped([0xe8, a, b, c, d]) = image.bytes_at(site.0, 5) else { return None };
        let next = u32::try_from(site.0).ok()?.checked_add(5)?;
        let continuation = Va(u64::from(next));
        let displacement = u32::from_le_bytes([*a, *b, *c, *d]);
        (target.0 == u64::from(next.wrapping_add(displacement))
            && executable(site, 5)
            && executable(continuation, 1)
            && program.import_at(site).is_none()
            && !program.function_at(target).is_some_and(|id| {
                program.function(id).thunk_import().is_some() || self.helper_of(id).is_some()
            }))
        .then_some(continuation)
    }

    fn place_pe32_stack_probe(&mut self) -> ImportSpec {
        let params = (self.params.len() as u32, 1);
        self.params.push(ProtoParam { loc: Loc::Reg(RAX), bits: 32, class: ValueClass::Int, name: "size" });
        // The saved ECX word can remain observable in memory. It is an implicit effect input,
        // not a positional parameter, and the register itself is restored before the return.
        let reads = (self.reads.len() as u32, 2);
        self.reads.extend_from_slice(&[RAX, RCX]);
        ImportSpec {
            name: "__chkstk",
            params,
            reads,
            read_set: RegSet::from_regs(&[RAX, RCX]),
            // Keep the machine write set on the call, including ESP for stack escape analysis.
            // The lifter refines the normal-return EAX and ESP values; flags stay opaque.
            writes: RegSet::from_regs(&[RAX, RSP]).union(STATUS_FLAG_SET),
            clobbers: RegSet::EMPTY,
            noreturn: false,
            variadic: false,
            rule: None,
            result: Some((RAX, 32, ValueClass::Pointer)),
            stack_cleanup: None,
            evidence: Evidence::Proven,
            lift: true,
            ctypes: (self.ctypes.len() as u32, 0),
            ret_ctype: None,
        }
    }

    /// The call spec of a runtime helper of [`HELPERS`].
    fn helper_spec(
        &mut self,
        helper: &(&'static str, &[RegId], &[RegId], bool),
        abi: &AbiDesc,
    ) -> ImportSpec {
        let &(name, reads, clobbers, noreturn) = helper;
        let start = self.reads.len() as u32;
        self.reads.extend_from_slice(reads);
        // The argument registers it reads are its parameters (the cookie in `rcx`): a call shows
        // the value passed there.
        let params_start = self.params.len() as u32;
        for &reg in reads.iter().filter(|r| abi.int_args.contains(r)) {
            self.params.push(ProtoParam {
                loc: Loc::Reg(reg),
                bits: 8 * abi.stack_slot_bytes as u16,
                class: ValueClass::Int,
                name: "",
            });
        }
        let params = (params_start, self.params.len() as u32 - params_start);
        let mut clobbers = RegSet::from_regs(clobbers).union(STATUS_FLAG_SET);
        if noreturn {
            clobbers = abi.call_clobbers;
        }
        ImportSpec {
            name,
            params,
            reads: (start, reads.len() as u32),
            read_set: RegSet::from_regs(reads),
            writes: RegSet::EMPTY,
            clobbers,
            noreturn,
            variadic: false,
            rule: None,
            result: None,
            stack_cleanup: None,
            // A name (or the code's first instruction) says which helper it is; nothing checks
            // the rest of the code behind it.
            evidence: Evidence::Likely,
            lift: true,
            ctypes: (self.ctypes.len() as u32, 0),
            ret_ctype: None,
        }
    }

    /// Functions of the image recognised as runtime helpers without a name: a statically linked
    /// `__security_check_cookie` (`AnalysisFacts`). A call of one gets the helper's effect
    /// instead of the function's summary. Win32 recognition proves that only the comparison
    /// can return; it sets flags, preserves all GPRs, and pops no arguments. Win64 retains
    /// the existing name/first-instruction assumption (including a clobber of `rcx`).
    pub fn recognise_helpers(&mut self, program: &Program, cookie_checks: &[Va], abi: &AbiDesc) {
        let Some(helper) = HELPERS.iter().find(|h| h.0 == "__security_check_cookie") else { return };
        for &va in cookie_checks {
            if let Some(id) = program.function_at(va)
                && program.function(id).thunk_import().is_none()
            {
                let spec = if abi.return_address_bytes == 4 {
                    ImportSpec {
                        stack_cleanup: Some(0),
                        evidence: Evidence::Proven,
                        ..self.helper_spec(&(helper.0, &[RCX], &[], false), abi)
                    }
                } else {
                    self.helper_spec(helper, abi)
                };
                self.helpers.push((id, spec));
            }
        }
        self.helpers.sort_unstable_by_key(|h| h.0);
    }

    fn helper_of(&self, id: FuncId) -> Option<&ImportSpec> {
        let at = self.helpers.binary_search_by_key(&id, |h| h.0).ok()?;
        Some(&self.helpers[at].1)
    }

    /// Places a prototype on the ABI; `None` when a parameter or the result cannot be classified
    /// simply (records by value, `long double`, an unknown type): the call keeps the defaults.
    fn place(
        &mut self,
        library: &'static Library,
        proto: &'static Prototype,
        abi: &AbiDesc,
        identity: bool,
        dflt: (RegSet, RegSet),
    ) -> Option<ImportSpec> {
        if proto.convention != fd_libdata::CallConv::Default {
            return None;
        }
        let types = library.types(proto);
        let params_start = self.params.len();
        let reads_start = self.reads.len();
        let ctypes_start = self.ctypes.len();
        let rollback = |this: &mut ImportSpecs| {
            this.params.truncate(params_start);
            this.reads.truncate(reads_start);
            this.ctypes.truncate(ctypes_start);
        };
        let rab = i64::from(abi.return_address_bytes);
        let first_stack = rab + i64::from(abi.shadow_space);
        let (mut ints, mut vecs, mut stack) = (0usize, 0usize, 0i64);
        for param in library.params(proto) {
            let Some((class, bits)) = classify(types, library, param.ty, abi) else {
                rollback(self);
                return None;
            };
            let reg = if abi.args_share_positions {
                let pos = ints.max(vecs);
                ints = pos + 1;
                vecs = pos + 1;
                if class == ValueClass::Float { abi.vec_args.get(pos) } else { abi.int_args.get(pos) }
            } else if class == ValueClass::Float {
                vecs += 1;
                abi.vec_args.get(vecs - 1)
            } else {
                ints += 1;
                abi.int_args.get(ints - 1)
            };
            let loc = match reg {
                Some(&reg) => {
                    self.reads.push(reg);
                    Loc::Reg(reg)
                }
                None => {
                    stack += 1;
                    Loc::Stack(first_stack + 8 * (stack - 1))
                }
            };
            self.params.push(ProtoParam { loc, bits, class, name: param.name });
            let ctype = self.ctype(library, types, param.ty);
            self.ctypes.push(ctype);
        }
        if proto.variadic {
            // Every further candidate register may carry an argument; System V passes the number
            // of vector registers used in `al`.
            let int_from = ints.min(abi.int_args.len());
            let vec_from = vecs.min(abi.vec_args.len());
            self.reads.extend_from_slice(&abi.int_args[int_from..]);
            self.reads.extend_from_slice(&abi.vec_args[vec_from..]);
            if !abi.args_share_positions {
                self.reads.push(RAX);
            }
        }
        let result = match types.get(proto.ret) {
            Type::Void => None,
            _ => match classify(types, library, proto.ret, abi) {
                Some((ValueClass::Float, bits)) => Some((*abi.vec_results.first()?, bits, ValueClass::Float)),
                Some((class, bits)) => Some((*abi.int_results.first()?, bits, class)),
                None => {
                    rollback(self);
                    return None;
                }
            },
        };
        let rule = proto.arg_rule.map(|rule| match rule.kind {
            ArgRuleKind::PrintfFormat => VarRule::Printf(rule.param),
            ArgRuleKind::ScanfFormat => VarRule::Scanf(rule.param),
            // `O_CREAT | O_TMPFILE` on Linux; `_O_CREAT` for the Windows CRT.
            ArgRuleKind::OpenFlags => VarRule::OpenFlags(
                rule.param,
                if abi.args_share_positions { 0x100 } else { 0x40 | 0x41_0000 },
            ),
        });
        let ret_ctype = result.map(|_| self.ctype(library, types, proto.ret));
        let reads = &self.reads[reads_start..];
        let read_set = RegSet::from_regs(reads);
        let (writes, clobbers) = if identity {
            let writes = result.map_or(RegSet::EMPTY, |(reg, _, _)| RegSet::from_regs(&[reg]));
            (writes, abi.call_clobbers.difference(writes))
        } else {
            dflt
        };
        Some(ImportSpec {
            name: proto.name,
            params: (params_start as u32, (self.params.len() - params_start) as u32),
            reads: (reads_start as u32, (self.reads.len() - reads_start) as u32),
            read_set,
            writes,
            clobbers,
            noreturn: proto.noreturn,
            variadic: proto.variadic,
            rule,
            result,
            stack_cleanup: None,
            evidence: if identity { Evidence::Proven } else { Evidence::Likely },
            lift: identity,
            ctypes: (ctypes_start as u32, (self.ctypes.len() - ctypes_start) as u32),
            ret_ctype,
        })
    }

    /// A C type as the type stage reads it: its kind, signedness, and the library record a
    /// pointer reaches (copied into `records` on first use).
    fn ctype(&mut self, library: &'static Library, types: &TypeTable, ty: TypeId) -> CType {
        match types.scalar(ty) {
            Some(Scalar::Int { signed, .. }) => CType { kind: Kind::Int, signed, record: None },
            Some(Scalar::Float { .. }) => CType { kind: Kind::Float, signed: false, record: None },
            Some(Scalar::Pointer) => {
                let to = match types.get(types.strip_typedefs(ty)) {
                    Type::Pointer { to, .. } => Some(to),
                    _ => None,
                };
                let record =
                    to.and_then(|to| library.record_of(types, to)).and_then(|r| self.record(library, r));
                CType { kind: Kind::Ptr, signed: false, record }
            }
            None => CType::default(),
        }
    }

    /// The index of `record` in `records`, copying it there first.
    fn record(&mut self, library: &'static Library, record: &fd_libdata::Record) -> Option<u32> {
        if let Some(i) = self.records.records.iter().position(|r| r.name == record.name) {
            return Some(i as u32);
        }
        let size = record.size?;
        let start = self.records.fields.len() as u32;
        let field_types = library.record_types();
        for field in library.fields(record) {
            let bits = match field_types.scalar(field.ty) {
                Some(Scalar::Int { bits, .. } | Scalar::Float { bits }) => bits as u16,
                Some(Scalar::Pointer) => 64,
                None => 0,
            };
            self.records.fields.push(RecordField { name: field.name, offset: field.offset, bits });
        }
        let len = self.records.fields.len() as u32 - start;
        self.records.records.push(Record { name: record.name, size, fields: (start, len) });
        Some(self.records.records.len() as u32 - 1)
    }

    /// The library records the prototypes use.
    pub(crate) fn records(&self) -> &Records {
        &self.records
    }

    fn proto_types(&self, spec: &ImportSpec) -> ProtoTypes<'_> {
        let (start, len) = (spec.ctypes.0 as usize, spec.ctypes.1 as usize);
        ProtoTypes { params: self.ctypes.get(start..start + len).unwrap_or(&[]), result: spec.ret_ctype }
    }

    /// The C types of the function's own prototype (see [`own_prototypes`](Self::own_prototypes)).
    pub(crate) fn own_types(&self, index: u32) -> Option<ProtoTypes<'_>> {
        self.own.get(index as usize).map(|spec| self.proto_types(spec))
    }

    fn proto(&self, spec: &ImportSpec) -> Proto<'_> {
        let (start, len) = (spec.params.0 as usize, spec.params.1 as usize);
        Proto {
            name: spec.name,
            params: self.params.get(start..start + len).unwrap_or(&[]),
            variadic: spec.variadic,
            rule: spec.rule,
            result: spec.result,
            noreturn: spec.noreturn,
            lifted: spec.lift,
            reads: spec.read_set,
            writes: spec.writes,
            clobbers: spec.clobbers,
        }
    }

    fn reads(&self, spec: &ImportSpec) -> &[RegId] {
        let (start, len) = (spec.reads.0 as usize, spec.reads.1 as usize);
        self.reads.get(start..start + len).unwrap_or(&[])
    }

    fn get(&self, import: u32) -> Option<&ImportSpec> {
        self.specs.get(import as usize)?.as_ref()
    }

    /// The prototypes of the image's own functions whose symbol name a library declares (name
    /// evidence only: statically linked C runtime functions), sorted by function: the function's
    /// own prototype. Those of the functions library recognition names are kept apart
    /// (`recognised`): they never become the function's own prototype, whose parameters would
    /// then be name evidence where its code proves them (a function that only hands its argument
    /// on to a recognised `free` lost that parameter, and its 1,368 calls on GZDoom their
    /// argument); they give their C types to the calls of the function when its code reads
    /// exactly their parameters ([`Self::recognised_agrees`], docs/internals/LIBID.md section 1).
    pub fn own_prototypes(
        &mut self,
        program: &Program,
        image: &Image,
        library: Option<&'static Library>,
        abi: &AbiDesc,
        libsig: Option<&crate::libsig::Recognition>,
    ) -> Vec<(FuncId, u32)> {
        let Some(library) = library else { return Vec::new() };
        let mut out = Vec::new();
        let dflt = fd_x86::call_sets(abi);
        let mut exports: Vec<u64> = image.exports().filter_map(|e| e.va).collect();
        exports.sort_unstable();
        for f in program.functions() {
            if f.thunk_import().is_some() {
                continue;
            }
            let proto = match f.name() {
                Some(name) => {
                    let Some(proto) = library.lookup_c_name(name) else { continue };
                    // A file-local symbol is the program's own function whatever its name.
                    let global = exports.binary_search(&f.entry().0).is_ok()
                        || image
                            .symbols_at(f.entry().0)
                            .any(|s| s.name == name && s.binding != fd_image::Binding::Local);
                    if !global {
                        continue;
                    }
                    proto
                }
                None => {
                    let Some(proto) =
                        libsig.and_then(|r| r.name(f.id())).and_then(|n| library.lookup_c_name(n.name))
                    else {
                        continue;
                    };
                    proto
                }
            };
            if let Some(mut spec) = self.place(library, proto, abi, false, dflt) {
                if f.name().is_none() {
                    spec.noreturn = false;
                    self.recognised.push((f.id(), self.own.len() as u32));
                } else {
                    out.push((f.id(), self.own.len() as u32));
                }
                self.own.push(spec);
            }
        }
        out
    }

    /// The prototype of a function library recognition names, if `fd-libdata` declares its name.
    pub(crate) fn recognised(&self, id: FuncId) -> Option<Proto<'_>> {
        let at = self.recognised.binary_search_by_key(&id, |r| r.0).ok()?;
        self.own(self.recognised[at].1)
    }

    /// Whether a recognised function's prototype agrees with what its code proves (`summary`):
    /// not variadic (a variadic prototype says nothing of a call's further arguments), no
    /// stack parameter, and its parameter registers are those the code's parameter list has,
    /// possibly with the ones it hands on unread ("at least these"). Only then do its C types
    /// go to the calls.
    pub(crate) fn recognised_agrees(
        &self,
        id: FuncId,
        summary: &Summary,
        abi: &AbiDesc,
        isa: &fd_ir::IsaDesc,
    ) -> Result<(), String> {
        let proto = self.recognised(id).ok_or_else(String::new)?;
        if proto.variadic {
            return Err("variadic".to_string());
        }
        let mut declared = 0u16;
        for p in proto.params {
            match p.loc {
                Loc::Reg(reg) => match ParamShape::slot_of(abi, reg).filter(|&k| k < 16) {
                    Some(k) => declared |= 1 << k,
                    None => return Err("a parameter outside the argument registers".to_string()),
                },
                Loc::Stack(_) => return Err("a stack parameter".to_string()),
            }
        }
        let shape = &summary.params;
        if shape.stack_slots > 0 || shape.variadic {
            return Err("its code takes stack or variadic arguments".to_string());
        }
        if shape.custom_gprs != 0 {
            return Err("its code takes physical register inputs outside the prototype".to_string());
        }
        let regs = |mask: u16| -> String {
            (0..16)
                .filter(|k| mask & (1 << k) != 0)
                .filter_map(|k| ParamShape::slot_reg(abi, k))
                .map(|r| isa.reg_name(r).to_string())
                .collect::<Vec<_>>()
                .join(", ")
        };
        let missing = shape.present & !declared;
        if missing != 0 {
            return Err(format!(
                "its code reads {} as parameters, which the prototype does not declare",
                regs(missing)
            ));
        }
        let unread = declared & !(shape.present | shape.extra);
        if unread != 0 {
            return Err(format!("the prototype declares {}, which its code does not read", regs(unread)));
        }
        Ok(())
    }

    /// The function's own prototype (see [`own_prototypes`](Self::own_prototypes)).
    pub(crate) fn own(&self, index: u32) -> Option<Proto<'_>> {
        self.own.get(index as usize).map(|spec| self.proto(spec))
    }
}

/// The register class and width of a C type passed in one register; `None` for what does not
/// fit simply (records and arrays by value, `long double`, anything wider).
fn classify(types: &TypeTable, _library: &Library, ty: TypeId, _abi: &AbiDesc) -> Option<(ValueClass, u16)> {
    match types.scalar(ty)? {
        Scalar::Int { bits, .. } if bits <= 64 => Some((ValueClass::Int, bits as u16)),
        Scalar::Float { bits } if bits == 32 || bits == 64 => Some((ValueClass::Float, bits as u16)),
        Scalar::Pointer => Some((ValueClass::Pointer, 64)),
        _ => None,
    }
}

/// Per-worker state of the resolver: the read lists of the direct callees of the function being
/// lifted.
#[derive(Default)]
pub(crate) struct ResolverBuffers {
    /// (callee, start and length in `pool`), sorted by callee: the callees whose published
    /// summary the function's calls and tail calls use.
    direct: Vec<(FuncId, u32, u32)>,
    /// Tail-call targets without a summary for this function (INTERFACE.md section 2): (target,
    /// the sound sets the analysis assumes, start and length of the lifter's read list in
    /// `pool`), sorted by target.
    opaque: Vec<(Va, Summary, u32, u32)>,
    pool: Vec<RegId>,
    /// What each (site, target, tail) calls: the lifter and the analysis ask about every site about a
    /// dozen times, and the answer takes two searches of program-wide tables. Valid for
    /// the function `prepare` ran for (its callees' summaries do not change while it is
    /// processed: they are complete, or an assumption fixed for the pass).
    memo: RefCell<FxHashMap<(u64, u64, bool), Memo>>,
}

/// A [`Target`] without its references.
#[derive(Clone, Copy)]
enum Memo {
    Import(u32),
    Helper(FuncId),
    Pe32StackProbe,
    Function(FuncId),
    /// `ResolverBuffers::opaque[.0]`.
    Opaque(u32),
    Unknown,
}

/// The facts of one function's call sites.
pub(crate) struct Resolver<'a> {
    session: &'a Session,
    callees: Option<Callees<'a>>,
    /// The function's own call-graph component: a call into it keeps the ABI's defaults.
    component: Option<u32>,
    buffers: &'a ResolverBuffers,
}

/// What a site calls, before it is turned into one of the two answers.
enum Target<'a> {
    Import(&'a ImportSpec, Option<CallNormalReturn>),
    Function(FuncId, &'a Summary),
    Opaque(&'a Summary, &'a [RegId]),
    Unknown,
}

impl ResolverBuffers {
    /// Prepares the read lists of the direct callees of `graph` (function `id`): the callees
    /// with a published summary, outside its component for a call, outside its unit for a tail
    /// call; and the tail-call targets without one: members of its own tail cycle (the
    /// assumption of the pass), functions whose summary is not known, addresses that are no
    /// function entry ([`opaque_summary`]).
    pub(crate) fn prepare(
        &mut self,
        graph: &FuncGraph,
        id: FuncId,
        session: &Session,
        callees: Option<Callees<'_>>,
    ) {
        let program = session.program();
        let abi = session.abi();
        self.direct.clear();
        self.opaque.clear();
        self.pool.clear();
        self.memo.get_mut().clear();
        let Some(callees) = callees else { return };
        let schedule = callees.schedule;
        let component = schedule.component_of(id);
        let unit = schedule.unit_of(id);
        let opaque = opaque_summary(session.isa(), abi);
        let assume = callees.rounds.map_or(Assume::Opaque, |r| r.assume(schedule, id, callees.pass));
        let published = |g: FuncId| callees.summaries[g.index()].get().filter(|s| s.known);
        let add_direct = |g: FuncId, this: &mut ResolverBuffers| {
            if this.direct.iter().any(|d| d.0 == g) {
                return true;
            }
            let Some(summary) = published(g) else { return false };
            let start = this.pool.len() as u32;
            // The positions of the callee's list it does not read (an unused parameter below a
            // read one) are lifted too: what the caller sets there is shown (INTERFACE.md,
            // "Unread positions"), and nothing sound reads it.
            ordered_reads(abi, summary.reads.union(summary.params.registers(abi)), &mut this.pool);
            this.direct.push((g, start, this.pool.len() as u32 - start));
            true
        };
        let add_opaque = |target: Va, summary: Summary, lift: RegSet, this: &mut ResolverBuffers| {
            if this.opaque.iter().any(|o| o.0 == target) {
                return;
            }
            let start = this.pool.len() as u32;
            ordered_reads(abi, lift, &mut this.pool);
            this.opaque.push((target, summary, start, this.pool.len() as u32 - start));
        };
        for call in graph.all_calls() {
            let Some(target) = call.target else { continue };
            let Some(g) = program.function_at(target) else { continue };
            if schedule.component_of(g) != component && program.function(g).thunk_import().is_none() {
                add_direct(g, self);
            }
        }
        for block in graph.blocks().iter() {
            let target = match block.end_kind {
                BlockEnd::TailCall { target: Some(target) }
                | BlockEnd::CondTailCall { target }
                | BlockEnd::FallOut { target }
                | BlockEnd::CondFallOut { target } => target,
                _ => continue,
            };
            let Some(g) = program.function_at(target) else {
                add_opaque(target, opaque, opaque.reads, self);
                continue;
            };
            if program.function(g).thunk_import().is_some() {
                continue;
            }
            if schedule.unit_of(g) == unit {
                // A member of the function's own tail cycle: the pass's assumption. A round
                // lifts the tail call with every register, so that its IR is the same in every
                // round; the final pass with what the assumption reads.
                let rounds = callees.rounds;
                let assumed = match assume {
                    Assume::Bottom => Some(bottom_summary(program.function(g).is_noreturn())),
                    Assume::Round(parity) => rounds.and_then(|r| r.get(g, parity)).filter(|s| s.known),
                    Assume::Opaque => None,
                };
                let summary = assumed.unwrap_or(opaque);
                let lift = if matches!(callees.pass, Pass::Round(_)) { opaque.reads } else { summary.reads };
                add_opaque(target, summary, lift, self);
            } else if !add_direct(g, self) {
                add_opaque(target, opaque, opaque.reads, self);
            }
        }
        self.direct.sort_unstable_by_key(|d| d.0);
        self.opaque.sort_unstable_by_key(|o| o.0);
    }
}

/// `reads` as a snapshot list: integer argument registers in order, vector argument registers in
/// order, then the rest by increasing id.
fn ordered_reads(abi: &AbiDesc, reads: RegSet, out: &mut Vec<RegId>) {
    let mut rest = reads;
    for &reg in abi.int_args.iter().chain(abi.vec_args) {
        if rest.remove(reg) {
            out.push(reg);
        }
    }
    out.extend(rest.iter());
}

impl<'a> Resolver<'a> {
    pub(crate) fn new(
        session: &'a Session,
        callees: Option<Callees<'a>>,
        component: Option<u32>,
        buffers: &'a ResolverBuffers,
    ) -> Self {
        Resolver { session, callees, component, buffers }
    }

    fn target(&self, site: Va, target: Option<Va>, tail: bool) -> Target<'a> {
        // `u64::MAX` is no code address: it stands for "no static target".
        let key = (site.0, target.map_or(u64::MAX, |t| t.0), tail);
        let memo = self.buffers.memo.borrow().get(&key).copied();
        let memo = memo.unwrap_or_else(|| {
            let memo = self.classify(site, target, tail);
            self.buffers.memo.borrow_mut().insert(key, memo);
            memo
        });
        match memo {
            Memo::Import(import) => {
                self.session.imports.get(import).map_or(Target::Unknown, |spec| Target::Import(spec, None))
            }
            Memo::Helper(id) => {
                self.session.imports.helper_of(id).map_or(Target::Unknown, |spec| Target::Import(spec, None))
            }
            Memo::Pe32StackProbe => {
                self.session.imports.pe32_stack_probe.as_ref().map_or(Target::Unknown, |spec| {
                    Target::Import(spec, Some(CallNormalReturn::Pe32Vc8StackProbe))
                })
            }
            Memo::Function(id) => {
                match self.callees.and_then(|c| match c.overrides.binary_search_by_key(&id, |o| o.0) {
                    Ok(at) => Some(&c.overrides[at].1),
                    Err(_) => c.summaries[id.index()].get(),
                }) {
                    Some(summary) => Target::Function(id, summary),
                    None => Target::Unknown,
                }
            }
            Memo::Opaque(at) => match self.buffers.opaque.get(at as usize) {
                Some((_, summary, start, len)) => {
                    let reads = self.buffers.pool.get(*start as usize..(start + len) as usize).unwrap_or(&[]);
                    Target::Opaque(summary, reads)
                }
                None => Target::Unknown,
            },
            Memo::Unknown => Target::Unknown,
        }
    }

    fn classify(&self, site: Va, target: Option<Va>, tail: bool) -> Memo {
        if let Some(import) = self.session.program().import_at(site) {
            return Memo::Import(import);
        }
        let Some(target) = target else { return Memo::Unknown };
        let id = self.session.program().function_at(target);
        if let Some(id) = id {
            if let Some(import) = self.session.program().function(id).thunk_import() {
                return Memo::Import(import);
            }
            if self.session.imports.helper_of(id).is_some() {
                return Memo::Helper(id);
            }
        }
        if !tail
            && self
                .session
                .imports
                .pe32_stack_probe_continuation(self.session.image(), self.session.program(), site, target)
                .is_some()
        {
            return Memo::Pe32StackProbe;
        }
        // Only what `prepare` set up for the lifter.
        if self.callees.is_none() {
            return Memo::Unknown;
        }
        if tail && let Ok(at) = self.buffers.opaque.binary_search_by_key(&target, |o| o.0) {
            return Memo::Opaque(at as u32);
        }
        let Some(id) = id else { return Memo::Unknown };
        let in_component = self.callees.is_some_and(|c| c.schedule.component_of(id) == self.component);
        if (tail || !in_component) && self.buffers.direct.binary_search_by_key(&id, |d| d.0).is_ok() {
            return Memo::Function(id);
        }
        Memo::Unknown
    }
}

impl CallResolver for Resolver<'_> {
    fn stack_cleanup(&self, site: Va, target: Option<Va>) -> Option<u16> {
        let image = self.session.image();
        let abi = image.abi();
        if !matches!(abi, Abi::Win32 | Abi::SysV32) {
            return None;
        }
        // A PLT entry from image metadata is an external even if discovery did not name it.
        if abi == Abi::SysV32 && target.is_some_and(|va| image.import_by_stub(va.0).is_some()) {
            return Some(0);
        }
        match self.classify(site, target, false) {
            // Use the published machine facts, not the second pass's presentation overrides.
            // `classify` excludes recursive edges and local callees without a known summary.
            Memo::Function(id) => self.callees?.summaries[id.index()].get()?.stack_cleanup,
            Memo::Helper(id) => self.session.imports.helper_of(id)?.stack_cleanup,
            Memo::Pe32StackProbe => None, // Its ESP is a call output, not a constant purge.
            Memo::Import(_) if abi == Abi::SysV32 => Some(0),
            Memo::Import(index) if abi == Abi::Win32 => {
                if let Some(cleanup) = self.session.imports.get(index).and_then(|spec| spec.stack_cleanup) {
                    return Some(cleanup);
                }
                let import = image.import_by_index(index)?;
                // UCRT's stdlib.h declares these heap API-set exports __cdecl. This proves
                // caller cleanup only; the call keeps the default register and type facts.
                (matches!(import.name, "free" | "malloc")
                    && import.library.eq_ignore_ascii_case("api-ms-win-crt-heap-l1-1-0.dll"))
                .then_some(0)
            }
            _ => None,
        }
    }

    fn resolve(&self, site: Va, target: Option<Va>, tail: bool) -> Option<CallSpec<'_>> {
        match self.target(site, target, tail) {
            Target::Import(spec, normal_return) if spec.lift => Some(CallSpec {
                reads: self.session.imports.reads(spec),
                writes: spec.writes,
                clobbers: spec.clobbers,
                noreturn: spec.noreturn,
                normal_return,
            }),
            Target::Function(id, summary) => {
                let at = self.buffers.direct.binary_search_by_key(&id, |d| d.0).ok()?;
                let (_, start, len) = self.buffers.direct[at];
                let reads = self.buffers.pool.get(start as usize..(start + len) as usize)?;
                Some(CallSpec {
                    reads,
                    writes: summary.writes,
                    clobbers: summary.clobbers,
                    noreturn: summary.noreturn,
                    normal_return: None,
                })
            }
            Target::Opaque(summary, reads) => Some(CallSpec {
                reads,
                writes: summary.writes,
                clobbers: summary.clobbers,
                noreturn: summary.noreturn,
                normal_return: None,
            }),
            _ => None,
        }
    }
}

impl TypeFacts for Resolver<'_> {
    fn call_types(&self, site: Va, target: Option<Va>) -> Option<ProtoTypes<'_>> {
        match self.target(site, target, false) {
            Target::Import(spec, _) => Some(self.session.imports.proto_types(spec)),
            // A statically linked library function recognised by its code: its prototype's types
            // (likely, as everything the type stage gives), when they agree with its code.
            Target::Function(id, summary) => {
                let at = self.session.imports.recognised.binary_search_by_key(&id, |r| r.0).ok()?;
                self.session
                    .imports
                    .recognised_agrees(id, summary, self.session.abi(), self.session.isa())
                    .ok()?;
                self.session.imports.own_types(self.session.imports.recognised[at].1)
            }
            _ => None,
        }
    }
}

impl CalleeFacts for Resolver<'_> {
    fn callee(&self, site: Va, target: Option<Va>, tail: bool) -> Callee<'_> {
        match self.target(site, target, tail) {
            Target::Import(spec, _) => {
                let mut proto = self.session.imports.proto(spec);
                if !spec.lift {
                    // The call was lifted with the defaults.
                    let (writes, clobbers) = fd_x86::call_sets(self.session.abi());
                    proto.writes = writes;
                    proto.clobbers = clobbers;
                    proto.reads = RegSet::from_regs(self.session.abi().int_args)
                        .union(RegSet::from_regs(self.session.abi().vec_args));
                }
                Callee::Proto(proto, spec.evidence)
            }
            Target::Function(_, summary) => Callee::Summary(summary, Evidence::Proven),
            Target::Opaque(summary, _) => Callee::Opaque(summary),
            Target::Unknown => Callee::Unknown,
        }
    }

    fn presented(&self, site: Va, target: Va) -> Option<&Summary> {
        let callees = self.callees.filter(|c| c.presented)?;
        if !matches!(self.target(site, Some(target), false), Target::Unknown)
            || self.session.program().import_at(site).is_some()
        {
            return None;
        }
        let id = self.session.program().function_at(target)?;
        let function = self.session.program().function(id);
        if callees.schedule.component_of(id) != self.component
            || function.thunk_import().is_some()
            || self.session.imports.helper_of(id).is_some()
        {
            return None;
        }
        match callees.overrides.binary_search_by_key(&id, |o| o.0) {
            Ok(at) => Some(&callees.overrides[at].1),
            Err(_) => callees.summaries[id.index()].get(),
        }
        .filter(|s| s.known)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{FuncOptions, Options, Selector, State, VerifyOptions};
    use ValueClass::{Int, Pointer};

    #[test]
    fn win32_kernel32_interlocked_increment_purges_one_pointer() {
        for (dll, trusted) in [("KERNEL32", true), ("foreign-sync", false)] {
            let path =
                format!("{}/tests/fixtures/pe32-interlocked-increment-{dll}.exe", env!("CARGO_MANIFEST_DIR"));
            let session = crate::open(path, &Options { jobs: 1, ..Options::default() }).expect("open PE32");
            let id = session.select(Selector::Name("increment")).expect("caller");
            let site = session.program().function(id).entry().checked_add(4).unwrap();
            let index = session.program().import_at(site).expect("import at the call instruction");
            let import = session.image().import_by_index(index).expect("image import");
            assert_eq!(import.library, format!("{dll}.dll"));
            assert_eq!(import.name, "InterlockedIncrement");

            let buffers = ResolverBuffers::default();
            let resolver = Resolver::new(&session, None, None, &buffers);
            assert_eq!(resolver.stack_cleanup(site, None), trusted.then_some(4));
            if trusted {
                let Callee::Proto(proto, Evidence::Proven) = resolver.callee(site, None, false) else {
                    panic!("expected identity-bound InterlockedIncrement prototype");
                };
                assert!(proto.lifted && !proto.noreturn && !proto.variadic);
                assert_eq!(proto.result, Some((RAX, 32, Int)));
                assert_eq!(
                    proto.params,
                    &[ProtoParam { loc: Loc::Stack(4), bits: 32, class: Pointer, name: "" }]
                );
                let lift = resolver.resolve(site, None, false).expect("call lift spec");
                assert!(lift.reads.is_empty());
                assert_eq!(lift.writes, RegSet::from_regs(&[RAX]));
            } else {
                assert!(matches!(resolver.callee(site, None, false), Callee::Unknown));
                assert!(resolver.resolve(site, None, false).is_none());
            }

            let mut worker = session.new_worker();
            let options = FuncOptions { verify: Some(VerifyOptions::default()), ..FuncOptions::default() };
            let result = session.decompile_one(id, &mut worker, &options);
            assert_eq!(result.state, State::Ok, "{}", result.text);
            assert_eq!(result.summary.balanced, trusted, "{}", result.text);
            assert_eq!(result.summary.stack_cleanup, trusted.then_some(0), "{}", result.text);
            if trusted {
                assert_eq!(result.summary.stack_bytes, 8, "{}", result.text);
            }
        }
    }

    fn check_win32_crt_imports(dll: &str, trusted: bool) {
        let fixture = dll.strip_suffix(".dll").unwrap();
        let path = format!("{}/tests/fixtures/pe32-crt-imports-{fixture}.exe", env!("CARGO_MANIFEST_DIR"));
        let session = crate::open(path, &Options { jobs: 1, ..Options::default() }).expect("open PE32");
        let options = FuncOptions { verify: Some(VerifyOptions::default()), ..FuncOptions::default() };
        let mut worker = session.new_worker();
        let buffers = ResolverBuffers::default();
        let resolver = Resolver::new(&session, None, None, &buffers);
        for (caller, offset, export, classes, format, result, incoming, purge) in [
            ("slot_snprintf", 0x13, "_snprintf", &[Pointer, Int, Pointer][..], Some(2), Int, 12, 12),
            ("slot_sprintf", 0x12, "sprintf", &[Pointer, Pointer][..], Some(1), Int, 8, 8),
            ("slot_vsprintf_s", 0x11, "vsprintf_s", &[Pointer, Int, Pointer, Pointer][..], None, Int, 12, 0),
            ("thunk_memset_caller", 0xc, "memset", &[Pointer, Int, Int][..], None, Pointer, 12, 0),
        ] {
            let id = session.select(Selector::Name(caller)).expect(caller);
            let site = session.program().function(id).entry().checked_add(offset).unwrap();
            let index = session.program().import_at(site).expect("import at the call instruction");
            let import = session.image().import_by_index(index).expect("image import");
            assert_eq!((import.library, import.name), (dll, export));
            assert_eq!(resolver.stack_cleanup(site, None), trusted.then_some(0), "{caller}");
            if trusted {
                let callee = resolver.callee(site, None, false);
                let Callee::Proto(proto, Evidence::Proven) = callee else {
                    panic!("{caller}: expected identity-bound prototype, got {callee:?}");
                };
                assert_eq!(proto.name, export);
                assert!(proto.lifted && !proto.noreturn);
                assert_eq!(proto.variadic, format.is_some());
                assert_eq!(proto.rule, format.map(VarRule::Printf));
                let expected = classes.iter().enumerate().map(|(i, &class)| ProtoParam {
                    loc: Loc::Stack(4 + 4 * i as i64),
                    bits: 32,
                    class,
                    name: "",
                });
                assert!(proto.params.iter().copied().eq(expected), "{caller}: {:?}", proto.params);
                assert_eq!(proto.result, Some((RAX, 32, result)));
                let lift = resolver.resolve(site, None, false).expect("call lift spec");
                assert!(lift.reads.is_empty());
                assert_eq!(lift.writes, RegSet::from_regs(&[RAX]));
            } else {
                assert!(matches!(resolver.callee(site, None, false), Callee::Unknown));
                assert!(resolver.resolve(site, None, false).is_none());
            }

            let result = session.decompile_one(id, &mut worker, &options);
            let text = &result.text;
            assert_eq!(result.state, State::Ok, "{text}");
            let unknown = result
                .diagnostics
                .iter()
                .any(|d| d.va == Some(site) && d.message == "callee stack cleanup is unknown");
            assert_eq!(unknown, !trusted, "{text}");
            if trusted {
                assert!(result.summary.balanced, "{text}");
                assert_eq!(result.summary.stack_cleanup, Some(purge), "{text}");
                assert_eq!(result.summary.stack_bytes, incoming, "{text}");
                assert!(!text.contains("__unset"), "{text}");
            }
        }
    }

    #[test]
    fn win32_msvcr80_registration_contracts_are_bound_to_the_dll() {
        for (name, arguments, result) in [
            ("_decode_pointer", &[Pointer][..], Some(Pointer)),
            ("_encode_pointer", &[Pointer][..], Some(Pointer)),
            ("_onexit", &[Pointer][..], Some(Pointer)),
            ("__dllonexit", &[Pointer, Pointer, Pointer][..], Some(Pointer)),
            ("_lock", &[Int][..], None),
            ("_unlock", &[Int][..], None),
        ] {
            let import = fd_image::Import {
                library: "msvcr80.dll",
                name,
                version: "",
                ordinal: None,
                slot: 0x401000,
                stub: None,
                defined_at: None,
                addend: 0,
                weak: false,
                delay: false,
                data_copy: false,
            };
            let contract = win32_import(import).expect(name);
            assert_eq!(contract.stack_params, arguments, "{name}");
            assert_eq!(contract.result, result, "{name}");
            assert!(matches!(contract.convention, Win32Convention::Cdecl), "{name}");
            assert!(win32_import(fd_image::Import { library: "foreign.dll", ..import }).is_none());
        }
    }

    #[test]
    fn win32_msvcr80_imports_prove_fixed_arguments_results_and_caller_cleanup() {
        check_win32_crt_imports("MSVCR80.dll", true);
    }

    #[test]
    fn win32_crt_exports_from_a_different_dll_do_not_supply_call_facts() {
        check_win32_crt_imports("foreign-crt.dll", false);
    }

    #[test]
    fn win32_msvcp80_string_assignment_purges_only_the_explicit_argument() {
        for (dll, trusted) in [("MSVCP80", true), ("foreign-cpp", false)] {
            let path = format!("{}/tests/fixtures/pe32-string-assign-{dll}.exe", env!("CARGO_MANIFEST_DIR"));
            let session = crate::open(path, &Options { jobs: 1, ..Options::default() }).expect("open PE32");
            let id = session.select(Selector::Name("string_assign")).expect("caller");
            let site = session.program().function(id).entry().checked_add(8).unwrap();
            let index = session.program().import_at(site).expect("import at the call instruction");
            let import = session.image().import_by_index(index).expect("image import");
            assert_eq!(import.library, format!("{dll}.dll"));
            assert_eq!(import.name, MSVCP80_STRING_ASSIGN);

            let buffers = ResolverBuffers::default();
            let resolver = Resolver::new(&session, None, None, &buffers);
            assert_eq!(resolver.stack_cleanup(site, None), trusted.then_some(4));
            if trusted {
                let Callee::Proto(proto, Evidence::Proven) = resolver.callee(site, None, false) else {
                    panic!("expected identity-bound string assignment prototype");
                };
                assert_eq!(proto.name, MSVCP80_STRING_ASSIGN);
                assert!(proto.lifted && !proto.noreturn && !proto.variadic);
                assert_eq!(proto.result, Some((RAX, 32, Pointer)));
                assert_eq!(proto.params.len(), 2);
                for (p, loc) in proto.params.iter().zip([Loc::Reg(RCX), Loc::Stack(4)]) {
                    assert_eq!((p.loc, p.bits, p.class), (loc, 32, Pointer));
                }
                let lift = resolver.resolve(site, None, false).expect("call lift spec");
                assert_eq!(lift.reads, &[RCX]);
                assert_eq!(lift.writes, RegSet::from_regs(&[RAX]));
            } else {
                assert!(matches!(resolver.callee(site, None, false), Callee::Unknown));
                assert!(resolver.resolve(site, None, false).is_none());
            }

            let mut worker = session.new_worker();
            let options = FuncOptions { verify: Some(VerifyOptions::default()), ..FuncOptions::default() };
            let result = session.decompile_one(id, &mut worker, &options);
            let text = result.text;
            assert_eq!(result.state, State::Ok, "{text}");
            assert_eq!(result.summary.balanced, trusted, "{text}");
            assert_eq!(result.summary.stack_cleanup, trusted.then_some(0), "{text}");
            let unknown = result
                .diagnostics
                .iter()
                .any(|d| d.va == Some(site) && d.message == "callee stack cleanup is unknown");
            assert_eq!(unknown, !trusted, "{text}");
            if trusted {
                assert_eq!(result.summary.stack_bytes, 12, "{text}");
                assert!(text.contains("operator_assign(a1, a2)"), "{text}");
                assert!(!text.contains("__unset"), "{text}");
            }
        }
    }

    #[test]
    fn win32_msvcr80_printf_tail_uses_only_the_reaching_read_only_format() {
        let path = concat!(env!("CARGO_MANIFEST_DIR"), "/tests/fixtures/pe32-crt-imports-MSVCR80.exe");
        let session = crate::open(path, &Options { jobs: 1, ..Options::default() }).expect("open PE32");
        let fmt_string = session.image().section_by_name(".rdata").unwrap().va;
        assert_eq!(session.names().string_literal(Va(fmt_string)), None, "no wider naming heuristic");
        assert_eq!(session.names().printf_format_at(fmt_string), Some(&b"%s"[..]));
        let options = FuncOptions { verify: Some(VerifyOptions::default()), ..FuncOptions::default() };
        let mut worker = session.new_worker();
        for (caller, argc, complete) in [
            ("slot_snprintf", 4, true),
            ("slot_sprintf", 3, true),
            ("slot_sprintf_extra_word", 3, true),
            ("slot_sprintf_wrong_slot", 2, false),
            ("slot_sprintf_wide", 2, false),
            ("slot_sprintf_writable", 2, false),
            ("slot_sprintf_join", 2, false),
        ] {
            let id = session.select(Selector::Name(caller)).expect(caller);
            let result = session.decompile_one(id, &mut worker, &options);
            let text = result.text;
            assert_eq!(result.state, State::Ok, "{text}");
            assert!(result.summary.balanced, "{text}");
            let callee = if caller == "slot_snprintf" { " _snprintf(" } else { " sprintf(" };
            let args = text.lines().find_map(|line| line.split_once(callee).map(|(_, args)| args));
            let args = args.unwrap_or_else(|| panic!("missing call: {text}"));
            assert_eq!(args.bytes().filter(|&b| b == b',').count(), argc - 1, "{text}");
            assert_eq!(text.contains("variadic operands unknown"), !complete, "{text}");
            if complete {
                assert!(!args.contains("__unset") && !args.contains("/* likely */"), "{text}");
            }
            if caller == "slot_sprintf_extra_word" {
                assert!(args.contains("\"%d\", 42)"), "{text}");
            }
        }
    }
}
