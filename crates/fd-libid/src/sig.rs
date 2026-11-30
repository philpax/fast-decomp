//! A function's signature: its code with everything the link places masked, and what it refers
//! to (docs/internals/LIBID.md, section 2).
//!
//! The function is the one discovery found (its blocks in address order), in the program being
//! named and in the program a signature file is built from alike, so that both sides hash the
//! same bytes. Masked (zeroed before hashing), and nothing else:
//!
//! - the displacement of every `call`, and of every jump whose target lies outside the
//!   function's blocks (another function's address moves with the link; a jump inside the
//!   function is relative to the function and does not);
//! - every RIP-relative displacement (data, import slots and other functions move);
//! - every byte a base relocation covers (an absolute address);
//! - the 32-bit displacement of a `[base + index*scale + disp]` operand whose value is the
//!   address, relative to the image base, of a byte of a section (MSVC's switch tables,
//!   addressed from `__ImageBase`).
//!
//! What the masked places pointed to goes into a second hash, the *data context*: the names of
//! the imports called or read, the bytes of read-only data (a string to its end, else as many
//! bytes as the instruction reads; a table of addresses, a vtable, by its length), a mark for
//! writable data and for code. The functions called
//! or referenced are listed in order, so that their names, once known, give a third hash (the
//! *call context*: `Matcher`).

use fd_core::Va;
use fd_discover::{FuncId, Program};
use fd_image::Image;
use iced_x86::{Decoder, DecoderOptions, Instruction, OpKind, Register};

use crate::hash::Hasher;

/// The signature of one function.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct Signature {
    /// The masked bytes, with their count.
    pub code: u64,
    /// Bytes hashed: the function's blocks.
    pub len: u32,
    /// What the masked places refer to (imports, read-only data, kinds of reference).
    pub data: u64,
    /// References that say something about the function: imports, strings, read-only bytes
    /// that are not all addresses, tables of addresses (by their length). A function without
    /// any is *pure* code (`Rules::min_info_pure`).
    pub refs: u16,
    /// Bytes masked: `len - masked` bytes say what the code is.
    pub masked: u32,
}

/// A callee that is no function entry (a call into the middle of code).
pub const NO_FUNCTION: u32 = u32::MAX;

/// The signatures of every function of a program, by function id.
#[derive(Clone, Debug, Default)]
pub struct ProgramSigs {
    pub sigs: Vec<Signature>,
    /// Per function, `callees[start..start + len]`.
    pub calls: Vec<(u32, u32)>,
    /// The functions each function calls, jumps to or takes the address of, in instruction
    /// order (function ids; [`NO_FUNCTION`] for code that is no function entry).
    pub callees: Vec<u32>,
}

impl ProgramSigs {
    pub fn callees_of(&self, id: FuncId) -> &[u32] {
        let Some(&(start, len)) = self.calls.get(id.index()) else { return &[] };
        self.callees.get(start as usize..(start + len) as usize).unwrap_or(&[])
    }
}

/// Seeds of the hashes (one per kind of value).
const SEED_CODE: u64 = 1;
const SEED_DATA: u64 = 2;

// Tags of the data context.
const T_IMPORT: u8 = 1;
const T_STRING: u8 = 2;
const T_BYTES: u8 = 3;
const T_WRITABLE: u8 = 4;
const T_CODE: u8 = 5;
const T_CALL: u8 = 6;
const T_ABSOLUTE: u8 = 7;
const T_IMAGE: u8 = 8;
const T_UNMAPPED: u8 = 9;
const T_TABLE: u8 = 10;

/// Longest table of addresses whose length is counted.
const MAX_TABLE: u32 = 1024;

/// Longest string or data run hashed into the data context.
const MAX_DATA: usize = 256;

/// Computes the signature of every function of `program` whose length `want` accepts (in
/// parallel on the current pool): a function of a length no file has cannot match, and is
/// left unsigned (`len` 0) without being decoded.
pub fn compute(image: &Image, program: &Program, want: &(dyn Fn(u32) -> bool + Sync)) -> ProgramSigs {
    use rayon::prelude::*;
    let n = program.num_functions();
    let per: Vec<(Signature, Vec<u32>)> = (0..n)
        .into_par_iter()
        .map_init(Scratch::default, |scratch, i| {
            let id = FuncId::from_u32(i as u32);
            let sig = signature(image, program, id, want, scratch);
            (sig, scratch.callees.clone())
        })
        .collect();
    let mut out =
        ProgramSigs { sigs: Vec::with_capacity(n), calls: Vec::with_capacity(n), callees: Vec::new() };
    for (sig, callees) in per {
        out.sigs.push(sig);
        out.calls.push((out.callees.len() as u32, callees.len() as u32));
        out.callees.extend_from_slice(&callees);
    }
    out
}

/// Buffers reused from one function to the next.
#[derive(Default)]
pub struct Scratch {
    blocks: Vec<(u64, u64)>,
    masked: Vec<u8>,
    /// The callees of the last function signed.
    pub callees: Vec<u32>,
}

/// The signature of function `id` (the default one when `want` refuses its length); its
/// callees are left in `scratch.callees`.
pub fn signature(
    image: &Image,
    program: &Program,
    id: FuncId,
    want: &(dyn Fn(u32) -> bool + Sync),
    scratch: &mut Scratch,
) -> Signature {
    scratch.callees.clear();
    if image.arch() != fd_image::Arch::X86_64 {
        return Signature::default();
    }
    let f = program.function(id);
    scratch.blocks.clear();
    scratch.blocks.extend(f.block_ranges().map(|(s, e)| (s.0, e.0)));
    scratch.blocks.sort_unstable();
    // The bytes the hash would cover: the blocks, overlaps once.
    let mut len = 0u64;
    let mut prev_end = 0u64;
    for &(start, end) in &scratch.blocks {
        let start = start.max(prev_end);
        if start < end {
            len += end - start;
            prev_end = end;
        }
    }
    if !want(len.min(u64::from(u32::MAX)) as u32) {
        return Signature::default();
    }
    let mut code = Hasher::new(SEED_CODE);
    let mut data = Hasher::new(SEED_DATA);
    let mut refs = 0u16;
    let mut masked = 0u32;
    let blocks = std::mem::take(&mut scratch.blocks);
    let inside = |va: u64| {
        let i = blocks.partition_point(|b| b.0 <= va);
        i > 0 && va < blocks[i - 1].1
    };
    let mut instr = Instruction::default();
    let mut prev_end = 0u64;
    // The function's relocated slots (absolute addresses), walked with the instructions.
    let (lo, hi) = (blocks.first().map_or(0, |b| b.0), blocks.last().map_or(0, |b| b.1));
    let slots = image.pointer_slots_in(lo.saturating_sub(7)..hi);
    let mut next_slot = 0usize;
    for &(start, end) in &blocks {
        // Overlapping blocks (shared bytes) are hashed once.
        let start = start.max(prev_end);
        if start >= end {
            continue;
        }
        prev_end = end;
        let Some(bytes) = image.bytes_from(start) else { continue };
        let bytes = &bytes[..bytes.len().min((end - start) as usize)];
        // The block's bytes, masked in place, then hashed at once.
        scratch.masked.clear();
        scratch.masked.extend_from_slice(bytes);
        let mut decoder = Decoder::with_ip(64, bytes, start, DecoderOptions::NONE);
        while decoder.can_decode() {
            let at = decoder.position();
            decoder.decode_out(&mut instr);
            let len = instr.len();
            let Some(window) = scratch.masked.get_mut(at..at + len) else { break };
            if !instr.is_invalid() {
                let offsets = decoder.get_constant_offsets(&instr);
                let (r, m) = mask_instruction(
                    image,
                    program,
                    &instr,
                    &offsets,
                    &inside,
                    window,
                    &mut data,
                    &mut scratch.callees,
                );
                refs = refs.saturating_add(r);
                masked += m;
            }
            // Base relocations inside the instruction (absolute addresses).
            let ip = instr.ip();
            while slots.get(next_slot).is_some_and(|s| s.slot + 8 <= ip) {
                next_slot += 1;
            }
            let end_ip = ip + len as u64;
            for slot in slots[next_slot.min(slots.len())..].iter().take_while(|s| s.slot < end_ip) {
                for k in 0..8u64 {
                    let at = slot.slot.wrapping_add(k).wrapping_sub(ip);
                    if let Some(b) = window.get_mut(at as usize) {
                        *b = 0;
                        masked += 1;
                    }
                }
                data.byte(T_ABSOLUTE);
            }
        }
        code.bytes(&scratch.masked);
    }
    scratch.blocks = blocks;
    Signature { code: code.finish(), len: code.len() as u32, data: data.finish(), refs, masked }
}

/// Masks the position-dependent places of one instruction in `masked` and records what they
/// refer to; returns the number of references recorded and of bytes masked.
#[allow(clippy::too_many_arguments)]
fn mask_instruction(
    image: &Image,
    program: &Program,
    instr: &Instruction,
    offsets: &iced_x86::ConstantOffsets,
    inside: &dyn Fn(u64) -> bool,
    masked: &mut [u8],
    data: &mut Hasher,
    callees: &mut Vec<u32>,
) -> (u16, u32) {
    let mut refs = 0;
    let mut count = 0u32;
    let len = masked.len();
    let mut zero = |from: usize, n: usize, masked: &mut [u8]| {
        for b in masked.iter_mut().skip(from).take(n) {
            *b = 0;
            count += 1;
        }
    };
    if matches!(instr.op0_kind(), OpKind::NearBranch64 | OpKind::NearBranch32 | OpKind::NearBranch16) {
        let target = instr.near_branch_target();
        let call = instr.is_call_near();
        if call || !inside(target) {
            let short =
                instr.is_jmp_short() || instr.is_jcc_short() || instr.is_loop() || instr.is_loopcc() || {
                    use iced_x86::Mnemonic::*;
                    matches!(instr.mnemonic(), Jrcxz | Jecxz)
                };
            let n = if short { 1 } else { 4 };
            zero(len.saturating_sub(n), n, masked);
            refs += u16::from(code_ref(image, program, target, T_CALL, data, callees));
        }
    }
    if instr.is_ip_rel_memory_operand() {
        zero(offsets.displacement_offset(), offsets.displacement_size(), masked);
        let target = instr.ip_rel_memory_address();
        let size = instr.memory_size().size();
        refs += u16::from(data_ref(image, program, target, size, data, callees));
    } else if offsets.displacement_size() == 4
        && instr.memory_index() != Register::None
        && instr.memory_base() != Register::None
    {
        let rva = instr.memory_displacement64() & 0xffff_ffff;
        let va = image.image_base().wrapping_add(rva);
        if rva != 0 && image.section_at(va).is_some() {
            zero(offsets.displacement_offset(), 4, masked);
            data.byte(T_IMAGE);
        }
    }
    (refs, count)
}

/// A call or jump to `target` outside the function, or code whose address is taken; whether it
/// says what the function is now (an import's name; another function says it once named, in
/// the call context).
fn code_ref(
    image: &Image,
    program: &Program,
    target: u64,
    tag: u8,
    data: &mut Hasher,
    callees: &mut Vec<u32>,
) -> bool {
    match program.function_at(Va(target)) {
        Some(g) => match program.function(g).thunk_import().and_then(|i| image.import_by_index(i)) {
            Some(import) => {
                data.byte(T_IMPORT);
                data.str(import.name);
                true
            }
            None => {
                data.byte(tag);
                callees.push(g.as_u32());
                false
            }
        },
        None => {
            data.byte(T_CODE);
            callees.push(NO_FUNCTION);
            false
        }
    }
}

/// A RIP-relative reference to `target`, reading `size` bytes (0: its address is taken);
/// whether what it refers to says something (an import's name, a string, read-only bytes that
/// are not all addresses, a table's length).
fn data_ref(
    image: &Image,
    program: &Program,
    target: u64,
    size: usize,
    data: &mut Hasher,
    callees: &mut Vec<u32>,
) -> bool {
    if let Some(import) = image.import_by_slot(target) {
        data.byte(T_IMPORT);
        data.str(import.name);
        return true;
    }
    let Some(mapping) = image.mapping_at(target) else {
        data.byte(if target == image.image_base() { T_IMAGE } else { T_UNMAPPED });
        return false;
    };
    if mapping.perm.executable() {
        return code_ref(image, program, target, T_CODE, data, callees);
    }
    if target == image.image_base() {
        data.byte(T_IMAGE);
        return false;
    }
    if mapping.perm.writable() {
        data.byte(T_WRITABLE);
        return false;
    }
    if size == 0 && image.is_pointer_slot(target) {
        // A table of addresses (a vtable): its contents are relocated, so masked; its length
        // tells two of them apart.
        let mut slots = 1u32;
        while slots < MAX_TABLE && image.is_pointer_slot(target + 8 * u64::from(slots)) {
            slots += 1;
        }
        data.byte(T_TABLE);
        data.u32(slots);
        return true;
    }
    let bytes = image.bytes_from(target).unwrap_or(&[]);
    let bytes = &bytes[..bytes.len().min(MAX_DATA)];
    if size == 0 {
        // An address taken: a string when it reads as one, else only the kind.
        return match string_len(bytes) {
            Some(n) => {
                data.byte(T_STRING);
                data.u32(n as u32);
                data.bytes(&bytes[..n]);
                true
            }
            None => {
                data.byte(T_BYTES);
                false
            }
        };
    }
    let n = size.min(bytes.len());
    data.byte(T_BYTES);
    data.u32(n as u32);
    let mut said = false;
    for (k, &b) in bytes[..n].iter().enumerate() {
        // Relocated bytes are addresses: masked like the code's.
        let at = target + k as u64;
        let relocated = image.pointer_slots_in(at.saturating_sub(7)..at + 1).iter().any(|s| at - s.slot < 8);
        data.byte(if relocated { 0 } else { b });
        said |= !relocated;
    }
    said
}

/// The length with its terminator of the C string (one byte or UTF-16) at the start of
/// `bytes`: at least two printable characters, then a NUL character.
fn string_len(bytes: &[u8]) -> Option<usize> {
    let printable = |b: u8| (0x20..0x7f).contains(&b) || matches!(b, b'\t' | b'\n' | b'\r');
    // UTF-16: printable ASCII characters each followed by a zero byte.
    if bytes.len() >= 4 && bytes[1] == 0 && printable(bytes[0]) {
        let mut k = 0;
        while k + 1 < bytes.len() {
            match (bytes[k], bytes[k + 1]) {
                (0, 0) => return (k >= 4).then_some(k + 2),
                (c, 0) if printable(c) => k += 2,
                _ => return None,
            }
        }
        return None;
    }
    let n = bytes.iter().position(|&b| b == 0)?;
    (n >= 2 && bytes[..n].iter().all(|&b| printable(b) || b >= 0x80)).then_some(n + 1)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn strings() {
        assert_eq!(string_len(b"ab\0x"), Some(3));
        assert_eq!(string_len(b"a\0"), None);
        assert_eq!(string_len(b"abc"), None);
        assert_eq!(string_len(b"a\0b\0\0\0"), Some(6));
        assert_eq!(string_len(b"\x01\x02\0"), None);
    }
}
