//! PE32 VC8 C++ EH metadata. Unlike PE32+ `.pdata`, the handler is installed in `fs:[0]`
//! by the function. Unwind-only records can seed destructor transfers. Catch-all records
//! associated with an EBP prologue are evidence only, not discovery seeds.

use std::collections::BTreeSet;

use crate::build::{Builder, IMPORT_DELAY};
use crate::read::le32;
use crate::types::{HintFlags, HintSource, Pe32CxxCatch};

const MAX_RECORDS: u32 = 4096; // unwind states or try blocks

pub(crate) fn analyse(b: &mut Builder<'_>) {
    let mut imports = b.t.imports.iter().filter(|row| {
        row.flags & IMPORT_DELAY == 0
            && b.name_bytes(row.library).eq_ignore_ascii_case(b"msvcr80.dll")
            && b.name_bytes(row.name) == b"__CxxFrameHandler3"
    });
    let Some(slot) = imports.next().map(|row| row.slot) else { return };
    if imports.next().is_some()
        || b.t.imports.iter().filter(|row| row.slot == slot).count() != 1
        || b.t.map.is_executable(slot)
        || b.t.map.tail(b.data, slot).is_none_or(|bytes| bytes.len() < 4)
    {
        return;
    }
    let cookie = b.t.security_cookie.and_then(|va| u32::try_from(va).ok());
    let mut seen_unwind = BTreeSet::new();
    let mut entries = BTreeSet::new();
    let mut catches = Vec::new();
    // A malformed image may map the same file bytes at many addresses or reuse one large table.
    let (mut scan_budget, mut unwind_budget, mut catch_budget) = (b.data.len(), b.data.len(), b.data.len());
    for mapping in b.t.map.mappings().iter().filter(|m| m.perm.executable()) {
        let Some(code) = b.t.map.tail(b.data, mapping.va) else { continue };
        let code = &code[..code.len().min(scan_budget)];
        scan_budget -= code.len();
        // Mappings and in-mapping offsets are visited in order, as required by the parent lookup.
        for (i, heads) in code.windows(14).enumerate() {
            // push -1; push handler; mov eax,fs:[0]; push eax (the previous registration).
            if heads[..3] != [0x6a, 0xff, 0x68] || heads[7..] != [0x64, 0xa1, 0, 0, 0, 0, 0x50] {
                continue;
            }
            let setup = &code[i + 14..];
            let esp_registration = esp_registration_store(setup, cookie).is_some();
            let parent = i.checked_sub(3).and_then(|start| {
                (code[start..i] == [0x55, 0x8b, 0xec] && framed_registration_store(setup, cookie).is_some())
                    .then_some(mapping.va + start as u64)
            });
            if !esp_registration && parent.is_none() {
                continue;
            }
            let handler = u64::from(le32(heads, 3));
            let Some(info) = handler_info(b, handler, slot, cookie) else { continue };
            let Some(header) = func_info(b, info) else { continue };
            if le32(header, 12) != 0 {
                if let Some(parent) = parent
                    && let Some(rows) = catch_records(b, parent, header, &mut catch_budget)
                {
                    catches.extend(rows);
                }
                continue;
            }
            if !esp_registration || le32(header, 16) != 0 || !seen_unwind.insert(info) {
                continue;
            }
            let Some(map) = unwind_map(b, header, &mut unwind_budget) else { continue };
            for state in map.as_chunks::<8>().0 {
                let action = u64::from(le32(state, 4));
                let Some(target) = destructor_target(b, action) else { continue };
                if target != action {
                    entries.extend([action, target]);
                }
            }
        }
    }
    for va in entries {
        b.hint(va, 0, HintSource::Pe32CxxUnwind, HintFlags::NONE);
    }
    b.t.pe32_cxx_catches = catches;
}

/// Follow only straight-line stack setup and require the FS store to point to the record we saw
/// pushed. A nearby FS write, without the data flow from ESP, is not a registration anchor.
fn esp_registration_store(mut code: &[u8], cookie: Option<u32>) -> Option<()> {
    const STORE_ESP: &[u8] = &[0x64, 0x89, 0x25, 0, 0, 0, 0];
    const STORE_EAX: &[u8] = &[0x64, 0xa3, 0, 0, 0, 0];
    if code.starts_with(STORE_ESP) {
        return Some(());
    }
    let (locals, rest) = stack_locals(code)?;
    code = rest;
    if let Some(after_xor) = xor_stack_cookie(code, cookie) {
        let (offset, rest) = stack_operand(after_xor, 0x89)?; // mov [esp+offset],eax
        if offset.checked_add(4)? > locals {
            return None;
        }
        code = rest;
    }
    let rest = skip_saves(code);
    let mut depth = locals + 4 * (code.len() - rest.len()) as u32;
    code = rest;
    if let Some(after_xor) = xor_stack_cookie(code, cookie) {
        code = after_xor.strip_prefix(&[0x50])?; // push eax
        depth += 4;
    }
    let (offset, rest) = stack_operand(code, 0x8d)?; // lea eax,[esp+offset]
    (offset == depth && rest.starts_with(STORE_EAX)).then_some(())
}

fn framed_registration_store(code: &[u8], cookie: Option<u32>) -> Option<()> {
    let (_, code) = stack_locals(code)?;
    let code = load_cookie(skip_saves(code), cookie)?;
    // EBP was set just before the three registration pushes, so EBP-12 names that record.
    // xor eax,ebp; push eax; lea eax,[ebp-12]; mov fs:[0],eax
    code.strip_prefix(&[0x33, 0xc5, 0x50, 0x8d, 0x45, 0xf4, 0x64, 0xa3, 0, 0, 0, 0])?;
    Some(())
}

fn stack_locals(code: &[u8]) -> Option<(u32, &[u8])> {
    let (locals, rest) = match code {
        [0x83, 0xec, n @ 0..=127, rest @ ..] => (u32::from(*n), rest),
        [0x81, 0xec, a, b, c, d, rest @ ..] => (u32::from_le_bytes([*a, *b, *c, *d]), rest),
        _ => (0, code),
    };
    (locals.is_multiple_of(4) && locals <= i32::MAX as u32).then_some((locals, rest))
}

fn skip_saves(code: &[u8]) -> &[u8] {
    let saves = code.iter().take(4).take_while(|&&byte| matches!(byte, 0x53 | 0x55 | 0x56 | 0x57)).count();
    &code[saves..]
}

fn xor_stack_cookie(code: &[u8], cookie: Option<u32>) -> Option<&[u8]> {
    load_cookie(code, cookie)?.strip_prefix(&[0x33, 0xc4]) // xor eax,esp
}

fn load_cookie(code: &[u8], cookie: Option<u32>) -> Option<&[u8]> {
    let code = code.strip_prefix(&[0xa1])?;
    (le32(code.get(..4)?, 0) == cookie?).then_some(&code[4..])
}

fn stack_operand(code: &[u8], opcode: u8) -> Option<(u32, &[u8])> {
    match code.strip_prefix(&[opcode])? {
        [0x04, 0x24, rest @ ..] => Some((0, rest)),
        [0x44, 0x24, offset @ 0..=127, rest @ ..] => Some((u32::from(*offset), rest)),
        [0x84, 0x24, a, b, c, d @ 0..=127, rest @ ..] => Some((u32::from_le_bytes([*a, *b, *c, *d]), rest)),
        _ => None,
    }
}

fn code_at<'d>(b: &Builder<'d>, va: u64) -> Option<&'d [u8]> {
    if !b.t.map.is_executable(va) {
        return None;
    }
    b.t.map.tail(b.data, va)
}

fn rel32(code: &[u8], ip: u64) -> Option<u64> {
    let end = u32::try_from(ip.checked_add(5)?).ok()?;
    Some(u64::from(end.wrapping_add(le32(code.get(..5)?, 1))))
}

fn handler_info(b: &Builder<'_>, va: u64, slot: u64, cookie: Option<u32>) -> Option<u64> {
    let entry = code_at(b, va)?;
    let mut code = entry;
    if let Some(rest) = code.strip_prefix(&[0x8b, 0x54, 0x24, 8]) {
        // mov edx,[esp+8]; lea eax,[edx+disp]; one or two real cookie checks.
        let rest = match rest {
            [0x8d, 0x02, rest @ ..] | [0x8d, 0x42, _, rest @ ..] | [0x8d, 0x82, _, _, _, _, rest @ ..] => {
                rest
            }
            _ => return None,
        };
        let cookie = cookie?;
        let offset = code.len() - rest.len();
        let after_check = gs_check(b, rest, va + offset as u64, cookie)?;
        let next = match after_check {
            [0x83, 0xc0, _, rest @ ..] | [0x05, _, _, _, _, rest @ ..] => rest,
            _ => after_check,
        };
        if next.first() == Some(&0x8b) {
            code = gs_check(b, next, va + (code.len() - next.len()) as u64, cookie)?;
        } else if next.len() == after_check.len() {
            code = after_check;
        } else {
            return None;
        }
    }
    let info = le32(code.strip_prefix(&[0xb8])?.get(..4)?, 0);
    let jump = &code[5..];
    let jump = if jump.first() == Some(&0xe9) {
        let ip = va + (entry.len() - jump.len()) as u64;
        code_at(b, rel32(jump, ip)?)?
    } else {
        jump
    };
    let iat = le32(jump.strip_prefix(&[0xff, 0x25])?.get(..4)?, 0);
    (u64::from(iat) == slot).then_some(u64::from(info))
}

fn gs_check<'a>(b: &Builder<'_>, code: &'a [u8], ip: u64, cookie: u32) -> Option<&'a [u8]> {
    let rest = match code {
        [0x8b, 0x4a, _, rest @ ..] | [0x8b, 0x8a, _, _, _, _, rest @ ..] => rest,
        _ => return None,
    };
    let call = rest.strip_prefix(&[0x33, 0xc8])?; // xor ecx,eax
    if call.first() != Some(&0xe8) {
        return None;
    }
    let check = code_at(b, rel32(call, ip + (code.len() - call.len()) as u64)?)?.get(..10)?;
    // cmp ecx,[__security_cookie]; jne failure; rep ret
    (check[..2] == [0x3b, 0x0d] && le32(check, 2) == cookie && check[6..] == [0x75, 2, 0xf3, 0xc3])
        .then_some(&call[5..])
}

fn read_only<'d>(b: &Builder<'d>, va: u64, len: usize) -> Option<&'d [u8]> {
    let perm = b.t.map.perm(va);
    if va == 0 || !va.is_multiple_of(4) || !perm.readable() || perm.writable() || perm.executable() {
        return None;
    }
    b.t.map.tail(b.data, va)?.get(..len) // no crossing a mapping boundary
}

fn func_info<'d>(b: &Builder<'d>, info: u64) -> Option<&'d [u8]> {
    let header = read_only(b, info, 36)?;
    // FuncInfo (VC8): no IP-to-state or exception-spec tables in this supported subset.
    (le32(header, 0) == 0x1993_0522
        && (1..=MAX_RECORDS).contains(&le32(header, 4))
        && header[20..32] == [0; 12])
        .then_some(header)
}

fn unwind_map<'d>(b: &Builder<'d>, header: &[u8], budget: &mut usize) -> Option<&'d [u8]> {
    let states = le32(header, 4);
    let len = 8 * states as usize;
    let map = read_only(b, u64::from(le32(header, 8)), len)?;
    *budget = budget.checked_sub(len)?;
    // Validate the entire map before any action can seed a boundary.
    for (state, row) in map.as_chunks::<8>().0.iter().enumerate() {
        let next = le32(row, 0) as i32;
        let action = u64::from(le32(row, 4));
        if next < -1 || next >= state as i32 || (action != 0 && code_at(b, action).is_none()) {
            return None;
        }
    }
    Some(map)
}

fn catch_records(
    b: &Builder<'_>,
    parent: u64,
    header: &[u8],
    budget: &mut usize,
) -> Option<Vec<Pe32CxxCatch>> {
    let states = le32(header, 4);
    let tries = le32(header, 12);
    if !(1..=MAX_RECORDS).contains(&tries) {
        return None;
    }
    let len = 20 * tries as usize;
    let map = read_only(b, u64::from(le32(header, 16)), len)?;
    *budget = budget.checked_sub(len)?;
    unwind_map(b, header, budget)?;
    let mut result = Vec::new();
    for row in map.as_chunks::<20>().0 {
        let (try_low, try_high, catch_high) = (le32(row, 0), le32(row, 4), le32(row, 8));
        // Each supported try has one catch-all. The state bounds are inclusive and nonnegative.
        if try_low > try_high || try_high >= catch_high || catch_high >= states || le32(row, 12) != 1 {
            return None;
        }
        // PE32 HandlerType: adjectives, type descriptor VA, catch object displacement, handler VA.
        // No x64 frame displacement field. Catch-all has no type or object slot; 0x40 is StdDotDot.
        let catch = read_only(b, u64::from(le32(row, 16)), 16)?;
        *budget = budget.checked_sub(catch.len())?;
        if !matches!(le32(catch, 0), 0 | 0x40) || catch[4..12] != [0; 8] {
            return None;
        }
        let target = u64::from(le32(catch, 12));
        if target == 0 || code_at(b, target).is_none() {
            return None;
        }
        result.push(Pe32CxxCatch { parent, target, try_low, try_high, catch_high });
    }
    Some(result)
}

fn destructor_target(b: &Builder<'_>, action: u64) -> Option<u64> {
    let code = code_at(b, action)?;
    let jump = match code {
        [0x8d, 0x4d, _, tail @ ..] | [0x8d, 0x8d, _, _, _, _, tail @ ..] => tail, // lea ecx,[ebp+disp]
        _ => return None,
    };
    if jump.first() != Some(&0xe9) {
        return None;
    }
    let target = rel32(jump, action + (code.len() - jump.len()) as u64)?;
    code_at(b, target)?;
    Some(target)
}
