//! Registration tables: arrays in read-only data that bind names to functions, such as Lua's
//! `luaL_Reg {const char *name; lua_CFunction func;}` and Squirrel's `SQRegFunction`
//! (`{"print", luaB_print}`, `{"sqrt", math_sqrt, 2, ".n"}`): the function is *registered as*
//! that name, the name a script calls it by.
//!
//! A **table** is a run of at least [`MIN_ENTRIES`] records at a constant stride of 16, 24 or
//! 32 bytes in a mapping that is not writable, each record a pointer to a NUL-terminated
//! identifier (`[A-Za-z_][A-Za-z0-9_.:-]*`, at most [`MAX_NAME`] bytes) followed by a pointer
//! to a function entry. A run whose pairing is ambiguous is refused: when the word
//! `stride - 8` bytes before its first name also points to a function, the records may as well
//! be `{function, …, name}` (a word of the same section; a structure of SQLite's `geopoly`
//! functions reads both ways, and
//! the first reading pairs each name with the next record's function). So is a table whose
//! functions repeat (fewer distinct functions than [`DISTINCT_SHARE`] of its records): it binds
//! names to a few shared handlers, not functions to their names (OpenTTD: 78 names, 3
//! functions).

use fd_data::{View, Word};

use super::scan::read_text;

/// Records of a table, at least.
pub const MIN_ENTRIES: usize = 3;
/// Longest registered name, in bytes.
pub const MAX_NAME: usize = 64;
/// Distinct functions of a table, as a share of its records, at least.
pub const DISTINCT_SHARE: f64 = 0.75;
/// The strides tried, in bytes.
const STRIDES: [u64; 3] = [16, 24, 32];

/// One record: `function` registered as `name` in the table at `table`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Registration {
    pub function: u64,
    pub name: String,
    /// The table's first record and its number of records.
    pub table: u64,
    pub entries: u32,
}

/// The pointer a word holds once the image is loaded: a relocated slot's target, or the raw
/// value in an image whose addresses are not relocated.
fn pointer(view: &View<'_>, va: u64) -> Option<u64> {
    match view.word(va)? {
        Word::Slot(target) => Some(target),
        Word::Raw(value) if !view.relocatable() => Some(value),
        _ => None,
    }
}

fn identifier(text: &str) -> bool {
    text.len() <= MAX_NAME
        && text.bytes().next().is_some_and(|b| b.is_ascii_alphabetic() || b == b'_')
        && text.bytes().all(|b| b.is_ascii_alphanumeric() || b"_.:-".contains(&b))
}

/// Every registration of the image's tables, by table then record (functions: the view's).
pub fn find(view: &View<'_>) -> Vec<Registration> {
    if view.arch() != fd_image::Arch::X86_64 {
        return Vec::new();
    }
    use rayon::prelude::*;
    let is_function = |va: u64| view.is_function(va);
    let constant = |va: u64| {
        view.region_at(va).is_some_and(|r| r.perm.readable() && !r.perm.writable() && !r.perm.executable())
    };
    // The words that point to a function: the relocated slots, or in an image whose addresses
    // are not relocated every aligned word of the constant data (in parallel).
    let functions: Vec<(u64, u64)> = if view.relocatable() {
        view.pointer_slots()
            .iter()
            .filter(|s| s.slot.is_multiple_of(8) && constant(s.slot) && is_function(s.target))
            .map(|s| (s.slot, s.target))
            .collect()
    } else {
        view.regions()
            .par_iter()
            .filter(|r| constant(r.va))
            .flat_map_iter(|r| {
                let skip = (r.va.next_multiple_of(8) - r.va) as usize;
                r.bytes.get(skip..).unwrap_or(&[]).as_chunks::<8>().0.iter().enumerate().filter_map(
                    move |(k, w)| {
                        let value = u64::from_le_bytes(*w);
                        is_function(value).then_some((r.va + skip as u64 + 8 * k as u64, value))
                    },
                )
            })
            .collect()
    };
    // (record address, name, function), by address: a name pointer right before.
    let mut text = String::new();
    let mut records: Vec<(u64, String, u64)> = Vec::new();
    for &(slot, f) in &functions {
        let Some(a) = slot.checked_sub(8) else { continue };
        if let Some(p) = pointer(view, a)
            && read_text(view, p, false, &mut text)
            && identifier(&text)
        {
            records.push((a, text.clone(), f));
        }
    }
    records.sort_unstable_by_key(|r| r.0);
    let index = |va: u64| records.binary_search_by_key(&va, |r| r.0).ok();
    let mut used = vec![false; records.len()];
    let mut out = Vec::new();
    for i in 0..records.len() {
        if used[i] {
            continue;
        }
        for stride in STRIDES {
            // Only from the run's first record.
            if records[i].0.checked_sub(stride).and_then(index).is_some() {
                continue;
            }
            let mut chain = vec![i];
            while let Some(j) = index(records[*chain.last().unwrap_or(&i)].0 + stride) {
                chain.push(j);
            }
            if chain.len() < MIN_ENTRIES {
                continue;
            }
            for &k in &chain {
                used[k] = true;
            }
            let start = records[i].0;
            // (A word of another section, such as `.fini_array` before `.data.rel.ro`, is no
            // field of the table.)
            let same_section =
                |w: u64| view.section_at(w).map(|s| s.va) == view.section_at(start).map(|s| s.va);
            let ambiguous = start
                .checked_sub(stride - 8)
                .filter(|&w| same_section(w))
                .and_then(|w| pointer(view, w))
                .is_some_and(is_function);
            let mut distinct: Vec<u64> = chain.iter().map(|&k| records[k].2).collect();
            distinct.sort_unstable();
            distinct.dedup();
            let shared = (distinct.len() as f64) < DISTINCT_SHARE * chain.len() as f64;
            if !ambiguous && !shared {
                let entries = chain.len() as u32;
                out.extend(chain.iter().map(|&k| Registration {
                    function: records[k].2,
                    name: records[k].1.clone(),
                    table: start,
                    entries,
                }));
            }
            break;
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use fd_image::Perm;

    /// Strings at 0x1000, a table region at 0x2000 whose words are relocated slots, functions
    /// at 0x9000 + 0x10·k.
    fn image(
        records: &[(Option<usize>, Option<u64>)],
        names: &[&str],
    ) -> (Vec<u8>, Vec<u8>, Vec<(u64, u64)>) {
        let mut strings = Vec::new();
        let mut at = Vec::new();
        for n in names {
            at.push(0x1000 + strings.len() as u64);
            strings.extend_from_slice(n.as_bytes());
            strings.push(0);
        }
        let mut slots = Vec::new();
        for (i, &(name, function)) in records.iter().enumerate() {
            let base = 0x2000 + 16 * i as u64;
            if let Some(n) = name {
                slots.push((base, at[n]));
            }
            if let Some(f) = function {
                slots.push((base + 8, 0x9000 + 0x10 * f));
            }
        }
        (strings, vec![0u8; 16 * records.len() + 16], slots)
    }

    fn registrations(records: &[(Option<usize>, Option<u64>)], names: &[&str]) -> Vec<(String, u64, u64)> {
        let (strings, table, slots) = image(records, names);
        let mut view = View::new(0).with_region(0x1000, strings.len() as u64, &strings, Perm::R).with_region(
            0x2000,
            table.len() as u64,
            &table,
            Perm::R,
        );
        for (slot, target) in slots {
            view = view.with_slot(slot, target);
        }
        for k in 0..8 {
            view = view.with_function(0x9000 + 0x10 * k);
        }
        find(&view).into_iter().map(|r| (r.name, r.function, r.table)).collect()
    }

    #[test]
    fn a_table_of_names_and_functions() {
        let names = ["print", "pairs", "next", "not a name"];
        let got = registrations(
            &[(Some(0), Some(0)), (Some(1), Some(1)), (Some(2), Some(2)), (None, None)],
            &names,
        );
        assert_eq!(
            got,
            [
                ("print".into(), 0x9000, 0x2000),
                ("pairs".into(), 0x9010, 0x2000),
                ("next".into(), 0x9020, 0x2000)
            ]
        );
        // Two records are no table; a name that is no identifier ends it.
        assert!(registrations(&[(Some(0), Some(0)), (Some(1), Some(1))], &names).is_empty());
        assert!(
            registrations(&[(Some(0), Some(0)), (Some(3), Some(1)), (Some(2), Some(2))], &names).is_empty()
        );
        // Shared handlers: four names, one function.
        let shared = [(Some(0), Some(5)), (Some(1), Some(5)), (Some(2), Some(5)), (Some(0), Some(5))];
        assert!(registrations(&shared, &names).is_empty());
        // A function pointer right before the first name: the pairing is ambiguous.
        let ambiguous = [(None, Some(4)), (Some(0), Some(0)), (Some(1), Some(1)), (Some(2), Some(2))];
        assert!(registrations(&ambiguous, &names).is_empty());
    }

    #[test]
    fn identifiers() {
        for ok in ["print", "__gc", "aes-128-cbc", "string.format", "x"] {
            assert!(identifier(ok), "{ok}");
        }
        for no in ["", "1abc", "has space", "%d", &"x".repeat(65)] {
            assert!(!identifier(no), "{no}");
        }
    }
}
