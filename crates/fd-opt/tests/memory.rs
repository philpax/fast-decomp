//! Loads from constant memory (premise P5): the rule folds exactly the loads whose bytes the
//! `ConstMemory` knows, sets the static target of calls that become direct, and the equivalence
//! checker, given the true bytes, catches a fold of a wrong value.

use fd_ir::{Function, parse, print_canonical, test_isa, verify};
use fd_opt::equiv::{EquivChecker, EquivOptions};
use fd_opt::{ConstMemory, SimplifyScratch, simplify, simplify_with};

/// `len` bytes at `base`: byte `i` is `seed + i` (wrapping).
struct Table {
    base: u64,
    bytes: Vec<u8>,
    /// Deliberate mutation: answer the bytes one address further on.
    lie: bool,
}

impl Table {
    fn new(base: u64, len: usize, seed: u8) -> Table {
        Table { base, bytes: (0..len).map(|i| seed.wrapping_add(i as u8)).collect(), lie: false }
    }

    fn slice(&self, va: u64, len: usize) -> Option<&[u8]> {
        let offset = usize::try_from(va.checked_sub(self.base)?).ok()?;
        self.bytes.get(offset..offset.checked_add(len)?)
    }
}

impl ConstMemory for Table {
    fn read(&self, va: u64, out: &mut [u8]) -> bool {
        let va = if self.lie { va + 1 } else { va };
        match self.slice(va, out.len()) {
            Some(bytes) => {
                out.copy_from_slice(bytes);
                true
            }
            None => false,
        }
    }
}

fn function(body: &str) -> Function {
    let mut text = String::from("func @0x0 isa=test form=ssa {\nb0:\n");
    for line in body.split(';') {
        text.push_str(line.trim());
        text.push('\n');
    }
    text.push_str("}\n");
    parse(&text, &test_isa::ISA).unwrap_or_else(|error| panic!("{error}\n{text}"))
}

fn canonical(func: &Function) -> String {
    let mut text = String::new();
    print_canonical(func, &mut text);
    text
}

/// Simplifies `body` with `memory`; checks the result (verifier, equivalence against the true
/// bytes of `truth`, fixpoint) and returns it with the number of folded loads and direct calls.
fn simplified(body: &str, memory: &Table, truth: &Table) -> Result<(Function, u32, u32), String> {
    let before = function(body);
    verify(&before).map_err(|v| format!("input does not verify: {}", v[0]))?;
    let mut scratch = SimplifyScratch::new();
    let mut work = before.clone();
    let stats = simplify_with(&mut work, &mut scratch, Some(memory));
    let mut after = Function::new(&test_isa::ISA);
    work.compact_into(&mut after);
    verify(&after).map_err(|v| format!("result does not verify: {}", v[0]))?;
    let mut checker = EquivChecker::new();
    checker.fixed_memory().add(truth.base, &truth.bytes);
    let options = EquivOptions { runs: 32, ..EquivOptions::default() };
    if let Err(mismatch) = checker.check(&before, &after, &options) {
        return Err(format!(
            "{mismatch}\n--- before\n{}--- after\n{}",
            canonical(&before),
            canonical(&after)
        ));
    }
    let mut again = after.clone();
    let second = simplify_with(&mut again, &mut scratch, Some(memory));
    assert!(
        second.total_fired() == 0 && again.structural_eq(&after),
        "not a fixpoint:\n{}",
        canonical(&again)
    );
    Ok((after, stats.loads_folded, stats.calls_made_direct))
}

#[track_caller]
fn rule(before: &str, expected: &str, folded: u32) {
    let table = Table::new(0x1000, 0x100, 0x10);
    let (after, loads, _) = simplified(before, &table, &table).unwrap_or_else(|e| panic!("{e}"));
    let expected = function(expected);
    assert!(
        after.structural_eq(&expected),
        "--- got\n{}--- expected\n{}",
        canonical(&after),
        canonical(&expected)
    );
    assert_eq!(loads, folded);
}

#[test]
fn folds_loads_of_every_width_little_endian() {
    rule(
        "v0:64 = const 0x1000; v1:8 = load v0; v2:64 = zext v1; return [r0=v2]",
        "v0:64 = const 0x10; return [r0=v0]",
        1,
    );
    rule(
        "v0:64 = const 0x1002; v1:16 = load v0; v2:64 = zext v1; return [r0=v2]",
        "v0:64 = const 0x1312; return [r0=v0]",
        1,
    );
    rule(
        "v0:64 = const 0x1004; v1:32 = load v0; v2:64 = zext v1; return [r0=v2]",
        "v0:64 = const 0x17161514; return [r0=v0]",
        1,
    );
    rule(
        "v0:64 = const 0x1008; v1:64 = load v0; return [r0=v1]",
        "v0:64 = const 0x1f1e1d1c1b1a1918; return [r0=v0]",
        1,
    );
    // A vector constant (128 bits).
    rule(
        "v0:64 = const 0x1010; v1:128 = load v0; return [v0=v1]",
        "v0:128 = const 0x2f2e2d2c2b2a29282726252423222120; return [v0=v0]",
        1,
    );
    // The address becomes constant only after other rules: `0xff8 + 8`.
    rule(
        "v0:64 = const 0xff8; v1:64 = const 8; v2:64 = add v0, v1; v3:32 = load v2; v4:64 = zext v3; return [r0=v4]",
        "v0:64 = const 0x13121110; return [r0=v0]",
        1,
    );
}

#[test]
fn keeps_loads_the_memory_does_not_know() {
    // Not a constant address.
    rule(
        "v0:64 = entryreg r1; v1:64 = load v0; return [r0=v1]",
        "v0:64 = entryreg r1; v1:64 = load v0; return [r0=v1]",
        0,
    );
    // Partly outside the known bytes, and entirely outside.
    rule(
        "v0:64 = const 0x10fc; v1:64 = load v0; return [r0=v1]",
        "v0:64 = const 0x10fc; v1:64 = load v0; return [r0=v1]",
        0,
    );
    rule(
        "v0:64 = const 0x2000; v1:64 = load v0; return [r0=v1]",
        "v0:64 = const 0x2000; v1:64 = load v0; return [r0=v1]",
        0,
    );
    // Wider than 128 bits.
    rule(
        "v0:64 = const 0x1000; v1:256 = load v0; v2:128 = trunc v1; return [v0=v2]",
        "v0:64 = const 0x1000; v1:256 = load v0; v2:128 = trunc v1; return [v0=v2]",
        0,
    );
    // Without a memory nothing is folded.
    let before = function("v0:64 = const 0x1008; v1:64 = load v0; return [r0=v1]");
    let mut after = before.clone();
    simplify(&mut after, &mut SimplifyScratch::new());
    assert!(after.structural_eq(&before));
}

#[test]
fn a_call_through_a_constant_table_becomes_direct() {
    // `call [0x1008]`: the slot holds 0x1f1e1d1c1b1a1918.
    let table = Table::new(0x1000, 0x100, 0x10);
    let body = "v0:64 = const 0x1008; v1:64 = load v0; v2:64 = entryreg sp; v3 = call v1 [sp=v2] -> {}; \
                v4:64 = const 0x1010; v5:64 = load v4; tailcall v5 [sp=v2]";
    let (after, loads, direct) = simplified(body, &table, &table).unwrap_or_else(|e| panic!("{e}"));
    assert_eq!((loads, direct), (2, 2));
    let text = canonical(&after);
    assert!(text.contains("call v") && text.contains("direct=0x1f1e1d1c1b1a1918"), "{text}");
    assert!(text.contains("direct=0x2726252423222120"), "{text}");
    // A target that was already known is left alone.
    let body = "v0:64 = const 0x1008; v1:64 = load v0; v2:64 = entryreg sp; v3 = call v1 direct=0x1f1e1d1c1b1a1918 [sp=v2] -> {}; return [sp=v2]";
    let (_, loads, direct) = simplified(body, &table, &table).unwrap_or_else(|e| panic!("{e}"));
    assert_eq!((loads, direct), (1, 0));
}

#[test]
fn a_wrong_fold_is_caught_by_the_equivalence_check() {
    // Deliberate mutation: the memory answers the bytes of the next address. The check runs
    // against the true bytes and must see the difference, for a returned value, a stored one
    // and a call target.
    let truth = Table::new(0x1000, 0x100, 0x10);
    let mut liar = Table::new(0x1000, 0x100, 0x10);
    liar.lie = true;
    for body in [
        "v0:64 = const 0x1008; v1:64 = load v0; return [r0=v1]",
        "v0:64 = const 0x1004; v1:32 = load v0; v2:64 = entryreg r2; store v2, v1; return []",
        "v0:64 = const 0x1010; v1:64 = load v0; v2:64 = entryreg sp; tailcall v1 [sp=v2]",
        "v0:64 = const 0x1020; v1:128 = load v0; return [v0=v1]",
    ] {
        let error = simplified(body, &liar, &truth).err().unwrap_or_else(|| panic!("not caught: {body}"));
        assert!(error.contains("run 0"), "{error}");
        // With the true bytes the same function passes.
        simplified(body, &truth, &truth).unwrap_or_else(|e| panic!("{e}"));
    }
}

#[test]
fn fixed_memory_survives_an_overlapping_store() {
    // Like correctgraylist under an edge-biased state: an earlier store reaches the bytes of
    // the ELF magic, then a load of the magic is folded under P5.
    let table = Table { base: 0, bytes: b"\x7fELF".to_vec(), lie: false };
    let body = "v0:64 = const 0; v1:32 = load v0; v2:64 = const 2; store v2, v1; \
                v4:32 = load v0; v5:64 = zext v4; return [r0=v5]";
    let (after, loads, _) = simplified(body, &table, &table).unwrap_or_else(|e| panic!("{e}"));
    assert_eq!(loads, 2, "{}", canonical(&after));
}

#[test]
fn fixed_memory_survives_a_scribbling_call() {
    // A call that may write memory is passed the table's address; the oracle scribbles there on
    // odd runs, but the fixed bytes are read-only: the load after the call still reads the image.
    let table = Table::new(0x1000, 0x100, 0x10);
    let body = "v0:64 = const 0x1008; v1:64 = entryreg sp; v2 = call v0 mem=rw [r0=v0, sp=v1] -> {}; \
                v3:64 = load v0; return [r0=v3, sp=v1]";
    let (after, loads, _) = simplified(body, &table, &table).unwrap_or_else(|e| panic!("{e}"));
    assert_eq!(loads, 1, "{}", canonical(&after));
}
