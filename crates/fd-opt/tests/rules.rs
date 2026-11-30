//! One test per rewrite rule: the text form before and the text form expected after, and for a
//! rule with a side condition a case where it must not fire. Every case is also checked the way
//! random programs are: the result verifies, behaves like the input on random states, and is a
//! fixpoint.
//!
//! Bodies are written with `;` between lines; a body without a block label is one block `b0`.
//! Values are observed through `return` (64-bit registers `r0`..`r7`, 1-bit flags, 128-bit
//! `v0`..`v3`) or `store`.

use fd_ir::{Function, parse, print_canonical, test_isa, verify};
use fd_opt::equiv::{EquivChecker, EquivOptions};
use fd_opt::{SimplifyScratch, simplify};

fn function(body: &str) -> Function {
    let body = body.trim();
    let mut text = String::from("func @0x0 isa=test form=ssa {\n");
    let labelled = body.starts_with('b') && body[1..].starts_with(|c: char| c.is_ascii_digit());
    if !labelled {
        text.push_str("b0:\n");
    }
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

/// Simplifies `body` and returns the compacted result after checking it.
fn simplified(body: &str) -> Function {
    let before = function(body);
    if let Err(violations) = verify(&before) {
        panic!("the test input does not verify: {}\n{}", violations[0], canonical(&before));
    }
    let mut scratch = SimplifyScratch::new();
    let mut work = before.clone();
    simplify(&mut work, &mut scratch);
    let mut after = Function::new(&test_isa::ISA);
    work.compact_into(&mut after);
    if let Err(violations) = verify(&after) {
        panic!("the result does not verify: {}\n{}", violations[0], canonical(&after));
    }
    let options = EquivOptions { runs: 64, ..EquivOptions::default() };
    if let Err(mismatch) = EquivChecker::new().check(&before, &after, &options) {
        panic!("{mismatch}\n--- before\n{}--- after\n{}", canonical(&before), canonical(&after));
    }
    let mut again = after.clone();
    let stats = simplify(&mut again, &mut scratch);
    assert!(
        stats.total_fired() == 0 && again.structural_eq(&after),
        "not a fixpoint:\n--- once\n{}--- twice\n{}",
        canonical(&after),
        canonical(&again)
    );
    after
}

#[track_caller]
fn rule(before: &str, expected: &str) {
    let after = simplified(before);
    let expected = function(expected);
    assert!(
        after.structural_eq(&expected),
        "unexpected result:\n--- got\n{}--- expected\n{}",
        canonical(&after),
        canonical(&expected)
    );
}

/// The rule's side condition does not hold: nothing changes.
#[track_caller]
fn kept(body: &str) {
    rule(body, body);
}

// ---- constant folding ----

#[test]
fn folds_operations_on_constants() {
    rule(
        "v0:64 = const 6; v1:64 = const 7; v2:64 = mul v0, v1; return [r0=v2]",
        "v0:64 = const 42; return [r0=v0]",
    );
    // Wide and lane-wise values go through the same evaluator.
    rule(
        "v0:128 = const 0x10000000000000001; v1:128 = add.x64 v0, v0; return [v0=v1]",
        "v0:128 = const 0x20000000000000002; return [v0=v0]",
    );
    rule(
        "v0:64 = const 0x80; v1:8 = trunc v0; v2:32 = sext v1; store v0, v2; return []",
        "v0:64 = const 0x80; v1:32 = const 0xffffff80; store v0, v1; return []",
    );
}

#[test]
fn x87mulm32_folds_exact_products_and_keeps_uncertainty_markers() {
    rule(
        "v0:80 = const 0x3fff8000000000000000; v1:32 = const 0x3fc00000; v2:17 = const 0x37f; v3:128 = x87mulm32 v0, v1, v2; return [v0=v3]",
        "v0:128 = const 0x100003fffc000000000000000; return [v0=v0]",
    );
    rule(
        "v0:80 = const 0xbfff8000000000000000; v1:32 = const 0x3fc00000; v2:17 = const 0x17f; v3:128 = x87mulm32 v0, v1, v2; return [v0=v3]",
        "v0:128 = const 0x3000080000000000000000000; return [v0=v0]",
    );
    rule(
        "v0:80 = const 0xffffc000010000000000; v1:32 = const 0x7fc00001; v2:17 = const 0x37f; v3:128 = x87mulm32 v0, v1, v2; return [v0=v3]",
        "v0:128 = const 0x500007fffc000000000000000; return [v0=v0]",
    );
}

#[test]
fn x87addm32_folds_exact_cancellation_and_keeps_uncertainty_markers() {
    rule(
        "v0:80 = const 0xbfff8000000000000000; v1:32 = const 0x3f800000; v2:17 = const 0x57f; v3:128 = x87addm32 v0, v1, v2; return [v0=v3]",
        "v0:128 = const 0x1000080000000000000000000; return [v0=v0]",
    );
    rule(
        "v0:80 = const 0xbfff8000000000000000; v1:32 = const 0x3f000000; v2:17 = const 0x17f; v3:128 = x87addm32 v0, v1, v2; return [v0=v3]",
        "v0:128 = const 0x3000080000000000000000000; return [v0=v0]",
    );
    rule(
        "v0:80 = const 0xffffc000010000000000; v1:32 = const 0x7fc00001; v2:17 = const 0x37f; v3:128 = x87addm32 v0, v1, v2; return [v0=v3]",
        "v0:128 = const 0x500007fffc000000000000000; return [v0=v0]",
    );
}

#[test]
fn does_not_fold_a_trapping_division_or_an_undef() {
    kept("v0:64 = const 1; v1:64 = const 0; v2:64 = udiv v0, v1; return [r0=v2]");
    // `sdiv MIN, -1` traps as well.
    kept(
        "v0:64 = const 0x8000000000000000; v1:64 = const 0xffffffffffffffff; v2:64 = srem v0, v1; return [r0=v2]",
    );
    // An undef is some value, not a constant: only what holds for every value is concluded.
    kept("v0:64 = undef.value; v1:64 = const 1; v2:64 = add v0, v1; return [r0=v2]");
    rule(
        "v0:64 = undef.value; v1:64 = const 0; v2:64 = and v0, v1; return [r0=v2]",
        "v0:64 = const 0; return [r0=v0]",
    );
}

#[test]
fn folds_when_every_bit_is_known() {
    // (x << 8) & 0xff has no bit that can be set.
    rule(
        "v0:64 = entryreg r1; v1:8 = const 8; v2:64 = shl v0, v1; v3:64 = const 0xff; v4:64 = and v2, v3; return [r0=v4]",
        "v0:64 = const 0; return [r0=v0]",
    );
    kept(
        "v0:64 = entryreg r1; v1:8 = const 8; v2:64 = shl v0, v1; v3:64 = const 0x1ff; v4:64 = and v2, v3; return [r0=v4]",
    );
}

// ---- add, sub, neg, not, mul ----

#[test]
fn add_identities() {
    rule(
        "v0:64 = entryreg r1; v1:64 = const 0; v2:64 = add v0, v1; return [r0=v2]",
        "v0:64 = entryreg r1; return [r0=v0]",
    );
    // Constants go right.
    rule(
        "v0:64 = entryreg r1; v1:64 = const 5; v2:64 = add v1, v0; return [r0=v2]",
        "v0:64 = entryreg r1; v1:64 = const 5; v2:64 = add v0, v1; return [r0=v2]",
    );
    // Lane-wise addition of zero.
    rule(
        "v0:128 = entryreg v1; v1:128 = const 0; v2:128 = add.x32 v0, v1; return [v0=v2]",
        "v0:128 = entryreg v1; return [v0=v0]",
    );
}

#[test]
fn add_chains_with_constants_reassociate() {
    // sp + 8 + 16, the shape of stack-pointer arithmetic.
    rule(
        "v0:64 = entryreg sp; v1:64 = const 8; v2:64 = add v0, v1; v3:64 = const 16; v4:64 = add v2, v3; return [sp=v4]",
        "v0:64 = entryreg sp; v1:64 = const 24; v2:64 = add v0, v1; return [sp=v2]",
    );
    // sp - 8 + 8 is sp.
    rule(
        "v0:64 = entryreg sp; v1:64 = const 8; v2:64 = sub v0, v1; v3:64 = add v2, v1; return [sp=v3]",
        "v0:64 = entryreg sp; return [sp=v0]",
    );
    // (c1 - x) + c2
    rule(
        "v0:64 = entryreg r1; v1:64 = const 10; v2:64 = sub v1, v0; v3:64 = const 5; v4:64 = add v2, v3; return [r0=v4]",
        "v0:64 = entryreg r1; v1:64 = const 15; v2:64 = sub v1, v0; return [r0=v2]",
    );
}

#[test]
fn add_and_sub_cancel() {
    rule(
        "v0:64 = entryreg r1; v1:64 = entryreg r2; v2:64 = neg v1; v3:64 = add v0, v2; return [r0=v3]",
        "v0:64 = entryreg r1; v1:64 = entryreg r2; v2:64 = sub v0, v1; return [r0=v2]",
    );
    rule(
        "v0:64 = entryreg r1; v1:64 = entryreg r2; v2:64 = neg v0; v3:64 = add v2, v1; return [r0=v3]",
        "v0:64 = entryreg r1; v1:64 = entryreg r2; v2:64 = sub v1, v0; return [r0=v2]",
    );
    rule(
        "v0:64 = entryreg r1; v1:64 = entryreg r2; v2:64 = sub v1, v0; v3:64 = add v0, v2; return [r0=v3]",
        "v0:64 = entryreg r2; return [r0=v0]",
    );
    rule(
        "v0:64 = entryreg r1; v1:64 = entryreg r2; v2:64 = add v0, v1; v3:64 = sub v2, v0; return [r0=v3]",
        "v0:64 = entryreg r2; return [r0=v0]",
    );
    rule(
        "v0:64 = entryreg r1; v1:64 = entryreg r2; v2:64 = add v0, v1; v3:64 = sub v2, v1; return [r0=v3]",
        "v0:64 = entryreg r1; return [r0=v0]",
    );
    rule(
        "v0:64 = entryreg r1; v1:64 = entryreg r2; v2:64 = add v0, v1; v3:64 = sub v0, v2; return [r0=v3]",
        "v0:64 = entryreg r2; v1:64 = neg v0; return [r0=v1]",
    );
    rule(
        "v0:64 = entryreg r1; v1:64 = entryreg r2; v2:64 = sub v0, v1; v3:64 = sub v0, v2; return [r0=v3]",
        "v0:64 = entryreg r2; return [r0=v0]",
    );
    rule(
        "v0:64 = entryreg r1; v1:64 = entryreg r2; v2:64 = neg v1; v3:64 = sub v0, v2; return [r0=v3]",
        "v0:64 = entryreg r1; v1:64 = entryreg r2; v2:64 = add v0, v1; return [r0=v2]",
    );
}

#[test]
fn sub_identities() {
    rule(
        "v0:64 = entryreg r1; v1:64 = const 0; v2:64 = sub v0, v1; return [r0=v2]",
        "v0:64 = entryreg r1; return [r0=v0]",
    );
    rule("v0:64 = entryreg r1; v1:64 = sub v0, v0; return [r0=v1]", "v0:64 = const 0; return [r0=v0]");
    rule("v0:128 = entryreg v1; v1:128 = sub.x8 v0, v0; return [v0=v1]", "v0:128 = const 0; return [v0=v0]");
    rule(
        "v0:64 = entryreg r1; v1:64 = const 0; v2:64 = sub v1, v0; return [r0=v2]",
        "v0:64 = entryreg r1; v1:64 = neg v0; return [r0=v1]",
    );
    // x - c is x + (-c).
    rule(
        "v0:64 = entryreg r1; v1:64 = const 8; v2:64 = sub v0, v1; return [r0=v2]",
        "v0:64 = entryreg r1; v1:64 = const 0xfffffffffffffff8; v2:64 = add v0, v1; return [r0=v2]",
    );
    // c1 - (x + c2)
    rule(
        "v0:64 = entryreg r1; v1:64 = const 3; v2:64 = add v0, v1; v3:64 = const 10; v4:64 = sub v3, v2; return [r0=v4]",
        "v0:64 = entryreg r1; v1:64 = const 7; v2:64 = sub v1, v0; return [r0=v2]",
    );
    // A subtraction of two unrelated values stays.
    kept("v0:64 = entryreg r1; v1:64 = entryreg r2; v2:64 = sub v0, v1; return [r0=v2]");
}

#[test]
fn negation_and_complement() {
    rule(
        "v0:64 = entryreg r1; v1:64 = neg v0; v2:64 = neg v1; return [r0=v2]",
        "v0:64 = entryreg r1; return [r0=v0]",
    );
    rule(
        "v0:64 = entryreg r1; v1:64 = not v0; v2:64 = not v1; return [r0=v2]",
        "v0:64 = entryreg r1; return [r0=v0]",
    );
    rule(
        "v0:64 = entryreg r1; v1:64 = entryreg r2; v2:64 = sub v0, v1; v3:64 = neg v2; return [r0=v3]",
        "v0:64 = entryreg r1; v1:64 = entryreg r2; v2:64 = sub v1, v0; return [r0=v2]",
    );
    // neg rsi; sbb eax, eax: -(zext bit) is the bit replicated.
    rule(
        "v0:1 = entryreg zf; v1:64 = zext v0; v2:64 = neg v1; return [r0=v2]",
        "v0:1 = entryreg zf; v1:64 = sext v0; return [r0=v1]",
    );
    // -(x * c)
    rule(
        "v0:64 = entryreg r1; v1:64 = const 3; v2:64 = mul v0, v1; v3:64 = neg v2; return [r0=v3]",
        "v0:64 = entryreg r1; v1:64 = const 0xfffffffffffffffd; v2:64 = mul v0, v1; return [r0=v2]",
    );
    // (not x) + 1, not (x - 1), not (-x)
    rule(
        "v0:64 = entryreg r1; v1:64 = not v0; v2:64 = const 1; v3:64 = add v1, v2; return [r0=v3]",
        "v0:64 = entryreg r1; v1:64 = neg v0; return [r0=v1]",
    );
    rule(
        "v0:64 = entryreg r1; v1:64 = const 0xffffffffffffffff; v2:64 = add v0, v1; v3:64 = not v2; return [r0=v3]",
        "v0:64 = entryreg r1; v1:64 = neg v0; return [r0=v1]",
    );
    rule(
        "v0:64 = entryreg r1; v1:64 = neg v0; v2:64 = not v1; return [r0=v2]",
        "v0:64 = entryreg r1; v1:64 = const 0xffffffffffffffff; v2:64 = add v0, v1; return [r0=v2]",
    );
    // not (x ^ c)
    rule(
        "v0:64 = entryreg r1; v1:64 = const 0xf0; v2:64 = xor v0, v1; v3:64 = not v2; return [r0=v3]",
        "v0:64 = entryreg r1; v1:64 = const 0xffffffffffffff0f; v2:64 = xor v0, v1; return [r0=v2]",
    );
}

#[test]
fn multiplication_forms() {
    rule(
        "v0:64 = entryreg r1; v1:64 = const 0; v2:64 = mul v0, v1; return [r0=v2]",
        "v0:64 = const 0; return [r0=v0]",
    );
    rule(
        "v0:64 = entryreg r1; v1:64 = const 1; v2:64 = mul v0, v1; return [r0=v2]",
        "v0:64 = entryreg r1; return [r0=v0]",
    );
    rule(
        "v0:64 = entryreg r1; v1:64 = const 0xffffffffffffffff; v2:64 = mul v0, v1; return [r0=v2]",
        "v0:64 = entryreg r1; v1:64 = neg v0; return [r0=v1]",
    );
    // A power of two is a shift.
    rule(
        "v0:64 = entryreg r1; v1:64 = const 8; v2:64 = mul v0, v1; return [r0=v2]",
        "v0:64 = entryreg r1; v1:8 = const 3; v2:64 = shl v0, v1; return [r0=v2]",
    );
    // (x * 3) * 5, (x << 2) * 3, (x * 3) << 2, (-x) * 3
    rule(
        "v0:64 = entryreg r1; v1:64 = const 3; v2:64 = mul v0, v1; v3:64 = const 5; v4:64 = mul v2, v3; return [r0=v4]",
        "v0:64 = entryreg r1; v1:64 = const 15; v2:64 = mul v0, v1; return [r0=v2]",
    );
    rule(
        "v0:64 = entryreg r1; v1:8 = const 2; v2:64 = shl v0, v1; v3:64 = const 3; v4:64 = mul v2, v3; return [r0=v4]",
        "v0:64 = entryreg r1; v1:64 = const 12; v2:64 = mul v0, v1; return [r0=v2]",
    );
    rule(
        "v0:64 = entryreg r1; v1:64 = const 3; v2:64 = mul v0, v1; v3:8 = const 2; v4:64 = shl v2, v3; return [r0=v4]",
        "v0:64 = entryreg r1; v1:64 = const 12; v2:64 = mul v0, v1; return [r0=v2]",
    );
    rule(
        "v0:64 = entryreg r1; v1:64 = neg v0; v2:64 = const 3; v3:64 = mul v1, v2; return [r0=v3]",
        "v0:64 = entryreg r1; v1:64 = const 0xfffffffffffffffd; v2:64 = mul v0, v1; return [r0=v2]",
    );
    kept("v0:64 = entryreg r1; v1:64 = const 10; v2:64 = mul v0, v1; return [r0=v2]");
}

#[test]
fn scaled_additions_become_multiplications() {
    // x + x, then lea-style x + x * 2, x + (x << 3), (x << 3) - x, x * 5 - x.
    rule(
        "v0:64 = entryreg r1; v1:64 = add v0, v0; return [r0=v1]",
        "v0:64 = entryreg r1; v1:8 = const 1; v2:64 = shl v0, v1; return [r0=v2]",
    );
    rule(
        "v0:64 = entryreg r1; v1:64 = add v0, v0; v2:64 = add v1, v0; return [r0=v2]",
        "v0:64 = entryreg r1; v1:64 = const 3; v2:64 = mul v0, v1; return [r0=v2]",
    );
    rule(
        "v0:64 = entryreg r1; v1:8 = const 3; v2:64 = shl v0, v1; v3:64 = add v0, v2; return [r0=v3]",
        "v0:64 = entryreg r1; v1:64 = const 9; v2:64 = mul v0, v1; return [r0=v2]",
    );
    rule(
        "v0:64 = entryreg r1; v1:8 = const 3; v2:64 = shl v0, v1; v3:64 = sub v2, v0; return [r0=v3]",
        "v0:64 = entryreg r1; v1:64 = const 7; v2:64 = mul v0, v1; return [r0=v2]",
    );
    rule(
        "v0:64 = entryreg r1; v1:64 = const 5; v2:64 = mul v0, v1; v3:64 = sub v2, v0; return [r0=v3]",
        "v0:64 = entryreg r1; v1:8 = const 2; v2:64 = shl v0, v1; return [r0=v2]",
    );
    // A different value on the other side is not a multiple.
    kept(
        "v0:64 = entryreg r1; v1:64 = entryreg r2; v2:8 = const 3; v3:64 = shl v0, v2; v4:64 = add v1, v3; return [r0=v4]",
    );
}

// ---- and, or, xor ----

#[test]
fn bitwise_identities() {
    for (op, same, zero, ones) in [("and", "x", "0", "x"), ("or", "x", "x", "1"), ("xor", "0", "x", "n")] {
        let result = |what: &str| match what {
            "x" => "v0:64 = entryreg r1; return [r0=v0]".to_string(),
            "0" => "v0:64 = const 0; return [r0=v0]".to_string(),
            "1" => "v0:64 = const 0xffffffffffffffff; return [r0=v0]".to_string(),
            _ => "v0:64 = entryreg r1; v1:64 = not v0; return [r0=v1]".to_string(),
        };
        rule(&format!("v0:64 = entryreg r1; v1:64 = {op} v0, v0; return [r0=v1]"), &result(same));
        rule(
            &format!("v0:64 = entryreg r1; v1:64 = const 0; v2:64 = {op} v0, v1; return [r0=v2]"),
            &result(zero),
        );
        rule(
            &format!(
                "v0:64 = entryreg r1; v1:64 = const 0xffffffffffffffff; v2:64 = {op} v0, v1; return [r0=v2]"
            ),
            &result(ones),
        );
    }
    // The same on 128-bit values, where the constants are wide.
    rule("v0:128 = entryreg v1; v1:128 = xor v0, v0; return [v0=v1]", "v0:128 = const 0; return [v0=v0]");
    rule(
        "v0:128 = entryreg v1; v1:128 = const 0xffffffffffffffffffffffffffffffff; v2:128 = and v0, v1; return [v0=v2]",
        "v0:128 = entryreg v1; return [v0=v0]",
    );
}

#[test]
fn bitwise_with_complement_and_absorption() {
    rule(
        "v0:64 = entryreg r1; v1:64 = not v0; v2:64 = and v0, v1; return [r0=v2]",
        "v0:64 = const 0; return [r0=v0]",
    );
    rule(
        "v0:64 = entryreg r1; v1:64 = not v0; v2:64 = or v1, v0; return [r0=v2]",
        "v0:64 = const 0xffffffffffffffff; return [r0=v0]",
    );
    rule(
        "v0:64 = entryreg r1; v1:64 = not v0; v2:64 = xor v0, v1; return [r0=v2]",
        "v0:64 = const 0xffffffffffffffff; return [r0=v0]",
    );
    rule(
        "v0:64 = entryreg r1; v1:64 = entryreg r2; v2:64 = not v0; v3:64 = not v1; v4:64 = xor v2, v3; return [r0=v4]",
        "v0:64 = entryreg r1; v1:64 = entryreg r2; v2:64 = xor v0, v1; return [r0=v2]",
    );
    rule(
        "v0:64 = entryreg r1; v1:64 = entryreg r2; v2:64 = or v0, v1; v3:64 = and v0, v2; return [r0=v3]",
        "v0:64 = entryreg r1; return [r0=v0]",
    );
    rule(
        "v0:64 = entryreg r1; v1:64 = entryreg r2; v2:64 = and v1, v0; v3:64 = or v2, v0; return [r0=v3]",
        "v0:64 = entryreg r1; return [r0=v0]",
    );
}

#[test]
fn de_morgan_when_it_saves_an_instruction() {
    rule(
        "v0:64 = entryreg r1; v1:64 = entryreg r2; v2:64 = not v0; v3:64 = not v1; v4:64 = and v2, v3; return [r0=v4]",
        "v0:64 = entryreg r1; v1:64 = entryreg r2; v2:64 = or v0, v1; v3:64 = not v2; return [r0=v3]",
    );
    // One of the complements has another use: three instructions either way.
    kept(
        "v0:64 = entryreg r1; v1:64 = entryreg r2; v2:64 = not v0; v3:64 = not v1; v4:64 = or v2, v3; return [r0=v4, r1=v2]",
    );
}

#[test]
fn masks_merge_and_disappear() {
    rule(
        "v0:64 = entryreg r1; v1:64 = const 0xff0; v2:64 = and v0, v1; v3:64 = const 0x0ff; v4:64 = and v2, v3; return [r0=v4]",
        "v0:64 = entryreg r1; v1:64 = const 0xf0; v2:64 = and v0, v1; return [r0=v2]",
    );
    rule(
        "v0:64 = entryreg r1; v1:64 = const 0xf0; v2:64 = or v0, v1; v3:64 = const 0x0f; v4:64 = or v2, v3; return [r0=v4]",
        "v0:64 = entryreg r1; v1:64 = const 0xff; v2:64 = or v0, v1; return [r0=v2]",
    );
    rule(
        "v0:64 = entryreg r1; v1:64 = const 0xf0; v2:64 = xor v0, v1; v3:64 = const 0xff; v4:64 = xor v2, v3; return [r0=v4]",
        "v0:64 = entryreg r1; v1:64 = const 0x0f; v2:64 = xor v0, v1; return [r0=v2]",
    );
    // A mask that keeps every bit that can be set is no mask: the value is a zero-extended byte.
    rule(
        "v0:64 = entryreg r1; v1:8 = trunc v0; v2:64 = zext v1; v3:64 = const 0xfff; v4:64 = and v2, v3; return [r0=v4]",
        "v0:64 = entryreg r1; v1:8 = trunc v0; v2:64 = zext v1; return [r0=v2]",
    );
    kept(
        "v0:64 = entryreg r1; v1:8 = trunc v0; v2:64 = zext v1; v3:64 = const 0x7f; v4:64 = and v2, v3; return [r0=v4]",
    );
    // Setting bits that are already set.
    rule(
        "v0:64 = entryreg r1; v1:64 = const 0xf0; v2:64 = or v0, v1; v3:64 = const 0x30; v4:64 = or v2, v3; v5:64 = const 0x10; v6:64 = or v4, v5; return [r0=v6]",
        "v0:64 = entryreg r1; v1:64 = const 0xf0; v2:64 = or v0, v1; return [r0=v2]",
    );
    // (not x) ^ c
    rule(
        "v0:64 = entryreg r1; v1:64 = not v0; v2:64 = const 0xff; v3:64 = xor v1, v2; return [r0=v3]",
        "v0:64 = entryreg r1; v1:64 = const 0xffffffffffffff00; v2:64 = xor v0, v1; return [r0=v2]",
    );
    // Masking a sign extension down to its source width is a zero extension.
    rule(
        "v0:64 = entryreg r1; v1:32 = trunc v0; v2:64 = sext v1; v3:64 = const 0xffffffff; v4:64 = and v2, v3; return [r0=v4]",
        "v0:64 = entryreg r1; v1:32 = trunc v0; v2:64 = zext v1; return [r0=v2]",
    );
    kept(
        "v0:64 = entryreg r1; v1:32 = trunc v0; v2:64 = sext v1; v3:64 = const 0x1ffffffff; v4:64 = and v2, v3; return [r0=v4]",
    );
}

#[test]
fn or_of_two_halves_is_a_concat() {
    rule(
        "v0:64 = entryreg r1; v1:64 = entryreg r2; v2:32 = trunc v0; v3:32 = trunc v1; v4:64 = zext v2; v5:64 = zext v3; v6:8 = const 32; v7:64 = shl v4, v6; v8:64 = or v7, v5; return [r0=v8]",
        "v0:64 = entryreg r1; v1:64 = entryreg r2; v2:32 = trunc v0; v3:32 = trunc v1; v4:64 = concat v2, v3; return [r0=v4]",
    );
    // The shift does not line up with the width of the low part.
    kept(
        "v0:64 = entryreg r1; v1:64 = entryreg r2; v2:32 = trunc v0; v3:32 = trunc v1; v4:64 = zext v2; v5:64 = zext v3; v6:8 = const 16; v7:64 = shl v4, v6; v8:64 = or v7, v5; return [r0=v8]",
    );
}

// ---- shifts and rotates ----

#[test]
fn shifts_by_constants() {
    rule(
        "v0:64 = entryreg r1; v1:8 = const 0; v2:64 = shl v0, v1; return [r0=v2]",
        "v0:64 = entryreg r1; return [r0=v0]",
    );
    rule(
        "v0:64 = entryreg r1; v1:8 = const 64; v2:64 = lshr v0, v1; return [r0=v2]",
        "v0:64 = const 0; return [r0=v0]",
    );
    // An arithmetic shift by the width or more is a shift by width - 1.
    rule(
        "v0:64 = entryreg r1; v1:8 = const 200; v2:64 = ashr v0, v1; return [r0=v2]",
        "v0:64 = entryreg r1; v1:8 = const 63; v2:64 = ashr v0, v1; return [r0=v2]",
    );
    // Shifts of the same kind combine.
    rule(
        "v0:64 = entryreg r1; v1:8 = const 3; v2:64 = shl v0, v1; v3:8 = const 4; v4:64 = shl v2, v3; return [r0=v4]",
        "v0:64 = entryreg r1; v1:8 = const 7; v2:64 = shl v0, v1; return [r0=v2]",
    );
    rule(
        "v0:64 = entryreg r1; v1:8 = const 40; v2:64 = lshr v0, v1; v3:8 = const 30; v4:64 = lshr v2, v3; return [r0=v4]",
        "v0:64 = const 0; return [r0=v0]",
    );
    rule(
        "v0:64 = entryreg r1; v1:8 = const 40; v2:64 = ashr v0, v1; v3:8 = const 30; v4:64 = ashr v2, v3; return [r0=v4]",
        "v0:64 = entryreg r1; v1:8 = const 63; v2:64 = ashr v0, v1; return [r0=v2]",
    );
    // A shift by a register stays.
    kept("v0:64 = entryreg r1; v1:64 = entryreg r2; v2:64 = shl v0, v1; return [r0=v2]");
}

#[test]
fn shift_pairs() {
    rule(
        "v0:64 = entryreg r1; v1:8 = const 8; v2:64 = shl v0, v1; v3:64 = lshr v2, v1; return [r0=v3]",
        "v0:64 = entryreg r1; v1:64 = const 0xffffffffffffff; v2:64 = and v0, v1; return [r0=v2]",
    );
    rule(
        "v0:64 = entryreg r1; v1:8 = const 8; v2:64 = lshr v0, v1; v3:64 = shl v2, v1; return [r0=v3]",
        "v0:64 = entryreg r1; v1:64 = const 0xffffffffffffff00; v2:64 = and v0, v1; return [r0=v2]",
    );
    // (x << 32) >>s 32 sign-extends the low half.
    rule(
        "v0:64 = entryreg r1; v1:8 = const 32; v2:64 = shl v0, v1; v3:64 = ashr v2, v1; return [r0=v3]",
        "v0:64 = entryreg r1; v1:32 = trunc v0; v2:64 = sext v1; return [r0=v2]",
    );
    // 64 - 24 = 40 bits is no register width: the pair stays.
    kept("v0:64 = entryreg r1; v1:8 = const 24; v2:64 = shl v0, v1; v3:64 = ashr v2, v1; return [r0=v3]");
    // The sign bit is known clear: arithmetic is logical.
    rule(
        "v0:64 = entryreg r1; v1:32 = trunc v0; v2:64 = zext v1; v3:8 = const 4; v4:64 = ashr v2, v3; return [r0=v4]",
        "v0:64 = entryreg r1; v1:32 = trunc v0; v2:64 = zext v1; v3:8 = const 4; v4:64 = lshr v2, v3; return [r0=v4]",
    );
    kept("v0:64 = entryreg r1; v1:8 = const 4; v2:64 = ashr v0, v1; return [r0=v2]");
}

#[test]
fn rotates() {
    rule(
        "v0:64 = entryreg r1; v1:8 = const 64; v2:64 = rol v0, v1; return [r0=v2]",
        "v0:64 = entryreg r1; return [r0=v0]",
    );
    rule(
        "v0:64 = entryreg r1; v1:8 = const 60; v2:64 = ror v0, v1; v3:8 = const 10; v4:64 = ror v2, v3; return [r0=v4]",
        "v0:64 = entryreg r1; v1:8 = const 6; v2:64 = ror v0, v1; return [r0=v2]",
    );
    // A 16-bit rotate by 8 swaps the two bytes.
    rule(
        "v0:64 = entryreg r1; v1:16 = trunc v0; v2:8 = const 8; v3:16 = rol v1, v2; store v0, v3; return []",
        "v0:64 = entryreg r1; v1:16 = trunc v0; v2:16 = bswap v1; store v0, v2; return []",
    );
    rule(
        "v0:64 = entryreg r1; v1:64 = bswap v0; v2:64 = bswap v1; return [r0=v2]",
        "v0:64 = entryreg r1; return [r0=v0]",
    );
    kept("v0:64 = entryreg r1; v1:8 = const 8; v2:64 = rol v0, v1; return [r0=v2]");
}

// ---- zext, sext, trunc, extract, insert, concat ----

#[test]
fn extension_chains() {
    rule(
        "v0:64 = entryreg r1; v1:8 = trunc v0; v2:16 = zext v1; v3:64 = zext v2; return [r0=v3]",
        "v0:64 = entryreg r1; v1:8 = trunc v0; v2:64 = zext v1; return [r0=v2]",
    );
    rule(
        "v0:64 = entryreg r1; v1:8 = trunc v0; v2:16 = sext v1; v3:64 = sext v2; return [r0=v3]",
        "v0:64 = entryreg r1; v1:8 = trunc v0; v2:64 = sext v1; return [r0=v2]",
    );
    // The sign of a zero-extended value is 0.
    rule(
        "v0:64 = entryreg r1; v1:8 = trunc v0; v2:16 = zext v1; v3:64 = sext v2; return [r0=v3]",
        "v0:64 = entryreg r1; v1:8 = trunc v0; v2:64 = zext v1; return [r0=v2]",
    );
    // A sign extension of a value whose top bit is known clear.
    rule(
        "v0:64 = entryreg r1; v1:32 = trunc v0; v2:32 = const 0x7fffffff; v3:32 = and v1, v2; v4:64 = sext v3; return [r0=v4]",
        "v0:64 = entryreg r1; v1:32 = trunc v0; v2:32 = const 0x7fffffff; v3:32 = and v1, v2; v4:64 = zext v3; return [r0=v4]",
    );
    kept("v0:64 = entryreg r1; v1:32 = trunc v0; v2:64 = sext v1; return [r0=v2]");
    // zext(sext x) is neither.
    kept("v0:64 = entryreg r1; v1:8 = trunc v0; v2:16 = sext v1; v3:64 = zext v2; return [r0=v3]");
}

#[test]
fn truncation_of_extensions() {
    // mov eax, edi; then a 32-bit read of rax.
    rule(
        "v0:64 = entryreg r1; v1:32 = trunc v0; v2:64 = zext v1; v3:32 = trunc v2; store v0, v3; return []",
        "v0:64 = entryreg r1; v1:32 = trunc v0; store v0, v1; return []",
    );
    rule(
        "v0:64 = entryreg r1; v1:32 = trunc v0; v2:64 = sext v1; v3:16 = trunc v2; store v0, v3; return []",
        "v0:64 = entryreg r1; v1:16 = trunc v0; store v0, v1; return []",
    );
    // Truncating to more than the source: a narrower extension.
    rule(
        "v0:64 = entryreg r1; v1:8 = trunc v0; v2:64 = sext v1; v3:32 = trunc v2; store v0, v3; return []",
        "v0:64 = entryreg r1; v1:8 = trunc v0; v2:32 = sext v1; store v0, v2; return []",
    );
    rule(
        "v0:64 = entryreg r1; v1:32 = trunc v0; v2:8 = trunc v1; store v0, v2; return []",
        "v0:64 = entryreg r1; v1:8 = trunc v0; store v0, v1; return []",
    );
    // zext(trunc x) back to the width of x is kept (a 32-bit move) unless the high bits are zero.
    kept("v0:64 = entryreg r1; v1:32 = trunc v0; v2:64 = zext v1; return [r0=v2]");
    rule(
        "v0:64 = entryreg r1; v1:8 = const 40; v2:64 = lshr v0, v1; v3:32 = trunc v2; v4:64 = zext v3; return [r0=v4]",
        "v0:64 = entryreg r1; v1:8 = const 40; v2:64 = lshr v0, v1; return [r0=v2]",
    );
}

#[test]
fn slices_look_through_moves_of_bits() {
    // extract of extract, of a zero extension's zeros, of the halves of a concat.
    rule(
        "v0:128 = entryreg v1; v1:64 = extract v0, 64; v2:8 = extract v1, 8; store v1, v2; return []",
        "v0:128 = entryreg v1; v1:64 = extract v0, 64; v2:8 = extract v0, 72; store v1, v2; return []",
    );
    rule(
        "v0:64 = entryreg r1; v1:128 = zext v0; v2:64 = extract v1, 64; return [r0=v2]",
        "v0:64 = const 0; return [r0=v0]",
    );
    rule(
        "v0:64 = entryreg r1; v1:64 = entryreg r2; v2:128 = concat v0, v1; v3:64 = extract v2, 64; v4:64 = trunc v2; return [r0=v3, r1=v4]",
        "v0:64 = entryreg r1; v1:64 = entryreg r2; return [r0=v0, r1=v1]",
    );
    // A slice across the two halves stays.
    kept(
        "v0:64 = entryreg r1; v1:64 = entryreg r2; v2:128 = concat v0, v1; v3:64 = extract v2, 32; return [r0=v3]",
    );
    // extract x, 0 is trunc; of the whole value it is the value.
    rule(
        "v0:64 = entryreg r1; v1:32 = extract v0, 0; store v0, v1; return []",
        "v0:64 = entryreg r1; v1:32 = trunc v0; store v0, v1; return []",
    );
    // Through shifts by constants: bits that come from the operand.
    rule(
        "v0:64 = entryreg r1; v1:8 = const 8; v2:64 = lshr v0, v1; v3:8 = trunc v2; store v0, v3; return []",
        "v0:64 = entryreg r1; v1:8 = extract v0, 8; store v0, v1; return []",
    );
    rule(
        "v0:64 = entryreg r1; v1:8 = const 8; v2:64 = shl v0, v1; v3:8 = extract v2, 16; store v0, v3; return []",
        "v0:64 = entryreg r1; v1:8 = extract v0, 8; store v0, v1; return []",
    );
    rule(
        "v0:64 = entryreg r1; v1:8 = const 8; v2:64 = shl v0, v1; v3:8 = trunc v2; store v0, v3; return []",
        "v0:64 = entryreg r1; v1:8 = const 0; store v0, v1; return []",
    );
    // Bits the shift filled in are not the operand's.
    kept(
        "v0:64 = entryreg r1; v1:8 = const 60; v2:64 = ashr v0, v1; v3:8 = trunc v2; store v0, v3; return []",
    );
    // Through masks that keep or clear the whole slice.
    rule(
        "v0:64 = entryreg r1; v1:64 = const 0xffff; v2:64 = and v0, v1; v3:8 = trunc v2; store v0, v3; return []",
        "v0:64 = entryreg r1; v1:8 = trunc v0; store v0, v1; return []",
    );
    rule(
        "v0:64 = entryreg r1; v1:64 = const 0xff00; v2:64 = or v0, v1; v3:8 = trunc v2; store v0, v3; return []",
        "v0:64 = entryreg r1; v1:8 = trunc v0; store v0, v1; return []",
    );
    kept(
        "v0:64 = entryreg r1; v1:64 = const 0x0f; v2:64 = and v0, v1; v3:8 = trunc v2; store v0, v3; return []",
    );
}

#[test]
fn sub_register_writes_and_reads() {
    // mov al, cl; movzx edx, al: the byte read back is the byte written.
    rule(
        "v0:64 = entryreg r0; v1:64 = entryreg r1; v2:8 = trunc v1; v3:64 = insert v0, v2, 0; v4:8 = trunc v3; v5:64 = zext v4; return [r2=v5]",
        "v0:64 = entryreg r1; v1:8 = trunc v0; v2:64 = zext v1; return [r2=v2]",
    );
    // Reading the part the insert did not touch reads the old value (here `ah`).
    rule(
        "v0:64 = entryreg r0; v1:64 = entryreg r1; v2:8 = trunc v1; v3:64 = insert v0, v2, 0; v4:8 = extract v3, 8; store v1, v4; return []",
        "v0:64 = entryreg r0; v1:64 = entryreg r1; v2:8 = extract v0, 8; store v1, v2; return []",
    );
    // A 16-bit read overlaps the inserted byte and the old one: it stays on the insert.
    kept(
        "v0:64 = entryreg r0; v1:64 = entryreg r1; v2:8 = trunc v1; v3:64 = insert v0, v2, 0; v4:16 = trunc v3; store v1, v4; return []",
    );
    // Two writes of the low byte: the first is dead.
    rule(
        "v0:64 = entryreg r0; v1:64 = entryreg r1; v2:64 = entryreg r2; v3:8 = trunc v1; v4:64 = insert v0, v3, 0; v5:8 = trunc v2; v6:64 = insert v4, v5, 0; return [r0=v6]",
        "v0:64 = entryreg r0; v1:64 = entryreg r2; v2:8 = trunc v1; v3:64 = insert v0, v2, 0; return [r0=v3]",
    );
    // A byte write over a different, smaller field keeps both.
    kept(
        "v0:64 = entryreg r0; v1:64 = entryreg r1; v2:64 = entryreg r2; v3:16 = trunc v1; v4:64 = insert v0, v3, 0; v5:8 = trunc v2; v6:64 = insert v4, v5, 0; return [r0=v6]",
    );
    // Writing back the bits that are there.
    rule(
        "v0:64 = entryreg r0; v1:8 = extract v0, 8; v2:64 = insert v0, v1, 8; return [r0=v2]",
        "v0:64 = entryreg r0; return [r0=v0]",
    );
    // An insert of the whole width.
    rule(
        "v0:64 = entryreg r0; v1:64 = entryreg r1; v2:64 = insert v0, v1, 0; return [r0=v2]",
        "v0:64 = entryreg r1; return [r0=v0]",
    );
}

#[test]
fn inserts_into_zeros() {
    // xor eax, eax; mov al, cl.
    rule(
        "v0:64 = entryreg r1; v1:8 = trunc v0; v2:64 = const 0; v3:64 = insert v2, v1, 0; return [r0=v3]",
        "v0:64 = entryreg r1; v1:8 = trunc v0; v2:64 = zext v1; return [r0=v2]",
    );
    // Above the inserted byte the base is a zero-extended byte: still a zero extension.
    rule(
        "v0:64 = entryreg r1; v1:64 = entryreg r2; v2:8 = trunc v0; v3:64 = zext v2; v4:8 = trunc v1; v5:64 = insert v3, v4, 0; return [r0=v5]",
        "v0:64 = entryreg r2; v1:8 = trunc v0; v2:64 = zext v1; return [r0=v2]",
    );
    // movd xmm0, eax then pinsrd-like high half: the two halves make a concat.
    rule(
        "v0:64 = entryreg r1; v1:64 = entryreg r2; v2:128 = zext v0; v3:128 = insert v2, v1, 64; return [v0=v3]",
        "v0:64 = entryreg r1; v1:64 = entryreg r2; v2:128 = concat v1, v0; return [v0=v2]",
    );
    kept(
        "v0:64 = entryreg r0; v1:64 = entryreg r1; v2:8 = trunc v1; v3:64 = insert v0, v2, 0; return [r0=v3]",
    );
}

#[test]
fn concat_forms() {
    // xor edx, edx; then edx:eax.
    rule(
        "v0:64 = entryreg r0; v1:64 = const 0; v2:128 = concat v1, v0; return [v0=v2]",
        "v0:64 = entryreg r0; v1:128 = zext v0; return [v0=v1]",
    );
    // cqo; then rdx:rax.
    rule(
        "v0:64 = entryreg r0; v1:8 = const 63; v2:64 = ashr v0, v1; v3:128 = concat v2, v0; return [v0=v3]",
        "v0:64 = entryreg r0; v1:128 = sext v0; return [v0=v1]",
    );
    // A shift by less than width - 1 does not replicate the sign.
    kept("v0:64 = entryreg r0; v1:8 = const 62; v2:64 = ashr v0, v1; v3:128 = concat v2, v0; return [v0=v3]");
    // Two adjacent slices of one value.
    rule(
        "v0:128 = entryreg v1; v1:64 = extract v0, 64; v2:64 = trunc v0; v3:128 = concat v1, v2; return [v0=v3]",
        "v0:128 = entryreg v1; return [v0=v0]",
    );
    rule(
        "v0:128 = entryreg v1; v1:32 = extract v0, 32; v2:32 = trunc v0; v3:64 = concat v1, v2; return [r0=v3]",
        "v0:128 = entryreg v1; v1:64 = trunc v0; return [r0=v1]",
    );
    kept(
        "v0:128 = entryreg v1; v1:32 = extract v0, 64; v2:32 = trunc v0; v3:64 = concat v1, v2; return [r0=v3]",
    );
}

#[test]
fn arithmetic_narrows_under_a_truncation() {
    // movzx eax, al; movzx ecx, cl; add eax, ecx; mov [..], al.
    rule(
        "v0:64 = entryreg r0; v1:64 = entryreg r1; v2:8 = trunc v0; v3:8 = trunc v1; v4:32 = zext v2; v5:32 = zext v3; v6:32 = add v4, v5; v7:8 = trunc v6; store v0, v7; return []",
        "v0:64 = entryreg r0; v1:64 = entryreg r1; v2:8 = trunc v0; v3:8 = trunc v1; v4:8 = add v2, v3; store v0, v4; return []",
    );
    rule(
        "v0:64 = entryreg r0; v1:8 = trunc v0; v2:32 = sext v1; v3:32 = const 0x10f; v4:32 = xor v2, v3; v5:8 = trunc v4; store v0, v5; return []",
        "v0:64 = entryreg r0; v1:8 = trunc v0; v2:8 = const 0x0f; v3:8 = xor v1, v2; store v0, v3; return []",
    );
    // lea edx, [rax*8] on a 32-bit value: the shift is done at 32 bits.
    rule(
        "v0:64 = entryreg r0; v1:32 = trunc v0; v2:64 = zext v1; v3:8 = const 3; v4:64 = shl v2, v3; v5:32 = trunc v4; store v0, v5; return []",
        "v0:64 = entryreg r0; v1:32 = trunc v0; v2:8 = const 3; v3:32 = shl v1, v2; store v0, v3; return []",
    );
    // The wide sum has another use: narrowing would add an instruction.
    kept(
        "v0:64 = entryreg r0; v1:64 = entryreg r1; v2:8 = trunc v0; v3:8 = trunc v1; v4:32 = zext v2; v5:32 = zext v3; v6:32 = add v4, v5; v7:8 = trunc v6; store v0, v7; store v1, v6; return []",
    );
    // One operand is not available at the narrow width.
    kept(
        "v0:64 = entryreg r0; v1:64 = entryreg r1; v2:8 = trunc v0; v3:32 = trunc v1; v4:32 = zext v2; v5:32 = add v4, v3; v6:8 = trunc v5; store v0, v6; return []",
    );
}

// ---- comparisons ----

#[test]
fn comparison_canonical_forms() {
    // Constants go right, with the predicate swapped.
    rule(
        "v0:64 = entryreg r1; v1:64 = const 5; v2:1 = slt v1, v0; return [zf=v2]",
        "v0:64 = entryreg r1; v1:64 = const 5; v2:1 = sgt v0, v1; return [zf=v2]",
    );
    // Non-strict against a constant becomes strict.
    rule(
        "v0:64 = entryreg r1; v1:64 = const 9; v2:1 = ule v0, v1; return [zf=v2]",
        "v0:64 = entryreg r1; v1:64 = const 10; v2:1 = ult v0, v1; return [zf=v2]",
    );
    rule(
        "v0:64 = entryreg r1; v1:64 = const 9; v2:1 = sge v0, v1; return [zf=v2]",
        "v0:64 = entryreg r1; v1:64 = const 8; v2:1 = sgt v0, v1; return [zf=v2]",
    );
    // x <u 1, x >u 0, x <=u 0.
    rule(
        "v0:64 = entryreg r1; v1:64 = const 1; v2:1 = ult v0, v1; return [zf=v2]",
        "v0:64 = entryreg r1; v1:64 = const 0; v2:1 = eq v0, v1; return [zf=v2]",
    );
    rule(
        "v0:64 = entryreg r1; v1:64 = const 0; v2:1 = ugt v0, v1; return [zf=v2]",
        "v0:64 = entryreg r1; v1:64 = const 0; v2:1 = ne v0, v1; return [zf=v2]",
    );
    rule(
        "v0:64 = entryreg r1; v1:64 = const 0; v2:1 = ule v0, v1; return [zf=v2]",
        "v0:64 = entryreg r1; v1:64 = const 0; v2:1 = eq v0, v1; return [zf=v2]",
    );
    kept("v0:64 = entryreg r1; v1:64 = entryreg r2; v2:1 = ule v0, v1; return [zf=v2]");
}

#[test]
fn comparisons_a_constant_decides() {
    for (text, value) in [
        ("ult v0, v1", (0u64, 0)),
        ("uge v0, v1", (0, 1)),
        ("ugt v0, v1", (u64::MAX, 0)),
        ("ule v0, v1", (u64::MAX, 1)),
        ("slt v0, v1", (1 << 63, 0)),
        ("sge v0, v1", (1 << 63, 1)),
        ("sgt v0, v1", (i64::MAX as u64, 0)),
        ("sle v0, v1", (i64::MAX as u64, 1)),
    ] {
        rule(
            &format!("v0:64 = entryreg r1; v1:64 = const {:#x}; v2:1 = {text}; return [zf=v2]", value.0),
            &format!("v0:1 = const {}; return [zf=v0]", value.1),
        );
    }
    // The same value on both sides.
    rule("v0:64 = entryreg r1; v1:1 = sle v0, v0; return [zf=v1]", "v0:1 = const 1; return [zf=v0]");
    rule("v0:64 = entryreg r1; v1:1 = ne v0, v0; return [zf=v1]", "v0:1 = const 0; return [zf=v0]");
}

#[test]
fn equality_through_arithmetic() {
    // ZF of cmp: (a - b) == 0.
    rule(
        "v0:64 = entryreg r1; v1:64 = entryreg r2; v2:64 = sub v0, v1; v3:64 = const 0; v4:1 = eq v2, v3; return [zf=v4]",
        "v0:64 = entryreg r1; v1:64 = entryreg r2; v2:1 = eq v0, v1; return [zf=v2]",
    );
    rule(
        "v0:64 = entryreg r1; v1:64 = entryreg r2; v2:64 = xor v0, v1; v3:64 = const 0; v4:1 = ne v2, v3; return [zf=v4]",
        "v0:64 = entryreg r1; v1:64 = entryreg r2; v2:1 = ne v0, v1; return [zf=v2]",
    );
    // (x + 5) == 7, (x ^ 5) == 7.
    rule(
        "v0:64 = entryreg r1; v1:64 = const 5; v2:64 = add v0, v1; v3:64 = const 7; v4:1 = eq v2, v3; return [zf=v4]",
        "v0:64 = entryreg r1; v1:64 = const 2; v2:1 = eq v0, v1; return [zf=v2]",
    );
    rule(
        "v0:64 = entryreg r1; v1:64 = const 5; v2:64 = xor v0, v1; v3:64 = const 7; v4:1 = ne v2, v3; return [zf=v4]",
        "v0:64 = entryreg r1; v1:64 = const 2; v2:1 = ne v0, v1; return [zf=v2]",
    );
    // An order comparison does not move across a wrapping addition.
    kept(
        "v0:64 = entryreg r1; v1:64 = const 5; v2:64 = add v0, v1; v3:64 = const 7; v4:1 = ult v2, v3; return [zf=v4]",
    );
    // (x & sign) == 0 is the sign test.
    rule(
        "v0:64 = entryreg r1; v1:64 = const 0x8000000000000000; v2:64 = and v0, v1; v3:64 = const 0; v4:1 = ne v2, v3; return [zf=v4]",
        "v0:64 = entryreg r1; v1:64 = const 0; v2:1 = slt v0, v1; return [zf=v2]",
    );
    // The top bit extracted is the sign test too.
    rule(
        "v0:64 = entryreg r1; v1:1 = extract v0, 63; return [zf=v1]",
        "v0:64 = entryreg r1; v1:64 = const 0; v2:1 = slt v0, v1; return [zf=v2]",
    );
    kept("v0:64 = entryreg r1; v1:1 = extract v0, 62; return [zf=v1]");
}

#[test]
fn comparisons_of_extensions() {
    // Both sides extended alike.
    rule(
        "v0:64 = entryreg r1; v1:64 = entryreg r2; v2:32 = trunc v0; v3:32 = trunc v1; v4:64 = zext v2; v5:64 = zext v3; v6:1 = slt v4, v5; return [zf=v6]",
        "v0:64 = entryreg r1; v1:64 = entryreg r2; v2:32 = trunc v0; v3:32 = trunc v1; v4:1 = ult v2, v3; return [zf=v4]",
    );
    rule(
        "v0:64 = entryreg r1; v1:64 = entryreg r2; v2:32 = trunc v0; v3:32 = trunc v1; v4:64 = sext v2; v5:64 = sext v3; v6:1 = ult v4, v5; return [zf=v6]",
        "v0:64 = entryreg r1; v1:64 = entryreg r2; v2:32 = trunc v0; v3:32 = trunc v1; v4:1 = ult v2, v3; return [zf=v4]",
    );
    // Against a constant the extension can produce.
    rule(
        "v0:64 = entryreg r1; v1:8 = trunc v0; v2:64 = zext v1; v3:64 = const 0x41; v4:1 = eq v2, v3; return [zf=v4]",
        "v0:64 = entryreg r1; v1:8 = trunc v0; v2:8 = const 0x41; v3:1 = eq v1, v2; return [zf=v3]",
    );
    rule(
        "v0:64 = entryreg r1; v1:8 = trunc v0; v2:64 = sext v1; v3:64 = const 0xffffffffffffff80; v4:1 = sgt v2, v3; return [zf=v4]",
        "v0:64 = entryreg r1; v1:8 = trunc v0; v2:8 = const 0x80; v3:1 = sgt v1, v2; return [zf=v3]",
    );
    // Against a constant it cannot produce.
    rule(
        "v0:64 = entryreg r1; v1:8 = trunc v0; v2:64 = zext v1; v3:64 = const 0x141; v4:1 = eq v2, v3; return [zf=v4]",
        "v0:1 = const 0; return [zf=v0]",
    );
    rule(
        "v0:64 = entryreg r1; v1:8 = trunc v0; v2:64 = zext v1; v3:64 = const 0x141; v4:1 = ult v2, v3; return [zf=v4]",
        "v0:1 = const 1; return [zf=v0]",
    );
    rule(
        "v0:64 = entryreg r1; v1:8 = trunc v0; v2:64 = zext v1; v3:64 = const 0xffffffffffffffff; v4:1 = sgt v2, v3; return [zf=v4]",
        "v0:1 = const 1; return [zf=v0]",
    );
    rule(
        "v0:64 = entryreg r1; v1:8 = trunc v0; v2:64 = sext v1; v3:64 = const 0x141; v4:1 = ne v2, v3; return [zf=v4]",
        "v0:1 = const 1; return [zf=v0]",
    );
    // Different source widths: nothing.
    kept(
        "v0:64 = entryreg r1; v1:64 = entryreg r2; v2:32 = trunc v0; v3:16 = trunc v1; v4:64 = zext v2; v5:64 = zext v3; v6:1 = ult v4, v5; return [zf=v6]",
    );
}

#[test]
fn comparisons_decided_by_known_bits() {
    // A byte is below 256; a value with bit 0 set is not 4.
    rule(
        "v0:64 = entryreg r1; v1:64 = entryreg r2; v2:8 = trunc v0; v3:64 = zext v2; v4:64 = const 0x100; v5:64 = or v1, v4; v6:1 = ult v3, v5; return [zf=v6]",
        "v0:1 = const 1; return [zf=v0]",
    );
    rule(
        "v0:64 = entryreg r1; v1:64 = const 1; v2:64 = or v0, v1; v3:64 = const 4; v4:1 = eq v2, v3; return [zf=v4]",
        "v0:1 = const 0; return [zf=v0]",
    );
    // Signed: both signs known.
    rule(
        "v0:64 = entryreg r1; v1:64 = entryreg r2; v2:32 = trunc v0; v3:64 = zext v2; v4:64 = const 0x8000000000000000; v5:64 = or v1, v4; v6:1 = sgt v3, v5; return [zf=v6]",
        "v0:1 = const 1; return [zf=v0]",
    );
    kept(
        "v0:64 = entryreg r1; v1:64 = entryreg r2; v2:32 = trunc v0; v3:64 = zext v2; v4:1 = sgt v3, v1; return [zf=v4]",
    );
}

#[test]
fn one_bit_comparisons_are_logic() {
    rule(
        "v0:1 = entryreg zf; v1:1 = const 0; v2:1 = ne v0, v1; return [zf=v2]",
        "v0:1 = entryreg zf; return [zf=v0]",
    );
    rule(
        "v0:1 = entryreg zf; v1:1 = const 0; v2:1 = eq v0, v1; return [zf=v2]",
        "v0:1 = entryreg zf; v1:1 = not v0; return [zf=v1]",
    );
    rule(
        "v0:1 = entryreg zf; v1:1 = entryreg cf; v2:1 = ne v0, v1; return [zf=v2]",
        "v0:1 = entryreg zf; v1:1 = entryreg cf; v2:1 = xor v0, v1; return [zf=v2]",
    );
    rule(
        "v0:1 = entryreg zf; v1:1 = entryreg cf; v2:1 = eq v0, v1; return [zf=v2]",
        "v0:1 = entryreg zf; v1:1 = entryreg cf; v2:1 = xor v0, v1; v3:1 = not v2; return [zf=v3]",
    );
    // not of a comparison is the inverse comparison.
    rule(
        "v0:64 = entryreg r1; v1:64 = entryreg r2; v2:1 = slt v0, v1; v3:1 = not v2; return [zf=v3]",
        "v0:64 = entryreg r1; v1:64 = entryreg r2; v2:1 = sge v0, v1; return [zf=v2]",
    );
    rule(
        "v0:64 = entryreg r1; v1:64 = entryreg r2; v2:1 = ult v0, v1; v3:1 = const 1; v4:1 = xor v2, v3; return [zf=v4]",
        "v0:64 = entryreg r1; v1:64 = entryreg r2; v2:1 = uge v0, v1; return [zf=v2]",
    );
    rule(
        "v0:128 = entryreg v0; v1:32 = trunc v0; v2:32 = extract v0, 32; v3:1 = fcmp.olt v1, v2; v4:1 = not v3; return [zf=v4]",
        "v0:128 = entryreg v0; v1:32 = trunc v0; v2:32 = extract v0, 32; v3:1 = fcmp.uge v1, v2; return [zf=v3]",
    );
}

#[test]
fn flag_helpers() {
    // CF of cmp is a <u b; with a borrow in it is a <=u b.
    rule(
        "v0:64 = entryreg r1; v1:64 = entryreg r2; v2:1 = const 0; v3:1 = subborrow v0, v1, v2; return [cf=v3]",
        "v0:64 = entryreg r1; v1:64 = entryreg r2; v2:1 = ult v0, v1; return [cf=v2]",
    );
    rule(
        "v0:64 = entryreg r1; v1:64 = entryreg r2; v2:1 = const 1; v3:1 = subborrow v0, v1, v2; return [cf=v3]",
        "v0:64 = entryreg r1; v1:64 = entryreg r2; v2:1 = ule v0, v1; return [cf=v2]",
    );
    kept(
        "v0:64 = entryreg r1; v1:64 = entryreg r2; v2:1 = entryreg cf; v3:1 = subborrow v0, v1, v2; return [cf=v3]",
    );
    // cmp x, 0 and test x, x: no overflow.
    rule(
        "v0:64 = entryreg r1; v1:64 = const 0; v2:1 = const 0; v3:1 = suboverflow v0, v1, v2; return [of=v3]",
        "v0:1 = const 0; return [of=v0]",
    );
    rule(
        "v0:64 = entryreg r1; v1:64 = const 0; v2:1 = const 0; v3:1 = addoverflow v0, v1, v2; return [of=v3]",
        "v0:1 = const 0; return [of=v0]",
    );
    kept(
        "v0:64 = entryreg r1; v1:64 = entryreg r2; v2:1 = const 0; v3:1 = suboverflow v0, v1, v2; return [of=v3]",
    );
    // CF of add x, k: x >u !k; with a carry in, x >=u !k.
    rule(
        "v0:64 = entryreg r1; v1:64 = const 0xfffffffffffffffb; v2:1 = const 0; v3:1 = addcarry v0, v1, v2; return [cf=v3]",
        "v0:64 = entryreg r1; v1:64 = const 4; v2:1 = ugt v0, v1; return [cf=v2]",
    );
    rule(
        "v0:64 = entryreg r1; v1:64 = const 0xfffffffffffffffb; v2:1 = const 1; v3:1 = addcarry v0, v1, v2; return [cf=v3]",
        "v0:64 = entryreg r1; v1:64 = const 3; v2:1 = ugt v0, v1; return [cf=v2]",
    );
    kept(
        "v0:64 = entryreg r1; v1:64 = entryreg r2; v2:1 = const 0; v3:1 = addcarry v0, v1, v2; return [cf=v3]",
    );
}

/// The sixteen x86 conditions after `cmp a, b`, from the flag formulas a lifter writes.
#[test]
fn flag_conditions_after_a_compare() {
    let flags = "v0:64 = entryreg r1; v1:64 = entryreg r2; v2:64 = sub v0, v1; v3:64 = const 0; v4:1 = const 0; \
                 v5:1 = eq v2, v3; v6:1 = subborrow v0, v1, v4; v7:1 = slt v2, v3; v8:1 = suboverflow v0, v1, v4";
    let expect =
        |cc: &str| format!("v0:64 = entryreg r1; v1:64 = entryreg r2; v2:1 = {cc} v0, v1; return [zf=v2]");
    for (condition, cc) in [
        ("v9:1 = or v6, v5", "ule"),                  // jbe: CF | ZF
        ("v10:1 = or v6, v5; v9:1 = not v10", "ugt"), // ja
        ("v9:1 = xor v7, v8", "slt"),                 // jl: SF != OF
        ("v9:1 = ne v7, v8", "slt"),
        ("v9:1 = eq v7, v8", "sge"),                                       // jge
        ("v10:1 = xor v7, v8; v9:1 = or v5, v10", "sle"),                  // jle: ZF | (SF != OF)
        ("v10:1 = eq v7, v8; v11:1 = not v5; v9:1 = and v11, v10", "sgt"), // jg: !ZF & (SF == OF)
        ("v10:1 = not v6; v11:1 = not v5; v9:1 = and v10, v11", "ugt"),    // ja as !CF & !ZF
        ("v10:1 = xor v7, v8; v11:1 = not v10; v9:1 = and v11, v5", "eq"), // ge and equal
        ("v10:1 = select v5, v4, v6; v9:1 = or v10, v5", "ule"),
    ] {
        rule(&format!("{flags}; {condition}; return [zf=v9]"), &expect(cc));
    }
    // Contradictions and tautologies fold.
    rule(&format!("{flags}; v9:1 = and v6, v5; return [zf=v9]"), "v0:1 = const 0; return [zf=v0]");
    rule(
        &format!("{flags}; v10:1 = xor v7, v8; v11:1 = not v10; v9:1 = or v10, v11; return [zf=v9]"),
        "v0:1 = const 1; return [zf=v0]",
    );
}

#[test]
fn flag_conditions_that_are_not_one_comparison() {
    // SF alone and OF alone are not order relations of (a, b).
    kept(
        "v0:64 = entryreg r1; v1:64 = entryreg r2; v2:1 = const 0; v3:1 = suboverflow v0, v1, v2; v4:1 = eq v0, v1; v5:1 = or v3, v4; return [zf=v5]",
    );
    // Flags of two different compares.
    kept(
        "v0:64 = entryreg r1; v1:64 = entryreg r2; v2:64 = entryreg r3; v3:1 = ult v0, v1; v4:1 = eq v0, v2; v5:1 = or v3, v4; return [zf=v5]",
    );
    // Overflow of b - a is not a function of the outcomes of (a, b).
    kept(
        "v0:64 = entryreg r1; v1:64 = entryreg r2; v2:64 = sub v0, v1; v3:64 = const 0; v4:1 = slt v2, v3; v5:1 = const 0; v6:1 = suboverflow v1, v0, v5; v7:1 = xor v4, v6; return [zf=v7]",
    );
}

#[test]
fn flag_conditions_with_swapped_and_constant_operands() {
    // ult(b, a) | eq(a, b) is b <=u a: the pair is taken from the first comparison.
    rule(
        "v0:64 = entryreg r1; v1:64 = entryreg r2; v2:1 = ult v1, v0; v3:1 = eq v0, v1; v4:1 = or v2, v3; return [zf=v4]",
        "v0:64 = entryreg r1; v1:64 = entryreg r2; v2:1 = ule v1, v0; return [zf=v2]",
    );
    // cmp x, 5 where the difference was canonicalised to x + (-5): SF != OF is x <s 5.
    rule(
        "v0:64 = entryreg r1; v1:64 = const 5; v2:64 = sub v0, v1; v3:64 = const 0; v4:1 = slt v2, v3; v5:1 = const 0; v6:1 = suboverflow v0, v1, v5; v7:1 = xor v4, v6; return [zf=v7]",
        "v0:64 = entryreg r1; v1:64 = const 5; v2:1 = slt v0, v1; return [zf=v2]",
    );
    // test x, x; jle: ZF | SF with OF = 0.
    rule(
        "v0:64 = entryreg r1; v1:64 = and v0, v0; v2:64 = const 0; v3:1 = eq v1, v2; v4:1 = slt v1, v2; v5:1 = const 0; v6:1 = xor v4, v5; v7:1 = or v3, v6; return [zf=v7]",
        "v0:64 = entryreg r1; v1:64 = const 1; v2:1 = slt v0, v1; return [zf=v2]",
    );
    // test x, x; ja: !CF & !ZF with CF = 0 is x != 0.
    rule(
        "v0:64 = entryreg r1; v1:64 = const 0; v2:1 = eq v0, v1; v3:1 = ult v0, v1; v4:1 = or v3, v2; v5:1 = not v4; return [zf=v5]",
        "v0:64 = entryreg r1; v1:64 = const 0; v2:1 = ne v0, v1; return [zf=v2]",
    );
}

/// The conditions after `ucomiss a, b`: ZF = unordered or equal, CF = unordered or less,
/// PF = unordered.
#[test]
fn float_flag_conditions() {
    let flags = "v0:128 = entryreg v0; v1:128 = entryreg v1; v2:32 = trunc v0; v3:32 = trunc v1; \
                 v4:1 = fcmp.ueq v2, v3; v5:1 = fcmp.ult v2, v3; v6:1 = fcmp.uno v2, v3";
    let expect = |cc: &str| {
        format!(
            "v0:128 = entryreg v0; v1:128 = entryreg v1; v2:32 = trunc v0; v3:32 = trunc v1; v4:1 = fcmp.{cc} v2, v3; return [zf=v4]"
        )
    };
    for (condition, cc) in [
        ("v9:1 = or v5, v4", "ule"),                   // jbe
        ("v10:1 = or v5, v4; v9:1 = not v10", "ogt"),  // ja: a > b
        ("v9:1 = not v5", "oge"),                      // jae
        ("v10:1 = not v4; v9:1 = or v10, v6", "une"),  // jne or jp: a != b
        ("v10:1 = not v6; v9:1 = and v4, v10", "oeq"), // je and jnp: a == b
        ("v10:1 = not v6; v9:1 = and v5, v10", "olt"), // jb and jnp
        ("v10:1 = not v4; v11:1 = not v6; v9:1 = and v10, v11", "one"),
    ] {
        rule(&format!("{flags}; {condition}; return [zf=v9]"), &expect(cc));
    }
    // The comparison with swapped operands is the same pair.
    rule(
        "v0:128 = entryreg v0; v1:128 = entryreg v1; v2:32 = trunc v0; v3:32 = trunc v1; v4:1 = fcmp.olt v2, v3; v5:1 = fcmp.oeq v3, v2; v6:1 = or v4, v5; return [zf=v6]",
        &expect("ole"),
    );
    // Two different pairs do not combine.
    kept(
        "v0:128 = entryreg v0; v1:128 = entryreg v1; v2:32 = trunc v0; v3:32 = trunc v1; v4:1 = fcmp.olt v2, v3; v5:1 = fcmp.oeq v2, v2; v6:1 = or v4, v5; return [zf=v6]",
    );
}

// ---- select ----

#[test]
fn select_forms() {
    rule(
        "v0:1 = entryreg zf; v1:64 = entryreg r1; v2:64 = select v0, v1, v1; return [r0=v2]",
        "v0:64 = entryreg r1; return [r0=v0]",
    );
    rule(
        "v0:64 = entryreg r1; v1:64 = entryreg r2; v2:1 = const 1; v3:64 = select v2, v0, v1; return [r0=v3]",
        "v0:64 = entryreg r1; return [r0=v0]",
    );
    rule(
        "v0:64 = entryreg r1; v1:64 = entryreg r2; v2:1 = const 0; v3:64 = select v2, v0, v1; return [r0=v3]",
        "v0:64 = entryreg r2; return [r0=v0]",
    );
    // A negated condition swaps the arms.
    rule(
        "v0:1 = entryreg zf; v1:64 = entryreg r1; v2:64 = entryreg r2; v3:1 = not v0; v4:64 = select v3, v1, v2; return [r0=v4]",
        "v0:1 = entryreg zf; v1:64 = entryreg r1; v2:64 = entryreg r2; v3:64 = select v0, v2, v1; return [r0=v3]",
    );
    // setcc: the condition as a number.
    rule(
        "v0:1 = entryreg zf; v1:64 = const 1; v2:64 = const 0; v3:64 = select v0, v1, v2; return [r0=v3]",
        "v0:1 = entryreg zf; v1:64 = zext v0; return [r0=v1]",
    );
    rule(
        "v0:1 = entryreg zf; v1:64 = const 0; v2:64 = const 1; v3:64 = select v0, v1, v2; return [r0=v3]",
        "v0:1 = entryreg zf; v1:1 = not v0; v2:64 = zext v1; return [r0=v2]",
    );
    // 1-bit selects are logic.
    rule(
        "v0:1 = entryreg zf; v1:1 = entryreg cf; v2:1 = const 0; v3:1 = select v0, v1, v2; return [zf=v3]",
        "v0:1 = entryreg zf; v1:1 = entryreg cf; v2:1 = and v0, v1; return [zf=v2]",
    );
    rule(
        "v0:1 = entryreg zf; v1:1 = entryreg cf; v2:1 = const 1; v3:1 = select v0, v2, v1; return [zf=v3]",
        "v0:1 = entryreg zf; v1:1 = entryreg cf; v2:1 = or v0, v1; return [zf=v2]",
    );
    kept(
        "v0:1 = entryreg zf; v1:64 = entryreg r1; v2:64 = const 2; v3:64 = select v0, v1, v2; return [r0=v3]",
    );
}

// ---- division ----

#[test]
fn division_identities() {
    rule(
        "v0:64 = entryreg r1; v1:64 = const 1; v2:64 = udiv v0, v1; return [r0=v2]",
        "v0:64 = entryreg r1; return [r0=v0]",
    );
    rule(
        "v0:64 = entryreg r1; v1:64 = const 1; v2:64 = srem v0, v1; return [r0=v2]",
        "v0:64 = const 0; return [r0=v0]",
    );
    // Unsigned division and remainder by a power of two.
    rule(
        "v0:64 = entryreg r1; v1:64 = const 16; v2:64 = udiv v0, v1; return [r0=v2]",
        "v0:64 = entryreg r1; v1:8 = const 4; v2:64 = lshr v0, v1; return [r0=v2]",
    );
    rule(
        "v0:64 = entryreg r1; v1:64 = const 16; v2:64 = urem v0, v1; return [r0=v2]",
        "v0:64 = entryreg r1; v1:64 = const 15; v2:64 = and v0, v1; return [r0=v2]",
    );
    // Signed division by a power of two rounds differently: it stays a division.
    kept("v0:64 = entryreg r1; v1:64 = const 16; v2:64 = sdiv v0, v1; return [r0=v2]");
    // (x / 3) / 5, and (x / 3) >> 2.
    rule(
        "v0:64 = entryreg r1; v1:64 = const 3; v2:64 = udiv v0, v1; v3:64 = const 5; v4:64 = udiv v2, v3; return [r0=v4]",
        "v0:64 = entryreg r1; v1:64 = const 15; v2:64 = udiv v0, v1; return [r0=v2]",
    );
    rule(
        "v0:64 = entryreg r1; v1:64 = const 3; v2:64 = udiv v0, v1; v3:8 = const 2; v4:64 = lshr v2, v3; return [r0=v4]",
        "v0:64 = entryreg r1; v1:64 = const 12; v2:64 = udiv v0, v1; return [r0=v2]",
    );
    // The combined divisor does not fit: the quotient is 0.
    rule(
        "v0:64 = entryreg r1; v1:64 = const 0x100000001; v2:64 = udiv v0, v1; v3:64 = const 0x100000000; v4:64 = udiv v2, v3; return [r0=v4]",
        "v0:64 = const 0; return [r0=v0]",
    );
}

#[test]
fn remainder_from_quotient() {
    // x - (x / 10) * 10, also with the product spelled as a negative multiple.
    rule(
        "v0:64 = entryreg r1; v1:64 = const 10; v2:64 = udiv v0, v1; v3:64 = mul v2, v1; v4:64 = sub v0, v3; return [r0=v4]",
        "v0:64 = entryreg r1; v1:64 = const 10; v2:64 = urem v0, v1; return [r0=v2]",
    );
    rule(
        "v0:64 = entryreg r1; v1:64 = const 10; v2:64 = sdiv v0, v1; v3:64 = const 0xfffffffffffffff6; v4:64 = mul v2, v3; v5:64 = add v0, v4; return [r0=v5]",
        "v0:64 = entryreg r1; v1:64 = const 10; v2:64 = srem v0, v1; return [r0=v2]",
    );
    // The factor is not the divisor.
    kept(
        "v0:64 = entryreg r1; v1:64 = const 10; v2:64 = udiv v0, v1; v3:64 = const 9; v4:64 = mul v2, v3; v5:64 = sub v0, v4; return [r0=v5]",
    );
    // A different dividend.
    kept(
        "v0:64 = entryreg r1; v1:64 = entryreg r2; v2:64 = const 10; v3:64 = udiv v0, v2; v4:64 = mul v3, v2; v5:64 = sub v1, v4; return [r0=v5]",
    );
}

#[test]
fn wide_unsigned_division_narrows() {
    // xor edx, edx; div rcx: a 128-bit division whose dividend is a zero extension. The
    // quotient-overflow check becomes "0 != 0" and goes away with it.
    rule(
        "v0:64 = entryreg r0; v1:64 = entryreg r1; v2:64 = const 0; v3:128 = concat v2, v0; v4:128 = zext v1; v5:128 = udiv v3, v4; \
         v6:64 = extract v5, 64; v7:1 = ne v6, v2; trapif.de v7; v8:128 = urem v3, v4; v9:64 = trunc v5; v10:64 = trunc v8; return [r0=v9, r2=v10]",
        "v0:64 = entryreg r0; v1:64 = entryreg r1; v2:64 = udiv v0, v1; v3:64 = urem v0, v1; return [r0=v2, r2=v3]",
    );
    // By a constant.
    rule(
        "v0:64 = entryreg r0; v1:128 = zext v0; v2:128 = const 10; v3:128 = udiv v1, v2; v4:64 = trunc v3; return [r0=v4]",
        "v0:64 = entryreg r0; v1:64 = const 10; v2:64 = udiv v0, v1; return [r0=v2]",
    );
    // The high half is a real value: the division stays 128 bits wide, with its check.
    kept(
        "v0:64 = entryreg r0; v1:64 = entryreg r1; v2:64 = entryreg r2; v3:128 = concat v2, v0; v4:128 = zext v1; v5:128 = udiv v3, v4; \
         v6:64 = extract v5, 64; v7:64 = const 0; v8:1 = ne v6, v7; trapif.de v8; v9:64 = trunc v5; return [r0=v9]",
    );
    // A constant divisor that does not fit the narrow width.
    kept(
        "v0:64 = entryreg r0; v1:128 = zext v0; v2:128 = const 0x10000000000000000; v3:128 = udiv v1, v2; v4:64 = trunc v3; return [r0=v4]",
    );
}

#[test]
fn wide_signed_division_narrows() {
    // cqo; idiv rcx, with the remainder after the overflow check.
    rule(
        "v0:64 = entryreg r0; v1:64 = entryreg r1; v2:8 = const 63; v3:64 = ashr v0, v2; v4:128 = concat v3, v0; v5:128 = sext v1; v6:128 = sdiv v4, v5; \
         v7:64 = trunc v6; v8:128 = sext v7; v9:1 = ne v8, v6; trapif.de v9; v10:128 = srem v4, v5; v11:64 = trunc v10; return [r0=v7, r2=v11]",
        "v0:64 = entryreg r0; v1:64 = entryreg r1; v2:64 = sdiv v0, v1; v3:64 = srem v0, v1; return [r0=v2, r2=v3]",
    );
    // The remainder computed first.
    rule(
        "v0:64 = entryreg r0; v1:64 = entryreg r1; v2:128 = sext v0; v3:128 = sext v1; v4:128 = srem v2, v3; v5:128 = sdiv v2, v3; \
         v6:64 = trunc v5; v7:128 = sext v6; v8:1 = ne v7, v5; trapif.de v8; v9:64 = trunc v4; return [r0=v6, r2=v9]",
        "v0:64 = entryreg r0; v1:64 = entryreg r1; v2:64 = srem v0, v1; v3:64 = sdiv v0, v1; return [r0=v3, r2=v2]",
    );
    // Only the remainder is used: one narrow operation remains.
    rule(
        "v0:64 = entryreg r0; v1:64 = entryreg r1; v2:128 = sext v0; v3:128 = sext v1; v4:128 = sdiv v2, v3; \
         v5:64 = trunc v4; v6:128 = sext v5; v7:1 = ne v6, v4; trapif.de v7; v8:128 = srem v2, v3; v9:64 = trunc v8; return [r2=v9]",
        "v0:64 = entryreg r0; v1:64 = entryreg r1; v2:64 = srem v0, v1; return [r2=v2]",
    );
    // movsxd rsi, esi; cqo; idiv rsi: the divisor is extended from fewer bits than the dividend.
    rule(
        "v0:64 = entryreg r0; v1:64 = entryreg r1; v2:32 = trunc v1; v3:128 = sext v0; v4:128 = sext v2; v5:128 = sdiv v3, v4; \
         v6:64 = trunc v5; v7:128 = sext v6; v8:1 = ne v7, v5; trapif.de v8; return [r0=v6]",
        "v0:64 = entryreg r0; v1:64 = entryreg r1; v2:32 = trunc v1; v3:64 = sext v2; v4:64 = sdiv v0, v3; return [r0=v4]",
    );
    // By a zero-extended divisor of fewer bits: never -1, so the check is dead as well.
    rule(
        "v0:64 = entryreg r0; v1:64 = entryreg r1; v2:32 = trunc v1; v3:128 = sext v0; v4:128 = zext v2; v5:128 = sdiv v3, v4; \
         v6:64 = trunc v5; v7:128 = sext v6; v8:1 = ne v7, v5; trapif.de v8; return [r0=v6]",
        "v0:64 = entryreg r0; v1:64 = entryreg r1; v2:32 = trunc v1; v3:64 = zext v2; v4:64 = sdiv v0, v3; return [r0=v4]",
    );
    // By a constant other than -1 there is no overflow case at all.
    rule(
        "v0:64 = entryreg r0; v1:128 = sext v0; v2:128 = const 7; v3:128 = sdiv v1, v2; v4:64 = trunc v3; return [r0=v4]",
        "v0:64 = entryreg r0; v1:64 = const 7; v2:64 = sdiv v0, v1; return [r0=v2]",
    );
    // Without the overflow check the narrow division would trap where the wide one does not
    // (MIN / -1): it stays wide.
    kept(
        "v0:64 = entryreg r0; v1:64 = entryreg r1; v2:128 = sext v0; v3:128 = sext v1; v4:128 = sdiv v2, v3; v5:64 = trunc v4; return [r0=v5]",
    );
    // A store between the division and its check: the trap may not move across it.
    kept(
        "v0:64 = entryreg r0; v1:64 = entryreg r1; v2:128 = sext v0; v3:128 = sext v1; v4:128 = sdiv v2, v3; store v0, v1; \
         v5:64 = trunc v4; v6:128 = sext v5; v7:1 = ne v6, v4; trapif.de v7; return [r0=v5]",
    );
    // A check of another kind is not the division's trap.
    kept(
        "v0:64 = entryreg r0; v1:64 = entryreg r1; v2:128 = sext v0; v3:128 = sext v1; v4:128 = sdiv v2, v3; \
         v5:64 = trunc v4; v6:128 = sext v5; v7:1 = ne v6, v4; trapif.of v7; return [r0=v5]",
    );
    // The dividend is known not to be MIN (its low bit is set): no check needed.
    rule(
        "v0:64 = entryreg r0; v1:64 = entryreg r1; v2:64 = const 1; v3:64 = or v0, v2; v4:128 = sext v3; v5:128 = sext v1; v6:128 = sdiv v4, v5; v7:64 = trunc v6; return [r0=v7]",
        "v0:64 = entryreg r0; v1:64 = entryreg r1; v2:64 = const 1; v3:64 = or v0, v2; v4:64 = sdiv v3, v1; return [r0=v4]",
    );
}

#[test]
fn double_width_products_are_multiply_highs() {
    rule(
        "v0:64 = entryreg r0; v1:64 = entryreg r1; v2:128 = zext v0; v3:128 = zext v1; v4:128 = mul v2, v3; v5:64 = extract v4, 64; return [r2=v5]",
        "v0:64 = entryreg r0; v1:64 = entryreg r1; v2:64 = mulhiu v0, v1; return [r2=v2]",
    );
    rule(
        "v0:64 = entryreg r0; v1:128 = sext v0; v2:128 = const 0xfffffffffffffffffffffffffffffffb; v3:128 = mul v1, v2; v4:64 = extract v3, 64; return [r2=v4]",
        "v0:64 = entryreg r0; v1:64 = const 0xfffffffffffffffb; v2:64 = mulhis v0, v1; return [r2=v2]",
    );
    // Mixed extensions are neither product.
    kept(
        "v0:64 = entryreg r0; v1:64 = entryreg r1; v2:128 = zext v0; v3:128 = sext v1; v4:128 = mul v2, v3; v5:64 = extract v4, 64; return [r2=v5]",
    );
}

/// The sequences gcc and clang emit for division by a constant, for a range of divisors.
#[test]
fn division_by_constants_from_multiply_high() {
    use fd_opt::r#gen::{signed_magic, unsigned_magic};
    for d in [3u64, 5, 6, 7, 9, 10, 11, 12, 25, 100, 641, 1000, 65537, 1_000_000_007] {
        for bits in [32u32, 64] {
            let load = if bits == 64 { "v1:64 = not v0".to_string() } else { "v1:32 = trunc v0".to_string() };
            let result = |op: &str| {
                let tail = if bits == 64 { "return [r0=v3]" } else { "v4:64 = zext v3; return [r0=v4]" };
                format!("v0:64 = entryreg r1; {load}; v2:{bits} = const {d}; v3:{bits} = {op} v1, v2; {tail}")
            };
            let finish = |q: &str| {
                if bits == 64 {
                    format!("return [r0={q}]")
                } else {
                    format!("v90:64 = zext {q}; return [r0=v90]")
                }
            };

            // Unsigned: mulhiu and a shift, or the add-back form when the multiplier needs
            // one bit more than the register.
            let (m, s) = unsigned_magic(d, bits);
            let body = if m >> bits == 0 {
                format!(
                    "v2:{bits} = const {m}; v3:{bits} = mulhiu v1, v2; v4:8 = const {s}; v5:{bits} = lshr v3, v4; {}",
                    finish("v5")
                )
            } else {
                let low = m & ((1 << bits) - 1);
                format!(
                    "v2:{bits} = const {low}; v3:{bits} = mulhiu v1, v2; v4:{bits} = sub v1, v3; v5:8 = const 1; v6:{bits} = lshr v4, v5; \
                     v7:{bits} = add v6, v3; v8:8 = const {}; v9:{bits} = lshr v7, v8; {}",
                    s - 1,
                    finish("v9")
                )
            };
            rule(&format!("v0:64 = entryreg r1; {load}; {body}"), &result("udiv"));

            // Signed: mulhis (plus x when the multiplier is negative), a shift, and the sign.
            let (m, s) = signed_magic(d, bits);
            let negative = m >> (bits - 1) != 0;
            let top = bits - 1;
            let fix = if negative {
                format!("v4:{bits} = add v3, v1")
            } else {
                format!("v4:{bits} = add v3, v2; v80:{bits} = sub v4, v2")
            };
            let high = if negative { "v4" } else { "v3" };
            let body = format!(
                "v2:{bits} = const {m}; v3:{bits} = mulhis v1, v2; {fix}; v5:8 = const {s}; v6:{bits} = ashr {high}, v5; \
                 v7:8 = const {top}; v8:{bits} = ashr v1, v7; v9:{bits} = sub v6, v8; {}",
                finish("v9")
            );
            rule(&format!("v0:64 = entryreg r1; {load}; {body}"), &result("sdiv"));
        }
    }
}

#[test]
fn division_by_constants_other_spellings() {
    // 32-bit unsigned through a 64-bit multiply: (zext(x) * M) >> (32 + s).
    rule(
        "v0:64 = entryreg r1; v1:32 = trunc v0; v2:64 = zext v1; v3:64 = const 0xcccccccd; v4:64 = mul v2, v3; v5:8 = const 35; v6:64 = lshr v4, v5; return [r0=v6]",
        "v0:64 = entryreg r1; v1:32 = trunc v0; v2:32 = const 10; v3:32 = udiv v1, v2; v4:64 = zext v3; return [r0=v4]",
    );
    // 32-bit signed through a 64-bit multiply, the sign taken from the product: x / 3.
    rule(
        "v0:64 = entryreg r1; v1:32 = trunc v0; v2:64 = sext v1; v3:64 = const 0x55555556; v4:64 = mul v2, v3; v5:8 = const 32; v6:64 = lshr v4, v5; v7:32 = trunc v6; \
         v8:8 = const 31; v9:32 = lshr v7, v8; v10:32 = add v7, v9; store v0, v10; return []",
        "v0:64 = entryreg r1; v1:32 = trunc v0; v2:32 = const 3; v3:32 = sdiv v1, v2; store v0, v3; return []",
    );
    // The negated quotient: (x >>s 63) - t is x / -7.
    rule(
        "v0:64 = entryreg r1; v2:64 = const 0x4924924924924925; v3:64 = mulhis v0, v2; v4:8 = const 1; v5:64 = ashr v3, v4; v6:8 = const 63; v7:64 = ashr v0, v6; v8:64 = sub v7, v5; return [r0=v8]",
        "v0:64 = entryreg r1; v1:64 = const 0xfffffffffffffff9; v2:64 = sdiv v0, v1; return [r0=v2]",
    );
    // Division then remainder: x % 10.
    rule(
        "v0:64 = entryreg r1; v1:32 = trunc v0; v2:32 = const 0xcccccccd; v3:32 = mulhiu v1, v2; v4:8 = const 3; v5:32 = lshr v3, v4; \
         v6:32 = const 10; v7:32 = mul v5, v6; v8:32 = sub v1, v7; store v0, v8; return []",
        "v0:64 = entryreg r1; v1:32 = trunc v0; v2:32 = const 10; v3:32 = urem v1, v2; store v0, v3; return []",
    );
}

/// MSVC's spellings: the multiplier is the first operand of the multiply-high (`mov rax, M;
/// imul rcx`), and the signed sign fix reads the shifted quotient (`shr rax, 63; add rdx, rax`).
#[test]
fn division_by_constants_msvc_spellings() {
    // A vector's size: (end - begin) / 24.
    rule(
        "v0:64 = entryreg r1; v1:64 = entryreg r2; v2:64 = sub v0, v1; v3:64 = const 0x2aaaaaaaaaaaaaab; v4:64 = mulhis v3, v2; \
         v5:8 = const 2; v6:64 = ashr v4, v5; v7:8 = const 63; v8:64 = lshr v6, v7; v9:64 = add v6, v8; return [r0=v9]",
        "v0:64 = entryreg r1; v1:64 = entryreg r2; v2:64 = sub v0, v1; v3:64 = const 24; v4:64 = sdiv v2, v3; return [r0=v4]",
    );
    // Unsigned x / 3 at 32 bits.
    rule(
        "v0:64 = entryreg r1; v1:32 = trunc v0; v2:32 = const 0xaaaaaaab; v3:32 = mulhiu v2, v1; v4:8 = const 1; v5:32 = lshr v3, v4; store v0, v5; return []",
        "v0:64 = entryreg r1; v1:32 = trunc v0; v2:32 = const 3; v3:32 = udiv v1, v2; store v0, v3; return []",
    );
    // The constant goes right in a multiply-high that is no division too.
    rule(
        "v0:64 = entryreg r1; v1:64 = const 0x1234; v2:64 = mulhiu v1, v0; return [r0=v2]",
        "v0:64 = entryreg r1; v1:64 = const 0x1234; v2:64 = mulhiu v0, v1; return [r0=v2]",
    );
}

#[test]
fn wrong_magic_numbers_are_left_alone() {
    // 0xcccccccc is one less than the multiplier for 10: the result is wrong for some inputs.
    kept(
        "v0:64 = entryreg r1; v1:32 = trunc v0; v2:32 = const 0xcccccccc; v3:32 = mulhiu v1, v2; v4:8 = const 3; v5:32 = lshr v3, v4; store v0, v5; return []",
    );
    // The right multiplier with too small a shift is not a division either.
    kept(
        "v0:64 = entryreg r1; v1:32 = trunc v0; v2:32 = const 0xcccccccd; v3:32 = mulhiu v1, v2; store v0, v3; return []",
    );
    // Signed sequence whose sign fix-up reads another value.
    kept(
        "v0:64 = entryreg r1; v1:64 = entryreg r2; v2:64 = const 0x4924924924924925; v3:64 = mulhis v0, v2; v4:8 = const 1; v5:64 = ashr v3, v4; \
         v6:8 = const 63; v7:64 = ashr v1, v6; v8:64 = sub v5, v7; return [r0=v8]",
    );
    // A multiplier that is exact for 32-bit inputs is not exact for 64-bit ones.
    kept(
        "v0:64 = entryreg r1; v1:64 = const 0xcccccccd; v2:64 = mulhiu v0, v1; v3:8 = const 3; v4:64 = lshr v2, v3; return [r0=v4]",
    );
}

#[test]
fn signed_division_by_powers_of_two() {
    // clang: (x + ((x >>s 31) >>u 29)) >>s 3.
    rule(
        "v0:64 = entryreg r1; v1:32 = trunc v0; v2:8 = const 31; v3:32 = ashr v1, v2; v4:8 = const 29; v5:32 = lshr v3, v4; v6:32 = add v1, v5; v7:8 = const 3; v8:32 = ashr v6, v7; store v0, v8; return []",
        "v0:64 = entryreg r1; v1:32 = trunc v0; v2:32 = const 8; v3:32 = sdiv v1, v2; store v0, v3; return []",
    );
    // gcc: (x < 0 ? x + 7 : x) >>s 3.
    rule(
        "v0:64 = entryreg r1; v1:64 = const 7; v2:64 = add v0, v1; v3:64 = const 0; v4:1 = slt v0, v3; v5:64 = select v4, v2, v0; v6:8 = const 3; v7:64 = ashr v5, v6; return [r0=v7]",
        "v0:64 = entryreg r1; v1:64 = const 8; v2:64 = sdiv v0, v1; return [r0=v2]",
    );
    // x / 2: the bias is the sign bit.
    rule(
        "v0:64 = entryreg r1; v1:8 = const 63; v2:64 = lshr v0, v1; v3:64 = add v0, v2; v4:8 = const 1; v5:64 = ashr v3, v4; return [r0=v5]",
        "v0:64 = entryreg r1; v1:64 = const 2; v2:64 = sdiv v0, v1; return [r0=v2]",
    );
    // The remainder: ((x + bias) & 7) - bias.
    rule(
        "v0:64 = entryreg r1; v1:8 = const 63; v2:64 = ashr v0, v1; v3:8 = const 61; v4:64 = lshr v2, v3; v5:64 = add v0, v4; v6:64 = const 7; v7:64 = and v5, v6; v8:64 = sub v7, v4; return [r0=v8]",
        "v0:64 = entryreg r1; v1:64 = const 8; v2:64 = srem v0, v1; return [r0=v2]",
    );
    // A bias for another power than the shift: plain arithmetic.
    kept(
        "v0:64 = entryreg r1; v1:8 = const 63; v2:64 = ashr v0, v1; v3:8 = const 60; v4:64 = lshr v2, v3; v5:64 = add v0, v4; v6:8 = const 3; v7:64 = ashr v5, v6; return [r0=v7]",
    );
    // No bias at all: an arithmetic shift rounds down, a division does not.
    kept("v0:64 = entryreg r1; v1:8 = const 3; v2:64 = ashr v0, v1; return [r0=v2]");
}

// ---- control flow and traps ----

#[test]
fn branches_fold() {
    // On a constant; the untaken side becomes unreachable and the blocks merge.
    rule(
        "b0:; v0:64 = entryreg r1; v1:1 = const 1; branch v1, b1, b2; b1:; return [r0=v0]; b2:; trap.ud",
        "v0:64 = entryreg r1; return [r0=v0]",
    );
    rule(
        "b0:; v0:64 = entryreg r1; v1:1 = const 0; branch v1, b1, b2; b1:; return [r0=v0]; b2:; trap.ud",
        "trap.ud",
    );
    // With identical edges.
    rule(
        "b0:; v0:64 = entryreg r1; v1:1 = entryreg zf; branch v1, b1(v0), b1(v0); b1(v2:64):; return [r0=v2]",
        "v0:64 = entryreg r1; return [r0=v0]",
    );
    // Same target, different arguments: a real choice.
    kept(
        "b0:; v0:64 = entryreg r1; v1:64 = entryreg r2; v2:1 = entryreg zf; branch v2, b1(v0), b1(v1); b1(v3:64):; return [r0=v3]",
    );
    // On a negated condition: the edges swap.
    rule(
        "b0:; v0:1 = entryreg zf; v1:1 = not v0; branch v1, b1, b2; b1:; trap.ud; b2:; trap.bp",
        "b0:; v0:1 = entryreg zf; branch v0, b2, b1; b1:; trap.ud; b2:; trap.bp",
    );
}

#[test]
fn switches_fold() {
    rule(
        "b0:; v0:32 = const 5; switch v0, 1 => b1, 5 => b2, default => b3; b1:; trap.ud; b2:; trap.bp; b3:; trap.hlt",
        "trap.bp",
    );
    rule(
        "b0:; v0:32 = const 7; switch v0, 1 => b1, 5 => b2, default => b3; b1:; trap.ud; b2:; trap.bp; b3:; trap.hlt",
        "trap.hlt",
    );
    // Every edge goes to the same place.
    rule(
        "b0:; v0:64 = entryreg r1; v1:32 = trunc v0; switch v1, 1 => b1, 5 => b1, default => b1; b1:; trap.ud",
        "trap.ud",
    );
    kept(
        "b0:; v0:64 = entryreg r1; v1:32 = trunc v0; switch v1, 1 => b1, default => b2; b1:; trap.ud; b2:; trap.bp",
    );
}

#[test]
fn blocks_merge_and_forwarders_are_skipped() {
    // A chain of single-entry blocks is one block; parameters become their arguments.
    rule(
        "b0:; v0:64 = entryreg r1; jump b1(v0); b1(v1:64):; v2:64 = not v1; jump b2; b2:; return [r0=v2]",
        "v0:64 = entryreg r1; v1:64 = not v0; return [r0=v1]",
    );
    // An empty block that only jumps on is skipped; the branch then has identical edges.
    rule("b0:; v0:1 = entryreg zf; branch v0, b1, b2; b1:; jump b3; b2:; jump b3; b3:; trap.ud", "trap.ud");
    // A forwarding block that passes arguments is kept: the edge carries a choice of values.
    kept(
        "b0:; v0:64 = entryreg r1; v1:64 = entryreg r2; v2:1 = entryreg zf; branch v2, b1, b2(v0); b1:; jump b2(v1); b2(v3:64):; return [r0=v3]",
    );
    // A loop: the header has two predecessors and is not merged; an empty infinite loop stays.
    kept(
        "b0:; v0:64 = entryreg r1; jump b1(v0); b1(v1:64):; v2:64 = load v1; v3:64 = const 0; v4:1 = eq v2, v3; branch v4, b2, b1(v2); b2:; return [r0=v2]",
    );
    kept("b0:; jump b1; b1:; jump b1");
}

#[test]
fn unreachable_blocks_are_removed() {
    rule(
        "b0:; v0:64 = entryreg r1; return [r0=v0]; b1:; v1:64 = const 1; store v1, v1; jump b1",
        "v0:64 = entryreg r1; return [r0=v0]",
    );
}

#[test]
fn trap_checks() {
    // A check proven false disappears; one proven true ends the block.
    rule(
        "v0:64 = entryreg r1; v1:1 = const 0; trapif.de v1; return [r0=v0]",
        "v0:64 = entryreg r1; return [r0=v0]",
    );
    rule(
        "v0:64 = entryreg r1; v1:1 = const 1; store v0, v0; trapif.br v1; store v0, v0; return [r0=v0]",
        "v0:64 = entryreg r1; store v0, v0; trap.br",
    );
    // What made the rest of the block unreachable takes dominated blocks with it.
    rule(
        "b0:; v0:64 = entryreg r1; v1:1 = const 1; trapif.of v1; v2:64 = not v0; jump b1; b1:; store v2, v2; return [r0=v2]",
        "trap.of",
    );
    // Proven false through known bits: the quotient of a zero-extended dividend fits.
    rule(
        "v0:64 = entryreg r1; v1:32 = trunc v0; v2:64 = zext v1; v3:8 = const 32; v4:64 = lshr v2, v3; v5:64 = const 0; v6:1 = ne v4, v5; trapif.de v6; return [r0=v2]",
        "v0:64 = entryreg r1; v1:32 = trunc v0; v2:64 = zext v1; return [r0=v2]",
    );
    kept("v0:64 = entryreg r1; v1:1 = entryreg zf; trapif.de v1; return [r0=v0]");
}

// ---- common subexpressions ----

#[test]
fn common_subexpressions_merge() {
    rule(
        "v0:64 = entryreg r1; v1:64 = entryreg r2; v2:64 = add v0, v1; v3:64 = add v1, v0; return [r0=v2, r1=v3]",
        "v0:64 = entryreg r1; v1:64 = entryreg r2; v2:64 = add v0, v1; return [r0=v2, r1=v2]",
    );
    // Two constants of the same value, two reads of the same sub-register.
    rule(
        "v0:64 = entryreg r1; v1:32 = trunc v0; v2:32 = trunc v0; v3:32 = const 5; v4:32 = const 5; v5:32 = mul v1, v3; v6:32 = mul v2, v4; store v0, v5; store v0, v6; return []",
        "v0:64 = entryreg r1; v1:32 = trunc v0; v2:32 = const 5; v3:32 = mul v1, v2; store v0, v3; store v0, v3; return []",
    );
    // Into a dominating block, not into a sibling.
    rule(
        "b0:; v0:64 = entryreg r1; v1:1 = entryreg zf; v2:64 = not v0; store v0, v2; branch v1, b1, b2; b1:; v3:64 = not v0; return [r0=v3]; b2:; trap.ud",
        "b0:; v0:64 = entryreg r1; v1:1 = entryreg zf; v2:64 = not v0; store v0, v2; branch v1, b1, b2; b1:; return [r0=v2]; b2:; trap.ud",
    );
    kept(
        "b0:; v0:64 = entryreg r1; v1:1 = entryreg zf; branch v1, b1, b2; b1:; v2:64 = not v0; return [r0=v2]; b2:; v3:64 = not v0; return [r1=v3]",
    );
    // A division merges into an identical dominating one (which has already not trapped).
    rule(
        "v0:64 = entryreg r1; v1:64 = entryreg r2; v2:64 = udiv v0, v1; store v0, v2; v3:64 = udiv v0, v1; return [r0=v3]",
        "v0:64 = entryreg r1; v1:64 = entryreg r2; v2:64 = udiv v0, v1; store v0, v2; return [r0=v2]",
    );
}

#[test]
fn what_common_subexpressions_must_not_merge() {
    // Float operands are not interchangeable: a NaN result depends on their order.
    kept(
        "v0:128 = entryreg v0; v1:64 = trunc v0; v2:64 = extract v0, 64; v3:64 = fadd v1, v2; v4:64 = fadd v2, v1; return [r0=v3, r1=v4]",
    );
    rule(
        "v0:128 = entryreg v0; v1:64 = trunc v0; v2:64 = extract v0, 64; v3:64 = fadd v1, v2; v4:64 = fadd v1, v2; return [r0=v3, r1=v4]",
        "v0:128 = entryreg v0; v1:64 = trunc v0; v2:64 = extract v0, 64; v3:64 = fadd v1, v2; return [r0=v3, r1=v3]",
    );
    // Each undef is its own unknown value.
    kept("v0:64 = undef.value; v1:64 = undef.value; return [r0=v0, r1=v1]");
    // Loads read state: two loads of one address are two reads.
    kept("v0:64 = entryreg r1; v1:64 = load v0; store v0, v0; v2:64 = load v0; return [r0=v1, r1=v2]");
    // Subtraction and order comparisons are not commutative.
    kept(
        "v0:64 = entryreg r1; v1:64 = entryreg r2; v2:64 = sub v0, v1; v3:64 = sub v1, v0; return [r0=v2, r1=v3]",
    );
}

// ---- dead code ----

#[test]
fn dead_code_is_removed() {
    // Pure computation, a dead load (premise P7), dead projections, a pure intrinsic.
    rule(
        "v0:64 = entryreg r1; v1:64 = not v0; v2:64 = load v1; v3:64 = add v2, v0; return [r0=v0]",
        "v0:64 = entryreg r1; return [r0=v0]",
    );
    rule(
        "v0:64 = entryreg r1; v1 = call v0 [r1=v0] -> {r0, r1}; v2:64 = calldef v1, r0; v3:64 = calldef v1, r1; return [r0=v2]",
        "v0:64 = entryreg r1; v1 = call v0 [r1=v0] -> {r0, r1}; v2:64 = calldef v1, r0; return [r0=v2]",
    );
    rule(
        "v0:64 = entryreg r1; v1 = unknown unlifted mem=none [r1=v0] -> {r0}; v2:64 = effectdef v1, r0; return [r0=v0]",
        "v0:64 = entryreg r1; v1 = unknown unlifted mem=none [r1=v0] -> {r0}; return [r0=v0]",
    );
    rule(
        "v0:64 = entryreg r1; v1:32 = trunc v0; v2:8 = trunc v0; v3 = intrinsic crc32(v1, v2); v4:32 = result v3, 0; return [r0=v0]",
        "v0:64 = entryreg r1; return [r0=v0]",
    );
    // An impure intrinsic stays even when its result is unused.
    rule("v0 = intrinsic rdtsc(); v1:64 = result v0, 0; return []", "v0 = intrinsic rdtsc(); return []");
    // A store and a call stay.
    kept("v0:64 = entryreg r1; store v0, v0; v1 = call v0 [] -> {}; return []");
}

#[test]
fn dead_divisions() {
    // By a non-zero constant: cannot trap, removed.
    rule(
        "v0:64 = entryreg r1; v1:64 = const 10; v2:64 = udiv v0, v1; return [r0=v0]",
        "v0:64 = entryreg r1; return [r0=v0]",
    );
    // The divisor may be zero: the trap is behaviour, the division stays.
    kept("v0:64 = entryreg r1; v1:64 = entryreg r2; v2:64 = udiv v0, v1; return [r0=v0]");
    // Signed by a register known to be neither 0 nor -1.
    rule(
        "v0:64 = entryreg r1; v1:64 = entryreg r2; v2:64 = const 2; v3:64 = or v1, v2; v4:64 = const 0xfffffffffffffffe; v5:64 = and v3, v4; v6:64 = sdiv v0, v5; return [r0=v0]",
        "v0:64 = entryreg r1; return [r0=v0]",
    );
    // Signed by a non-zero value that may be -1.
    kept(
        "v0:64 = entryreg r1; v1:64 = entryreg r2; v2:64 = const 2; v3:64 = or v1, v2; v4:64 = sdiv v0, v3; return [r0=v0]",
    );
    // An unused division next to a used one of the same operands traps when that one does.
    rule(
        "v0:64 = entryreg r1; v1:64 = entryreg r2; v2:64 = udiv v0, v1; v3:64 = urem v0, v1; return [r0=v3]",
        "v0:64 = entryreg r1; v1:64 = entryreg r2; v2:64 = urem v0, v1; return [r0=v2]",
    );
    // Not across a store: the trap would move after it.
    kept(
        "v0:64 = entryreg r1; v1:64 = entryreg r2; v2:64 = udiv v0, v1; store v0, v0; v3:64 = urem v0, v1; return [r0=v3]",
    );
}

// ---- block parameters ----

#[test]
fn redundant_parameters() {
    // Every edge passes the same value.
    rule(
        "b0:; v0:64 = entryreg r1; v1:1 = entryreg zf; branch v1, b1, b2; b1:; store v0, v0; jump b3(v0); b2:; jump b3(v0); b3(v2:64):; return [r0=v2]",
        "b0:; v0:64 = entryreg r1; v1:1 = entryreg zf; branch v1, b1, b2; b1:; store v0, v0; jump b2; b2:; return [r0=v0]",
    );
    // A loop-invariant value passed around the loop.
    rule(
        "b0:; v0:64 = entryreg r1; jump b1(v0); b1(v1:64):; v2:64 = load v1; v3:64 = const 0; v4:1 = eq v2, v3; branch v4, b2, b1(v1); b2:; return [r0=v1]",
        "b0:; v0:64 = entryreg r1; jump b1; b1:; v1:64 = load v0; v2:64 = const 0; v3:1 = eq v1, v2; branch v3, b2, b1; b2:; return [r0=v0]",
    );
    // An unused parameter goes away with its arguments (which may then be dead).
    rule(
        "b0:; v0:64 = entryreg r1; v1:64 = entryreg r2; v2:1 = entryreg zf; v3:64 = not v0; branch v2, b1(v3), b1(v1); b1(v4:64):; return [r0=v0]",
        "v0:64 = entryreg r1; return [r0=v0]",
    );
    kept(
        "b0:; v0:64 = entryreg r1; v1:64 = entryreg r2; v2:1 = entryreg zf; branch v2, b1(v0), b1(v1); b1(v3:64):; return [r0=v3]",
    );
}

/// Two parameters of an irreducible loop that only receive each other and one outside value:
/// no local rule sees that both are that value.
#[test]
fn redundant_parameters_in_an_irreducible_loop() {
    rule(
        "b0:; v0:64 = entryreg r1; v1:1 = entryreg zf; branch v1, b1(v0), b2(v0); \
         b1(v2:64):; v3:64 = load v2; v4:64 = const 0; v5:1 = eq v3, v4; branch v5, b2(v2), b3; \
         b2(v6:64):; v7:64 = load v6; v8:64 = const 1; v9:1 = eq v7, v8; branch v9, b1(v6), b3; \
         b3:; return [r0=v0]",
        "b0:; v0:64 = entryreg r1; v1:1 = entryreg zf; branch v1, b1, b2; \
         b1:; v2:64 = load v0; v3:64 = const 0; v4:1 = eq v2, v3; branch v4, b2, b3; \
         b2:; v5:64 = load v0; v6:64 = const 1; v7:1 = eq v5, v6; branch v7, b1, b3; \
         b3:; return [r0=v0]",
    );
}

// ---- flags passed through block parameters ----

/// `cmp a, b` on two paths, then `jle` in the block they join: the flags arrive as parameters.
/// The condition is computed in each predecessor, where it becomes a comparison.
#[test]
fn conditions_over_flag_parameters_move_into_the_predecessors() {
    let flags = |a: &str, b: &str, n: u32| {
        format!(
            "v{0}:64 = sub {a}, {b}; v{1}:64 = const 0; v{2}:1 = const 0; v{3}:1 = eq v{0}, v{1}; v{4}:1 = slt v{0}, v{1}; v{5}:1 = suboverflow {a}, {b}, v{2}",
            n,
            n + 1,
            n + 2,
            n + 3,
            n + 4,
            n + 5
        )
    };
    rule(
        &format!(
            "b0:; v0:64 = entryreg r1; v1:64 = entryreg r2; v2:64 = entryreg r3; v3:1 = entryreg cf; branch v3, b1, b2; \
             b1:; {}; jump b3(v13, v14, v15); \
             b2:; {}; jump b3(v23, v24, v25); \
             b3(v30:1, v31:1, v32:1):; v33:1 = xor v31, v32; v34:1 = or v30, v33; branch v34, b4, b5; \
             b4:; trap.ud; b5:; trap.bp",
            flags("v0", "v1", 10),
            flags("v0", "v2", 20)
        ),
        "b0:; v0:64 = entryreg r1; v1:64 = entryreg r2; v2:64 = entryreg r3; v3:1 = entryreg cf; branch v3, b1, b2; \
         b1:; v4:1 = sle v0, v1; jump b3(v4); \
         b2:; v5:1 = sle v0, v2; jump b3(v5); \
         b3(v6:1):; branch v6, b4, b5; \
         b4:; trap.ud; b5:; trap.bp",
    );
    // A flag that is also used on its own stays a parameter, and so does the formula.
    kept(
        "b0:; v0:1 = entryreg zf; v1:1 = entryreg sf; v2:1 = entryreg cf; branch v2, b1(v0, v1), b1(v1, v0); \
         b1(v3:1, v4:1):; v5:1 = or v3, v4; return [zf=v5, sf=v3]",
    );
    // One parameter: nothing would be gained.
    kept(
        "b0:; v0:1 = entryreg zf; v1:1 = entryreg sf; v2:1 = entryreg cf; branch v2, b1(v0), b1(v1); b1(v3:1):; v4:1 = not v3; return [zf=v4]",
    );
}

#[test]
fn clobbered_registers_are_not_call_arguments() {
    // Premise P1: r1 and r2 hold what the first call left in them; the second call does not
    // take them as arguments. r3 holds something else and stays.
    rule(
        "v0:64 = entryreg sp; v1:64 = entryreg r3; v2:64 = undef.clobber r1; v3:64 = undef.clobber r2; v4:64 = const 0x1000; \
         v5 = call v4 [r1=v1, sp=v0] -> {r0} clobbers {r1, r2}; v6 = call v4 [r1=v2, r2=v3, r3=v1, sp=v0] -> {r0} clobbers {r1, r2}; \
         v7:64 = calldef v6, r0; return [r0=v7]",
        "v0:64 = entryreg sp; v1:64 = entryreg r3; v2:64 = const 0x1000; \
         v3 = call v2 [r1=v1, sp=v0] -> {r0} clobbers {r1, r2}; v4 = call v2 [r3=v1, sp=v0] -> {r0} clobbers {r1, r2}; \
         v5:64 = calldef v4, r0; return [r0=v5]",
    );
    // Tail calls likewise.
    rule(
        "v0:64 = entryreg sp; v1:64 = undef.clobber r1; v2:64 = const 0x1000; tailcall v2 [r1=v1, sp=v0]",
        "v0:64 = entryreg sp; v1:64 = const 0x1000; tailcall v1 [sp=v0]",
    );
}

#[test]
fn clobbered_registers_stay_where_analysis_decides() {
    // Another register's clobbered value is a value like any other here.
    kept(
        "v0:64 = entryreg sp; v1:64 = undef.clobber r2; v2:64 = const 0x1000; v3 = call v2 [r1=v1, sp=v0] -> {r0} clobbers {r1}; return []",
    );
    // A merge of a clobbered value with another one.
    kept(
        "b0:; v0:64 = entryreg sp; v1:1 = entryreg zf; v2:64 = entryreg r1; v3:64 = undef.clobber r1; v4:64 = const 0x1000; branch v1, b1(v2), b1(v3); \
         b1(v5:64):; v6 = call v4 [r1=v5, sp=v0] -> {} ; return []",
    );
    // Returns, unresolved jumps and unknown effects keep their snapshots.
    kept("v0:64 = entryreg sp; v1:64 = undef.clobber r1; return [r1=v1, sp=v0]");
    kept("v0:64 = entryreg sp; v1:64 = undef.clobber r1; v2:64 = const 0x1000; ijump v2 [r1=v1, sp=v0]");
    kept("v0:64 = undef.clobber r1; v1 = unknown io mem=none [r1=v0] -> {}; return []");
}

#[test]
fn clobbered_values_of_one_register_merge() {
    rule(
        "v0:64 = undef.clobber r1; v1:64 = undef.clobber r1; v2:64 = undef.clobber r2; store v0, v1; store v0, v2; return []",
        "v0:64 = undef.clobber r1; v1:64 = undef.clobber r2; store v0, v0; store v0, v1; return []",
    );
}

/// A shuffle of lanes that are slices of scalars or constants is the `concat` of those slices.
#[test]
fn shuffles_of_scalars_become_concatenations() {
    // movd xmm0, eax; movd xmm1, edx; punpckldq xmm0, xmm1; movq [rdi], xmm0
    rule(
        "v0:64 = entryreg r1; v1:32 = trunc v0; v2:64 = entryreg r2; v3:32 = trunc v2; \
         v4:128 = zext v1; v5:128 = zext v3; v6:128 = shuffle.x32 v4, v5, [0, 4, 1, 5]; \
         v7:64 = trunc v6; v8:64 = entryreg r3; store v8, v7; return []",
        "v0:64 = entryreg r1; v1:32 = trunc v0; v2:64 = entryreg r2; v3:32 = trunc v2; \
         v4:64 = concat v3, v1; v8:64 = entryreg r3; store v8, v4; return []",
    );
    // punpcklqdq of two pointers, stored as one 16-byte value.
    rule(
        "v0:64 = entryreg r1; v1:64 = entryreg r2; v2:128 = zext v0; v3:128 = zext v1; \
         v4:128 = shuffle.x64 v2, v3, [0, 2]; v5:64 = entryreg r3; store v5, v4; return []",
        "v0:64 = entryreg r1; v1:64 = entryreg r2; v4:128 = concat v1, v0; \
         v5:64 = entryreg r3; store v5, v4; return []",
    );
    // Lanes of a constant and zero lanes.
    rule(
        "v0:64 = entryreg r1; v1:32 = trunc v0; v2:128 = zext v1; v3:128 = const 0x700000000; \
         v4:128 = shuffle.x32 v2, v3, [5, 0, z, z]; return [v0=v4]",
        "v0:64 = entryreg r1; v1:32 = trunc v0; v2:32 = const 7; v3:64 = concat v1, v2; \
         v4:128 = zext v3; return [v0=v4]",
    );
}

/// A lane of a real vector value keeps the shuffle.
#[test]
fn shuffles_of_vectors_stay() {
    kept("v0:128 = entryreg v1; v1:128 = shuffle.x32 v0, v0, [1, 0, 2, 3]; return [v0=v1]");
    // 16-bit lanes are not scalarised.
    kept(
        "v0:64 = entryreg r1; v1:16 = trunc v0; v2:128 = zext v1; \
         v3:128 = shuffle.x16 v2, v2, [0, 0, 0, 0, 0, 0, 0, 0]; return [v0=v3]",
    );
}

/// The low part of a 128-bit operation whose low bits depend only on the operands' low bits is
/// the operation on their low parts: a `double` in a vector register masked or negated.
#[test]
fn low_parts_of_vector_register_arithmetic() {
    // andpd with a constant mask, then the low double read.
    rule(
        "v0:128 = entryreg v1; v1:128 = const 0x7fffffffffffffff; v2:128 = and v0, v1; \
         v3:64 = trunc v2; return [r0=v3]",
        "v0:128 = entryreg v1; v1:64 = trunc v0; v2:64 = const 0x7fffffffffffffff; v3:64 = and v1, v2; \
         return [r0=v3]",
    );
    // xorpd of two registers, then not.
    rule(
        "v0:128 = entryreg v1; v1:128 = entryreg v2; v2:128 = xor v0, v1; v3:128 = not v2; \
         v4:64 = trunc v3; return [r0=v4]",
        "v0:128 = entryreg v1; v1:128 = entryreg v2; v2:64 = trunc v0; v3:64 = trunc v1; \
         v4:64 = xor v2, v3; v5:64 = not v4; return [r0=v5]",
    );
    // The wide value is used elsewhere: it stays.
    kept(
        "v0:128 = entryreg v1; v1:128 = entryreg v2; v2:128 = and v0, v1; v3:64 = trunc v2; \
         return [r0=v3, v0=v2]",
    );
}

/// A 128-bit block parameter read only as its low 64 bits is a 64-bit parameter.
#[test]
fn vector_register_parameters_read_low_become_narrow() {
    rule(
        "b0:; v0:128 = entryreg v1; v1:128 = entryreg v2; v2:1 = entryreg zf; branch v2, b1(v0), b1(v1); \
         b1(v3:128):; v4:64 = trunc v3; v5:64 = trunc v3; v6:64 = add v4, v5; return [r0=v6]",
        "b0:; v0:128 = entryreg v1; v1:128 = entryreg v2; v2:1 = entryreg zf; v7:64 = trunc v0; \
         v8:64 = trunc v1; branch v2, b1(v7), b1(v8); \
         b1(v3:64):; v9:8 = const 1; v6:64 = shl v3, v9; return [r0=v6]",
    );
    // Through a second merge: both parameters.
    rule(
        "b0:; v0:128 = entryreg v1; v1:128 = entryreg v2; v2:1 = entryreg zf; v9:1 = entryreg cf; \
         branch v2, b1(v0), b1(v1); \
         b1(v3:128):; branch v9, b2(v3), b2(v0); \
         b2(v4:128):; v5:64 = trunc v4; return [r0=v5]",
        "b0:; v0:128 = entryreg v1; v1:128 = entryreg v2; v2:1 = entryreg zf; v9:1 = entryreg cf; \
         v10:64 = trunc v0; v11:64 = trunc v1; branch v2, b1(v10), b1(v11); \
         b1(v3:64):; branch v9, b2(v3), b2(v10); \
         b2(v4:64):; return [r0=v4]",
    );
    // Read whole somewhere: it stays.
    kept(
        "b0:; v0:128 = entryreg v1; v1:128 = entryreg v2; v2:1 = entryreg zf; branch v2, b1(v0), b1(v1); \
         b1(v3:128):; v4:64 = trunc v3; return [r0=v4, v0=v3]",
    );
}
