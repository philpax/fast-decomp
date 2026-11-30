//! Rules and refusals of the stack analysis, on functions in the IR text form. Every case is also
//! verified and checked against the input with the frame-aware equivalence checker (support).

mod support;

use fd_analysis::stack::{Area, Balance, MemoryReason, SlotKind};
use fd_x86::regs::{RBP, RBX};
use support::*;

/// `push rbx; call f; pop rbx; ret`: the save is promoted, `rbx` is proven preserved, the stack is
/// balanced, and the snapshot of the return keeps only the candidate results.
#[test]
fn saved_register_across_a_call() {
    let run = analyze_sysv(
        "
        b0:
          v0:64 = entryreg rsp
          v1:64 = entryreg rbx
          v2:64 = entryreg rdi
          v3:64 = const 0xfffffffffffffff8
          v4:64 = add v0, v3
          store v4, v1
          v5:64 = const 0x2000
          v6 = call v5 direct=0x2000 [rdi=v2, rsp=v4] -> {rax}
          v7:64 = calldef v6, rax
          v8:64 = load v4
          v9:64 = const 8
          v10:64 = add v0, v9
          return [rax=v7, rbx=v8, rsp=v10]
        ",
    );
    run.expect(
        "
        b0:
          v0:64 = entryreg rsp
          v2:64 = entryreg rdi
          v3:64 = const 0xfffffffffffffff8
          v4:64 = add v0, v3
          v5:64 = const 0x2000
          v6 = call v5 direct=0x2000 [rdi=v2, rsp=v4] -> {rax}
          v7:64 = calldef v6, rax
          return [rax=v7]
        ",
    );
    assert_eq!(run.slot(-8).kind, SlotKind::Saved(RBX));
    assert!(run.frame.preserved.contains(RBX));
    assert!(run.frame.balanced);
    assert_eq!(run.frame.exits[0].balance, Balance::Balanced);
    assert_eq!(run.frame.calls[0].sp, Some(-8));
    assert!(run.frame.premises.call_frame);
}

/// A spill and reload around a call becomes the value itself.
#[test]
fn spill_across_a_call() {
    let run = analyze_sysv(
        "
        b0:
          v0:64 = entryreg rsp
          v1:64 = entryreg rdi
          v2:64 = const 0xffffffffffffffe0
          v3:64 = add v0, v2
          v4:64 = const 0xfffffffffffffff0
          v5:64 = add v0, v4
          store v5, v1
          v6:64 = const 0x2000
          v7 = call v6 direct=0x2000 [rdi=v1, rsp=v3] -> {rax, rdi}
          v8:64 = calldef v7, rax
          v9:64 = load v5
          v10:64 = add v8, v9
          v11:64 = const 8
          v12:64 = add v0, v11
          return [rax=v10, rsp=v12]
        ",
    );
    run.expect(
        "
        b0:
          v0:64 = entryreg rsp
          v1:64 = entryreg rdi
          v2:64 = const 0xffffffffffffffe0
          v3:64 = add v0, v2
          v6:64 = const 0x2000
          v7 = call v6 direct=0x2000 [rdi=v1, rsp=v3] -> {rax, rdi}
          v8:64 = calldef v7, rax
          v10:64 = add v8, v1
          return [rax=v10]
        ",
    );
    assert_eq!(run.slot(-16).kind, SlotKind::Promoted);
    assert_eq!(run.frame.calls[0].area_end, -16);
}

/// A slot live around a loop's back edge gets a block parameter.
#[test]
fn loop_carried_slot() {
    let run = analyze_sysv(
        "
        b0:
          v0:64 = entryreg rsp
          v1:64 = entryreg rdi
          v2:64 = const 0xfffffffffffffff0
          v3:64 = add v0, v2
          v4:64 = const 0
          store v3, v4
          jump b1(v1)
        b1(v5:64):
          v6:64 = load v3
          v7:64 = add v6, v5
          store v3, v7
          v8:64 = const 0xffffffffffffffff
          v9:64 = add v5, v8
          v10:64 = const 0
          v11:1 = ne v9, v10
          branch v11, b1(v9), b2
        b2:
          v12:64 = load v3
          v13:64 = const 8
          v14:64 = add v0, v13
          return [rax=v12, rsp=v14]
        ",
    );
    run.expect(
        "
        b0:
          v1:64 = entryreg rdi
          v4:64 = const 0
          jump b1(v1, v4)
        b1(v5:64, v6:64):
          v7:64 = add v6, v5
          v8:64 = const 0xffffffffffffffff
          v9:64 = add v5, v8
          v10:64 = const 1
          v11:1 = ne v5, v10
          branch v11, b1(v9, v7), b2
        b2:
          return [rax=v7]
        ",
    );
}

/// A read before any store: an uninitialised local becomes `undef.uninit`.
#[test]
fn uninitialised_read() {
    let run = analyze_sysv(
        "
        b0:
          v0:64 = entryreg rsp
          v1:64 = const 0xfffffffffffffff0
          v2:64 = add v0, v1
          v3:32 = load v2
          v4:64 = zext v3
          v5:64 = const 8
          v6:64 = add v0, v5
          return [rax=v4, rsp=v6]
        ",
    );
    run.expect(
        "
        b0:
          v0:32 = undef.uninit
          v1:64 = zext v0
          return [rax=v1]
        ",
    );
}

/// A narrower load of a promoted slot reads part of the stored value.
#[test]
fn narrow_load_is_an_extract() {
    let run = analyze_sysv(
        "
        b0:
          v0:64 = entryreg rsp
          v1:64 = entryreg rdi
          v2:64 = const 0xfffffffffffffff0
          v3:64 = add v0, v2
          store v3, v1
          v4:64 = const 0xfffffffffffffff4
          v5:64 = add v0, v4
          v6:16 = load v5
          v7:64 = zext v6
          v8:64 = const 8
          v9:64 = add v0, v8
          return [rax=v7, rsp=v9]
        ",
    );
    run.expect(
        "
        b0:
          v1:64 = entryreg rdi
          v6:16 = extract v1, 32
          v7:64 = zext v6
          return [rax=v7]
        ",
    );
}

/// A store narrower than the slot (mixed widths): the slot stays memory.
#[test]
fn mixed_widths_stay_memory() {
    let run = analyze_sysv(
        "
        b0:
          v0:64 = entryreg rsp
          v1:64 = entryreg rdi
          v2:64 = const 0xfffffffffffffff0
          v3:64 = add v0, v2
          store v3, v1
          v4:64 = const 0xfffffffffffffff4
          v5:64 = add v0, v4
          v6:32 = trunc v1
          store v5, v6
          v7:64 = load v3
          v8:64 = const 8
          v9:64 = add v0, v8
          return [rax=v7, rsp=v9]
        ",
    );
    assert_eq!(run.slot(-16).kind, SlotKind::Memory(MemoryReason::Shape));
    assert_eq!(memory_ops(&run.after), memory_ops(&run.before));
}

/// Partially overlapping accesses (`[-16, -8)` and `[-12, -4)`) form one slot that stays memory.
#[test]
fn partial_overlap_stays_memory() {
    let run = analyze_sysv(
        "
        b0:
          v0:64 = entryreg rsp
          v1:64 = entryreg rdi
          v2:64 = const 0xfffffffffffffff0
          v3:64 = add v0, v2
          store v3, v1
          v4:64 = const 0xfffffffffffffff4
          v5:64 = add v0, v4
          v6:64 = load v5
          v8:64 = const 8
          v9:64 = add v0, v8
          return [rax=v6, rsp=v9]
        ",
    );
    let slot = run.slot(-16);
    assert_eq!((slot.size, slot.kind), (12, SlotKind::Memory(MemoryReason::Shape)));
}

/// `struct S s; s.a = 1; s.b = 2; f(&s); return s.a;`: the address of the first field escapes, both
/// fields stay memory under either escape rule, and their stores stay.
#[test]
fn escaped_struct_fields_stay_memory() {
    let body = "
        b0:
          v0:64 = entryreg rsp
          v1:64 = const 0xffffffffffffffe8
          v2:64 = add v0, v1
          v3:64 = const 0xfffffffffffffff0
          v4:64 = add v0, v3
          v5:32 = const 1
          store v4, v5
          v6:64 = const 0xfffffffffffffff4
          v7:64 = add v0, v6
          v8:32 = const 2
          store v7, v8
          v9:64 = const 0x2000
          v10 = call v9 direct=0x2000 [rdi=v4, rsp=v2] -> {rax}
          v11:32 = load v4
          v12:64 = zext v11
          v13:64 = const 8
          v14:64 = add v0, v13
          return [rax=v12, rsp=v14]
        ";
    for ctx in [fd_analysis::stack::StackContext::default(), floor_rule()] {
        let run = analyze_with(body, &SYSV, &ctx);
        assert_eq!(run.slot(-16).kind, SlotKind::Memory(MemoryReason::Escaped));
        assert_eq!(run.slot(-12).kind, SlotKind::Memory(MemoryReason::Escaped));
        assert!(run.frame.escaped);
        assert_eq!(run.frame.escape_floor, Some(-16));
    }
}

/// A spill below the escaped object: memory under the whole-frame rule, promoted under the floor
/// rule.
#[test]
fn escape_rules_differ_below_the_floor() {
    let body = "
        b0:
          v0:64 = entryreg rsp
          v1:64 = entryreg rsi
          v2:64 = const 0xffffffffffffffd0
          v3:64 = add v0, v2
          v4:64 = const 0xffffffffffffffe0
          v5:64 = add v0, v4
          store v5, v1
          v6:64 = const 0xfffffffffffffff0
          v7:64 = add v0, v6
          v9:64 = const 0x2000
          v10 = call v9 direct=0x2000 [rdi=v7, rsp=v3] -> {rax}
          v11:64 = load v5
          v13:64 = const 8
          v14:64 = add v0, v13
          return [rax=v11, rsp=v14]
        ";
    let whole = analyze_sysv(body);
    assert_eq!(whole.slot(-32).kind, SlotKind::Memory(MemoryReason::Escaped));
    let floor = analyze_with(body, &SYSV, &floor_rule());
    assert_eq!(floor.slot(-32).kind, SlotKind::Promoted);
    assert!(floor.frame.premises.escape_floor);
}

/// A saved register stays promoted while a local escapes (P8(b)).
#[test]
fn saved_register_with_an_escape() {
    let run = analyze_sysv(
        "
        b0:
          v0:64 = entryreg rsp
          v1:64 = entryreg rbx
          v2:64 = const 0xfffffffffffffff8
          v3:64 = add v0, v2
          store v3, v1
          v4:64 = const 0xffffffffffffffd8
          v5:64 = add v0, v4
          v6:64 = const 0xffffffffffffffe0
          v7:64 = add v0, v6
          v9:64 = const 0x2000
          v10 = call v9 direct=0x2000 [rdi=v7, rsp=v5] -> {rax}
          v11:64 = load v3
          v13:64 = const 8
          v14:64 = add v0, v13
          return [rbx=v11, rsp=v14]
        ",
    );
    assert_eq!(run.slot(-8).kind, SlotKind::Saved(RBX));
    assert!(run.frame.preserved.contains(RBX));
    assert!(run.frame.premises.compiler_slots);
}

/// A frame-pointer frame with `leave`: `rbp` is restored from its save slot, the stack pointer from
/// `rbp`, and both are proven.
#[test]
fn frame_pointer_and_leave() {
    let run = analyze_sysv(
        "
        b0:
          v0:64 = entryreg rsp
          v1:64 = entryreg rbp
          v2:64 = const 0xfffffffffffffff8
          v3:64 = add v0, v2
          store v3, v1
          v4:64 = const 0xffffffffffffffe8
          v5:64 = add v0, v4
          v6:32 = const 5
          store v5, v6
          v7:32 = load v5
          v8:64 = zext v7
          v9:64 = load v3
          v10:64 = const 8
          v11:64 = add v3, v10
          v12:64 = add v11, v10
          return [rax=v8, rbp=v9, rsp=v12]
        ",
    );
    run.expect(
        "
        b0:
          v0:64 = const 5
          return [rax=v0]
        ",
    );
    assert!(run.frame.preserved.contains(RBP));
}

/// An exit whose stack pointer is not provable keeps it, with a diagnostic.
#[test]
fn unbalanced_exit_keeps_the_stack_pointer() {
    let run = analyze_sysv(
        "
        b0:
          v0:64 = entryreg rsp
          v1:64 = entryreg rdi
          v2:64 = add v0, v1
          return [rsp=v2]
        ",
    );
    run.unchanged();
    assert!(!run.frame.balanced);
    assert_eq!(run.frame.exits[0].balance, Balance::Unknown);
    assert_eq!(run.frame.diagnostics.len(), 1);
}

/// A return with the stack pointer at a known wrong offset.
#[test]
fn exit_at_a_wrong_offset() {
    let run = analyze_sysv(
        "
        b0:
          v0:64 = entryreg rsp
          v1:64 = const 0x10
          v2:64 = add v0, v1
          return [rsp=v2]
        ",
    );
    run.unchanged();
    assert_eq!(run.frame.exits[0].balance, Balance::Offset(8));
}

/// A leaf using the red zone (below the stack pointer, no call): promoted.
#[test]
fn red_zone_leaf() {
    let run = analyze_sysv(
        "
        b0:
          v0:64 = entryreg rsp
          v1:64 = entryreg rdi
          v2:64 = const 0xffffffffffffffe0
          v3:64 = add v0, v2
          store v3, v1
          v4:64 = load v3
          v5:64 = const 8
          v6:64 = add v0, v5
          return [rax=v4, rsp=v6]
        ",
    );
    run.expect(
        "
        b0:
          v0:64 = entryreg rdi
          return [rax=v0]
        ",
    );
}

/// A slot below the stack pointer of a call and live across it stays memory (the call overwrites it).
#[test]
fn live_below_a_call_stays_memory() {
    let run = analyze_sysv(
        "
        b0:
          v0:64 = entryreg rsp
          v1:64 = entryreg rdi
          v2:64 = const 0xffffffffffffffe0
          v3:64 = add v0, v2
          store v3, v1
          v4:64 = const 0x2000
          v5 = call v4 direct=0x2000 [rsp=v0] -> {rax}
          v6:64 = load v3
          v7:64 = const 8
          v8:64 = add v0, v7
          return [rax=v6, rsp=v8]
        ",
    );
    assert_eq!(run.slot(-32).kind, SlotKind::Memory(MemoryReason::BelowCall));
}

/// SysV outgoing stack arguments: the stores at `sp + 0`, `sp + 8` and, after a gap, `sp + 24`
/// that reach the call are recorded in order (a callee that reads the fourth position takes its
/// store) and stay.
#[test]
fn sysv_outgoing_arguments() {
    let run = analyze_sysv(
        "
        b0:
          v0:64 = entryreg rsp
          v1:64 = entryreg rdi
          v2:64 = const 0xffffffffffffffc0
          v3:64 = add v0, v2
          v4:64 = const 7
          store v3, v4
          v5:64 = const 0xffffffffffffffc8
          v6:64 = add v0, v5
          v7:32 = const 9
          store v6, v7
          v8:64 = const 0xffffffffffffffd8
          v9:64 = add v0, v8
          store v9, v1
          v10:64 = const 0x2000
          v11 = call v10 direct=0x2000 [rdi=v1, rsp=v3] -> {rax}
          v12:64 = calldef v11, rax
          v13:64 = const 8
          v14:64 = add v0, v13
          return [rax=v12, rsp=v14]
        ",
    );
    let call = run.frame.calls[0];
    assert_eq!(call.sp, Some(-64));
    let args: Vec<_> = run.frame.call_args(&call).iter().map(|a| (a.offset, a.size)).collect();
    assert_eq!(args, [(-64, 8), (-56, 4), (-40, 8)]);
    assert!(run.slot(-64).outgoing && run.slot(-56).outgoing && run.slot(-40).outgoing);
    // All three stores reach the call inside its possible argument area: all stay.
    assert_eq!(run.stats.stack.stores_removed, 0);
    assert_eq!(run.stats.stack.stores_kept, 3);
}

/// Win64: a fifth argument at `sp + 0x20` above the shadow space; a slot live across the call in
/// the shadow space stays memory.
#[test]
fn win64_fifth_argument_and_shadow_space() {
    let run = analyze_win64(
        "
        b0:
          v0:64 = entryreg rsp
          v1:64 = entryreg rcx
          v2:64 = const 0xffffffffffffffb8
          v3:64 = add v0, v2
          v4:64 = const 0xffffffffffffffd8
          v5:64 = add v0, v4
          v6:64 = const 5
          store v5, v6
          v7:64 = const 0xffffffffffffffc0
          v8:64 = add v0, v7
          store v8, v1
          v10:64 = const 0x2000
          v11 = call v10 direct=0x2000 [rcx=v1, rsp=v3] -> {rax}
          v12:64 = load v8
          v13:64 = const 8
          v14:64 = add v0, v13
          return [rax=v12, rsp=v14]
        ",
    );
    let call = run.frame.calls[0];
    assert_eq!(call.sp, Some(-72));
    let args: Vec<_> = run.frame.call_args(&call).iter().map(|a| a.offset).collect();
    assert_eq!(args, [-40]);
    assert_eq!(run.slot(-64).kind, SlotKind::Memory(MemoryReason::BelowCall));
}

/// Win64 `-O0`: register arguments spilled to the home area and read back; the home slot is the
/// function's own, promoted, and the store disappears.
#[test]
fn win64_home_area_spill() {
    let run = analyze_win64(
        "
        b0:
          v0:64 = entryreg rsp
          v1:64 = entryreg rcx
          v2:64 = const 8
          v3:64 = add v0, v2
          store v3, v1
          v4:64 = load v3
          v5:64 = const 1
          v6:64 = add v4, v5
          return [rax=v6, rsp=v3]
        ",
    );
    run.expect(
        "
        b0:
          v1:64 = entryreg rcx
          v5:64 = const 1
          v6:64 = add v1, v5
          return [rax=v6]
        ",
    );
    assert_eq!(run.slot(8).area, Area::Home);
    assert!(run.frame.inputs.is_empty());
}

/// An incoming stack argument read twice: one canonical entry load, reported as a stack input.
#[test]
fn incoming_stack_argument() {
    let run = analyze_sysv(
        "
        b0:
          v0:64 = entryreg rsp
          v1:64 = const 8
          v2:64 = add v0, v1
          v3:64 = load v2
          v4:64 = load v2
          v5:64 = add v3, v4
          return [rax=v5, rsp=v2]
        ",
    );
    run.expect(
        "
        b0:
          v0:64 = entryreg rsp
          v1:64 = const 8
          v2:64 = add v0, v1
          v3:64 = load v2
          v4:8 = const 1
          v5:64 = shl v3, v4
          return [rax=v5]
        ",
    );
    assert_eq!(run.frame.inputs.len(), 1);
    assert_eq!((run.frame.inputs[0].offset, run.frame.inputs[0].area), (8, Area::Incoming));
}

/// A store on one path reaches a call after a merge inside the call's possible argument area: the
/// slot is never loaded, but the call may read it, so the store stays (found on `m-pe-O2.exe`).
#[test]
fn store_reaching_a_call_through_a_merge_stays() {
    let run = analyze_win64(
        "
        b0:
          v0:64 = entryreg rsp
          v1:64 = entryreg rcx
          v2:64 = const 0xffffffffffffffc8
          v3:64 = add v0, v2
          v4:64 = const 0
          v5:1 = eq v1, v4
          branch v5, b1, b2
        b1:
          v6:64 = const 0xfffffffffffffff0
          v7:64 = add v0, v6
          store v7, v1
          jump b2
        b2:
          v8:64 = const 0x2000
          v9 = call v8 direct=0x2000 [rcx=v1, rsp=v3] -> {rax}
          v10:64 = calldef v9, rax
          v11:64 = const 8
          v12:64 = add v0, v11
          return [rax=v10, rsp=v12]
        ",
    );
    assert_eq!(run.slot(-16).kind, SlotKind::Promoted);
    assert_eq!(run.stats.stack.stores_kept, 1);
    assert_eq!(memory_ops(&run.after), 1);
}

// ---------------------------------------------------------------------------------------------
// Saved-register slots on MSVC's frames (STACK.md section 3, INTERFACE.md section 2).

/// MSVC's `push rbp; push rbx; mov rbp, rsp`: the frame pointer is the address of the last
/// register saved, and a callee whose summary reads `rbp` gets it in its snapshot. A frame
/// address handed on in a callee-saved register is no escape of the save slot it points at:
/// the slot stays a save slot and `rbx` is proven preserved.
#[test]
fn a_frame_pointer_handed_to_a_callee_does_not_reach_the_save_slot() {
    let run = analyze_win64(
        "
        b0:
          v0:64 = entryreg rsp
          v1:64 = entryreg rbp
          v2:64 = entryreg rbx
          v3:64 = const 0xfffffffffffffff8
          v4:64 = add v0, v3
          store v4, v1
          v5:64 = const 0xfffffffffffffff0
          v6:64 = add v0, v5
          store v6, v2
          v7:64 = const 0xffffffffffffffc0
          v8:64 = add v0, v7
          v9:64 = const 0x2000
          v10 = call v9 direct=0x2000 [rbp=v6, rsp=v8] -> {rax}
          v11:64 = load v6
          v12:64 = load v4
          v13:64 = const 8
          v14:64 = add v0, v13
          return [rbx=v11, rbp=v12, rsp=v14]
        ",
    );
    assert_eq!(run.slot(-16).kind, SlotKind::Saved(RBX));
    assert_eq!(run.slot(-8).kind, SlotKind::Saved(RBP));
    assert!(run.frame.preserved.contains(RBX) && run.frame.preserved.contains(RBP));
    assert!(run.frame.exits[0].restored.is_empty());
}

/// The same address in an argument register is an escape of the slot: it stays memory, and
/// the reload at the exit is recorded (`ExitFrame::restored`): the register is preserved by
/// premises P1 and P8(b), not by proof, and the frame says so.
#[test]
fn a_reload_from_an_escaped_save_slot_is_preserved_by_premise() {
    let run = analyze_win64(
        "
        b0:
          v0:64 = entryreg rsp
          v2:64 = entryreg rbx
          v5:64 = const 0xfffffffffffffff8
          v6:64 = add v0, v5
          store v6, v2
          v7:64 = const 0xffffffffffffffc8
          v8:64 = add v0, v7
          v9:64 = const 0x2000
          v10 = call v9 direct=0x2000 [rcx=v6, rsp=v8] -> {rax}
          v11:64 = load v6
          v13:64 = const 8
          v14:64 = add v0, v13
          return [rbx=v11, rsp=v14]
        ",
    );
    assert!(matches!(run.slot(-8).kind, SlotKind::Memory(_)), "{:?}", run.slot(-8));
    assert!(!run.frame.preserved.contains(RBX));
    assert!(run.frame.exits[0].restored.contains(RBX));
    assert!(run.frame.premises.reloaded_saves);
}

/// A call made after the stack pointer moved by a run-time amount (`alloca`): its stack pointer
/// is not provable, and a save slot, which lies above every call's stack pointer (P8(b)), is
/// not "below the call".
#[test]
fn a_save_slot_lies_above_a_call_whose_stack_pointer_is_unknown() {
    let run = analyze_win64(
        "
        b0:
          v0:64 = entryreg rsp
          v1:64 = entryreg rcx
          v2:64 = entryreg rbx
          v5:64 = const 0xfffffffffffffff8
          v6:64 = add v0, v5
          store v6, v2
          v7:64 = const 0xffffffffffffffc8
          v8:64 = add v0, v7
          v15:64 = sub v8, v1
          v9:64 = const 0x2000
          v10 = call v9 direct=0x2000 [rsp=v15] -> {rax}
          v11:64 = load v6
          v13:64 = const 8
          v14:64 = add v0, v13
          return [rbx=v11, rsp=v14]
        ",
    );
    assert_eq!(run.slot(-8).kind, SlotKind::Saved(RBX));
    assert!(run.frame.preserved.contains(RBX));
}

#[test]
fn prepush_call_barrier_is_unchanged_on_x64() {
    use fd_analysis::interface::{Callee, CalleeFacts, Evidence, InterfaceContext, Summary};
    use fd_analysis::{AnalysisScratch, Context, Facts, analyze_stack_stage};
    use fd_ir::Va;

    struct DirectLeaf(Summary);
    impl CalleeFacts for DirectLeaf {
        fn callee(&self, _site: Va, target: Option<Va>, _tail: bool) -> Callee<'_> {
            match target {
                Some(Va(0x2000)) => Callee::Summary(&self.0, Evidence::Proven),
                _ => Callee::Unknown,
            }
        }
    }
    // Even if an external facts provider offers the IA-32 proof, the x64 walk must not use it.
    let leaf = DirectLeaf(Summary {
        known: true,
        balanced: true,
        stack_cleanup: Some(0),
        stack_neutral_leaf: true,
        ..Summary::default()
    });
    let mut func = function(
        "
        b0:
          v0:64 = entryreg rsp
          v1:64 = const 8
          v2:64 = sub v0, v1
          v3:64 = const 42
          store v2, v3
          v4:64 = const 0x2000
          v5 = call v4 direct=0x2000 [rsp=v2] -> {}
          v6:64 = const 0x3000
          v7 = call v6 direct=0x3000 [rsp=v2] -> {}
          v8:64 = add v0, v1
          return [rsp=v8]
        ",
    );
    let ctx = Context {
        interface: InterfaceContext { callees: Some(&leaf), ..Default::default() },
        ..Context::default()
    };
    let mut facts = Facts::default();
    analyze_stack_stage(&mut func, &SYSV, &ctx, &mut facts, &mut AnalysisScratch::new());
    let [first, second] = facts.frame.calls.as_slice() else { panic!("expected both calls") };
    assert_eq!(facts.frame.call_args(first).len(), 1);
    assert!(facts.frame.call_args(second).is_empty());
}
