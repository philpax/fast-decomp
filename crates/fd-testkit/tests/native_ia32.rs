//! Native IA-32 execution on x86-64 Linux, including the shared sandbox boundaries.

use fd_testkit::mem::{HARNESS_PAGE, MapError, PAGE_SIZE};
use fd_testkit::native::Error;
use fd_testkit::state::{flag, gpr};
use fd_testkit::{CpuState, Layout, Memory, NativeRunner, Outcome, Perm, Signal};

fn ia32() -> Option<NativeRunner> {
    match NativeRunner::new_ia32() {
        Ok(runner) => Some(runner),
        Err(Error::Unsupported) => None,
        Err(err) => panic!("IA-32 runner: {err}"),
    }
}

fn case(bytes: &[u8]) -> (CpuState, Memory) {
    let layout = Layout::default();
    let mut state = CpuState { rip: layout.rip(), ..CpuState::default() };
    state.gpr[gpr::RSP] = layout.rsp();
    (state, layout.memory(bytes))
}

fn step(runner: &mut NativeRunner, state: &mut CpuState, mem: &mut Memory) {
    match runner.run(state, mem).unwrap() {
        Outcome::Stepped { state: end, mem: changes } => {
            *state = end;
            mem.apply(&changes);
        }
        other => panic!("expected a completed step, got {other:?}"),
    }
}

#[test]
fn one_byte_inc_uses_ia32_decode_and_register_width() {
    let Some(mut runner) = ia32() else { return };
    // INC EAX; NOP in IA-32, REX NOP in 64-bit mode.
    let (mut state, mem) = case(&[0x40, 0x90]);
    state.gpr[gpr::RAX] = u64::MAX;
    state.gpr[gpr::RBX] = 0x1234_5678_9ABC_DEF0;
    state.gpr[gpr::R8] = 1;
    state.xmm[0] = 42;
    state.xmm[8] = 1;
    state.ymm_hi[8] = 1;
    state.rflags = flag::CF;

    let out = runner.run(&state, &mem).unwrap();
    assert!(out.is_stepped(), "{out:?}");
    assert!(out.mem().is_empty());
    let mut want = state.clone();
    want.rip += 1;
    want.gpr[gpr::RAX] = 0;
    want.gpr[gpr::RBX] = 0x9ABC_DEF0;
    want.gpr[gpr::R8] = 0;
    want.xmm[8] = 0;
    want.ymm_hi[8] = 0;
    want.rflags = flag::CF | flag::PF | flag::AF | flag::ZF;
    assert_eq!(out.state(), &want);

    let out64 = NativeRunner::new().unwrap().run(&state, &mem).unwrap();
    assert!(out64.is_stepped(), "{out64:?}");
    assert_eq!(out64.state().rip, state.rip + 2);
    assert_eq!(out64.state().gpr[gpr::RAX], u64::MAX);
}

#[test]
fn chained_ia32_call_return_and_branch_use_a_four_byte_stack_slot() {
    let Some(mut runner) = ia32() else { return };
    let (mut state, mut mem) = case(&[
        0xE8, 0x06, 0, 0, 0, // +0: call +11
        0x85, 0xC0, // +5: test eax, eax
        0x74, 0x01, // +7: jz +10
        0x48, // +9: dec eax (skipped)
        0x90, // +10: nop
        0x40, // +11: inc eax
        0xC3, // +12: ret
    ]);
    let (ip, sp) = (state.rip, state.gpr[gpr::RSP]);
    state.gpr[gpr::RAX] = u32::MAX.into();
    assert!(mem.write(sp - 8, &[0xA5; 8]));

    step(&mut runner, &mut state, &mut mem);
    assert_eq!(state.rip, ip + 11);
    assert_eq!(state.gpr[gpr::RSP], sp - 4);
    assert_eq!(mem.read(sp - 8, 4), Some(&[0xA5; 4][..]));
    assert_eq!(mem.read(sp - 4, 4), Some(&(ip as u32 + 5).to_le_bytes()[..]));

    for next in [12, 5, 7, 10] {
        step(&mut runner, &mut state, &mut mem);
        assert_eq!(state.rip, ip + next);
        assert_eq!(state.gpr[gpr::RAX], 0);
    }
    assert_eq!(state.gpr[gpr::RSP], sp);
    assert_eq!(runner.spawn_count(), 1);
}

#[test]
fn ia32_rep_movsb_can_step_until_eip_leaves() {
    let Some(mut runner) = ia32() else { return };
    let (mut state, mut mem) = case(&[0xF3, 0xA4]);
    let src = Layout::default().data_mid();
    let dest = src + 16;
    assert!(mem.write(src, &[0x11, 0x22]));
    state.gpr[gpr::RSI] = src;
    state.gpr[gpr::RDI] = dest;
    state.gpr[gpr::RCX] = 0xDEAD_BEEF_0000_0002;

    let (out, steps) = runner.run_until_rip_leaves(&state, &mem, 3).unwrap();
    assert!(out.is_stepped(), "{out:?}");
    assert_eq!(steps, 2);
    assert_eq!(out.state().rip, state.rip + 2);
    assert_eq!(out.state().gpr[gpr::RCX], 0);
    assert_eq!(out.state().gpr[gpr::RSI], src + 2);
    assert_eq!(out.state().gpr[gpr::RDI], dest + 2);
    mem.apply(out.mem());
    assert_eq!(mem.read(dest, 2), Some(&[0x11, 0x22][..]));
}

#[test]
fn ia32_pushfd_stores_flags_without_the_harness_trap_flag() {
    let Some(mut runner) = ia32() else { return };
    let (mut state, mut mem) = case(&[0x9C]);
    let sp = state.gpr[gpr::RSP];
    state.rflags = flag::CF | flag::DF;
    step(&mut runner, &mut state, &mut mem);
    assert_eq!(state.gpr[gpr::RSP], sp - 4);
    let flags = (0x202 | flag::CF | flag::DF) as u32;
    assert_eq!(mem.read(sp - 4, 4), Some(&flags.to_le_bytes()[..]));
}

#[test]
fn ia32_faults_leave_the_child_reusable_and_the_harness_unreachable() {
    let Some(mut runner) = ia32() else { return };
    let (state, mem) = case(&[0x8B, 0x00]); // mov eax, [eax]; EAX is zero
    let out = runner.run(&state, &mem).unwrap();
    let fault = out.fault().unwrap();
    assert_eq!((fault.signal, fault.addr), (Signal::Segv, Some(0)));
    assert_eq!(out.state(), &state);
    assert!(out.mem().is_empty());

    for bytes in [[0xCD, 0x80], [0x0F, 0x34], [0x0F, 0x05]] {
        let (mut state, mem) = case(&bytes);
        // exit(77) would kill the tracee if admitted. CPU/kernel configurations that do not
        // support an entry instruction can fault before the seccomp filter sees it.
        state.gpr[gpr::RAX] = 1;
        state.gpr[gpr::RBX] = 77;
        state.gpr[gpr::RBP] = state.gpr[gpr::RSP];
        let out = runner.run(&state, &mem).unwrap();
        assert!(
            matches!(out.fault().map(|f| f.signal), Some(Signal::Sys | Signal::Ill | Signal::Segv)),
            "{bytes:02x?}: {out:?}"
        );
        assert!(out.mem().is_empty());
    }

    let (mut state, mem) = case(&[0x90]);
    let ip = state.rip;
    state.rip = HARNESS_PAGE;
    assert!(matches!(runner.run(&state, &mem), Err(Error::BadState(_))));
    state.rip = ip;
    let mut high_mem = mem.clone();
    high_mem.map(1 << 32, PAGE_SIZE, Perm::Rw).unwrap();
    assert!(matches!(runner.run(&state, &high_mem), Err(Error::Region(MapError::OutOfRange { .. }))));
    assert!(runner.run(&state, &mem).unwrap().is_stepped());

    // Switching layouts from an IA-32 stop still uses the 64-bit harness syscalls.
    state.rip = 0x8000_0000;
    let mut replacement = Memory::new();
    replacement.map(state.rip, PAGE_SIZE, Perm::Rx).unwrap();
    assert!(replacement.write(state.rip, &[0x90]));
    let out = runner.run(&state, &replacement).unwrap();
    assert!(out.is_stepped(), "{out:?}");
    assert_eq!(out.state().rip, state.rip + 1);
    assert_eq!(runner.spawn_count(), 1);

    let maps = runner.child_maps().unwrap();
    let visible: Vec<_> = maps
        .lines()
        .filter(|line| !line.ends_with("[vsyscall]"))
        .map(|line| line.split_whitespace().next().unwrap())
        .collect();
    assert_eq!(visible, ["80000000-80001000", "600000000000-600000001000"], "{maps}");
}
