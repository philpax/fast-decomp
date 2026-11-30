//! Native execution of single machine instructions.
//!
//! [`NativeRunner`] runs one instruction on the real CPU, in a child process, from a
//! caller-supplied [`CpuState`] and [`Memory`], and reports the state and memory afterwards. It is
//! the ground truth of validity check V1 (lifter + IR interpreter versus the CPU).
//!
//! Supported on x86-64 Linux, with separate constructors for [64-bit](NativeRunner::new) and
//! [32-bit](NativeRunner::new_ia32) code. Elsewhere (or with the crate feature `no-native`) both
//! return [`Error::Unsupported`]; see [`skip_without_native!`](crate::skip_without_native).

use std::fmt;

use crate::mem::{MapError, MemChange, Memory};
use crate::state::CpuState;

// The one place in the crate that needs `unsafe`: ptrace, fork and raw memory mappings.
#[cfg(all(target_os = "linux", target_arch = "x86_64", not(feature = "no-native")))]
#[allow(unsafe_code)]
#[path = "linux.rs"]
mod imp;

#[cfg(not(all(target_os = "linux", target_arch = "x86_64", not(feature = "no-native"))))]
#[path = "unsupported.rs"]
mod imp;

#[derive(Clone, Copy, PartialEq, Eq)]
enum Mode {
    X64,
    Ia32,
}

/// The signal a faulting instruction raised.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum Signal {
    /// #PF (with a fault address) or #GP / #SS (without).
    Segv,
    Bus,
    /// #DE (integer divide error) or an unmasked SIMD / x87 floating-point exception.
    Fpe,
    /// #UD.
    Ill,
    /// `int3` (and `int1`): a trap that is not the harness's own single-step trap.
    Trap,
    /// A system call attempt, blocked by the child's seccomp filter.
    Sys,
    Other(i32),
}

/// Why an instruction did not complete.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Fault {
    pub signal: Signal,
    /// The kernel's `si_code` (e.g. `SEGV_MAPERR` = 1, `SEGV_ACCERR` = 2, `FPE_INTDIV` = 1).
    pub code: i32,
    /// The inaccessible address, for page faults. `None` for faults that carry no address
    /// (general protection: non-canonical address, misaligned `movaps`, privileged instruction).
    pub addr: Option<u64>,
}

/// The result of a run.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Outcome {
    /// The instruction completed (for [`NativeRunner::run`] on a `rep` instruction: one iteration
    /// did). `mem` lists the bytes of writable regions that changed, in address order.
    Stepped { state: CpuState, mem: Vec<MemChange> },
    /// The instruction raised a fault. `state` is the state at the fault: x86 faults are precise,
    /// so it is the initial state except for iterations a `rep` instruction completed earlier.
    Fault { fault: Fault, state: CpuState, mem: Vec<MemChange> },
    /// [`NativeRunner::run_until_rip_leaves`] only: RIP was still at the instruction after the
    /// allowed number of steps.
    StepLimit { state: CpuState, mem: Vec<MemChange> },
}

impl Outcome {
    /// The CPU state at the end of the run, whatever the outcome.
    pub fn state(&self) -> &CpuState {
        match self {
            Outcome::Stepped { state, .. }
            | Outcome::Fault { state, .. }
            | Outcome::StepLimit { state, .. } => state,
        }
    }

    /// Mutable access to the end state, for normalising what a comparison should not see (for
    /// example `state_mut().mxcsr &= !0x3F` on both sides when a model does not track MXCSR's
    /// sticky exception flags).
    pub fn state_mut(&mut self) -> &mut CpuState {
        match self {
            Outcome::Stepped { state, .. }
            | Outcome::Fault { state, .. }
            | Outcome::StepLimit { state, .. } => state,
        }
    }

    /// The changed bytes, whatever the outcome.
    pub fn mem(&self) -> &[MemChange] {
        match self {
            Outcome::Stepped { mem, .. } | Outcome::Fault { mem, .. } | Outcome::StepLimit { mem, .. } => mem,
        }
    }

    pub fn fault(&self) -> Option<Fault> {
        match self {
            Outcome::Fault { fault, .. } => Some(*fault),
            _ => None,
        }
    }

    pub fn is_stepped(&self) -> bool {
        matches!(self, Outcome::Stepped { .. })
    }

    fn kind(&self) -> String {
        match self {
            Outcome::Stepped { .. } => "completed".into(),
            Outcome::StepLimit { .. } => "step limit".into(),
            Outcome::Fault { fault, .. } => match fault.addr {
                Some(addr) => format!("fault {:?} at {addr:#x}", fault.signal),
                None => format!("fault {:?}", fault.signal),
            },
        }
    }

    /// Describes every difference between two outcomes of the same run, `self` being the left
    /// side (say, the CPU) and `other` the right side (say, a model): the kind of outcome, a
    /// fault's signal and address (not its `code`), each register and flag, each changed byte.
    /// Flags in `ignore_flags` (RFLAGS bits, e.g. [`flags::undefined_after`]) are not compared.
    /// `None` means the outcomes agree.
    ///
    /// [`flags::undefined_after`]: crate::flags::undefined_after
    pub fn mismatch(&self, other: &Outcome, ignore_flags: u64) -> Option<String> {
        let mut lines = Vec::new();
        let (left, right) = (self.kind(), other.kind());
        if left != right {
            lines.push(format!("outcome: {left} != {right}"));
        }
        let diff = self.state().diff(other.state()).ignoring_flags(ignore_flags);
        if !diff.is_empty() {
            lines.push(diff.to_string());
        }
        // Both lists are sorted by address: merge them.
        let (mut a, mut b) = (self.mem().iter().peekable(), other.mem().iter().peekable());
        loop {
            let (x, y) = (a.peek().copied(), b.peek().copied());
            let addr = match (x, y) {
                (None, None) => break,
                (Some(x), Some(y)) => x.addr.min(y.addr),
                (Some(c), None) | (None, Some(c)) => c.addr,
            };
            let x = a.next_if(|c| c.addr == addr).map(|c| c.new);
            let y = b.next_if(|c| c.addr == addr).map(|c| c.new);
            if x != y {
                let show = |v: Option<u8>| v.map_or("unchanged".to_string(), |v| format!("{v:#04x}"));
                lines.push(format!("mem[{addr:#x}]: {} != {}", show(x), show(y)));
            }
        }
        (!lines.is_empty()).then(|| lines.join("\n"))
    }
}

/// A failure of the harness itself (never the result of the instruction under test).
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Error {
    /// Not an x86-64 Linux host.
    Unsupported,
    /// The child process could not be created or prepared.
    Spawn(String),
    /// A region could not be mapped in the child.
    Map {
        addr: u64,
        errno: i32,
    },
    /// The regions exceed the runner's arena.
    TooMuchMemory {
        requested: u64,
        limit: u64,
    },
    /// The state cannot be installed in the selected mode.
    BadState(String),
    /// The child did not stop within the time limit; it was killed.
    Timeout,
    /// The child died or stopped in a way the harness does not understand; it was killed.
    ChildLost(String),
    /// A system call of the harness failed.
    Os {
        what: &'static str,
        errno: i32,
    },
    Region(MapError),
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Error::Unsupported => f.write_str("native execution needs an x86-64 Linux host"),
            Error::Spawn(why) => write!(f, "cannot start the execution child: {why}"),
            Error::Map { addr, errno } => {
                write!(f, "cannot map region at {addr:#x} in the child (errno {errno})")
            }
            Error::TooMuchMemory { requested, limit } => {
                write!(f, "regions total {requested:#x} bytes, the limit is {limit:#x}")
            }
            Error::BadState(why) => write!(f, "state cannot be installed: {why}"),
            Error::Timeout => f.write_str("the execution child did not stop in time and was killed"),
            Error::ChildLost(why) => write!(f, "the execution child was lost: {why}"),
            Error::Os { what, errno } => write!(f, "{what} failed (errno {errno})"),
            Error::Region(e) => e.fmt(f),
        }
    }
}

impl std::error::Error for Error {}

impl From<MapError> for Error {
    fn from(e: MapError) -> Self {
        Error::Region(e)
    }
}

/// Executes single instructions on the host CPU. See the module documentation and
/// `docs/internals/TESTKIT.md`.
///
/// A runner owns one long-lived child process and must stay on the thread that created it (the
/// kernel ties a ptrace tracee to the tracing thread), hence it is not `Send`. Create one per
/// test; creation costs about a millisecond.
pub struct NativeRunner {
    inner: imp::Runner,
}

impl NativeRunner {
    /// Starts the execution child for x86-64 code.
    pub fn new() -> Result<Self, Error> {
        Ok(Self { inner: imp::Runner::new(Mode::X64)? })
    }

    /// Starts the execution child for IA-32 code in Linux's compatibility mode.
    ///
    /// Code and memory regions must be below 4 GiB. The first eight GPR slots hold the 32-bit
    /// registers, and `rip` holds EIP. The high halves of those GPRs and slots 8–15 of the GPR
    /// and vector arrays are ignored on input and zero on output. Segments are flat (FS/GS bases
    /// must be zero); changing segments or switching code mode is not modeled.
    pub fn new_ia32() -> Result<Self, Error> {
        Ok(Self { inner: imp::Runner::new(Mode::Ia32)? })
    }

    /// Whether this host can execute natively at all.
    pub fn supported() -> bool {
        imp::SUPPORTED
    }

    /// Installs `state` and `mem` and executes exactly one single-step at `state.rip`: one
    /// instruction, or one iteration of a `rep`-prefixed string instruction.
    pub fn run(&mut self, state: &CpuState, mem: &Memory) -> Result<Outcome, Error> {
        self.inner.run(state, mem, 1, false).map(|(outcome, _)| outcome)
    }

    /// Like [`run`](Self::run), but keeps single-stepping while RIP still equals `state.rip`, so a
    /// `rep` instruction runs to completion. Gives up with [`Outcome::StepLimit`] after
    /// `max_steps` steps. Also returns the number of steps taken.
    pub fn run_until_rip_leaves(
        &mut self,
        state: &CpuState,
        mem: &Memory,
        max_steps: u32,
    ) -> Result<(Outcome, u32), Error> {
        self.inner.run(state, mem, max_steps.max(1), true)
    }

    /// Kills the child; the next run starts a fresh one. Results must not depend on this.
    pub fn respawn(&mut self) {
        self.inner.kill_child();
    }

    /// How many children this runner has started so far.
    pub fn spawn_count(&self) -> u32 {
        self.inner.spawn_count()
    }

    /// The child's `/proc/<pid>/maps`, for inspecting what generated code can reach.
    pub fn child_maps(&mut self) -> Result<String, Error> {
        self.inner.child_maps()
    }
}

impl fmt::Debug for NativeRunner {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("NativeRunner").field("spawn_count", &self.spawn_count()).finish_non_exhaustive()
    }
}

/// Evaluates to a [`NativeRunner`], or prints a notice and returns from the calling test when the
/// host cannot execute natively.
#[macro_export]
macro_rules! skip_without_native {
    () => {
        match $crate::native::NativeRunner::new() {
            Ok(runner) => runner,
            Err($crate::native::Error::Unsupported) => {
                eprintln!("skipped: native execution needs an x86-64 Linux host");
                return;
            }
            Err(e) => panic!("native runner: {e}"),
        }
    };
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::state::flag;

    fn stepped(rax: u64, rflags: u64, mem: &[(u64, u8)]) -> Outcome {
        let mut state = CpuState { rflags, ..CpuState::default() };
        state.gpr[0] = rax;
        let mem = mem.iter().map(|&(addr, new)| MemChange { addr, old: 0, new }).collect();
        Outcome::Stepped { state, mem }
    }

    #[test]
    fn equal_outcomes_have_no_mismatch() {
        let a = stepped(1, flag::CF, &[(0x1000, 7)]);
        assert_eq!(a.mismatch(&a.clone(), 0), None);
        // An undefined flag may differ.
        let b = stepped(1, flag::CF | flag::AF, &[(0x1000, 7)]);
        assert_eq!(a.mismatch(&b, flag::AF), None);
        assert_eq!(a.mismatch(&b, 0).as_deref(), Some("AF: 0 != 1"));
    }

    #[test]
    fn mismatch_lists_state_memory_and_kind() {
        let a = stepped(1, 0, &[(0x1000, 7), (0x1002, 9)]);
        let b = stepped(2, 0, &[(0x1001, 5), (0x1002, 8)]);
        assert_eq!(
            a.mismatch(&b, 0).unwrap(),
            "rax: 0x0000000000000001 != 0x0000000000000002\n\
             mem[0x1000]: 0x07 != unchanged\n\
             mem[0x1001]: unchanged != 0x05\n\
             mem[0x1002]: 0x09 != 0x08"
        );
        let fault = Fault { signal: Signal::Segv, code: 1, addr: Some(0x4000) };
        let c = Outcome::Fault { fault, state: a.state().clone(), mem: a.mem().to_vec() };
        assert_eq!(a.mismatch(&c, 0).unwrap(), "outcome: completed != fault Segv at 0x4000");
        // The kernel's si_code is not part of the comparison.
        let d = Outcome::Fault {
            fault: Fault { code: 2, ..fault },
            state: a.state().clone(),
            mem: a.mem().to_vec(),
        };
        assert_eq!(c.mismatch(&d, 0), None);
        let e = Outcome::Fault {
            fault: Fault { addr: None, ..fault },
            state: a.state().clone(),
            mem: a.mem().to_vec(),
        };
        assert_eq!(c.mismatch(&e, 0).unwrap(), "outcome: fault Segv at 0x4000 != fault Segv");
        // Bits a model does not track are normalised away on both sides.
        let mut f = a.clone();
        f.state_mut().mxcsr |= 0x20;
        assert_eq!(a.mismatch(&f, 0).as_deref(), Some("mxcsr: 0x1f80 != 0x1fa0"));
        f.state_mut().mxcsr &= !0x3F;
        assert_eq!(a.mismatch(&f, 0), None);
    }
}
