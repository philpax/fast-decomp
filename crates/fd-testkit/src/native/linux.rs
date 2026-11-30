//! The ptrace-based executor (x86-64 Linux).
//!
//! One forked child per runner. The child enables tracing, maps the harness page, installs a
//! seccomp filter and stops; from then on it never runs its own code again. The parent unmaps the
//! child's whole inherited address space, maps the test's regions (shared with the parent through
//! a memfd, so memory is exchanged without system calls) and, per run, installs the registers,
//! single-steps and reads the registers back. IA-32 steps load Linux's flat compat segment
//! selectors; harness operations still use the original 64-bit selectors and high page.

use std::cell::Cell;
use std::marker::PhantomData;
use std::time::{Duration, Instant};

use iced_x86::{Decoder, DecoderOptions, Mnemonic};
use libc::{c_int, c_long, c_void, pid_t};

use super::{Error, Fault, Mode, Outcome, Signal};
use crate::mem::{HARNESS_PAGE, MapError, MemChange, Memory, PAGE_SIZE, Perm, USER_MAX, diff_bytes};
use crate::state::{CpuState, flag};

pub const SUPPORTED: bool = true;

/// Size of the memfd backing all regions of one runner (address space only; pages are allocated
/// when touched).
const ARENA_SIZE: usize = 64 << 20;
/// A stop that takes longer than this is a hang: the child is killed.
const STEP_TIMEOUT: Duration = Duration::from_secs(5);

// Linux x86-64 GDT: __USER32_CS (CS.D = 1, CS.L = 0) and __USER_DS (flat 32-bit data).
const USER32_CS: u64 = 0x23;
const USER_DS: u64 = 0x2B;
const IA32_LIMIT: u64 = 1 << 32;

/// Contents of the harness page: `syscall; int3` (the filter only lets through system calls
/// issued by this `syscall`), then `popfq; int3` and the flags image it pops.
const GADGET_CODE: [u8; 24] = [
    0x0F, 0x05, 0xCC, 0, 0, 0, 0, 0, // +0: syscall
    0x9D, 0xCC, 0, 0, 0, 0, 0, 0, // +8: popfq
    0x02, 0x02, 0, 0, 0, 0, 0, 0, // +16: RFLAGS_FIXED
];
const SYSCALL_LEN: u64 = 2;
const GADGET_POPFQ: u64 = HARNESS_PAGE + 8;
const GADGET_FLAGS_IMAGE: u64 = HARNESS_PAGE + 16;

const NT_X86_XSTATE: c_int = 0x202;
const PTRACE_GET_RSEQ_CONFIGURATION: u32 = 0x420F;
const RSEQ_FLAG_UNREGISTER: u64 = 1;
const AUDIT_ARCH_X86_64: u32 = 0xC000_003E;
/// RFLAGS bit 1 (always set) and IF.
const RFLAGS_FIXED: u64 = 0x202;
/// The ID flag: user code can flip it with `popfq`, PTRACE_SETREGS cannot.
const RFLAGS_ID: u64 = 1 << 21;
/// `si_code` of the SIGSYS a seccomp filter raises.
const SYS_SECCOMP: c_int = 1;
const PTRACE_PEEKSIGINFO: u32 = 0x4209;

// Offsets inside the XSAVE image (Intel SDM vol. 1, 13.4).
const X_FCW: usize = 0;
const X_FSW: usize = 2;
const X_FTW: usize = 4;
const X_MXCSR: usize = 24;
const X_MXCSR_MASK: usize = 28;
const X_ST: usize = 32;
const X_XMM: usize = 160;
const X_XSTATE_BV: usize = 512;
const X_HEADER_END: usize = 576;
const XFEATURE_FP_SSE: u64 = 0b011;
const XFEATURE_YMM: u64 = 0b100;

fn errno() -> i32 {
    std::io::Error::last_os_error().raw_os_error().unwrap_or(0)
}

fn os_error(what: &'static str) -> Error {
    Error::Os { what, errno: errno() }
}

fn ptrace(request: u32, pid: pid_t, addr: usize, data: usize, what: &'static str) -> Result<c_long, Error> {
    // SAFETY: ptrace on our own tracee; `addr` and `data` are either integers or pointers to
    // live buffers of the size the request expects (each caller says which).
    let r = unsafe { libc::ptrace(request as _, pid, addr, data) };
    if r == -1 { Err(os_error(what)) } else { Ok(r) }
}

/// The parent's view of the memory shared with the child.
struct Arena {
    fd: c_int,
    base: *mut u8,
}

impl Arena {
    fn new() -> Result<Self, Error> {
        // MFD_EXEC (Linux 6.3) states that code regions will be mapped executable from this
        // file; older kernels reject the flag and allow it implicitly.
        let name = c"fd-testkit-arena";
        // SAFETY: `name` is a valid NUL-terminated string.
        let mut fd = unsafe { libc::memfd_create(name.as_ptr(), libc::MFD_CLOEXEC | libc::MFD_EXEC) };
        if fd < 0 {
            // SAFETY: as above.
            fd = unsafe { libc::memfd_create(name.as_ptr(), libc::MFD_CLOEXEC) };
        }
        if fd < 0 {
            return Err(os_error("memfd_create"));
        }
        // SAFETY: `fd` is the memfd we just created.
        if unsafe { libc::ftruncate(fd, ARENA_SIZE as libc::off_t) } != 0 {
            let e = os_error("ftruncate");
            // SAFETY: closing our own descriptor.
            unsafe { libc::close(fd) };
            return Err(e);
        }
        // SAFETY: a fresh shared mapping of our memfd at an address the kernel chooses.
        let base = unsafe {
            libc::mmap(
                std::ptr::null_mut(),
                ARENA_SIZE,
                libc::PROT_READ | libc::PROT_WRITE,
                libc::MAP_SHARED,
                fd,
                0,
            )
        };
        if base == libc::MAP_FAILED {
            let e = os_error("mmap");
            // SAFETY: closing our own descriptor.
            unsafe { libc::close(fd) };
            return Err(e);
        }
        Ok(Self { fd, base: base.cast() })
    }

    fn bytes(&self, offset: usize, len: usize) -> &[u8] {
        assert!(offset.checked_add(len).is_some_and(|end| end <= ARENA_SIZE));
        // SAFETY: the range is inside the mapping (checked above), which lives as long as `self`.
        // The child also maps these pages, but it only runs while the parent waits in `run`.
        unsafe { std::slice::from_raw_parts(self.base.add(offset), len) }
    }

    fn bytes_mut(&mut self, offset: usize, len: usize) -> &mut [u8] {
        assert!(offset.checked_add(len).is_some_and(|end| end <= ARENA_SIZE));
        // SAFETY: as in `bytes`; `&mut self` makes the parent-side borrow unique.
        unsafe { std::slice::from_raw_parts_mut(self.base.add(offset), len) }
    }
}

impl Drop for Arena {
    fn drop(&mut self) {
        // SAFETY: unmapping and closing what `new` created; nothing borrows it any more.
        unsafe {
            libc::munmap(self.base.cast(), ARENA_SIZE);
            libc::close(self.fd);
        }
    }
}

/// A region as currently mapped in the child.
#[derive(Clone, Copy, PartialEq, Eq)]
struct Mapping {
    addr: u64,
    len: u64,
    perm: Perm,
    offset: usize,
}

/// Where the pieces of the XSAVE image exchanged with the kernel are.
#[derive(Clone, Copy)]
struct XLayout {
    size: usize,
    ymm_hi: Option<usize>,
    mxcsr_mask: u32,
}

struct Child {
    pid: pid_t,
    /// The child's registers at its initial stop: the source of the segment selectors.
    template: libc::user_regs_struct,
    mapped: Vec<Mapping>,
    /// Set once the child has been waited for after its death: its pid may belong to another
    /// process from then on and must not be signalled.
    reaped: Cell<bool>,
}

impl Drop for Child {
    fn drop(&mut self) {
        if !self.reaped.get() {
            kill_and_reap(self.pid);
        }
    }
}

pub struct Runner {
    mode: Mode,
    arena: Arena,
    child: Option<Child>,
    xlayout: Option<XLayout>,
    xbuf: Vec<u8>,
    spawns: u32,
    /// ptrace requests must come from the thread that forked the child.
    _not_send: PhantomData<*mut ()>,
}

fn seccomp_filter() -> [libc::sock_filter; 8] {
    use libc::{BPF_ABS, BPF_JEQ, BPF_JMP, BPF_K, BPF_LD, BPF_RET, BPF_W};
    let allowed_ip = HARNESS_PAGE + SYSCALL_LEN;
    let stmt = |code: u32, k: u32| libc::sock_filter { code: code as u16, jt: 0, jf: 0, k };
    let jeq = |k: u32, jf: u8| libc::sock_filter { code: (BPF_JMP | BPF_JEQ | BPF_K) as u16, jt: 0, jf, k };
    // struct seccomp_data { int nr; u32 arch; u64 instruction_pointer; u64 args[6]; }
    [
        stmt(BPF_LD | BPF_W | BPF_ABS, 4),
        jeq(AUDIT_ARCH_X86_64, 5),
        stmt(BPF_LD | BPF_W | BPF_ABS, 8),
        jeq(allowed_ip as u32, 3),
        stmt(BPF_LD | BPF_W | BPF_ABS, 12),
        jeq((allowed_ip >> 32) as u32, 1),
        stmt(BPF_RET | BPF_K, libc::SECCOMP_RET_ALLOW),
        stmt(BPF_RET | BPF_K, libc::SECCOMP_RET_TRAP),
    ]
}

/// The forked child: become a tracee, map the harness page, forbid system calls from anywhere
/// else, stop. Exit codes tell the parent which step failed.
///
/// # Safety
/// Must run in a freshly forked child. Uses only async-signal-safe calls (the parent may be
/// multi-threaded) and never returns.
unsafe fn child_main(prog: *const libc::sock_fprog) -> ! {
    // SAFETY: raw system calls on the child's own process; `prog` points to a filter built by
    // the parent before the fork, of which the child has its own copy.
    unsafe {
        if libc::ptrace(libc::PTRACE_TRACEME as _, 0, 0usize, 0usize) != 0 {
            libc::_exit(101);
        }
        let page = libc::mmap(
            HARNESS_PAGE as *mut c_void,
            PAGE_SIZE as usize,
            libc::PROT_READ | libc::PROT_WRITE,
            libc::MAP_PRIVATE | libc::MAP_ANONYMOUS | libc::MAP_FIXED_NOREPLACE,
            -1,
            0,
        );
        if page as u64 != HARNESS_PAGE {
            libc::_exit(102);
        }
        std::ptr::copy_nonoverlapping(GADGET_CODE.as_ptr(), page.cast::<u8>(), GADGET_CODE.len());
        if libc::mprotect(page, PAGE_SIZE as usize, libc::PROT_READ | libc::PROT_EXEC) != 0 {
            libc::_exit(103);
        }
        if libc::prctl(libc::PR_SET_NO_NEW_PRIVS, 1usize, 0usize, 0usize, 0usize) != 0 {
            libc::_exit(104);
        }
        if libc::syscall(libc::SYS_seccomp, libc::SECCOMP_SET_MODE_FILTER as usize, 0usize, prog) != 0 {
            libc::_exit(105);
        }
        // Stop for the parent. Nothing after this line is ever executed: the parent replaces
        // every register before each resume.
        core::arch::asm!("int3", "2: ud2", "jmp 2b", options(noreturn));
    }
}

fn spawn_failure(code: c_int) -> &'static str {
    match code {
        101 => "PTRACE_TRACEME was refused",
        102 => "the harness page address is occupied in this process",
        103 => "mprotect of the harness page failed",
        104 => "PR_SET_NO_NEW_PRIVS failed",
        105 => "the seccomp filter could not be installed",
        _ => "the child exited before stopping",
    }
}

fn kill_and_reap(pid: pid_t) {
    // SAFETY: `pid` is our own child and has not been reaped yet (callers guarantee it), so the
    // pid cannot have been reused.
    unsafe {
        libc::kill(pid, libc::SIGKILL);
        let mut status = 0;
        libc::waitpid(pid, &mut status, libc::__WALL);
    }
}

/// Waits for the child's next stop and returns the stop signal. A child that does not stop
/// within `timeout` is killed. A child that exited or was killed is reported as lost. Whenever
/// this returns an error the child is gone and reaped: its pid must not be used again.
fn wait_stop(pid: pid_t, timeout: Duration) -> Result<c_int, Error> {
    let mut status: c_int = 0;
    let mut polls = 0u32;
    let mut deadline: Option<Instant> = None;
    loop {
        // SAFETY: waiting for our own child; `status` is a valid out-pointer.
        let r = unsafe { libc::waitpid(pid, &mut status, libc::__WALL | libc::WNOHANG) };
        if r == pid {
            break;
        }
        if r < 0 {
            // The child is not ours to wait for any more: its pid must not be signalled.
            return Err(Error::ChildLost(format!("waitpid failed (errno {})", errno())));
        }
        // The child normally stops within about ten microseconds, which is less than a sleep
        // and wake-up would cost: poll first, then back off to short sleeps until the deadline.
        polls += 1;
        if polls < 256 {
            std::hint::spin_loop();
            continue;
        }
        let now = Instant::now();
        if now >= *deadline.get_or_insert(now + timeout) {
            kill_and_reap(pid);
            return Err(Error::Timeout);
        }
        std::thread::sleep(Duration::from_micros(100));
    }
    if libc::WIFSTOPPED(status) {
        return Ok(libc::WSTOPSIG(status));
    }
    // Exited or killed: `waitpid` already reaped it.
    let why = if libc::WIFSIGNALED(status) {
        format!("killed by signal {}", libc::WTERMSIG(status))
    } else {
        format!("exited with status {}", libc::WEXITSTATUS(status))
    };
    Err(Error::ChildLost(why))
}

fn spawn() -> Result<Child, Error> {
    let filter = seccomp_filter();
    let prog = libc::sock_fprog { len: filter.len() as u16, filter: filter.as_ptr().cast_mut() };
    // SAFETY: the child only runs `child_main`, which is async-signal-safe and never returns.
    let pid = unsafe { libc::fork() };
    if pid < 0 {
        return Err(Error::Spawn(format!("fork failed (errno {})", errno())));
    }
    if pid == 0 {
        // SAFETY: we are the freshly forked child.
        unsafe { child_main(&prog) }
    }
    let mut status: c_int = 0;
    // SAFETY: waiting for our own child.
    let r = unsafe { libc::waitpid(pid, &mut status, libc::__WALL) };
    if r != pid {
        let e = errno();
        kill_and_reap(pid);
        return Err(Error::Spawn(format!("waitpid failed (errno {e})")));
    }
    if libc::WIFEXITED(status) || libc::WIFSIGNALED(status) {
        // Already reaped by the wait.
        let code = if libc::WIFEXITED(status) { libc::WEXITSTATUS(status) } else { -1 };
        return Err(Error::Spawn(spawn_failure(code).to_string()));
    }
    // From here on dropping `child` kills it.
    // SAFETY: an all-zero `user_regs_struct` is a valid value (plain integers).
    let template: libc::user_regs_struct = unsafe { std::mem::zeroed() };
    let mut child = Child { pid, template, mapped: Vec::new(), reaped: Cell::new(false) };
    if !(libc::WIFSTOPPED(status) && libc::WSTOPSIG(status) == libc::SIGTRAP) {
        return Err(Error::Spawn(format!("unexpected wait status {status:#x}")));
    }
    // If this thread dies, the kernel kills the child.
    ptrace(libc::PTRACE_SETOPTIONS, pid, 0, libc::PTRACE_O_EXITKILL as usize, "PTRACE_SETOPTIONS")?;
    child.template = child.get_regs()?;
    child.unregister_rseq()?;
    // Remove everything the fork inherited: afterwards the child's address space holds the
    // harness page and nothing else, so an access outside the test's regions always faults.
    let above = HARNESS_PAGE + PAGE_SIZE;
    for (addr, len) in [(0, HARNESS_PAGE), (above, USER_MAX - above)] {
        let r = child.remote_syscall(libc::SYS_munmap, [addr, len, 0, 0, 0, 0])?;
        if r != 0 {
            return Err(Error::Spawn(format!(
                "cannot unmap the child's memory (errno {})",
                (r as i64).wrapping_neg()
            )));
        }
    }
    Ok(child)
}

impl Child {
    fn set_regs(&self, regs: &libc::user_regs_struct) -> Result<(), Error> {
        // `data` points to a `user_regs_struct`, which PTRACE_SETREGS reads.
        ptrace(libc::PTRACE_SETREGS, self.pid, 0, std::ptr::from_ref(regs) as usize, "PTRACE_SETREGS")
            .map(drop)
    }

    fn get_regs(&self) -> Result<libc::user_regs_struct, Error> {
        // SAFETY: an all-zero `user_regs_struct` is a valid value.
        let mut regs: libc::user_regs_struct = unsafe { std::mem::zeroed() };
        // `data` points to a `user_regs_struct`, which PTRACE_GETREGS fills.
        ptrace(libc::PTRACE_GETREGS, self.pid, 0, (&raw mut regs) as usize, "PTRACE_GETREGS")?;
        Ok(regs)
    }

    /// Reads the XSAVE image into `buf` and returns its length.
    fn get_xstate(&self, buf: &mut [u8]) -> Result<usize, Error> {
        let mut iov = libc::iovec { iov_base: buf.as_mut_ptr().cast(), iov_len: buf.len() };
        // `data` points to an iovec describing `buf`; the kernel writes at most `iov_len` bytes
        // and stores the length it wrote.
        ptrace(
            libc::PTRACE_GETREGSET,
            self.pid,
            NT_X86_XSTATE as usize,
            (&raw mut iov) as usize,
            "PTRACE_GETREGSET",
        )?;
        Ok(iov.iov_len)
    }

    fn set_xstate(&self, buf: &[u8]) -> Result<(), Error> {
        let iov = libc::iovec { iov_base: buf.as_ptr().cast_mut().cast(), iov_len: buf.len() };
        // `data` points to an iovec describing `buf`, which the kernel only reads.
        ptrace(
            libc::PTRACE_SETREGSET,
            self.pid,
            NT_X86_XSTATE as usize,
            (&raw const iov) as usize,
            "PTRACE_SETREGSET",
        )
        .map(drop)
    }

    /// Resumes the child for one instruction and returns the signal it stopped with.
    fn step(&self) -> Result<c_int, Error> {
        // `data` = 0: no signal is delivered, so a fault of the previous run is discarded.
        ptrace(libc::PTRACE_SINGLESTEP, self.pid, 0, 0, "PTRACE_SINGLESTEP")?;
        wait_stop(self.pid, STEP_TIMEOUT).inspect_err(|_| self.reaped.set(true))
    }

    fn siginfo(&self) -> Result<libc::siginfo_t, Error> {
        // SAFETY: an all-zero `siginfo_t` is a valid value.
        let mut info: libc::siginfo_t = unsafe { std::mem::zeroed() };
        // `data` points to a `siginfo_t`, which PTRACE_GETSIGINFO fills.
        ptrace(libc::PTRACE_GETSIGINFO, self.pid, 0, (&raw mut info) as usize, "PTRACE_GETSIGINFO")?;
        Ok(info)
    }

    /// Makes the child execute one system call through the harness page; returns its result.
    fn remote_syscall(&mut self, nr: c_long, args: [u64; 6]) -> Result<u64, Error> {
        let mut regs = self.template;
        regs.rax = nr as u64;
        // Not inside a system call: stops the kernel from applying restart logic to our registers.
        regs.orig_rax = u64::MAX;
        [regs.rdi, regs.rsi, regs.rdx, regs.r10, regs.r8, regs.r9] = args;
        regs.rip = HARNESS_PAGE;
        regs.eflags = RFLAGS_FIXED;
        self.set_regs(&regs)?;
        let sig = self.step()?;
        if sig != libc::SIGTRAP {
            let info = self.siginfo()?;
            let r = self.get_regs()?;
            return Err(Error::ChildLost(format!(
                "signal {sig} (code {}, addr {:#x}) during harness system call {nr} at rip {:#x} rax {:#x}",
                info.si_code,
                // SAFETY: diagnostic read of the address member of a kernel-filled siginfo.
                unsafe { info.si_addr() } as u64,
                r.rip,
                r.rax
            )));
        }
        let regs = self.get_regs()?;
        if regs.rip != HARNESS_PAGE + SYSCALL_LEN {
            return Err(Error::ChildLost(format!("harness system call ended at {:#x}", regs.rip)));
        }
        Ok(regs.rax)
    }

    /// Unregisters the restartable-sequence area the C library registered for the forking
    /// thread and the child inherited. The kernel updates that area whenever the child is
    /// preempted and kills the child with SIGSEGV if it cannot, so it must go before its memory
    /// does.
    fn unregister_rseq(&mut self) -> Result<(), Error> {
        /// `struct ptrace_rseq_configuration` (Linux 5.13).
        #[repr(C)]
        #[derive(Default)]
        struct RseqConfiguration {
            rseq_abi_pointer: u64,
            rseq_abi_size: u32,
            signature: u32,
            flags: u32,
            pad: u32,
        }
        let mut conf = RseqConfiguration::default();
        let size = std::mem::size_of::<RseqConfiguration>();
        // `data` points to a `RseqConfiguration` of `addr` bytes, which the kernel fills. A
        // kernel without the request (or without rseq) fails here: then nothing is registered
        // that we could know of.
        let known =
            ptrace(PTRACE_GET_RSEQ_CONFIGURATION, self.pid, size, (&raw mut conf) as usize, "rseq").is_ok();
        if !known || conf.rseq_abi_pointer == 0 {
            return Ok(());
        }
        let args = [
            conf.rseq_abi_pointer,
            conf.rseq_abi_size.into(),
            RSEQ_FLAG_UNREGISTER,
            conf.signature.into(),
            0,
            0,
        ];
        match self.remote_syscall(libc::SYS_rseq, args)? {
            0 => Ok(()),
            e => {
                Err(Error::Spawn(format!("rseq unregistration failed (errno {})", (e as i64).wrapping_neg())))
            }
        }
    }

    /// Clears the ID flag, which a `popfq` under test may have set and which PTRACE_SETREGS
    /// preserves: without this, a later `pushfq` would depend on earlier runs.
    fn reset_id_flag(&mut self) -> Result<(), Error> {
        let mut regs = self.template;
        regs.orig_rax = u64::MAX;
        regs.rip = GADGET_POPFQ;
        regs.rsp = GADGET_FLAGS_IMAGE;
        regs.eflags = RFLAGS_FIXED;
        self.set_regs(&regs)?;
        let sig = self.step()?;
        let regs = self.get_regs()?;
        if sig != libc::SIGTRAP || regs.eflags & RFLAGS_ID != 0 {
            return Err(Error::ChildLost(format!(
                "could not reset RFLAGS (signal {sig}, flags {:#x})",
                regs.eflags
            )));
        }
        Ok(())
    }

    /// How many signals are queued for the child beyond the one it is stopped for.
    fn pending_signals(&self) -> Result<usize, Error> {
        /// `struct ptrace_peeksiginfo_args`.
        #[repr(C)]
        struct PeekArgs {
            off: u64,
            flags: u32,
            nr: i32,
        }
        let args = PeekArgs { off: 0, flags: 0, nr: 2 };
        // SAFETY: an all-zero `siginfo_t` is a valid value.
        let mut infos: [libc::siginfo_t; 2] = unsafe { std::mem::zeroed() };
        // `addr` points to the request, `data` to room for `nr` siginfo records.
        let n = ptrace(
            PTRACE_PEEKSIGINFO,
            self.pid,
            (&raw const args) as usize,
            (&raw mut infos) as usize,
            "PTRACE_PEEKSIGINFO",
        )?;
        Ok(n as usize)
    }

    /// Consumes the signals still queued after a fault and tells whether one of them is the
    /// seccomp filter's SIGSYS. A blocked system call raises two signals (SIGSYS and the
    /// single-step trap of the `syscall` instruction); left queued, the second would be taken
    /// for the result of the next run. Each resume stops for the next queued signal before any
    /// instruction runs.
    fn drain_pending_signals(&self) -> Result<bool, Error> {
        let mut saw_sigsys = false;
        for _ in 0..4 {
            if self.pending_signals()? == 0 {
                return Ok(saw_sigsys);
            }
            saw_sigsys |= self.step()? == libc::SIGSYS;
        }
        Err(Error::ChildLost("signals keep arriving".into()))
    }

    fn unmap_all(&mut self) -> Result<(), Error> {
        while let Some(m) = self.mapped.pop() {
            let r = self.remote_syscall(libc::SYS_munmap, [m.addr, m.len, 0, 0, 0, 0])?;
            if r != 0 {
                return Err(Error::Map { addr: m.addr, errno: (r as i64).wrapping_neg() as i32 });
            }
        }
        Ok(())
    }

    /// Makes the child's mapped regions match `mem` (addresses, sizes and permissions).
    fn sync_mappings(&mut self, mem: &Memory, arena_fd: c_int) -> Result<(), Error> {
        let regions = mem.regions();
        let unchanged = self.mapped.len() == regions.len()
            && self
                .mapped
                .iter()
                .zip(regions)
                .all(|(m, r)| m.addr == r.addr && m.len == r.data.len() as u64 && m.perm == r.perm);
        if unchanged {
            return Ok(());
        }
        let requested: u64 = regions.iter().map(|r| r.data.len() as u64).sum();
        if requested > ARENA_SIZE as u64 {
            return Err(Error::TooMuchMemory { requested, limit: ARENA_SIZE as u64 });
        }
        self.unmap_all()?;
        let mut offset = 0usize;
        for r in regions {
            let prot = match r.perm {
                Perm::R => libc::PROT_READ,
                Perm::Rw => libc::PROT_READ | libc::PROT_WRITE,
                Perm::Rx => libc::PROT_READ | libc::PROT_EXEC,
                Perm::Rwx => libc::PROT_READ | libc::PROT_WRITE | libc::PROT_EXEC,
            };
            let len = r.data.len() as u64;
            let flags = libc::MAP_SHARED | libc::MAP_FIXED;
            let args = [r.addr, len, prot as u64, flags as u64, arena_fd as u64, offset as u64];
            let got = self.remote_syscall(libc::SYS_mmap, args)?;
            if got != r.addr {
                let errno = (got as i64).wrapping_neg() as i32;
                self.unmap_all()?;
                return Err(Error::Map { addr: r.addr, errno });
            }
            self.mapped.push(Mapping { addr: r.addr, len, perm: r.perm, offset });
            offset += r.data.len();
        }
        Ok(())
    }
}

/// Queries the kernel's XSAVE image size and where the upper YMM halves are in it.
fn probe_xlayout(child: &Child) -> Result<XLayout, Error> {
    let mut buf = vec![0u8; 16 << 10];
    let size = child.get_xstate(&mut buf)?;
    if size < X_HEADER_END {
        return Err(Error::Spawn(format!("XSAVE image of {size} bytes is too small")));
    }
    let mxcsr_mask = u32::from_le_bytes([
        buf[X_MXCSR_MASK],
        buf[X_MXCSR_MASK + 1],
        buf[X_MXCSR_MASK + 2],
        buf[X_MXCSR_MASK + 3],
    ]);
    // CPUID.(EAX=0DH, ECX=2): EAX = size, EBX = offset of the AVX component in the standard
    // (non-compacted) format, which is the format ptrace exchanges.
    let avx = std::arch::is_x86_feature_detected!("avx");
    let ymm_hi = if avx {
        let leaf = core::arch::x86_64::__cpuid_count(0xD, 2);
        let (len, off) = (leaf.eax as usize, leaf.ebx as usize);
        (len == 256 && off >= X_HEADER_END && off + len <= size).then_some(off)
    } else {
        None
    };
    if avx && ymm_hi.is_none() {
        return Err(Error::Spawn("AVX is present but the XSAVE image has no YMM component".into()));
    }
    Ok(XLayout { size, ymm_hi, mxcsr_mask })
}

impl Mode {
    fn bitness(self) -> u32 {
        match self {
            Self::X64 => 64,
            Self::Ia32 => 32,
        }
    }

    fn address(self, addr: u64) -> u64 {
        match self {
            Self::X64 => addr,
            Self::Ia32 => u64::from(addr as u32),
        }
    }
}

fn prepare_ia32_state(state: &CpuState, mem: &Memory) -> Result<CpuState, Error> {
    if state.rip >= IA32_LIMIT {
        return Err(Error::BadState("EIP outside the 32-bit address range".into()));
    }
    if state.fs_base != 0 || state.gs_base != 0 {
        return Err(Error::BadState("IA-32 requires flat FS/GS segments".into()));
    }
    if let Some(r) = mem.regions().iter().find(|r| r.end() > IA32_LIMIT) {
        return Err(MapError::OutOfRange { addr: r.addr, len: r.data.len() as u64 }.into());
    }
    let mut state = state.clone();
    normalize_ia32(&mut state);
    Ok(state)
}

fn normalize_ia32(state: &mut CpuState) {
    for reg in &mut state.gpr[..8] {
        *reg = u64::from(*reg as u32);
    }
    state.gpr[8..].fill(0);
    state.rip = Mode::Ia32.address(state.rip);
    state.xmm[8..].fill(0);
    state.ymm_hi[8..].fill(0);
}

fn pack_regs(mode: Mode, template: &libc::user_regs_struct, s: &CpuState) -> libc::user_regs_struct {
    let mut r = *template;
    [r.rax, r.rcx, r.rdx, r.rbx, r.rsp, r.rbp, r.rsi, r.rdi] =
        [s.gpr[0], s.gpr[1], s.gpr[2], s.gpr[3], s.gpr[4], s.gpr[5], s.gpr[6], s.gpr[7]];
    [r.r8, r.r9, r.r10, r.r11, r.r12, r.r13, r.r14, r.r15] =
        [s.gpr[8], s.gpr[9], s.gpr[10], s.gpr[11], s.gpr[12], s.gpr[13], s.gpr[14], s.gpr[15]];
    r.rip = s.rip;
    r.eflags = (s.rflags & flag::ALL) | RFLAGS_FIXED;
    r.fs_base = s.fs_base;
    r.gs_base = s.gs_base;
    r.orig_rax = u64::MAX;
    if mode == Mode::Ia32 {
        r.cs = USER32_CS;
        [r.ss, r.ds, r.es, r.fs, r.gs] = [USER_DS; 5];
    }
    r
}

fn unpack_regs(r: &libc::user_regs_struct, s: &mut CpuState) {
    s.gpr = [
        r.rax, r.rcx, r.rdx, r.rbx, r.rsp, r.rbp, r.rsi, r.rdi, r.r8, r.r9, r.r10, r.r11, r.r12, r.r13,
        r.r14, r.r15,
    ];
    s.rip = r.rip;
    s.rflags = r.eflags & flag::ALL;
    s.fs_base = r.fs_base;
    s.gs_base = r.gs_base;
}

fn pack_xstate(buf: &mut [u8], layout: XLayout, s: &CpuState) {
    buf.fill(0);
    buf[X_FCW..X_FCW + 2].copy_from_slice(&s.x87.fcw.to_le_bytes());
    buf[X_FSW..X_FSW + 2].copy_from_slice(&s.x87.fsw.to_le_bytes());
    buf[X_FTW] = s.x87.ftw;
    buf[X_MXCSR..X_MXCSR + 4].copy_from_slice(&s.mxcsr.to_le_bytes());
    for (i, st) in s.x87.st.iter().enumerate() {
        buf[X_ST + 16 * i..X_ST + 16 * i + 10].copy_from_slice(st);
    }
    for (i, xmm) in s.xmm.iter().enumerate() {
        buf[X_XMM + 16 * i..X_XMM + 16 * i + 16].copy_from_slice(&xmm.to_le_bytes());
    }
    // Components named in XSTATE_BV are loaded from the image; all others (AVX-512, PKRU, ...
    // on hosts that have them) are put in their initial configuration.
    let mut features = XFEATURE_FP_SSE;
    if let Some(off) = layout.ymm_hi {
        features |= XFEATURE_YMM;
        for (i, hi) in s.ymm_hi.iter().enumerate() {
            buf[off + 16 * i..off + 16 * i + 16].copy_from_slice(&hi.to_le_bytes());
        }
    }
    buf[X_XSTATE_BV..X_XSTATE_BV + 8].copy_from_slice(&features.to_le_bytes());
}

fn u128_at(buf: &[u8], at: usize) -> u128 {
    let mut b = [0u8; 16];
    b.copy_from_slice(&buf[at..at + 16]);
    u128::from_le_bytes(b)
}

fn unpack_xstate(buf: &[u8], layout: XLayout, s: &mut CpuState) {
    // The kernel fills components that are in their initial configuration with the initial
    // values, so the fields can be read unconditionally.
    s.x87.fcw = u16::from_le_bytes([buf[X_FCW], buf[X_FCW + 1]]);
    s.x87.fsw = u16::from_le_bytes([buf[X_FSW], buf[X_FSW + 1]]);
    s.x87.ftw = buf[X_FTW];
    s.mxcsr = u32::from_le_bytes([buf[X_MXCSR], buf[X_MXCSR + 1], buf[X_MXCSR + 2], buf[X_MXCSR + 3]]);
    for (i, st) in s.x87.st.iter_mut().enumerate() {
        st.copy_from_slice(&buf[X_ST + 16 * i..X_ST + 16 * i + 10]);
    }
    for (i, xmm) in s.xmm.iter_mut().enumerate() {
        *xmm = u128_at(buf, X_XMM + 16 * i);
    }
    for (i, hi) in s.ymm_hi.iter_mut().enumerate() {
        *hi = layout.ymm_hi.map_or(0, |off| u128_at(buf, off + 16 * i));
    }
}

fn classify(sig: c_int, info: &libc::siginfo_t) -> Fault {
    let code = info.si_code;
    let signal = match sig {
        libc::SIGSEGV => Signal::Segv,
        libc::SIGBUS => Signal::Bus,
        libc::SIGFPE => Signal::Fpe,
        libc::SIGILL => Signal::Ill,
        libc::SIGTRAP => Signal::Trap,
        libc::SIGSYS => Signal::Sys,
        other => Signal::Other(other),
    };
    // Only page faults carry the address of the access: SEGV_MAPERR..=SEGV_PKUERR and the
    // SIGBUS address codes. A general protection fault arrives as SIGSEGV / SI_KERNEL with a
    // null address.
    let has_addr = matches!(signal, Signal::Segv | Signal::Bus) && (1..=4).contains(&code);
    // SAFETY: for SIGSEGV and SIGBUS with these codes the kernel filled the fault-address member.
    let addr = has_addr.then(|| unsafe { info.si_addr() } as u64);
    Fault { signal, code, addr }
}

impl Runner {
    pub fn new(mode: Mode) -> Result<Self, Error> {
        let mut runner = Self {
            mode,
            arena: Arena::new()?,
            child: None,
            xlayout: None,
            xbuf: Vec::new(),
            spawns: 0,
            _not_send: PhantomData,
        };
        runner.ensure_child()?;
        Ok(runner)
    }

    pub fn spawn_count(&self) -> u32 {
        self.spawns
    }

    pub fn kill_child(&mut self) {
        self.child = None;
    }

    fn ensure_child(&mut self) -> Result<(), Error> {
        if self.child.is_some() {
            return Ok(());
        }
        let child = spawn()?;
        self.spawns += 1;
        if self.xlayout.is_none() {
            let layout = probe_xlayout(&child)?;
            self.xbuf = vec![0; layout.size];
            self.xlayout = Some(layout);
        }
        self.child = Some(child);
        Ok(())
    }

    pub fn child_maps(&mut self) -> Result<String, Error> {
        self.ensure_child()?;
        let pid = self.child.as_ref().map_or(0, |c| c.pid);
        std::fs::read_to_string(format!("/proc/{pid}/maps"))
            .map_err(|e| Error::Os { what: "reading /proc/<pid>/maps", errno: e.raw_os_error().unwrap_or(0) })
    }

    pub fn run(
        &mut self,
        state: &CpuState,
        mem: &Memory,
        max_steps: u32,
        until_rip_leaves: bool,
    ) -> Result<(Outcome, u32), Error> {
        let compat_state;
        let state = if self.mode == Mode::Ia32 {
            compat_state = prepare_ia32_state(state, mem)?;
            &compat_state
        } else {
            state
        };
        self.ensure_child()?;
        let result = self.run_in_child(state, mem, max_steps, until_rip_leaves);
        // After a harness failure the child's condition is unknown: start over next time. A
        // rejected state or region is the caller's mistake and leaves the child as it was.
        let child_is_intact =
            |e: &Error| matches!(e, Error::BadState(_) | Error::TooMuchMemory { .. } | Error::Map { .. });
        if result.as_ref().is_err_and(|e| !child_is_intact(e)) {
            self.kill_child();
        }
        result
    }

    fn run_in_child(
        &mut self,
        state: &CpuState,
        mem: &Memory,
        max_steps: u32,
        until_rip_leaves: bool,
    ) -> Result<(Outcome, u32), Error> {
        let (Some(child), Some(layout)) = (self.child.as_mut(), self.xlayout) else {
            return Err(Error::Spawn("no child".into()));
        };
        if state.mxcsr & !layout.mxcsr_mask != 0 {
            return Err(Error::BadState(format!("MXCSR {:#x} has reserved bits set", state.mxcsr)));
        }
        if (HARNESS_PAGE..HARNESS_PAGE + PAGE_SIZE).contains(&state.rip) {
            // The one place from which a system call would be let through.
            return Err(Error::BadState("RIP is inside the harness page".into()));
        }
        if state.fs_base >= USER_MAX || state.gs_base >= USER_MAX {
            // The kernel refuses to install such a base through ptrace.
            return Err(Error::BadState("FS/GS base outside the user address range".into()));
        }
        child.sync_mappings(mem, self.arena.fd)?;
        let mappings = child.mapped.clone();
        for (m, r) in mappings.iter().zip(mem.regions()) {
            self.arena.bytes_mut(m.offset, r.data.len()).copy_from_slice(&r.data);
        }
        child.set_regs(&pack_regs(self.mode, &child.template, state))?;
        pack_xstate(&mut self.xbuf, layout, state);
        child.set_xstate(&self.xbuf)?;

        let mut steps = 0u32;
        let (regs, fault) = loop {
            let sig = child.step()?;
            steps += 1;
            let info = child.siginfo()?;
            let regs = child.get_regs()?;
            if self.mode == Mode::Ia32 && regs.cs != USER32_CS {
                return Err(Error::ChildLost("test left IA-32 compatibility mode".into()));
            }
            if !(sig == libc::SIGTRAP && info.si_code == libc::TRAP_TRACE) {
                let mut fault = classify(sig, &info);
                if child.drain_pending_signals()? {
                    fault = Fault { signal: Signal::Sys, code: SYS_SECCOMP, addr: None };
                }
                break (regs, Some(fault));
            }
            if !until_rip_leaves || self.mode.address(regs.rip) != state.rip || steps >= max_steps {
                break (regs, None);
            }
        };
        if regs.eflags & RFLAGS_ID != 0 {
            child.reset_id_flag()?;
        }
        if fault.is_none() && steps == 1 {
            hide_trap_flag(self.mode, &mut self.arena, &mappings, state, mem, self.mode.address(regs.rsp));
        }

        let mut end = state.clone();
        unpack_regs(&regs, &mut end);
        let got = child.get_xstate(&mut self.xbuf)?;
        if got != layout.size {
            return Err(Error::ChildLost(format!("XSAVE image changed size ({got} bytes)")));
        }
        unpack_xstate(&self.xbuf, layout, &mut end);
        if self.mode == Mode::Ia32 {
            normalize_ia32(&mut end);
        }

        let mut changes: Vec<MemChange> = Vec::new();
        for (m, r) in mappings.iter().zip(mem.regions()) {
            if r.perm.writable() {
                diff_bytes(r.addr, &r.data, self.arena.bytes(m.offset, r.data.len()), &mut changes);
            }
        }
        let outcome = match fault {
            Some(fault) => Outcome::Fault { fault, state: end, mem: changes },
            None if until_rip_leaves && end.rip == state.rip => {
                Outcome::StepLimit { state: end, mem: changes }
            }
            None => Outcome::Stepped { state: end, mem: changes },
        };
        Ok((outcome, steps))
    }
}

/// `pushf` stores RFLAGS while the harness has TF set for the single step, so the stored image
/// has TF set, which it would not have in normal execution. Clears that bit in the image the
/// completed `pushf` at `state.rip` left at `rsp`.
fn hide_trap_flag(
    mode: Mode,
    arena: &mut Arena,
    mappings: &[Mapping],
    state: &CpuState,
    mem: &Memory,
    rsp: u64,
) {
    const PUSHF: u8 = 0x9C;
    let Some(region) = mem.region_at(state.rip) else { return };
    let code = &region.data[(state.rip - region.addr) as usize..];
    let code = &code[..code.len().min(15)];
    // Cheap test first: only decode when the opcode byte occurs at all.
    if !code.contains(&PUSHF) {
        return;
    }
    let instruction = Decoder::with_ip(mode.bitness(), code, state.rip, DecoderOptions::NONE).decode();
    if !matches!(instruction.mnemonic(), Mnemonic::Pushf | Mnemonic::Pushfd | Mnemonic::Pushfq) {
        return;
    }
    // TF is bit 8: bit 0 of the image's second byte.
    let addr = rsp.wrapping_add(1);
    if let Some(m) = mappings.iter().find(|m| m.perm.writable() && (m.addr..m.addr + m.len).contains(&addr)) {
        arena.bytes_mut(m.offset + (addr - m.addr) as usize, 1)[0] &= !1;
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::layout::Layout;

    fn alive(pid: pid_t) -> bool {
        // SAFETY: signal 0 only checks that the process exists.
        unsafe { libc::kill(pid, 0) == 0 }
    }

    fn nop() -> (CpuState, Memory) {
        let layout = Layout::default();
        (CpuState { rip: layout.rip(), ..CpuState::default() }, layout.memory(&[0x90]))
    }

    #[test]
    fn dropping_the_runner_kills_and_reaps_the_child() {
        let runner = Runner::new(Mode::X64).unwrap();
        let pid = runner.child.as_ref().unwrap().pid;
        assert!(alive(pid));
        drop(runner);
        assert!(!alive(pid), "the child outlived its runner");
    }

    #[test]
    fn a_child_killed_from_outside_is_replaced() {
        let mut runner = Runner::new(Mode::X64).unwrap();
        let (state, mem) = nop();
        assert!(runner.run(&state, &mem, 1, false).is_ok());
        let pid = runner.child.as_ref().unwrap().pid;
        // SAFETY: signalling our own child.
        unsafe { libc::kill(pid, libc::SIGKILL) };
        let lost = runner.run(&state, &mem, 1, false);
        assert!(matches!(lost, Err(Error::ChildLost(_) | Error::Os { .. })), "{lost:?}");
        assert!(!alive(pid), "the dead child was not reaped");
        let (outcome, _) = runner.run(&state, &mem, 1, false).unwrap();
        assert!(outcome.is_stepped());
        assert_eq!(runner.spawn_count(), 2);
    }

    #[test]
    fn a_child_that_never_stops_is_killed_at_the_deadline() {
        // SAFETY: the child only calls async-signal-safe functions and never returns.
        let pid = unsafe { libc::fork() };
        assert!(pid >= 0);
        if pid == 0 {
            loop {
                // SAFETY: as above.
                unsafe { libc::pause() };
            }
        }
        let start = Instant::now();
        assert_eq!(wait_stop(pid, Duration::from_millis(50)), Err(Error::Timeout));
        assert!(start.elapsed() >= Duration::from_millis(50));
        assert!(!alive(pid), "the hung child survived the timeout");
    }

    #[test]
    fn the_filter_only_admits_the_harness_gadget() {
        let filter = seccomp_filter();
        // A classic BPF interpreter for the five instruction kinds the filter uses.
        let run = |arch: u32, ip: u64| -> u32 {
            let data = |k: u32| match k {
                4 => arch,
                8 => ip as u32,
                12 => (ip >> 32) as u32,
                _ => panic!("unexpected load offset {k}"),
            };
            let (mut pc, mut acc) = (0usize, 0u32);
            loop {
                let ins = filter[pc];
                pc += 1;
                match u32::from(ins.code) {
                    c if c == libc::BPF_LD | libc::BPF_W | libc::BPF_ABS => acc = data(ins.k),
                    c if c == libc::BPF_JMP | libc::BPF_JEQ | libc::BPF_K => {
                        pc += usize::from(if acc == ins.k { ins.jt } else { ins.jf });
                    }
                    c if c == libc::BPF_RET | libc::BPF_K => return ins.k,
                    c => panic!("unexpected opcode {c:#x}"),
                }
            }
        };
        let gadget = HARNESS_PAGE + SYSCALL_LEN;
        assert_eq!(run(AUDIT_ARCH_X86_64, gadget), libc::SECCOMP_RET_ALLOW);
        assert_eq!(run(AUDIT_ARCH_X86_64, gadget + 1), libc::SECCOMP_RET_TRAP);
        assert_eq!(run(AUDIT_ARCH_X86_64, gadget ^ (1 << 40)), libc::SECCOMP_RET_TRAP);
        assert_eq!(run(AUDIT_ARCH_X86_64, 0x1000_0802), libc::SECCOMP_RET_TRAP);
        // The 32-bit entry points (int 0x80, sysenter) report another architecture.
        assert_eq!(run(0x4000_0003, gadget), libc::SECCOMP_RET_TRAP);
    }
}
