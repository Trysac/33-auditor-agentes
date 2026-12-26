//! Linux backend (ADR 0011): ptrace follows every process of the tree, rlimits back it up and
//! `/proc` is sampled for memory and CPU. Raw libc FFI, no extra dependency.
//!
//! The whole run lives on one dedicated thread: ptrace requests must come from the tracing
//! thread, `__WNOTHREAD` keeps `waitpid` away from the children of other threads, and
//! `PTRACE_O_EXITKILL` kills the tree if this thread or the process dies. A tracee may still
//! stop the whole sandbox process with `SIGSTOP`: a kernel timer ([`Waker`]) continues it.

use super::{
    BASE_ENV, Limits, Outcome, SandboxError, SandboxReport, Spec, Violation, capped, image_name,
    spawn_request,
};
use crate::policy::{Decision, PolicySet};
use std::collections::{HashMap, HashSet};
use std::ffi::{c_int, c_long};
use std::io::{Read, Write};
use std::os::unix::process::CommandExt;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::atomic::{AtomicU32, Ordering};
use std::sync::{Arc, Mutex, mpsc};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

const PTRACE_TRACEME: c_int = 0;
const PTRACE_PEEKDATA: c_long = 2;
const PTRACE_CONT: c_int = 7;
const PTRACE_SETOPTIONS: c_int = 0x4200;
const PTRACE_GETEVENTMSG: c_int = 0x4201;
const PTRACE_GETREGSET: c_int = 0x4204;
const NT_PRSTATUS: usize = 1;
/// TRACEFORK, TRACEVFORK, TRACECLONE, TRACEEXEC, TRACEEXIT and EXITKILL.
const TRACE_OPTIONS: usize = 0x02 | 0x04 | 0x08 | 0x10 | 0x40 | 0x0010_0000;
const EVENT_FORK: c_int = 1;
const EVENT_VFORK: c_int = 2;
const EVENT_CLONE: c_int = 3;
const EVENT_EXEC: c_int = 4;
const EVENT_EXIT: c_int = 6;

const WNOHANG: c_int = 1;
const WALL: c_int = 0x4000_0000;
const WNOTHREAD: c_int = 0x2000_0000;

const SIGKILL: c_int = 9;
const SIGSTOP: c_int = 19;
const SIGXCPU: c_int = 24;
const SIGCONT: c_int = 18;

#[cfg(target_arch = "x86_64")]
const SYS_KCMP: c_long = 312;
#[cfg(target_arch = "aarch64")]
const SYS_KCMP: c_long = 272;
#[cfg(target_arch = "x86_64")]
const SYS_PTRACE: c_long = 101;
#[cfg(target_arch = "aarch64")]
const SYS_PTRACE: c_long = 117;
/// Size, call number and first argument of the general registers, in words.
#[cfg(target_arch = "x86_64")]
const REGS: (usize, usize, usize) = (27, 15, 14);
#[cfg(target_arch = "aarch64")]
const REGS: (usize, usize, usize) = (34, 8, 0);
// Same numbers on both architectures.
const SYS_PIDFD_SEND_SIGNAL: c_long = 424;
const SYS_PIDFD_OPEN: c_long = 434;
const SYS_CLONE3: c_long = 435;
#[cfg(target_arch = "x86_64")]
const SYS_CLONE: c_long = 56;
#[cfg(target_arch = "aarch64")]
const SYS_CLONE: c_long = 220;
#[cfg(target_arch = "x86_64")]
const SYS_VFORK: c_long = 58;
const KCMP_VM: c_long = 1;
const CLONE_VM: u64 = 0x100;
const CLOCK_MONOTONIC: c_int = 1;
/// How long a new task waits for its creator's event before it runs unannounced.
const HOLD: Duration = Duration::from_millis(50);
/// How long a stopped sandbox stays stopped.
const WAKE_NANOS: i64 = 50_000_000;

const RLIMIT_CPU: c_int = 0;
const RLIMIT_DATA: c_int = 2;
const RLIMIT_NPROC: c_int = 6;
const SC_CLK_TCK: c_int = 2;

const MIB: u64 = 1024 * 1024;
/// Floor of the per-process data backstop: V8 (Node) needs over 1 GiB of writable reservations.
const DATA_FLOOR_MIB: u64 = 4096;
/// Extra tasks the user may create over those visible at launch before `RLIMIT_NPROC` bites.
const NPROC_HEADROOM: u64 = 4096;
const SAMPLE: Duration = Duration::from_millis(10);
const IDLE: Duration = Duration::from_millis(1);
const KILL_GRACE: Duration = Duration::from_secs(5);
const DRAIN_GRACE: Duration = Duration::from_secs(1);

#[repr(C)]
#[derive(Clone, Copy)]
struct Rlimit {
    cur: u64,
    max: u64,
}

#[repr(C)]
struct Timespec {
    sec: i64,
    nsec: i64,
}

#[repr(C)]
struct IoVec {
    base: *mut u64,
    len: usize,
}

#[repr(C)]
struct TimerSpec {
    interval: Timespec,
    value: Timespec,
}

/// `struct sigevent`: 64 bytes, of which only the signal and `SIGEV_SIGNAL` (0) matter.
#[repr(C)]
struct SigEvent {
    value: usize,
    signo: c_int,
    notify: c_int,
    pad: [u64; 6],
}

unsafe extern "C" {
    fn syscall(number: c_long, ...) -> c_long;
    fn close(fd: c_int) -> c_int;
    fn clock_gettime(clock: c_int, time: *mut Timespec) -> c_int;
    fn timer_create(clock: c_int, event: *mut SigEvent, timer: *mut usize) -> c_int;
    fn timer_settime(
        timer: usize,
        flags: c_int,
        new: *const TimerSpec,
        old: *mut TimerSpec,
    ) -> c_int;
    fn timer_delete(timer: usize) -> c_int;
    fn ptrace(request: c_int, ...) -> c_long;
    fn waitpid(pid: c_int, status: *mut c_int, options: c_int) -> c_int;
    fn kill(pid: c_int, sig: c_int) -> c_int;
    fn setsid() -> c_int;
    fn getrlimit(resource: c_int, limit: *mut Rlimit) -> c_int;
    fn setrlimit(resource: c_int, limit: *const Rlimit) -> c_int;
    fn sysconf(name: c_int) -> c_long;
}

/// `want` lowered to the current hard limit, which an unprivileged process cannot raise.
fn bounded(resource: c_int, cur: u64, max: u64) -> Rlimit {
    let mut now = Rlimit {
        cur: u64::MAX,
        max: u64::MAX,
    };
    // SAFETY: `now` is a writable struct of the layout getrlimit fills.
    unsafe { getrlimit(resource, &mut now) };
    Rlimit {
        cur: cur.min(now.max),
        max: max.min(now.max),
    }
}

/// The value of a `Key:   value [kB]` line of a `/proc` file, as a number.
fn field(text: &str, key: &str) -> Option<u64> {
    text.lines()
        .find_map(|l| l.strip_prefix(key))
        .and_then(|v| v.split_whitespace().next())
        .and_then(|v| v.parse().ok())
}

/// Tasks (threads included) of the current real user that this `/proc` shows.
fn user_tasks() -> u64 {
    let status = std::fs::read_to_string("/proc/self/status").unwrap_or_default();
    let uid = field(&status, "Uid:");
    let Ok(dir) = std::fs::read_dir("/proc") else {
        return 0;
    };
    dir.flatten()
        .filter(|e| e.file_name().to_string_lossy().parse::<u32>().is_ok())
        .filter_map(|e| std::fs::read_to_string(e.path().join("status")).ok())
        .filter(|s| field(s, "Uid:") == uid)
        .map(|s| field(&s, "Threads:").unwrap_or(1))
        .sum()
}

/// `(process group, session, start time)` of a task; the start time tells a reused pid apart.
fn identity(pid: c_int) -> Option<(c_int, c_int, u64)> {
    let stat = std::fs::read_to_string(format!("/proc/{pid}/stat")).ok()?;
    let mut rest = stat.rsplit_once(')')?.1.split_whitespace().skip(2);
    let group = rest.next()?.parse().ok()?;
    let session = rest.next()?.parse().ok()?;
    Some((group, session, rest.nth(15)?.parse().ok()?))
}

/// The process a task belongs to.
fn tgid_of(tid: c_int) -> Option<c_int> {
    let status = std::fs::read_to_string(format!("/proc/{tid}/status")).ok()?;
    field(&status, "Tgid:").map(|p| p as c_int)
}

/// Thread id of the caller: what `TracerPid` of its tracees says.
fn thread_id() -> u64 {
    let status = std::fs::read_to_string("/proc/thread-self/status").unwrap_or_default();
    field(&status, "Pid:").unwrap_or(0)
}

/// The only place that sends a signal. `pid` must be a single process other than init and
/// ourselves, still the one that started at `start`, and pass `ours`, all checked right before.
/// The pidfd is taken before the checks, so a pid reused after them is not signalled.
/// Zero and negative values (process groups, "everything") are never passed to the kernel.
fn kill_checked(pid: c_int, start: u64, ours: impl Fn(c_int) -> bool) -> bool {
    if pid <= 1 || pid as u32 == std::process::id() {
        return false;
    }
    // SAFETY: opens a descriptor for one process; no memory is involved.
    let fd = unsafe { syscall(SYS_PIDFD_OPEN, pid as c_long, 0 as c_long) } as c_int;
    let sent = identity(pid).is_some_and(|(_, _, s)| s == start)
        && ours(pid)
        && if fd >= 0 {
            let (fd, sig, none) = (fd as c_long, SIGKILL as c_long, 0 as c_long);
            // SAFETY: a plain signal to the process behind `fd`, with no siginfo.
            unsafe { syscall(SYS_PIDFD_SEND_SIGNAL, fd, sig, none, none) == 0 }
        } else {
            // Kernels before 5.3, or a seccomp profile without pidfd.
            // SAFETY: a plain signal to one process, checked above.
            unsafe { kill(pid, SIGKILL) == 0 }
        };
    if fd >= 0 {
        // SAFETY: the descriptor opened above.
        unsafe { close(fd) };
    }
    sent
}

/// Kills `pid` only while the thread `tracer` is tracing it: then it belongs to this run, and its
/// pid cannot be reused before that thread waits for it.
fn kill_traced(pid: c_int, tracer: u64) -> bool {
    let traced = |p| {
        std::fs::read_to_string(format!("/proc/{p}/status"))
            .is_ok_and(|s| tracer != 0 && field(&s, "TracerPid:") == Some(tracer))
    };
    identity(pid).is_some_and(|(_, _, start)| kill_checked(pid, start, traced))
}

/// The session the root created, and what proves that its id still means that session.
struct Session {
    root: c_int,
    root_start: u64,
    /// `(pid, start time)` of members seen while the session was proven ours.
    seen: Vec<(c_int, u64)>,
}

impl Session {
    fn new(root: c_int, root_start: u64) -> Self {
        Session {
            root,
            root_start,
            seen: Vec::new(),
        }
    }

    fn holds(&self, pid: c_int, start: u64) -> bool {
        identity(pid).is_some_and(|(_, sid, s)| sid == self.root && s == start)
    }

    /// The id is ours while the root still has its pid, or while a member seen then is still in
    /// it: a session id is not reused while it has members.
    fn ours(&self) -> bool {
        match identity(self.root) {
            Some((_, _, s)) if s == self.root_start => true,
            _ => self.seen.iter().any(|&(p, s)| self.holds(p, s)),
        }
    }

    /// Current members with their start times.
    fn members(&self) -> Vec<(c_int, u64)> {
        let Ok(dir) = std::fs::read_dir("/proc") else {
            return Vec::new();
        };
        dir.flatten()
            .filter_map(|e| e.file_name().to_string_lossy().parse::<c_int>().ok())
            .filter_map(|pid| {
                let (_, sid, start) = identity(pid)?;
                (sid == self.root && start >= self.root_start).then_some((pid, start))
            })
            .collect()
    }

    /// Call right after waiting for the root: its pid was held until then.
    fn root_reaped(&mut self) {
        self.seen = self.members();
    }

    /// Kills every process left in the session, traced or not (a child cloned with
    /// `CLONE_UNTRACED`).
    fn kill(&mut self) {
        if self.root <= 1 || !self.ours() {
            return;
        }
        let members = self.members();
        self.seen.extend(&members);
        for (pid, start) in members {
            kill_checked(pid, start, |p| self.holds(p, start) && self.ours());
        }
    }
}

/// CPU time of a whole process.
#[derive(Clone, Copy, Default)]
struct CpuTime {
    /// User plus system, in nanoseconds.
    total_ns: u64,
    /// System time as `/proc` shows it: whole clock ticks, rounded down.
    system_ticks: u64,
}

impl CpuTime {
    /// `(user, system)` nanoseconds. System time under one tick counts as user time: the budget
    /// is never undercounted.
    fn split(self, tick_ns: u64) -> (u64, u64) {
        let system = self.system_ticks.saturating_mul(tick_ns).min(self.total_ns);
        (self.total_ns - system, system)
    }
}

/// Reads the process CPU clock (nanoseconds, exited threads included); `/proc` alone rounds
/// each process down to clock ticks, which loses short children.
fn cpu_time(pid: c_int, tick_ns: u64) -> Option<CpuTime> {
    let stat = std::fs::read_to_string(format!("/proc/{pid}/stat")).ok()?;
    // The command name may hold spaces and parentheses: fields restart after the last ')'.
    let mut rest = stat.rsplit_once(')')?.1.split_whitespace().skip(11);
    let user: u64 = rest.next()?.parse().ok()?;
    let system_ticks: u64 = rest.next()?.parse().ok()?;
    let mut t = Timespec { sec: 0, nsec: 0 };
    // The clock id of another process: `MAKE_PROCESS_CPUCLOCK(pid, CPUCLOCK_SCHED)`.
    // SAFETY: writable struct of the layout clock_gettime fills.
    let total_ns = if unsafe { clock_gettime((!pid << 3) | 2, &mut t) } == 0 {
        t.sec as u64 * 1_000_000_000 + t.nsec as u64
    } else {
        user.saturating_add(system_ticks).saturating_mul(tick_ns)
    };
    Some(CpuTime {
        total_ns,
        system_ticks,
    })
}

/// Whether two processes run in the same memory; `None` if the kernel does not tell (no
/// `kcmp`, or a seccomp profile that requires `CAP_SYS_PTRACE` for it).
fn shares_vm(a: c_int, b: c_int) -> Option<bool> {
    let none = 0 as c_long;
    // SAFETY: KCMP_VM only compares two processes.
    let r = unsafe { syscall(SYS_KCMP, a as c_long, b as c_long, KCMP_VM, none, none) };
    (r >= 0).then_some(r == 0)
}

/// Whether a process creating call asked for `CLONE_VM`. `read_word` reads the first word of
/// `struct clone_args` of `clone3`.
fn call_shares_vm(
    number: c_long,
    first: u64,
    read_word: impl Fn(u64) -> Option<u64>,
) -> Option<bool> {
    #[cfg(target_arch = "x86_64")]
    if number == SYS_VFORK {
        return Some(true);
    }
    let flags = match number {
        SYS_CLONE => first,
        SYS_CLONE3 => read_word(first)?,
        // fork, or a 32-bit call: no proof of a shared space.
        _ => return None,
    };
    Some(flags & CLONE_VM != 0)
}

/// [`call_shares_vm`] of a task stopped at its fork, vfork or clone event. Registers and memory
/// are read with ptrace, which the tracer may do even when the task is not dumpable (then
/// `/proc/<pid>/syscall` and `kcmp` are refused). `None` for a 32-bit program.
fn clone_shares_vm(parent: c_int) -> Option<bool> {
    let mut regs = [0u64; REGS.0];
    let mut io = IoVec {
        base: regs.as_mut_ptr(),
        len: size_of_val(&regs),
    };
    // SAFETY: GETREGSET writes at most `io.len` bytes into `regs`.
    let r = unsafe { ptrace(PTRACE_GETREGSET, parent, NT_PRSTATUS, &mut io as *mut IoVec) };
    if r != 0 || io.len != size_of_val(&regs) {
        return None;
    }
    call_shares_vm(regs[REGS.1] as c_long, regs[REGS.2], |address| {
        let mut word = 0u64;
        let (request, pid) = (PTRACE_PEEKDATA, parent as c_long);
        // SAFETY: the raw PEEKDATA call writes one word into `word`.
        let r = unsafe { syscall(SYS_PTRACE, request, pid, address, &mut word as *mut u64) };
        (r == 0).then_some(word)
    })
}

/// Bytes of the memory map seen through `dir`, a process or one of its threads; `None` if that
/// task has none (it ended).
fn mapped_bytes(dir: &str) -> Option<u64> {
    let sum = |file: &str, resident: &str, swapped: &str| {
        let s = std::fs::read_to_string(format!("{dir}/{file}")).ok()?;
        Some((field(&s, resident)? + field(&s, swapped).unwrap_or(0)) * 1024)
    };
    sum("smaps_rollup", "Pss:", "SwapPss:").or_else(|| sum("status", "VmRSS:", "VmSwap:"))
}

/// Proportional resident plus swapped bytes of a process; shared pages are split, not repeated.
fn memory_bytes(pid: c_int) -> u64 {
    mapped_bytes(&format!("/proc/{pid}")).unwrap_or_else(|| {
        // The leader thread ended: its map is gone, the other threads still show it.
        let Ok(tasks) = std::fs::read_dir(format!("/proc/{pid}/task")) else {
            return 0;
        };
        tasks
            .flatten()
            .find_map(|t| mapped_bytes(&t.path().to_string_lossy()))
            .unwrap_or(0)
    })
}

/// What one `waitpid` status says.
enum Wait {
    Exited(c_int),
    Signaled(c_int),
    Stopped { sig: c_int, event: c_int },
}

fn decode(status: c_int) -> Wait {
    if status & 0xff == 0x7f {
        Wait::Stopped {
            sig: (status >> 8) & 0xff,
            event: status >> 16,
        }
    } else if status & 0x7f == 0 {
        Wait::Exited((status >> 8) & 0xff)
    } else {
        Wait::Signaled(status & 0x7f)
    }
}

enum Next {
    Event(c_int, Wait),
    Idle,
    /// No child and no tracee is left: the whole tree is gone and reaped.
    Empty,
}

fn next_event() -> Next {
    let mut status = 0;
    // SAFETY: writable status; only children and tracees of this thread are waited for.
    let pid = unsafe { waitpid(-1, &mut status, WNOHANG | WALL | WNOTHREAD) };
    match pid {
        0 => Next::Idle,
        p if p > 0 => Next::Event(p, decode(status)),
        _ if std::io::Error::last_os_error().kind() == std::io::ErrorKind::Interrupted => {
            Next::Idle
        }
        _ => Next::Empty,
    }
}

fn resume(tid: c_int, sig: c_int) {
    // SAFETY: `tid` is a tracee of this thread in a ptrace stop; a vanished one gives ESRCH.
    unsafe { ptrace(PTRACE_CONT, tid, 0usize, sig as usize) };
}

fn event_message(tid: c_int) -> c_int {
    let mut msg: u64 = 0;
    // SAFETY: GETEVENTMSG writes one unsigned long into `msg`.
    unsafe { ptrace(PTRACE_GETEVENTMSG, tid, 0usize, &mut msg as *mut u64) };
    msg as c_int
}

/// What is known about the processes of the tree.
#[derive(Default)]
struct Tree {
    /// Live processes (thread group ids).
    live: HashSet<c_int>,
    /// Every traced task, threads included.
    tasks: HashSet<c_int>,
    /// New tasks whose initial `SIGSTOP` has not been swallowed yet.
    starting: HashSet<c_int>,
    total: u32,
    /// Tasks seen by their own stop before their parent's fork event.
    unannounced: HashSet<c_int>,
    /// Unannounced tasks that already ended: their fork event must not revive them.
    ended_early: HashSet<c_int>,
    /// Memory space of each live process: processes that share one (`CLONE_VM`) have the same.
    spaces: HashMap<c_int, u64>,
    last_space: u64,
    /// Unannounced tasks still stopped at their first stop: they have run nothing.
    held: HashMap<c_int, Instant>,
    /// Unannounced tasks that ran because their creator's event did not come in time.
    released: HashSet<c_int>,
    /// Last CPU times seen per live process.
    cpu: HashMap<c_int, CpuTime>,
    /// `(user, system)` nanoseconds of the processes that ended.
    dead_cpu: (u64, u64),
    /// Nanoseconds per clock tick.
    tick_ns: u64,
    peak_bytes: u64,
}

impl Tree {
    /// Registers a task the first time it is seen; true when it is a new process.
    fn note(&mut self, tid: c_int) -> bool {
        if !self.tasks.insert(tid) {
            return false;
        }
        self.starting.insert(tid);
        let Ok(status) = std::fs::read_to_string(format!("/proc/{tid}/status")) else {
            return false;
        };
        if field(&status, "Tgid:") != Some(tid as u64) {
            return false;
        }
        self.live.insert(tid);
        self.total += 1;
        self.new_space(tid);
        true
    }

    /// The process runs in a memory space of its own: it is new, or has just called `execve`.
    fn new_space(&mut self, pid: c_int) {
        self.last_space += 1;
        self.spaces.insert(pid, self.last_space);
    }

    /// Bytes of the tree, each memory space once. A space lasts while any process runs in it,
    /// whichever created it.
    fn memory(&self) -> u64 {
        let mut spaces: HashMap<u64, u64> = HashMap::new();
        for &pid in &self.live {
            // Not run yet: nothing of its own, and it may still prove to share its creator's.
            if self.held.contains_key(&pid) {
                continue;
            }
            let space = self.spaces.get(&pid).copied().unwrap_or(0);
            let bytes = spaces.entry(space).or_default();
            if *bytes == 0 {
                *bytes = memory_bytes(pid);
            }
        }
        spaces.values().sum()
    }

    fn gone(&mut self, tid: c_int) {
        if self.unannounced.remove(&tid) {
            self.ended_early.insert(tid);
        }
        self.held.remove(&tid);
        self.released.remove(&tid);
        self.spaces.remove(&tid);
        self.tasks.remove(&tid);
        self.starting.remove(&tid);
        if self.live.remove(&tid)
            && let Some(t) = self.cpu.remove(&tid)
        {
            let (user, system) = t.split(self.tick_ns);
            self.dead_cpu.0 += user;
            self.dead_cpu.1 += system;
        }
    }

    fn read_cpu(&mut self, pid: c_int) {
        if let Some(t) = cpu_time(pid, self.tick_ns) {
            let e = self.cpu.entry(pid).or_default();
            e.total_ns = e.total_ns.max(t.total_ns);
            e.system_ticks = e.system_ticks.max(t.system_ticks);
        }
    }

    /// `(user, system)` nanoseconds of every process of the run, dead ones included.
    fn total_cpu(&self) -> (u64, u64) {
        self.cpu.values().fold(self.dead_cpu, |a, t| {
            let (user, system) = t.split(self.tick_ns);
            (a.0 + user, a.1 + system)
        })
    }

    /// Kills every traced process, then whatever is left in the root's session.
    fn kill_all(&self, tracer: u64, session: &mut Session) {
        for &pid in &self.live {
            kill_traced(pid, tracer);
        }
        session.kill();
    }
}

/// Dead man's switch against `SIGSTOP`: the tree runs as the same user and can stop the sandbox,
/// and a stopped sandbox enforces nothing. A kernel timer, pushed back while the supervisor runs,
/// sends `SIGCONT` to this process when it has not run for a while.
struct Waker(Option<usize>);

impl Waker {
    fn new() -> Self {
        let mut event = SigEvent {
            value: 0,
            signo: SIGCONT,
            notify: 0,
            pad: [0; 6],
        };
        let mut timer = 0;
        // SAFETY: both structs are valid for the call, which writes the new timer id.
        let made = unsafe { timer_create(CLOCK_MONOTONIC, &mut event, &mut timer) } == 0;
        Waker(made.then_some(timer))
    }

    fn push_back(&self) {
        let Some(timer) = self.0 else { return };
        let after = || Timespec {
            sec: 0,
            nsec: WAKE_NANOS,
        };
        let spec = TimerSpec {
            interval: after(),
            value: after(),
        };
        // SAFETY: a timer of ours and a valid specification; the old value is not wanted.
        unsafe { timer_settime(timer, 0, &spec, std::ptr::null_mut()) };
    }
}

impl Drop for Waker {
    fn drop(&mut self) {
        if let Some(timer) = self.0 {
            // SAFETY: the timer created in `new`, deleted once.
            unsafe { timer_delete(timer) };
        }
    }
}

static DIR_SEQ: AtomicU32 = AtomicU32::new(0);

fn fresh_dir() -> Result<PathBuf, SandboxError> {
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_nanos())
        .unwrap_or(0);
    let n = DIR_SEQ.fetch_add(1, Ordering::Relaxed);
    let dir = std::env::temp_dir().join(format!(
        "agent-auditor-sandbox-{}-{nanos}-{n}",
        std::process::id()
    ));
    std::fs::create_dir_all(&dir)
        .map_err(|e| SandboxError::Os(format!("cannot create {}: {e}", dir.display())))?;
    Ok(dir)
}

fn build_command(spec: &Spec, limits: &Limits, cwd: &Path) -> Command {
    let mut cmd = Command::new(&spec.command);
    cmd.args(&spec.args)
        .env_clear()
        .current_dir(cwd)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    for key in BASE_ENV {
        if let Some(v) = std::env::var_os(key) {
            cmd.env(key, v);
        }
    }
    for key in ["HOME", "TMPDIR", "TEMP", "TMP"] {
        cmd.env(key, cwd);
    }
    for key in &spec.inherit_env {
        if let Some(v) = std::env::var_os(key) {
            cmd.env(key, v);
        }
    }
    for (k, v) in &spec.env {
        cmd.env(k, v);
    }
    // Everything is computed here: the closure below may only make async-signal-safe calls.
    let data_bytes = limits
        .memory_mb
        .saturating_mul(4)
        .max(DATA_FLOOR_MIB)
        .saturating_mul(MIB);
    let data = bounded(RLIMIT_DATA, data_bytes, data_bytes);
    let cpu = bounded(
        RLIMIT_CPU,
        limits.cpu_seconds.saturating_add(1),
        limits.cpu_seconds.saturating_add(2),
    );
    let tasks = user_tasks().saturating_add(NPROC_HEADROOM);
    let nproc = bounded(RLIMIT_NPROC, tasks, tasks);
    // SAFETY: the closure runs between fork and exec, allocates nothing and only makes system
    // calls on values copied into it.
    unsafe {
        cmd.pre_exec(move || {
            if setsid() < 0
                || setrlimit(RLIMIT_DATA, &data) != 0
                || setrlimit(RLIMIT_CPU, &cpu) != 0
                || setrlimit(RLIMIT_NPROC, &nproc) != 0
                || ptrace(PTRACE_TRACEME, 0, 0usize, 0usize) != 0
            {
                return Err(std::io::Error::last_os_error());
            }
            Ok(())
        });
    }
    cmd
}

/// Output of one pipe, shared with the thread that drains it.
struct Capture {
    data: Arc<Mutex<(Vec<u8>, usize)>>,
    done: mpsc::Receiver<()>,
}

/// Drains a pipe, keeping the first [`super::OUTPUT_CAP`] bytes.
fn capture(mut pipe: impl Read + Send + 'static) -> Capture {
    let data = Arc::new(Mutex::new((Vec::new(), 0usize)));
    let (tx, done) = mpsc::channel();
    let shared = Arc::clone(&data);
    std::thread::spawn(move || {
        let mut buf = [0u8; 8192];
        while let Ok(n) = pipe.read(&mut buf) {
            if n == 0 {
                break;
            }
            let mut g = shared.lock().unwrap_or_else(|e| e.into_inner());
            let room = super::OUTPUT_CAP.saturating_sub(g.0.len());
            g.0.extend_from_slice(&buf[..n.min(room)]);
            g.1 += n;
        }
        let _ = tx.send(());
    });
    Capture { data, done }
}

impl Capture {
    /// Waits for end of file until `deadline`: a process that escaped the sandbox may keep the
    /// pipe open for ever, and must not keep the report from being written.
    fn finish(self, deadline: Instant) -> (String, bool) {
        let _ = self
            .done
            .recv_timeout(deadline.saturating_duration_since(Instant::now()));
        let g = self.data.lock().unwrap_or_else(|e| e.into_inner());
        capped(&g.0, g.1)
    }
}

pub(super) fn run(
    spec: &Spec,
    limits: &Limits,
    policy: Option<&PolicySet>,
    report: &mut SandboxReport,
) -> Result<(), SandboxError> {
    let (cwd, temp) = match &spec.cwd {
        Some(p) => (p.clone(), false),
        None => (fresh_dir()?, true),
    };
    let result = std::thread::scope(|s| {
        s.spawn(|| run_in(spec, limits, policy, report, &cwd))
            .join()
            .unwrap_or_else(|_| Err(SandboxError::Os("sandbox supervisor panicked".into())))
    });
    if temp {
        let _ = std::fs::remove_dir_all(&cwd);
    }
    result
}

fn run_in(
    spec: &Spec,
    limits: &Limits,
    policy: Option<&PolicySet>,
    report: &mut SandboxReport,
    cwd: &Path,
) -> Result<(), SandboxError> {
    let start = Instant::now();
    let deadline = start
        .checked_add(Duration::from_secs(limits.timeout_seconds))
        .ok_or_else(|| {
            SandboxError::Os(format!(
                "timeout of {} s is beyond what the system clock can represent",
                limits.timeout_seconds
            ))
        })?;
    let mut child = build_command(spec, limits, cwd).spawn().map_err(|e| {
        if e.kind() == std::io::ErrorKind::PermissionDenied && e.raw_os_error() == Some(1) {
            SandboxError::Os(format!(
                "{}: {e} (the sandbox needs ptrace of its own child)",
                spec.command
            ))
        } else {
            SandboxError::Launch(format!("{}: {e}", spec.command))
        }
    })?;
    let root = child.id() as c_int;
    let tracer = thread_id();
    let root_start = identity(root).map_or(0, |(_, _, s)| s);
    let stdin = child.stdin.take();
    let input = spec.stdin.clone();
    // Not joined: an escaped process may hold the read end without ever reading.
    std::thread::spawn(move || {
        if let Some(mut s) = stdin {
            let _ = s.write_all(&input);
        }
    });
    let out = capture(child.stdout.take().expect("piped stdout"));
    let err = capture(child.stderr.take().expect("piped stderr"));

    // The traced child stops with SIGTRAP right after its exec.
    let mut status = 0;
    // SAFETY: waits for the child spawned above by this thread.
    let first = unsafe { waitpid(root, &mut status, WALL) };
    if first != root || !matches!(decode(status), Wait::Stopped { .. }) {
        // Once waited for, its pid may belong to someone else: no signal then.
        if first != root {
            let _ = child.kill();
            let _ = child.wait();
        }
        return Err(SandboxError::Os(format!("{}: cannot trace", spec.command)));
    }
    // SAFETY: `root` is stopped and traced by this thread.
    if unsafe { ptrace(PTRACE_SETOPTIONS, root, 0usize, TRACE_OPTIONS) } != 0 {
        let e = std::io::Error::last_os_error();
        let _ = child.kill();
        let _ = child.wait();
        return Err(SandboxError::Os(format!("PTRACE_SETOPTIONS: {e}")));
    }
    // SAFETY: plain query.
    let hz = unsafe { sysconf(SC_CLK_TCK) }.max(1) as u64;
    let mut tree = Tree {
        tick_ns: 1_000_000_000 / hz,
        ..Tree::default()
    };
    tree.note(root);
    tree.starting.remove(&root);
    resume(root, 0);

    let mut watch = Watch {
        spec,
        limits,
        policy,
        report,
        tree,
        root,
        session: Session::new(root, root_start),
        tracer,
        exit_code: None,
        outcome: None,
    };
    watch.supervise(deadline);
    let Watch {
        tree,
        exit_code,
        outcome,
        report,
        ..
    } = watch;

    let (user, system) = tree.total_cpu();
    report.usage.elapsed_ms = start.elapsed().as_millis() as u64;
    report.usage.cpu_ms = (user + system) / 1_000_000;
    report.usage.processes = tree.total;
    report.usage.peak_memory_mb = tree.peak_bytes.div_ceil(MIB);
    report.outcome = outcome.unwrap_or(Outcome::Exited);
    report.exit_code = if outcome.is_none() { exit_code } else { None };
    let deadline = Instant::now() + DRAIN_GRACE;
    (report.stdout, report.stdout_truncated) = out.finish(deadline);
    (report.stderr, report.stderr_truncated) = err.finish(deadline);
    Ok(())
}

/// State of the supervision loop.
struct Watch<'a> {
    spec: &'a Spec,
    limits: &'a Limits,
    policy: Option<&'a PolicySet>,
    report: &'a mut SandboxReport,
    tree: Tree,
    root: c_int,
    session: Session,
    /// Thread id of the supervisor.
    tracer: u64,
    /// Of the root; `128 + signal` when a signal not sent by the sandbox ended it.
    exit_code: Option<i32>,
    /// The first limit, timeout or policy event.
    outcome: Option<Outcome>,
}

impl Watch<'_> {
    /// Runs until the tree is empty; the first limit, timeout or policy event kills it.
    fn supervise(&mut self, deadline: Instant) {
        let mut next_sample = Instant::now();
        let mut give_up = None;
        let waker = Waker::new();
        loop {
            waker.push_back();
            let now = Instant::now();
            if self.outcome.is_none() && now >= deadline {
                self.outcome = Some(Outcome::Timeout);
            }
            if self.outcome.is_some() {
                give_up.get_or_insert(now + KILL_GRACE);
                self.tree.kill_all(self.tracer, &mut self.session);
                // Past the grace (uninterruptible sleep) EXITKILL still applies on thread exit.
                if give_up.is_some_and(|g| now >= g) {
                    break;
                }
            } else if now >= next_sample {
                next_sample = now + SAMPLE;
                self.sample();
            }
            self.release(now);
            match next_event() {
                Next::Event(tid, wait) => self.handle(tid, wait),
                Next::Idle => std::thread::sleep(IDLE),
                Next::Empty => break,
            }
        }
        // Whatever stayed in the session without being traced.
        self.tree.kill_all(self.tracer, &mut self.session);
    }

    fn hit(&mut self, outcome: Outcome) {
        self.outcome.get_or_insert(outcome);
    }

    /// Memory and CPU of the whole tree.
    fn sample(&mut self) {
        let live: Vec<c_int> = self.tree.live.iter().copied().collect();
        for pid in live {
            self.tree.read_cpu(pid);
        }
        let bytes = self.tree.memory();
        self.tree.peak_bytes = self.tree.peak_bytes.max(bytes);
        self.check_memory(bytes);
        self.check_cpu();
    }

    fn check_memory(&mut self, bytes: u64) {
        if bytes > self.limits.memory_mb.saturating_mul(MIB) {
            self.hit(Outcome::MemoryLimit);
        }
    }

    fn check_cpu(&mut self) {
        let (user, _) = self.tree.total_cpu();
        if user > self.limits.cpu_seconds.saturating_mul(1_000_000_000) {
            self.hit(Outcome::CpuLimit);
        }
    }

    /// Registers a task and applies the process limit before it runs.
    fn admit(&mut self, tid: c_int) {
        if self.tree.note(tid) && self.tree.live.len() > self.limits.processes as usize {
            self.hit(Outcome::ProcessLimit);
        }
    }

    /// Lets a task run whose creator was killed before reporting it.
    fn release(&mut self, now: Instant) {
        let due: Vec<c_int> = (self.tree.held.iter())
            .filter(|(_, since)| now.duration_since(**since) >= HOLD)
            .map(|(&tid, _)| tid)
            .collect();
        for tid in due {
            self.tree.held.remove(&tid);
            self.tree.released.insert(tid);
            resume(tid, 0);
        }
    }

    /// The fork event of a parent: its child may have been seen, or even have ended, already.
    fn announced(&mut self, parent: c_int, child: c_int) {
        if self.tree.ended_early.remove(&child) {
            return;
        }
        if !self.tree.unannounced.remove(&child) {
            self.admit(child);
        }
        // A released child may have called `execve` since: it keeps its own space. Without
        // proof of a shared space the child is counted on its own.
        if !self.tree.released.remove(&child)
            && self.tree.live.contains(&child)
            && shares_vm(parent, child)
                .or_else(|| clone_shares_vm(parent))
                .unwrap_or(false)
        {
            let space = tgid_of(parent).and_then(|p| self.tree.spaces.get(&p).copied());
            if let Some(space) = space {
                self.tree.spaces.insert(child, space);
            }
        }
        if self.tree.held.remove(&child).is_some() {
            self.carry_on(child, 0, 0);
        }
    }

    /// A task stays stopped, unable to act, once the run is over; it only gets killed.
    fn carry_on(&mut self, tid: c_int, sig: c_int, event: c_int) {
        if self.outcome.is_none() || event == EVENT_EXIT {
            resume(tid, sig);
        } else {
            kill_traced(tid, self.tracer);
        }
    }

    fn handle(&mut self, tid: c_int, wait: Wait) {
        let (sig, event) = match wait {
            Wait::Exited(code) => {
                if tid == self.root {
                    self.exit_code = Some(code);
                    self.session.root_reaped();
                }
                self.tree.gone(tid);
                return;
            }
            Wait::Signaled(sig) => {
                if sig == SIGXCPU {
                    self.hit(Outcome::CpuLimit);
                }
                if tid == self.root {
                    self.exit_code = Some(128 + sig);
                    self.session.root_reaped();
                }
                self.tree.gone(tid);
                return;
            }
            Wait::Stopped { sig, event } => (sig, event),
        };
        if !self.tree.tasks.contains(&tid) {
            self.tree.unannounced.insert(tid);
            self.admit(tid);
        }
        let mut deliver = 0;
        match event {
            EVENT_FORK | EVENT_VFORK | EVENT_CLONE => self.announced(tid, event_message(tid)),
            EVENT_EXEC => {
                // A thread that execs takes the leader's id; its old one is never reported.
                let former = event_message(tid);
                if former != tid {
                    self.tree.tasks.remove(&former);
                }
                self.tree.new_space(tid);
                self.authorize(tid);
            }
            EVENT_EXIT => self.last_look(tid),
            0 => {
                if sig == SIGSTOP && self.tree.starting.remove(&tid) {
                    // The stop that every newly attached task starts with. Before the
                    // creator's event nothing says what this task is: it waits.
                    if self.tree.unannounced.contains(&tid) && self.outcome.is_none() {
                        self.tree.held.insert(tid, Instant::now());
                        return;
                    }
                } else {
                    if sig == SIGXCPU {
                        self.hit(Outcome::CpuLimit);
                    }
                    deliver = sig;
                }
            }
            _ => {}
        }
        self.carry_on(tid, deliver, event);
    }

    /// The exit stop: the memory map and the CPU times are still readable.
    fn last_look(&mut self, tid: c_int) {
        let Ok(status) = std::fs::read_to_string(format!("/proc/{tid}/status")) else {
            return;
        };
        if let Some(pid) = field(&status, "Tgid:") {
            self.tree.read_cpu(pid as c_int);
        }
        // Peak of this process: catches one that grew and left between two samples.
        let peak = field(&status, "VmHWM:").unwrap_or(0) * 1024;
        self.tree.peak_bytes = self.tree.peak_bytes.max(peak);
        if self.outcome.is_none() {
            self.check_memory(peak);
            self.check_cpu();
        }
    }

    /// `spawn_process` for the program a process is about to run, before its first instruction.
    fn authorize(&mut self, pid: c_int) {
        let Some(policy) = self.policy else { return };
        if self.outcome.is_some() {
            return;
        }
        let path = std::fs::read_link(format!("/proc/{pid}/exe"))
            .map(|p| p.to_string_lossy().into_owned())
            .unwrap_or_default();
        let image = image_name(&path);
        let resp = policy.authorize(&spawn_request(&self.spec.server, &image, &path));
        if resp.decision == Decision::Deny {
            self.report.violations.push(Violation {
                action: "spawn_process".to_string(),
                image,
                reasons: resp.reasons,
            });
            self.hit(Outcome::PolicyViolation);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The guard of the only `kill` of the backend: nothing that is not ours is ever signalled.
    #[test]
    fn kill_refuses_what_is_not_ours() {
        let mut other = Command::new("sleep").arg("30").spawn().expect("sleep");
        let pid = other.id() as c_int;
        let start = identity(pid).expect("running").2;
        let me = std::process::id() as c_int;
        for bad in [-1, 0, 1, me] {
            let s = identity(bad).map_or(0, |i| i.2);
            assert!(!kill_checked(bad, s, |_| true), "signalled {bad}");
        }
        assert!(!kill_checked(-pid, start, |_| true), "signalled a group");
        assert!(!kill_checked(pid, start + 1, |_| true), "reused pid");
        assert!(!kill_checked(pid, start, |_| false), "not ours");
        assert!(!kill_traced(pid, thread_id()), "not traced by us");
        Session::new(pid, start).kill();
        assert!(other.try_wait().expect("wait").is_none(), "killed");
        assert!(kill_checked(pid, start, |_| true));
        other.wait().expect("wait");
    }

    /// A session whose leader is gone, and in which nothing was seen while the leader held its
    /// pid, may belong to whoever got that pid next: it is not swept.
    #[test]
    fn sweep_spares_a_session_it_cannot_prove_to_be_ours() {
        let (leader, start, member) = orphaned_session();
        Session::new(leader, start).kill();
        std::thread::sleep(Duration::from_millis(100));
        let alive = identity(member).is_some_and(|(_, s, _)| s == leader);
        // SAFETY: the sleep this test started.
        unsafe { kill(member, SIGKILL) };
        assert!(alive, "signalled a session that is not proven ours");
    }

    /// A member seen while the leader held its pid proves the session is still the same one.
    #[test]
    fn sweep_reaches_a_session_it_saw() {
        let (leader, start, member) = orphaned_session();
        let mut session = Session::new(leader, start);
        session.root_reaped();
        session.kill();
        let end = Instant::now() + Duration::from_secs(2);
        while identity(member).is_some_and(|(_, s, _)| s == leader) && Instant::now() < end {
            let state = std::fs::read_to_string(format!("/proc/{member}/status"));
            if state.is_ok_and(|s| s.contains("State:\tZ")) {
                return;
            }
            std::thread::sleep(Duration::from_millis(10));
        }
        assert!(identity(member).is_none(), "still alive");
    }

    /// The fallback for kernels or containers that refuse `kcmp`.
    #[test]
    fn clone_flags_say_whether_memory_is_shared() {
        let none = |_| None;
        assert_eq!(call_shares_vm(SYS_CLONE, 0x4111, none), Some(true));
        assert_eq!(call_shares_vm(SYS_CLONE, 0x4011, none), Some(false));
        let word = |a| (a == 0x1000).then_some(0x4100);
        assert_eq!(call_shares_vm(SYS_CLONE3, 0x1000, word), Some(true));
        assert_eq!(call_shares_vm(SYS_CLONE3, 0x2000, word), None);
        assert_eq!(call_shares_vm(-1, 0x100, none), None);
    }

    /// System time under a clock tick is user time: the CPU budget is never undercounted.
    #[test]
    fn cpu_split_takes_only_whole_ticks_of_system_time() {
        let t = |system_ticks| CpuTime {
            total_ns: 100_000_000,
            system_ticks,
        };
        assert_eq!(t(0).split(10_000_000), (100_000_000, 0));
        assert_eq!(t(3).split(10_000_000), (70_000_000, 30_000_000));
        assert_eq!(t(99).split(10_000_000), (0, 100_000_000));
    }

    /// Runs `check` on a supervisor with an empty tree, to drive one step of it by hand.
    fn with_watch(limits: Limits, check: impl FnOnce(&mut Watch<'_>)) {
        let spec = Spec::command("true", &[]);
        let mut report = SandboxReport::new(&spec, &limits);
        check(&mut Watch {
            spec: &spec,
            limits: &limits,
            policy: None,
            report: &mut report,
            tree: Tree {
                tick_ns: 10_000_000,
                ..Tree::default()
            },
            root: 0,
            session: Session::new(0, 0),
            tracer: thread_id(),
            exit_code: None,
            outcome: None,
        });
    }

    /// The exit stop alone must see a peak and a CPU time that no sample saw.
    #[test]
    fn exit_stop_checks_peak_memory_and_cpu() {
        let me = std::process::id() as c_int;
        let big = Limits {
            memory_mb: 1 << 20,
            ..Limits::default()
        };
        let small = Limits {
            memory_mb: 1,
            ..Limits::default()
        };
        with_watch(small, |w| {
            w.last_look(me);
            assert_eq!(w.outcome, Some(Outcome::MemoryLimit), "peak at exit");
        });
        with_watch(big, |w| {
            w.last_look(me);
            assert!(w.tree.cpu[&me].total_ns > 0, "CPU clock not read at exit");
            assert_eq!(w.outcome, None);
        });
        with_watch(big, |w| {
            w.tree.dead_cpu.0 = 3_600_000_000_000;
            w.last_look(me);
            assert_eq!(w.outcome, Some(Outcome::CpuLimit), "CPU at exit");
        });
    }

    /// A task that waits for its creator's event has no memory of its own yet.
    #[test]
    fn held_task_is_not_counted_and_a_released_one_is() {
        let me = std::process::id() as c_int;
        with_watch(Limits::default(), |w| {
            w.tree.live.insert(me);
            w.tree.new_space(me);
            w.tree.held.insert(me, Instant::now());
            assert_eq!(w.tree.memory(), 0);
            w.tree.held.clear();
            w.tree.unannounced.insert(me);
            w.tree.released.insert(me);
            assert!(w.tree.memory() > 0, "a released task counts");
        });
    }

    /// The first stop of a task nobody announced yet holds it, until it has waited too long.
    #[test]
    fn a_task_waits_for_its_creator() {
        let child = i32::MAX - 1;
        with_watch(Limits::default(), |w| {
            let stop = Wait::Stopped {
                sig: SIGSTOP,
                event: 0,
            };
            w.handle(child, stop);
            assert!(w.tree.held.contains_key(&child));
            w.release(Instant::now());
            assert!(w.tree.held.contains_key(&child), "released at once");
            w.release(Instant::now() + HOLD);
            assert!(w.tree.released.contains(&child) && w.tree.held.is_empty());
        });
    }

    /// The event of a parent that arrives after the child has ended does not bring it back.
    #[test]
    fn late_event_does_not_revive_an_ended_child() {
        let child = i32::MAX - 1;
        with_watch(Limits::default(), |w| {
            w.tree.tasks.insert(child);
            w.tree.unannounced.insert(child);
            w.tree.gone(child);
            w.announced(std::process::id() as c_int, child);
            assert!(!w.tree.tasks.contains(&child));
        });
    }

    /// Once the run is over a stopped task is killed, not resumed: it runs nothing more.
    #[test]
    fn a_task_is_not_resumed_after_the_outcome() {
        let mut cmd = Command::new("true");
        // SAFETY: a single system call between fork and exec.
        unsafe {
            cmd.pre_exec(|| {
                ptrace(PTRACE_TRACEME, 0, 0usize, 0usize);
                Ok(())
            });
        }
        #[allow(clippy::zombie_processes, reason = "waited for with waitpid below")]
        let child = cmd.spawn().expect("spawn");
        let pid = child.id() as c_int;
        let mut status = 0;
        // SAFETY: waits for the child spawned above by this thread.
        unsafe { waitpid(pid, &mut status, WALL) };
        assert!(matches!(decode(status), Wait::Stopped { .. }));
        with_watch(Limits::default(), |w| {
            w.tree.tasks.insert(pid);
            w.outcome = Some(Outcome::PolicyViolation);
            w.handle(pid, decode(status));
        });
        // SAFETY: as above.
        unsafe { waitpid(pid, &mut status, WALL) };
        assert!(matches!(decode(status), Wait::Signaled(SIGKILL)));
    }

    /// Every pidfd taken to signal a process is closed again.
    #[test]
    fn no_pidfd_is_left_open() {
        let mut other = Command::new("sleep").arg("30").spawn().expect("sleep");
        let pid = other.id() as c_int;
        let start = identity(pid).expect("running").2;
        assert!(!kill_checked(pid, start, |_| false));
        let line = format!("Pid:\t{pid}");
        let left = std::fs::read_dir("/proc/self/fdinfo")
            .expect("fdinfo")
            .flatten()
            .filter_map(|e| std::fs::read_to_string(e.path()).ok())
            .filter(|s| s.lines().any(|l| l == line))
            .count();
        other.kill().expect("kill");
        other.wait().expect("wait");
        assert_eq!(left, 0, "pidfd left open");
    }

    /// `(leader, its start time, member)`: the leader has exited and been waited for.
    fn orphaned_session() -> (c_int, u64, c_int) {
        let mut cmd = Command::new("sh");
        cmd.args(["-c", "sleep 30 >/dev/null 2>&1 & echo $!; read x"])
            .stdin(Stdio::piped())
            .stdout(Stdio::piped());
        // SAFETY: setsid is async-signal-safe.
        unsafe {
            cmd.pre_exec(|| {
                setsid();
                Ok(())
            });
        }
        let mut sh = cmd.spawn().expect("sh");
        let leader = sh.id() as c_int;
        let start = identity(leader).expect("leader").2;
        let mut line = String::new();
        std::io::BufRead::read_line(
            &mut std::io::BufReader::new(sh.stdout.take().expect("stdout")),
            &mut line,
        )
        .expect("member pid");
        drop(sh.stdin.take());
        sh.wait().expect("wait");
        (leader, start, line.trim().parse().expect("pid"))
    }
}
