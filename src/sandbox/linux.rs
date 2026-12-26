//! Linux backend (ADR 0011): ptrace follows every process of the tree, rlimits back it up and
//! `/proc` is sampled for memory and CPU. Raw libc FFI, no extra dependency.
//!
//! The whole run lives on one dedicated thread: ptrace requests must come from the tracing
//! thread, `__WNOTHREAD` keeps `waitpid` away from the children of other threads, and
//! `PTRACE_O_EXITKILL` kills the tree if this thread or the process dies.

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
const PTRACE_CONT: c_int = 7;
const PTRACE_SETOPTIONS: c_int = 0x4200;
const PTRACE_GETEVENTMSG: c_int = 0x4201;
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

unsafe extern "C" {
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

/// Thread id of the caller: what `TracerPid` of its tracees says.
fn thread_id() -> u64 {
    let status = std::fs::read_to_string("/proc/thread-self/status").unwrap_or_default();
    field(&status, "Pid:").unwrap_or(0)
}

/// The only place that sends a signal. `pid` must be a single process other than init and
/// ourselves, still the one that started at `start`, and pass `ours`, all checked right before.
/// Zero and negative values (process groups, "everything") are never passed to `kill`.
fn kill_checked(pid: c_int, start: u64, ours: impl Fn(c_int) -> bool) -> bool {
    if pid <= 1
        || pid as u32 == std::process::id()
        || identity(pid).is_none_or(|(_, _, s)| s != start)
        || !ours(pid)
    {
        return false;
    }
    // SAFETY: a plain signal to one process, checked above.
    unsafe { kill(pid, SIGKILL) == 0 }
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

/// Kills every process left in the session that `root` created, traced or not (a child cloned
/// with `CLONE_UNTRACED`). Only descendants of `root` can be in it, and a session id is not
/// reused while it has members; a new process holding the pid of a finished `root` is told apart
/// by its start time.
fn kill_session(root: c_int, root_start: u64) {
    if root <= 1 || identity(root).is_some_and(|(_, _, s)| s != root_start) {
        return;
    }
    let Ok(dir) = std::fs::read_dir("/proc") else {
        return;
    };
    for pid in dir
        .flatten()
        .filter_map(|e| e.file_name().to_string_lossy().parse::<c_int>().ok())
    {
        if let Some((_, session, start)) = identity(pid)
            && session == root
            && start >= root_start
        {
            kill_checked(pid, start, |p| {
                identity(p).is_some_and(|(_, s, _)| s == root)
            });
        }
    }
}

/// `(user, system)` CPU time of a whole process in clock ticks.
fn cpu_ticks(pid: c_int) -> Option<(u64, u64)> {
    let stat = std::fs::read_to_string(format!("/proc/{pid}/stat")).ok()?;
    // The command name may hold spaces and parentheses: fields restart after the last ')'.
    let mut rest = stat.rsplit_once(')')?.1.split_whitespace().skip(11);
    Some((rest.next()?.parse().ok()?, rest.next()?.parse().ok()?))
}

/// Proportional resident plus swapped bytes of a process; shared pages are split, not repeated.
fn memory_bytes(pid: c_int) -> u64 {
    if let Ok(s) = std::fs::read_to_string(format!("/proc/{pid}/smaps_rollup")) {
        return (field(&s, "Pss:").unwrap_or(0) + field(&s, "SwapPss:").unwrap_or(0)) * 1024;
    }
    let s = std::fs::read_to_string(format!("/proc/{pid}/status")).unwrap_or_default();
    (field(&s, "VmRSS:").unwrap_or(0) + field(&s, "VmSwap:").unwrap_or(0)) * 1024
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
    /// `vfork` children that still run in their parent's memory.
    borrowing: HashSet<c_int>,
    /// Last CPU ticks seen per live process.
    ticks: HashMap<c_int, (u64, u64)>,
    dead_ticks: (u64, u64),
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
        true
    }

    fn gone(&mut self, tid: c_int) {
        if self.unannounced.remove(&tid) {
            self.ended_early.insert(tid);
        }
        self.borrowing.remove(&tid);
        self.tasks.remove(&tid);
        self.starting.remove(&tid);
        if self.live.remove(&tid)
            && let Some((u, s)) = self.ticks.remove(&tid)
        {
            self.dead_ticks.0 += u;
            self.dead_ticks.1 += s;
        }
    }

    fn read_ticks(&mut self, pid: c_int) {
        if let Some((u, s)) = cpu_ticks(pid) {
            let e = self.ticks.entry(pid).or_default();
            *e = (e.0.max(u), e.1.max(s));
        }
    }

    /// `(user, system)` ticks of every process of the run, dead ones included.
    fn total_ticks(&self) -> (u64, u64) {
        self.ticks
            .values()
            .fold(self.dead_ticks, |a, t| (a.0 + t.0, a.1 + t.1))
    }

    /// Kills every traced process, then whatever is left in the root's session.
    fn kill_all(&self, tracer: u64, root: c_int, root_start: u64) {
        for &pid in &self.live {
            kill_traced(pid, tracer);
        }
        kill_session(root, root_start);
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
        let _ = child.kill();
        let _ = child.wait();
        return Err(SandboxError::Os(format!("{}: cannot trace", spec.command)));
    }
    // SAFETY: `root` is stopped and traced by this thread.
    if unsafe { ptrace(PTRACE_SETOPTIONS, root, 0usize, TRACE_OPTIONS) } != 0 {
        let e = std::io::Error::last_os_error();
        let _ = child.kill();
        let _ = child.wait();
        return Err(SandboxError::Os(format!("PTRACE_SETOPTIONS: {e}")));
    }
    let mut tree = Tree::default();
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
        root_start,
        tracer,
        exit_code: None,
        outcome: None,
        // SAFETY: plain query.
        hz: unsafe { sysconf(SC_CLK_TCK) }.max(1) as u64,
    };
    watch.supervise(start + Duration::from_secs(limits.timeout_seconds));
    let Watch {
        tree,
        exit_code,
        outcome,
        hz,
        report,
        ..
    } = watch;

    let (user, system) = tree.total_ticks();
    report.usage.elapsed_ms = start.elapsed().as_millis() as u64;
    report.usage.cpu_ms = (user + system) * 1000 / hz;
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
    root_start: u64,
    /// Thread id of the supervisor.
    tracer: u64,
    /// Of the root; `128 + signal` when a signal not sent by the sandbox ended it.
    exit_code: Option<i32>,
    /// The first limit, timeout or policy event.
    outcome: Option<Outcome>,
    /// Clock ticks per second.
    hz: u64,
}

impl Watch<'_> {
    /// Runs until the tree is empty; the first limit, timeout or policy event kills it.
    fn supervise(&mut self, deadline: Instant) {
        let mut next_sample = Instant::now();
        let mut give_up = None;
        loop {
            let now = Instant::now();
            if self.outcome.is_none() && now >= deadline {
                self.outcome = Some(Outcome::Timeout);
            }
            if self.outcome.is_some() {
                give_up.get_or_insert(now + KILL_GRACE);
                self.tree.kill_all(self.tracer, self.root, self.root_start);
                // Past the grace (uninterruptible sleep) EXITKILL still applies on thread exit.
                if give_up.is_some_and(|g| now >= g) {
                    break;
                }
            } else if now >= next_sample {
                next_sample = now + SAMPLE;
                self.sample();
            }
            match next_event() {
                Next::Event(tid, wait) => self.handle(tid, wait),
                Next::Idle => std::thread::sleep(IDLE),
                Next::Empty => break,
            }
        }
        // Whatever stayed in the session without being traced.
        self.tree.kill_all(self.tracer, self.root, self.root_start);
    }

    fn hit(&mut self, outcome: Outcome) {
        self.outcome.get_or_insert(outcome);
    }

    /// Memory and CPU of the whole tree.
    fn sample(&mut self) {
        let mut bytes = 0;
        let live: Vec<c_int> = self.tree.live.iter().copied().collect();
        for pid in live {
            // A vfork child (not yet announced, or before its exec) has no memory of its own.
            if !self.tree.unannounced.contains(&pid) && !self.tree.borrowing.contains(&pid) {
                bytes += memory_bytes(pid);
            }
            self.tree.read_ticks(pid);
        }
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
        let (user, _) = self.tree.total_ticks();
        if user > self.limits.cpu_seconds.saturating_mul(self.hz) {
            self.hit(Outcome::CpuLimit);
        }
    }

    /// Registers a task and applies the process limit before it runs.
    fn admit(&mut self, tid: c_int) {
        if self.tree.note(tid) && self.tree.live.len() > self.limits.processes as usize {
            self.hit(Outcome::ProcessLimit);
        }
    }

    /// The fork event of a parent: its child may have been seen, or even have ended, already.
    fn announced(&mut self, child: c_int, vfork: bool) {
        if self.tree.ended_early.remove(&child) {
            return;
        }
        if !self.tree.unannounced.remove(&child) {
            self.admit(child);
        }
        if vfork {
            self.tree.borrowing.insert(child);
        }
    }

    fn handle(&mut self, tid: c_int, wait: Wait) {
        let (sig, event) = match wait {
            Wait::Exited(code) => {
                if tid == self.root {
                    self.exit_code = Some(code);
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
            EVENT_FORK | EVENT_VFORK | EVENT_CLONE => {
                self.announced(event_message(tid), event == EVENT_VFORK)
            }
            EVENT_EXEC => {
                // A thread that execs takes the leader's id; its old one is never reported.
                let former = event_message(tid);
                if former != tid {
                    self.tree.tasks.remove(&former);
                }
                self.tree.borrowing.remove(&tid);
                self.authorize(tid);
            }
            EVENT_EXIT => self.last_look(tid),
            0 => {
                if sig == SIGSTOP && self.tree.starting.remove(&tid) {
                    // The stop that every newly attached task starts with.
                } else {
                    if sig == SIGXCPU {
                        self.hit(Outcome::CpuLimit);
                    }
                    deliver = sig;
                }
            }
            _ => {}
        }
        // A task stays stopped, unable to act, once the run is over; it only gets killed.
        if self.outcome.is_none() || event == EVENT_EXIT {
            resume(tid, deliver);
        } else {
            kill_traced(tid, self.tracer);
        }
    }

    /// The exit stop: the memory map and the CPU times are still readable.
    fn last_look(&mut self, tid: c_int) {
        let Ok(status) = std::fs::read_to_string(format!("/proc/{tid}/status")) else {
            return;
        };
        if let Some(pid) = field(&status, "Tgid:") {
            self.tree.read_ticks(pid as c_int);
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
        kill_session(pid, start);
        assert!(other.try_wait().expect("wait").is_none(), "killed");
        assert!(kill_checked(pid, start, |_| true));
        other.wait().expect("wait");
    }
}
