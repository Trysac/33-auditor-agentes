//! Windows Job Object backend (ADR 0008): raw kernel32 FFI, no extra dependency.

use super::{
    BASE_ENV, Limits, Outcome, SandboxError, SandboxReport, Spec, Violation, capped, image_name,
    spawn_request,
};
use crate::policy::{Decision, PolicySet};
use std::ffi::c_void;
use std::io::{Read, Write};
use std::os::windows::io::AsRawHandle;
use std::os::windows::process::CommandExt;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::sync::atomic::{AtomicU32, Ordering};
use std::thread::JoinHandle;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

type Handle = *mut c_void;
type Bool = i32;

const CREATE_SUSPENDED: u32 = 0x0000_0004;
const INVALID_HANDLE: Handle = -1isize as Handle;

const CLASS_BASIC_ACCOUNTING: i32 = 1;
const CLASS_UI_RESTRICTIONS: i32 = 4;
const CLASS_END_OF_JOB_TIME: i32 = 6;
const CLASS_COMPLETION_PORT: i32 = 7;
const CLASS_EXTENDED_LIMIT: i32 = 9;

const LIMIT_JOB_TIME: u32 = 0x0004;
const LIMIT_ACTIVE_PROCESS: u32 = 0x0008;
const LIMIT_JOB_MEMORY: u32 = 0x0200;
const LIMIT_DIE_ON_UNHANDLED_EXCEPTION: u32 = 0x0400;
const LIMIT_KILL_ON_JOB_CLOSE: u32 = 0x2000;
/// Desktop, display settings, exit windows, global atoms, USER handles, clipboard, system parameters.
const UI_RESTRICT_ALL: u32 = 0x00FF;
const POST_AT_END_OF_JOB: u32 = 1;

const MSG_END_OF_JOB_TIME: u32 = 1;
const MSG_ACTIVE_PROCESS_LIMIT: u32 = 3;
const MSG_ACTIVE_PROCESS_ZERO: u32 = 4;
const MSG_NEW_PROCESS: u32 = 6;
const MSG_PROCESS_MEMORY_LIMIT: u32 = 9;
const MSG_JOB_MEMORY_LIMIT: u32 = 10;

const PROCESS_QUERY_LIMITED_INFORMATION: u32 = 0x1000;
const THREAD_SUSPEND_RESUME: u32 = 0x0002;
const TH32CS_SNAPTHREAD: u32 = 0x0000_0004;

const MIB: u64 = 1024 * 1024;
const SLICE: Duration = Duration::from_millis(50);
const KILL_GRACE: Duration = Duration::from_secs(5);

#[repr(C)]
#[derive(Default)]
struct BasicLimit {
    per_process_user_time_limit: i64,
    per_job_user_time_limit: i64,
    limit_flags: u32,
    minimum_working_set_size: usize,
    maximum_working_set_size: usize,
    active_process_limit: u32,
    affinity: usize,
    priority_class: u32,
    scheduling_class: u32,
}

#[repr(C)]
#[derive(Default)]
struct IoCounters {
    read_operation_count: u64,
    write_operation_count: u64,
    other_operation_count: u64,
    read_transfer_count: u64,
    write_transfer_count: u64,
    other_transfer_count: u64,
}

#[repr(C)]
#[derive(Default)]
struct ExtendedLimit {
    basic: BasicLimit,
    io: IoCounters,
    process_memory_limit: usize,
    job_memory_limit: usize,
    peak_process_memory_used: usize,
    peak_job_memory_used: usize,
}

#[repr(C)]
#[derive(Default)]
struct BasicAccounting {
    total_user_time: i64,
    total_kernel_time: i64,
    this_period_total_user_time: i64,
    this_period_total_kernel_time: i64,
    total_page_fault_count: u32,
    total_processes: u32,
    active_processes: u32,
    total_terminated_processes: u32,
}

#[repr(C)]
struct CompletionPort {
    key: *mut c_void,
    port: Handle,
}

#[repr(C)]
#[derive(Default)]
struct ThreadEntry {
    size: u32,
    usage: u32,
    thread_id: u32,
    owner_process_id: u32,
    base_priority: i32,
    delta_priority: i32,
    flags: u32,
}

#[link(name = "kernel32")]
unsafe extern "system" {
    fn CreateJobObjectW(attrs: *mut c_void, name: *const u16) -> Handle;
    fn SetInformationJobObject(job: Handle, class: i32, info: *const c_void, len: u32) -> Bool;
    fn QueryInformationJobObject(
        job: Handle,
        class: i32,
        info: *mut c_void,
        len: u32,
        ret: *mut u32,
    ) -> Bool;
    fn AssignProcessToJobObject(job: Handle, process: Handle) -> Bool;
    fn TerminateJobObject(job: Handle, code: u32) -> Bool;
    fn CreateIoCompletionPort(file: Handle, existing: Handle, key: usize, threads: u32) -> Handle;
    fn GetQueuedCompletionStatus(
        port: Handle,
        bytes: *mut u32,
        key: *mut usize,
        overlapped: *mut *mut c_void,
        millis: u32,
    ) -> Bool;
    fn CloseHandle(h: Handle) -> Bool;
    fn OpenProcess(access: u32, inherit: Bool, pid: u32) -> Handle;
    fn QueryFullProcessImageNameW(h: Handle, flags: u32, buf: *mut u16, size: *mut u32) -> Bool;
    fn CreateToolhelp32Snapshot(flags: u32, pid: u32) -> Handle;
    fn Thread32First(snap: Handle, entry: *mut ThreadEntry) -> Bool;
    fn Thread32Next(snap: Handle, entry: *mut ThreadEntry) -> Bool;
    fn OpenThread(access: u32, inherit: Bool, tid: u32) -> Handle;
    fn ResumeThread(h: Handle) -> u32;
}

fn os_err(what: &str) -> SandboxError {
    SandboxError::Os(format!("{what}: {}", std::io::Error::last_os_error()))
}

/// Owned kernel handle, closed on drop (closing the job kills the tree: kill-on-job-close).
struct Owned(Handle);

impl Drop for Owned {
    fn drop(&mut self) {
        if !self.0.is_null() && self.0 != INVALID_HANDLE {
            // SAFETY: the handle is owned by this value and closed once.
            unsafe { CloseHandle(self.0) };
        }
    }
}

fn set_info<T>(job: Handle, class: i32, info: &T, what: &str) -> Result<(), SandboxError> {
    // SAFETY: `info` is a live #[repr(C)] struct of the size passed for `class`.
    let ok = unsafe {
        SetInformationJobObject(
            job,
            class,
            info as *const T as *const c_void,
            size_of::<T>() as u32,
        )
    };
    if ok == 0 { Err(os_err(what)) } else { Ok(()) }
}

fn query_info<T: Default>(job: Handle, class: i32) -> T {
    let mut info = T::default();
    // SAFETY: `info` is a writable #[repr(C)] struct of the size passed for `class`.
    unsafe {
        QueryInformationJobObject(
            job,
            class,
            &mut info as *mut T as *mut c_void,
            size_of::<T>() as u32,
            std::ptr::null_mut(),
        )
    };
    info
}

/// Job with the X2 limits and a completion port that receives its messages.
fn create_job(limits: &Limits) -> Result<(Owned, Owned), SandboxError> {
    // SAFETY: plain constructor call; null attributes and name are allowed.
    let job = Owned(unsafe { CreateJobObjectW(std::ptr::null_mut(), std::ptr::null()) });
    if job.0.is_null() {
        return Err(os_err("CreateJobObjectW"));
    }
    let mut ext = ExtendedLimit::default();
    ext.basic.limit_flags = LIMIT_JOB_TIME
        | LIMIT_ACTIVE_PROCESS
        | LIMIT_JOB_MEMORY
        | LIMIT_DIE_ON_UNHANDLED_EXCEPTION
        | LIMIT_KILL_ON_JOB_CLOSE;
    ext.basic.per_job_user_time_limit = (limits.cpu_seconds as i64).saturating_mul(10_000_000);
    ext.basic.active_process_limit = limits.processes;
    ext.job_memory_limit = limits.memory_mb.saturating_mul(MIB) as usize;
    set_info(job.0, CLASS_EXTENDED_LIMIT, &ext, "job limits")?;
    set_info(
        job.0,
        CLASS_UI_RESTRICTIONS,
        &UI_RESTRICT_ALL,
        "UI restrictions",
    )?;
    // After the limits: setting basic limits resets the end-of-job-time action.
    set_info(
        job.0,
        CLASS_END_OF_JOB_TIME,
        &POST_AT_END_OF_JOB,
        "end-of-job time action",
    )?;
    // SAFETY: creates a fresh port; no file handle is associated.
    let port = Owned(unsafe { CreateIoCompletionPort(INVALID_HANDLE, std::ptr::null_mut(), 0, 1) });
    if port.0.is_null() {
        return Err(os_err("CreateIoCompletionPort"));
    }
    let assoc = CompletionPort {
        key: job.0,
        port: port.0,
    };
    set_info(job.0, CLASS_COMPLETION_PORT, &assoc, "job completion port")?;
    Ok((job, port))
}

/// Resumes every thread of `pid` (the suspended primary thread).
fn resume_threads(pid: u32) -> Result<(), SandboxError> {
    // SAFETY: snapshot handle is owned and closed by `Owned`.
    let snap = Owned(unsafe { CreateToolhelp32Snapshot(TH32CS_SNAPTHREAD, 0) });
    if snap.0 == INVALID_HANDLE {
        return Err(os_err("CreateToolhelp32Snapshot"));
    }
    let mut entry = ThreadEntry {
        size: size_of::<ThreadEntry>() as u32,
        ..ThreadEntry::default()
    };
    let mut resumed = 0;
    // SAFETY: `entry` has its size field set as the API requires.
    let mut more = unsafe { Thread32First(snap.0, &mut entry) } != 0;
    while more {
        if entry.owner_process_id == pid {
            // SAFETY: thread handle is owned and closed by `Owned`.
            let thread = Owned(unsafe { OpenThread(THREAD_SUSPEND_RESUME, 0, entry.thread_id) });
            // SAFETY: valid thread handle with suspend/resume access.
            if !thread.0.is_null() && unsafe { ResumeThread(thread.0) } != u32::MAX {
                resumed += 1;
            }
        }
        // SAFETY: same snapshot and entry as above.
        more = unsafe { Thread32Next(snap.0, &mut entry) } != 0;
    }
    if resumed == 0 {
        return Err(SandboxError::Os(format!(
            "no thread of process {pid} resumed"
        )));
    }
    Ok(())
}

/// Full image path of `pid`, `""` when the process is gone or not readable.
fn image_path(pid: u32) -> String {
    // SAFETY: handle is owned and closed by `Owned`.
    let h = Owned(unsafe { OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, 0, pid) });
    if h.0.is_null() {
        return String::new();
    }
    let mut buf = [0u16; 1024];
    let mut len = buf.len() as u32;
    // SAFETY: `buf` holds `len` UTF-16 units; `len` is updated to the written length.
    if unsafe { QueryFullProcessImageNameW(h.0, 0, buf.as_mut_ptr(), &mut len) } == 0 {
        return String::new();
    }
    String::from_utf16_lossy(&buf[..len as usize])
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

fn build_command(spec: &Spec, cwd: &Path) -> Command {
    let mut cmd = Command::new(&spec.command);
    cmd.args(&spec.args)
        .env_clear()
        .current_dir(cwd)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .creation_flags(CREATE_SUSPENDED);
    for key in BASE_ENV {
        if let Some(v) = std::env::var_os(key) {
            cmd.env(key, v);
        }
    }
    cmd.env("TEMP", cwd).env("TMP", cwd);
    for key in &spec.inherit_env {
        if let Some(v) = std::env::var_os(key) {
            cmd.env(key, v);
        }
    }
    for (k, v) in &spec.env {
        cmd.env(k, v);
    }
    cmd
}

/// Reads a pipe to the end, keeping the first [`super::OUTPUT_CAP`] bytes.
fn reader(mut pipe: impl Read + Send + 'static) -> JoinHandle<(Vec<u8>, usize)> {
    std::thread::spawn(move || {
        let mut kept = Vec::new();
        let mut total = 0usize;
        let mut buf = [0u8; 8192];
        while let Ok(n) = pipe.read(&mut buf) {
            if n == 0 {
                break;
            }
            let room = super::OUTPUT_CAP.saturating_sub(kept.len());
            kept.extend_from_slice(&buf[..n.min(room)]);
            total += n;
        }
        (kept, total)
    })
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
    let result = run_in(spec, limits, policy, report, &cwd);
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
    let (job, port) = create_job(limits)?;
    let start = Instant::now();
    let mut child = build_command(spec, cwd)
        .spawn()
        .map_err(|e| SandboxError::Launch(format!("{}: {e}", spec.command)))?;
    let root = child.id();
    // SAFETY: both handles are valid; the child is still suspended.
    if unsafe { AssignProcessToJobObject(job.0, child.as_raw_handle() as Handle) } == 0 {
        let err = os_err("AssignProcessToJobObject");
        let _ = child.kill();
        let _ = child.wait();
        return Err(err);
    }
    let stdin = child.stdin.take();
    let input = spec.stdin.clone();
    let writer = std::thread::spawn(move || {
        if let Some(mut s) = stdin {
            let _ = s.write_all(&input);
        }
    });
    let out = reader(child.stdout.take().expect("piped stdout"));
    let err = reader(child.stderr.take().expect("piped stderr"));
    if let Err(e) = resume_threads(root) {
        // SAFETY: valid job handle.
        unsafe { TerminateJobObject(job.0, 1) };
        let _ = child.wait();
        return Err(e);
    }

    let outcome = watch(
        &job, &port, &mut child, root, spec, limits, policy, report, start,
    );
    report.usage.elapsed_ms = start.elapsed().as_millis() as u64;
    let acct: BasicAccounting = query_info(job.0, CLASS_BASIC_ACCOUNTING);
    let ext: ExtendedLimit = query_info(job.0, CLASS_EXTENDED_LIMIT);
    report.usage.cpu_ms = ((acct.total_user_time + acct.total_kernel_time).max(0) / 10_000) as u64;
    report.usage.processes = acct.total_processes;
    report.usage.peak_memory_mb = (ext.peak_job_memory_used as u64).div_ceil(MIB);
    drop(job);
    drop(port);

    let _ = writer.join();
    let (o, ot) = out.join().unwrap_or_default();
    let (e, et) = err.join().unwrap_or_default();
    (report.stdout, report.stdout_truncated) = capped(&o, ot);
    (report.stderr, report.stderr_truncated) = capped(&e, et);
    report.outcome = outcome;
    report.exit_code = if outcome == Outcome::Exited {
        child.wait().ok().and_then(|s| s.code())
    } else {
        let _ = child.wait();
        None
    };
    Ok(())
}

/// Event loop: returns the first limit, timeout or policy event, or `Exited` when the job empties.
#[allow(clippy::too_many_arguments)]
fn watch(
    job: &Owned,
    port: &Owned,
    child: &mut Child,
    root: u32,
    spec: &Spec,
    limits: &Limits,
    policy: Option<&PolicySet>,
    report: &mut SandboxReport,
    start: Instant,
) -> Outcome {
    let deadline = start + Duration::from_secs(limits.timeout_seconds);
    let mut outcome = None;
    loop {
        let now = Instant::now();
        if now >= deadline {
            outcome = Some(Outcome::Timeout);
            break;
        }
        let wait = (deadline - now).min(SLICE);
        let Some((msg, pid)) = next_message(port, wait) else {
            // Job empty but the message was missed: the root has exited and nothing is left.
            if matches!(child.try_wait(), Ok(Some(_))) && active(job) == 0 {
                break;
            }
            continue;
        };
        match msg {
            MSG_END_OF_JOB_TIME => outcome = Some(Outcome::CpuLimit),
            MSG_ACTIVE_PROCESS_LIMIT => outcome = Some(Outcome::ProcessLimit),
            MSG_PROCESS_MEMORY_LIMIT | MSG_JOB_MEMORY_LIMIT => outcome = Some(Outcome::MemoryLimit),
            MSG_NEW_PROCESS if pid != root => {
                if let Some(p) = policy {
                    let path = image_path(pid);
                    let image = image_name(&path);
                    let resp = p.authorize(&spawn_request(&spec.server, &image, &path));
                    if resp.decision == Decision::Deny {
                        report.violations.push(Violation {
                            action: "spawn_process".to_string(),
                            image,
                            reasons: resp.reasons,
                        });
                        outcome = Some(Outcome::PolicyViolation);
                    }
                }
            }
            MSG_ACTIVE_PROCESS_ZERO => break,
            _ => {}
        }
        if outcome.is_some() {
            break;
        }
    }
    let Some(outcome) = outcome else {
        return Outcome::Exited;
    };
    // SAFETY: valid job handle; kills every process of the tree.
    unsafe { TerminateJobObject(job.0, 1) };
    let grace = Instant::now() + KILL_GRACE;
    while Instant::now() < grace && active(job) > 0 {
        let _ = next_message(port, SLICE);
    }
    outcome
}

fn active(job: &Owned) -> u32 {
    query_info::<BasicAccounting>(job.0, CLASS_BASIC_ACCOUNTING).active_processes
}

/// One job message `(id, pid)`, or `None` after `wait`.
fn next_message(port: &Owned, wait: Duration) -> Option<(u32, u32)> {
    let mut msg = 0u32;
    let mut key = 0usize;
    let mut ov: *mut c_void = std::ptr::null_mut();
    // SAFETY: valid port handle and writable out-parameters.
    let ok = unsafe {
        GetQueuedCompletionStatus(port.0, &mut msg, &mut key, &mut ov, wait.as_millis() as u32)
    };
    if ok == 0 {
        return None;
    }
    Some((msg, ov as usize as u32))
}
