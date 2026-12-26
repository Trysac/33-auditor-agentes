//! The sandbox library on the Linux backend (ADR 0011), with real processes. Every run tags the
//! environment of its tree and then checks in `/proc` that no tagged process is left.
//! The child is `examples/sandbox_probe.rs`, built by `cargo test --all-targets`.

#![cfg(all(
    target_os = "linux",
    any(target_arch = "x86_64", target_arch = "aarch64")
))]

mod common;

use agent_auditor::policy::{self, PolicySet};
use agent_auditor::sandbox::{self, Limits, Outcome, SandboxReport, Spec};
use common::TempTree;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::{Duration, Instant};

static TAG: AtomicUsize = AtomicUsize::new(0);

fn probe() -> String {
    PathBuf::from(env!("CARGO_BIN_EXE_agent-auditor"))
        .parent()
        .unwrap()
        .join("examples")
        .join("sandbox_probe")
        .to_string_lossy()
        .into_owned()
}

fn new_tag() -> String {
    format!(
        "AA_TAG={}-{}",
        std::process::id(),
        TAG.fetch_add(1, Ordering::SeqCst)
    )
}

/// Processes whose environment holds `tag`.
fn tagged(tag: &str) -> Vec<u32> {
    std::fs::read_dir("/proc")
        .unwrap()
        .flatten()
        .filter_map(|e| e.file_name().to_string_lossy().parse::<u32>().ok())
        .filter(|pid| {
            std::fs::read(format!("/proc/{pid}/environ"))
                .is_ok_and(|e| e.split(|b| *b == 0).any(|v| v == tag.as_bytes()))
        })
        .collect()
}

/// Children of this test process left as zombies.
fn zombies() -> Vec<String> {
    let me = std::process::id().to_string();
    std::fs::read_dir("/proc")
        .unwrap()
        .flatten()
        .filter_map(|e| std::fs::read_to_string(e.path().join("stat")).ok())
        .filter(|s| {
            let mut f = s.rsplit_once(')').unwrap().1.split_whitespace();
            f.next() == Some("Z") && f.next() == Some(me.as_str())
        })
        .collect()
}

/// Fails if a process of the run is still there, or a zombie of ours stays unreaped. Other tests
/// run at the same time, and theirs are zombies for an instant: only one that lasts counts.
fn assert_clean(tag: &str) {
    let end = Instant::now() + Duration::from_millis(500);
    let mut left = zombies();
    while !(tagged(tag).is_empty() && left.is_empty()) && Instant::now() < end {
        std::thread::sleep(Duration::from_millis(20));
        let now = zombies();
        left.retain(|z| now.contains(z));
    }
    assert_eq!(tagged(tag), Vec::<u32>::new(), "processes left alive");
    assert_eq!(left, Vec::<String>::new(), "zombies left");
}

fn spec(args: &[&str]) -> Spec {
    Spec::command(probe(), args)
}

fn limits() -> Limits {
    Limits {
        timeout_seconds: 20,
        ..Limits::default()
    }
}

fn run_spec(mut s: Spec, l: &Limits, p: Option<&PolicySet>) -> SandboxReport {
    let tag = new_tag();
    let (k, v) = tag.split_once('=').unwrap();
    s.env.push((k.to_string(), v.to_string()));
    let r = sandbox::run(&s, l, p).expect("sandbox runs");
    assert_clean(&tag);
    r
}

fn run(args: &[&str], l: &Limits) -> SandboxReport {
    run_spec(spec(args), l, None)
}

fn pol(src: &str) -> PolicySet {
    policy::parse(src).expect("policy parses")
}

fn assert_killed(r: &SandboxReport, outcome: Outcome) {
    assert_eq!(r.outcome, outcome, "{}", r.to_text());
    assert_eq!(r.exit_code, None);
    assert!(!r.passed());
}

/// The file a survivor would write never appears.
fn assert_never_written(file: &Path, start: Instant) {
    while start.elapsed() < Duration::from_millis(4500) {
        std::thread::sleep(Duration::from_millis(100));
    }
    assert!(!file.exists(), "a process survived the sandbox");
}

#[test]
fn normal_exit_and_exit_code() {
    assert_eq!(sandbox::BACKEND, "linux-ptrace-rlimit");
    let r = run(&["exit", "0"], &limits());
    assert_eq!(r.outcome, Outcome::Exited, "{}", r.to_text());
    assert_eq!(r.exit_code, Some(0));
    assert!(r.passed());
    assert_eq!(r.usage.processes, 1);
    let r = run(&["exit", "3"], &limits());
    assert_eq!((r.outcome, r.exit_code), (Outcome::Exited, Some(3)));
    assert!(!r.passed());
}

#[test]
fn signal_death_reports_128_plus_signal() {
    let r = run_spec(
        Spec::command("sh", &["-c", "kill -TERM $$"]),
        &limits(),
        None,
    );
    assert_eq!((r.outcome, r.exit_code), (Outcome::Exited, Some(143)));
}

#[test]
fn missing_command_is_launch_error() {
    let s = Spec::command("definitely-not-a-real-command-s4", &[]);
    let err = sandbox::run(&s, &limits(), None).unwrap_err();
    assert!(matches!(err, sandbox::SandboxError::Launch(_)), "{err:?}");
}

#[test]
fn environment_and_cwd() {
    let t = TempTree::new("lsbx-env");
    let mut s = spec(&["env"]);
    s.cwd = Some(t.path().to_path_buf());
    let r = run_spec(s, &limits(), None);
    let cwd = t.path().to_string_lossy().into_owned();
    for key in ["HOME", "TMPDIR", "TEMP", "TMP"] {
        assert!(
            r.stdout.lines().any(|l| l == format!("{key}={cwd}")),
            "{key}: {}",
            r.stdout
        );
    }
    assert!(!r.stdout.contains("\nUSER="), "host var leaked");
    let r = run(&["cwd"], &limits());
    assert!(!Path::new(r.stdout.trim()).exists(), "temp cwd not removed");
}

#[test]
fn stdin_is_fed_then_eof() {
    let mut s = spec(&["echo"]);
    s.stdin = vec![b'y'; 4 * 1024 * 1024];
    let r = run_spec(s, &limits(), None);
    assert_eq!(r.outcome, Outcome::Exited, "{}", r.outcome.as_str());
    assert_eq!(r.stdout.len(), sandbox::OUTPUT_CAP);
    assert!(r.stdout_truncated);
}

#[test]
fn large_output_does_not_block() {
    let start = Instant::now();
    let r = run(&["flood", "8000000"], &limits());
    assert_eq!(r.outcome, Outcome::Exited);
    assert_eq!(r.exit_code, Some(0));
    assert_eq!(r.stdout.len(), sandbox::OUTPUT_CAP);
    assert_eq!(r.stderr.len(), sandbox::OUTPUT_CAP);
    assert!(r.stdout_truncated && r.stderr_truncated);
    assert!(start.elapsed() < Duration::from_secs(10));
}

#[test]
fn timeout_kills_whole_tree() {
    let t = TempTree::new("lsbx-timeout");
    let late = t.path().join("late");
    let l = Limits {
        timeout_seconds: 1,
        ..limits()
    };
    let start = Instant::now();
    let r = run(&["tree-sleep", &late.to_string_lossy()], &l);
    assert_killed(&r, Outcome::Timeout);
    assert!(start.elapsed() < Duration::from_secs(5));
    assert_never_written(&late, start);
}

#[test]
fn child_ignoring_sigterm_is_killed() {
    let t = TempTree::new("lsbx-term");
    let late = t.path().join("late");
    let l = Limits {
        timeout_seconds: 1,
        ..limits()
    };
    let start = Instant::now();
    let r = run(&["ignore-term", &late.to_string_lossy()], &l);
    assert_killed(&r, Outcome::Timeout);
    assert!(start.elapsed() < Duration::from_secs(5));
    assert_never_written(&late, start);
}

#[test]
fn setsid_grandchild_is_killed_at_timeout() {
    let t = TempTree::new("lsbx-setsid");
    let late = t.path().join("late");
    let l = Limits {
        timeout_seconds: 1,
        ..limits()
    };
    let start = Instant::now();
    let r = run(
        &["nest", "setsid", "tree-sleep", &late.to_string_lossy()],
        &l,
    );
    assert_killed(&r, Outcome::Timeout);
    assert!(start.elapsed() < Duration::from_secs(5));
    assert_never_written(&late, start);
}

/// Like a Job Object, the run lasts until the tree is empty: a daemon cannot outlive it.
#[test]
fn daemonized_grandchild_stays_inside() {
    let t = TempTree::new("lsbx-daemon");
    let late = t.path().join("late");
    let l = Limits {
        timeout_seconds: 1,
        ..limits()
    };
    let start = Instant::now();
    let r = run(&["daemon", &late.to_string_lossy()], &l);
    assert_killed(&r, Outcome::Timeout);
    assert_never_written(&late, start);
}

/// `CLONE_UNTRACED` hides a child from ptrace; the session sweep still reaches it.
#[test]
fn untraced_child_in_the_session_is_killed() {
    let t = TempTree::new("lsbx-untraced");
    let late = t.path().join("late");
    let start = Instant::now();
    let r = run(&["untraced", "0", &late.to_string_lossy()], &limits());
    assert_eq!(r.exit_code, Some(0), "{}", r.to_text());
    assert_never_written(&late, start);
}

/// The documented hole: untraced and in its own session. The run must still return.
#[test]
fn escaped_child_does_not_hang_the_report() {
    let t = TempTree::new("lsbx-escape");
    let late = t.path().join("late");
    let start = Instant::now();
    let r = sandbox::run(
        &spec(&["untraced", "1", &late.to_string_lossy()]),
        &limits(),
        None,
    )
    .expect("sandbox runs");
    assert_eq!(r.exit_code, Some(0), "{}", r.to_text());
    assert!(start.elapsed() < Duration::from_millis(2500), "report hung");
    // It ends by itself after 3 s; wait so that it leaves nothing behind.
    while !late.exists() && start.elapsed() < Duration::from_secs(8) {
        std::thread::sleep(Duration::from_millis(100));
    }
    assert!(late.exists(), "the documented escape no longer happens");
}

#[test]
fn memory_limit_kills() {
    let l = Limits {
        memory_mb: 64,
        ..limits()
    };
    let r = run(&["alloc", "300"], &l);
    assert_killed(&r, Outcome::MemoryLimit);
    assert!(r.usage.peak_memory_mb >= 64, "{:?}", r.usage);
}

/// Each child is under the limit: only the sum over the tree is over it.
#[test]
fn memory_limit_covers_the_whole_tree() {
    let l = Limits {
        memory_mb: 120,
        ..limits()
    };
    let r = run(&["alloc-many", "4", "50"], &l);
    assert_killed(&r, Outcome::MemoryLimit);
}

/// The rlimit backstop refuses one huge reservation that sampling would never see.
#[test]
fn per_process_data_limit_refuses_huge_reservation() {
    let l = Limits {
        memory_mb: 64,
        ..limits()
    };
    let r = run(&["reserve", "6000"], &l);
    assert_eq!((r.outcome, r.exit_code), (Outcome::Exited, Some(7)));
}

#[test]
fn cpu_limit_kills() {
    let l = Limits {
        cpu_seconds: 1,
        ..limits()
    };
    let start = Instant::now();
    let r = run(&["spin"], &l);
    assert_killed(&r, Outcome::CpuLimit);
    assert!(start.elapsed() < Duration::from_secs(10));
}

/// Four spinners share the budget; per-process rlimits alone would allow four times as much.
#[test]
fn cpu_limit_covers_the_whole_tree() {
    let l = Limits {
        cpu_seconds: 4,
        ..limits()
    };
    let r = run(&["spin-many", "4"], &l);
    assert_killed(&r, Outcome::CpuLimit);
    assert!(r.usage.cpu_ms < 6500, "{:?}", r.usage);
}

#[test]
fn rlimits_are_set_in_the_child() {
    let l = Limits {
        memory_mb: 2048,
        cpu_seconds: 7,
        ..limits()
    };
    let r = run(&["limits"], &l);
    let line = |name: &str| -> Vec<String> {
        let l = r.stdout.lines().find(|l| l.starts_with(name)).unwrap();
        l[name.len()..]
            .split_whitespace()
            .map(String::from)
            .collect()
    };
    assert_eq!(line("Max cpu time")[..2], ["8", "9"]);
    assert_eq!(line("Max data size")[0], (8192u64 << 20).to_string());
    let own = std::fs::read_to_string("/proc/self/limits").unwrap();
    let before = own
        .lines()
        .find(|l| l.starts_with("Max processes"))
        .unwrap();
    let before: u64 = before["Max processes".len()..]
        .split_whitespace()
        .next()
        .unwrap()
        .parse()
        .unwrap_or(u64::MAX);
    let after: u64 = line("Max processes")[0].parse().unwrap();
    assert!(after < before, "{after} >= {before}");
}

#[test]
fn process_limit_kills() {
    let l = Limits {
        processes: 2,
        ..limits()
    };
    let start = Instant::now();
    let r = run(&["spawn", "5"], &l);
    assert_killed(&r, Outcome::ProcessLimit);
    assert!(start.elapsed() < Duration::from_secs(4));
    assert_eq!(
        r.usage.processes, 3,
        "the third process is the one too many"
    );
}

#[test]
fn children_within_limit_run() {
    let l = Limits {
        processes: 3,
        ..limits()
    };
    let r = run(&["spawn", "2"], &l);
    assert_eq!(r.outcome, Outcome::Exited, "{}", r.to_text());
    assert_eq!(r.exit_code, Some(0));
    assert_eq!(r.usage.processes, 3);
}

/// Short children come and go: no false memory or process limit from their launch.
#[test]
fn many_short_children_do_not_trip_limits() {
    let l = Limits {
        memory_mb: 100,
        processes: 2,
        ..limits()
    };
    let r = run(&["alloc-spawn", "70", "300"], &l);
    assert_eq!(r.outcome, Outcome::Exited, "{}", r.to_text());
    assert_eq!(r.exit_code, Some(0));
    assert_eq!(r.usage.processes, 301);
}

/// Threads are not processes.
#[test]
fn threads_do_not_count_as_processes() {
    let l = Limits {
        processes: 1,
        ..limits()
    };
    let s = Spec::command(
        "python3",
        &[
            "-c",
            "import threading\n\
             t=[threading.Thread(target=lambda: None) for _ in range(8)]\n\
             [x.start() for x in t]; [x.join() for x in t]; print('ok')",
        ],
    );
    if Command::new("python3").arg("-V").output().is_err() {
        eprintln!("skipped: no python3");
        return;
    }
    let r = run_spec(s, &l, None);
    assert_eq!(r.outcome, Outcome::Exited, "{}", r.to_text());
    assert_eq!(r.stdout, "ok\n");
    assert_eq!(r.usage.processes, 1);
}

/// `true` lives for about a millisecond: it is still seen, and denied before it runs.
#[test]
fn policy_violation_on_spawn() {
    let p = pol("permit (principal, action, resource);\n\
         @id(\"no-true\")\n\
         forbid (principal, action == Action::\"spawn_process\", resource)\n\
         when { resource.image == \"true\" };");
    for _ in 0..10 {
        let start = Instant::now();
        let r = run_spec(spec(&["spawn-true"]), &limits(), Some(&p));
        assert_killed(&r, Outcome::PolicyViolation);
        assert!(start.elapsed() < Duration::from_secs(5));
        let v = &r.violations[0];
        assert_eq!(v.action, "spawn_process");
        assert_eq!(v.image, "true");
        assert_eq!(v.reasons, vec!["no-true".to_string()]);
    }
}

/// The shell replaces itself with another program: that exec is decided too.
#[test]
fn policy_covers_exec_without_fork() {
    let t = TempTree::new("lsbx-exec");
    let marker = t.path().join("ran");
    let p = pol("permit (principal, action, resource);\n\
         forbid (principal, action == Action::\"spawn_process\", resource)\n\
         when { resource.image == \"touch\" };");
    let script = format!("exec touch {}", marker.display());
    let r = run_spec(Spec::command("sh", &["-c", &script]), &limits(), Some(&p));
    assert_killed(&r, Outcome::PolicyViolation);
    assert!(!marker.exists(), "the denied program ran");
}

#[test]
fn allowed_spawns_pass_policy() {
    let p = pol("permit (principal, action, resource);");
    let r = run_spec(spec(&["spawn", "2"]), &limits(), Some(&p));
    assert_eq!(r.outcome, Outcome::Exited, "{}", r.to_text());
    assert!(r.violations.is_empty() && r.passed());
}

/// `PTRACE_O_EXITKILL`: killing the sandbox itself takes the whole tree with it.
#[test]
fn killing_the_sandbox_kills_the_tree() {
    let t = TempTree::new("lsbx-exitkill");
    let late = t.path().join("late");
    let tag = new_tag();
    let start = Instant::now();
    let mut cli = Command::new(env!("CARGO_BIN_EXE_agent-auditor"))
        .args(["sandbox", "--env", &tag, "--", &probe(), "nest", "setsid"])
        .args(["tree-sleep", &late.to_string_lossy()])
        .spawn()
        .expect("cli starts");
    while tagged(&tag).len() < 4 && start.elapsed() < Duration::from_secs(2) {
        std::thread::sleep(Duration::from_millis(20));
    }
    assert!(tagged(&tag).len() >= 4, "tree not up");
    cli.kill().unwrap();
    cli.wait().unwrap();
    assert_clean(&tag);
    assert_never_written(&late, start);
}

/// Processes of the same user that the sandbox did not start live through every kind of kill:
/// one in our process group, one in a session of its own.
#[test]
fn bystanders_survive_every_kill_path() {
    let mut bystanders = [
        Command::new("sleep").arg("60").spawn().expect("sleep"),
        Command::new("setsid")
            .args(["sleep", "60"])
            .spawn()
            .expect("setsid"),
    ];
    let t = TempTree::new("lsbx-bystanders");
    let late = t.path().join("late").to_string_lossy().into_owned();
    let short = Limits {
        timeout_seconds: 1,
        ..limits()
    };
    // Not `run`: our own bystanders must not count as zombies or leftovers.
    let go = |args: &[&str], l: &Limits| sandbox::run(&spec(args), l, None).expect("runs");
    go(&["nest", "setsid", "tree-sleep", &late], &short);
    go(&["untraced", "0", &late], &limits());
    let l = Limits {
        processes: 2,
        ..limits()
    };
    go(&["spawn", "5"], &l);
    let l = Limits {
        memory_mb: 64,
        ..limits()
    };
    go(&["alloc", "300"], &l);
    let alive: Vec<bool> = bystanders
        .iter_mut()
        .map(|c| c.try_wait().expect("wait").is_none())
        .collect();
    for c in &mut bystanders {
        let _ = c.kill();
        let _ = c.wait();
    }
    assert_eq!(alive, [true, true], "a bystander was signalled");
}

#[test]
fn concurrent_runs_do_not_steal_each_other() {
    std::thread::scope(|s| {
        for i in 0..4 {
            s.spawn(move || {
                let code = (10 + i).to_string();
                let r = run(&["exit", &code], &limits());
                assert_eq!(r.exit_code, Some(10 + i));
            });
        }
    });
}

/// A process lives while any of its threads does, with or without the first one.
#[test]
fn memory_limit_covers_a_process_whose_leader_thread_ended() {
    let l = Limits {
        memory_mb: 64,
        ..limits()
    };
    let start = Instant::now();
    let r = run(&["leader-alloc", "300"], &l);
    assert_killed(&r, Outcome::MemoryLimit);
    assert!(start.elapsed() < Duration::from_secs(5), "{:?}", r.usage);
}

/// `vfork` without shared memory: the child's memory is its own.
#[test]
fn memory_limit_covers_a_vfork_child_with_its_own_memory() {
    let l = Limits {
        memory_mb: 64,
        ..limits()
    };
    let start = Instant::now();
    let r = run(&["vfork-alloc", "300"], &l);
    assert_killed(&r, Outcome::MemoryLimit);
    assert!(start.elapsed() < Duration::from_secs(5), "{:?}", r.usage);
}

/// Children shorter than a clock tick still spend the CPU budget.
#[test]
fn cpu_limit_counts_very_short_children() {
    let l = Limits {
        cpu_seconds: 1,
        processes: 4,
        ..limits()
    };
    let r = run(&["burn-spawn", "1000", "7"], &l);
    assert_killed(&r, Outcome::CpuLimit);
    assert!(r.usage.processes < 220, "{:?}", r.usage);
    assert!(r.usage.cpu_ms >= 900, "{:?}", r.usage);
}

/// The tree may stop the sandbox with a signal: the timeout still holds.
#[test]
fn stopping_the_sandbox_does_not_stop_the_timeout() {
    let t = TempTree::new("lsbx-stop");
    let late = t.path().join("late");
    let start = Instant::now();
    let o = Command::new(env!("CARGO_BIN_EXE_agent-auditor"))
        .args(["sandbox", "--timeout", "1", "--", &probe(), "stop-parent"])
        .arg(&late)
        .output()
        .expect("cli runs");
    let out = String::from_utf8_lossy(&o.stdout);
    assert!(out.starts_with("sandbox: timeout"), "{out}");
    assert!(start.elapsed() < Duration::from_millis(3500), "{out}");
    assert_never_written(&late, start);
}

#[test]
fn huge_timeout_is_an_error_not_a_panic() {
    let l = Limits {
        timeout_seconds: u64::MAX,
        ..limits()
    };
    let e = sandbox::run(&spec(&["exit", "0"]), &l, None).expect_err("refused");
    assert!(e.to_string().contains("timeout"), "{e}");
}

/// A `vfork` child with shared memory keeps it when it ends its parent: it must still count.
#[test]
fn memory_limit_covers_a_borrower_that_outlives_its_lender() {
    let l = Limits {
        memory_mb: 64,
        ..limits()
    };
    let start = Instant::now();
    let r = run(&["vfork-orphan", "300"], &l);
    assert_killed(&r, Outcome::MemoryLimit);
    assert!(start.elapsed() < Duration::from_secs(5), "{:?}", r.usage);
}

/// An undumpable process hides from `kcmp` and `/proc/<pid>/syscall`; its children still count.
#[test]
fn memory_limit_covers_a_vfork_child_of_an_undumpable_process() {
    let l = Limits {
        memory_mb: 64,
        ..limits()
    };
    let start = Instant::now();
    let r = run(&["vfork-nodump", "300"], &l);
    assert_killed(&r, Outcome::MemoryLimit);
    assert!(start.elapsed() < Duration::from_secs(5), "{:?}", r.usage);
}

/// Two processes in one memory space use it once.
#[test]
fn shared_memory_space_is_counted_once() {
    let l = Limits {
        memory_mb: 64,
        ..limits()
    };
    let r = run(&["clonevm", "40"], &l);
    assert_eq!(r.outcome, Outcome::Exited, "{}", r.to_text());
    assert_eq!((r.exit_code, r.usage.processes), (Some(0), 2));
}

#[test]
fn json_report_contract() {
    let r = run(&["exit", "0"], &limits());
    let v: serde_json::Value = serde_json::from_str(&r.to_json()).unwrap();
    assert_eq!(v["schema"], "agent-auditor.sandbox.v1");
    assert_eq!(v["backend"], "linux-ptrace-rlimit");
    assert_eq!(v["outcome"], "exited");
    assert_eq!(v["passed"], true);
    assert!(v["usage"]["peak_memory_mb"].is_u64());
}
