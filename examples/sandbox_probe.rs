//! Child program for the S4 sandbox tests (SPEC S4 test plan). Not part of the CLI.
//!
//! Usage: `sandbox_probe <mode> [args]`. Modes:
//! - `exit <N>`: exit with code N.
//! - `alloc <MB>`: allocate and touch MB mebibytes, then sleep 10 s.
//! - `spin`: busy-loop for 60 s.
//! - `spawn <N>`: start N copies of itself in `sleep 5` mode, wait for them, exit 0.
//! - `spawn-cmd`: run `cmd /c exit 0`, then sleep 10 s.
//! - `sleep <S>`: sleep S seconds, exit 0.
//! - `write-after <S> <FILE>`: sleep S seconds, then create FILE.
//! - `tree-sleep <FILE>`: start `write-after 3 <FILE>`, then sleep 30 s.
//! - `env`: print `KEY=VALUE` for every variable, sorted by key.
//! - `cwd`: print the working directory.
//! - `echo`: copy stdin to stdout.
//! - `print <N>`: print N `x` bytes.
//! - `stderr <TEXT>`: print TEXT to stderr.
//!
//! Linux only:
//! - `reserve <MB>`: reserve MB mebibytes without touching them; exit 0, or 7 if refused.
//! - `limits`: print `/proc/self/limits`.
//! - `flood <N>`: write N bytes to stdout and N to stderr.
//! - `alloc-many <P> <MB>`: P children each touching MB mebibytes for 10 s.
//! - `spin-many <P>`: P children each busy-looping; wait for them, exit 0.
//! - `ignore-term <FILE>`: ignore SIGTERM, sleep 3 s, create FILE, sleep 30 s.
//! - `nest <MODE> [args]`: run MODE in a child and wait for it.
//! - `setsid <MODE> [args]`: start a new session (not as a group leader), then run MODE.
//! - `daemon <FILE>`: start `setsid write-after 3 <FILE>` and exit 0 at once.
//! - `untraced <new-session 0|1> <FILE>`: clone a child with `CLONE_UNTRACED` that sleeps
//!   3 s and creates FILE, then exit 0.
//! - `spawn-true`: run `true`, then sleep 10 s.
//! - `alloc-spawn <MB> <N>`: touch MB mebibytes, then run `exit 0` N times in a row.
//! - `leader-alloc <MB>`: the main thread ends; another one runs `alloc MB`.
//! - `vfork-alloc <MB>`: `clone(CLONE_VFORK)` without `CLONE_VM`; the child runs `alloc MB`.
//! - `vfork-orphan <MB>`: a `clone(CLONE_VM | CLONE_VFORK)` child kills the root, then
//!   touches MB mebibytes and holds them 10 s.
//! - `vfork-nodump <MB>`: `vfork-alloc` after `PR_SET_DUMPABLE` 0.
//! - `clonevm <MB>`: touch MB mebibytes, then `clone(CLONE_VM)` a child; both live 1 s.
//! - `burn <MS>`: burn MS milliseconds of CPU, exit 0.
//! - `burn-spawn <N> <MS>`: run `burn MS` N times in a row.
//! - `stop-parent <FILE>`: a child stops the parent of the root (the sandbox), sleeps 4 s,
//!   creates FILE and continues it.

use std::io::{Read, Write};
use std::process::Command;
use std::time::{Duration, Instant};

fn arg(args: &[String], i: usize) -> &str {
    args.get(i).map(String::as_str).unwrap_or("")
}

fn num(args: &[String], i: usize) -> u64 {
    arg(args, i).parse().expect("numeric argument")
}

fn me() -> Command {
    Command::new(std::env::current_exe().expect("current exe"))
}

fn main() {
    let args: Vec<String> = std::env::args().skip(1).collect();
    match arg(&args, 0) {
        "exit" => std::process::exit(num(&args, 1) as i32),
        "alloc" => {
            let mb = num(&args, 1) as usize;
            let mut blocks = Vec::new();
            for _ in 0..mb {
                blocks.push(vec![1u8; 1024 * 1024]);
            }
            println!("allocated {}", blocks.len());
            std::thread::sleep(Duration::from_secs(10));
        }
        "spin" => {
            let start = Instant::now();
            let mut x: u64 = 0;
            while start.elapsed() < Duration::from_secs(60) {
                x = x.wrapping_mul(31).wrapping_add(7);
            }
            println!("{x}");
        }
        "spawn" => {
            let mut children = Vec::new();
            for _ in 0..num(&args, 1) {
                match me().args(["sleep", "5"]).spawn() {
                    Ok(c) => children.push(c),
                    Err(e) => {
                        eprintln!("spawn failed: {e}");
                        std::thread::sleep(Duration::from_secs(10));
                        std::process::exit(9);
                    }
                }
            }
            for mut c in children {
                let _ = c.wait();
            }
        }
        "spawn-cmd" => {
            let _ = Command::new("cmd").args(["/c", "exit", "0"]).status();
            std::thread::sleep(Duration::from_secs(10));
        }
        #[cfg(target_os = "linux")]
        mode @ ("reserve" | "limits" | "flood" | "alloc-many" | "spin-many" | "ignore-term"
        | "setsid" | "nest" | "alloc-spawn" | "daemon" | "untraced" | "spawn-true"
        | "leader-alloc" | "vfork-alloc" | "burn" | "burn-spawn" | "stop-parent"
        | "vfork-orphan" | "vfork-nodump" | "clonevm") => linux::run(mode, &args),
        "sleep" => std::thread::sleep(Duration::from_secs(num(&args, 1))),
        "write-after" => {
            std::thread::sleep(Duration::from_secs(num(&args, 1)));
            std::fs::write(arg(&args, 2), "late").expect("write file");
        }
        "tree-sleep" => {
            #[allow(
                clippy::zombie_processes,
                reason = "the grandchild must outlive this process; the sandbox kills the tree"
            )]
            let _grandchild = me()
                .args(["write-after", "3", arg(&args, 1)])
                .spawn()
                .expect("spawn grandchild");
            std::thread::sleep(Duration::from_secs(30));
        }
        "env" => {
            let mut vars: Vec<(String, String)> = std::env::vars().collect();
            vars.sort();
            for (k, v) in vars {
                println!("{k}={v}");
            }
        }
        "cwd" => println!("{}", std::env::current_dir().expect("cwd").display()),
        "echo" => {
            let mut buf = Vec::new();
            std::io::stdin().read_to_end(&mut buf).expect("read stdin");
            std::io::stdout().write_all(&buf).expect("write stdout");
        }
        "print" => {
            let out = vec![b'x'; num(&args, 1) as usize];
            std::io::stdout().write_all(&out).expect("write stdout");
        }
        "stderr" => eprint!("{}", arg(&args, 1)),
        other => {
            eprintln!("unknown mode '{other}'");
            std::process::exit(64);
        }
    }
}

#[cfg(target_os = "linux")]
mod linux {
    use super::{arg, me, num};
    use std::ffi::{c_int, c_long};
    use std::io::Write;
    use std::time::Duration;

    #[cfg(target_arch = "x86_64")]
    const SYS_CLONE: c_long = 56;
    #[cfg(not(target_arch = "x86_64"))]
    const SYS_CLONE: c_long = 220;
    const CLONE_UNTRACED: c_long = 0x0080_0000;
    const SIGCHLD: c_long = 17;
    const SIGTERM: c_int = 15;

    #[cfg(target_arch = "x86_64")]
    const SYS_EXIT: c_long = 60;
    #[cfg(not(target_arch = "x86_64"))]
    const SYS_EXIT: c_long = 93;
    const CLONE_VFORK: c_long = 0x4000;
    const CLONE_VM: c_long = 0x100;
    const SIGKILL: c_int = 9;
    const PR_SET_DUMPABLE: c_int = 4;
    const SIGCONT: c_int = 18;
    const SIGSTOP: c_int = 19;
    const CLOCK_PROCESS_CPUTIME_ID: c_int = 2;

    #[repr(C)]
    struct Timespec {
        sec: i64,
        nsec: i64,
    }

    unsafe extern "C" {
        fn clock_gettime(clock: c_int, time: *mut Timespec) -> c_int;
        fn kill(pid: c_int, sig: c_int) -> c_int;
        fn getppid() -> c_int;
        fn waitpid(pid: c_int, status: *mut c_int, options: c_int) -> c_int;
        fn setsid() -> c_int;
        fn prctl(option: c_int, ...) -> c_int;
        fn sleep(seconds: u32) -> u32;
        fn clone(
            run: extern "C" fn(usize) -> c_int,
            stack: *mut u8,
            flags: c_int,
            arg: usize,
        ) -> c_int;
        fn signal(sig: c_int, handler: usize) -> usize;
        fn syscall(number: c_long, ...) -> c_long;
    }

    /// Runs in the parent's memory: only a system call.
    extern "C" fn linger(_: usize) -> c_int {
        // SAFETY: no memory is involved.
        unsafe { sleep(1) };
        0
    }

    fn nap(s: u64) {
        std::thread::sleep(Duration::from_secs(s));
    }

    fn cpu_ms() -> u64 {
        let mut t = Timespec { sec: 0, nsec: 0 };
        // SAFETY: writable struct of the layout clock_gettime fills.
        unsafe { clock_gettime(CLOCK_PROCESS_CPUTIME_ID, &mut t) };
        t.sec as u64 * 1000 + t.nsec as u64 / 1_000_000
    }

    fn alloc_and_hold(mb: &str) {
        let block = vec![1u8; mb.parse::<usize>().expect("size") * 1024 * 1024];
        nap(10);
        std::hint::black_box(&block);
    }

    fn wait_all(n: u64, args: &[&str]) {
        let children: Vec<_> = (0..n)
            .filter_map(|_| me().args(args).spawn().ok())
            .collect();
        for mut c in children {
            let _ = c.wait();
        }
    }

    pub fn run(mode: &str, args: &[String]) {
        match mode {
            "reserve" => {
                let mut v: Vec<u8> = Vec::new();
                if v.try_reserve_exact(num(args, 1) as usize * 1024 * 1024)
                    .is_err()
                {
                    std::process::exit(7);
                }
                std::hint::black_box(&v);
            }
            "limits" => print!(
                "{}",
                std::fs::read_to_string("/proc/self/limits").expect("limits")
            ),
            "flood" => {
                let block = vec![b'x'; num(args, 1) as usize];
                std::io::stdout().write_all(&block).expect("write stdout");
                std::io::stderr().write_all(&block).expect("write stderr");
            }
            "alloc-many" => wait_all(num(args, 1), &["alloc", arg(args, 2)]),
            "spin-many" => wait_all(num(args, 1), &["spin"]),
            "ignore-term" => {
                // SAFETY: SIG_IGN (1) is a valid disposition for SIGTERM.
                unsafe { signal(SIGTERM, 1) };
                nap(3);
                std::fs::write(arg(args, 1), "late").expect("write file");
                nap(30);
            }
            "setsid" => {
                // SAFETY: no arguments; fails harmlessly for a group leader.
                assert!(unsafe { setsid() } > 0, "setsid");
                let status = me().args(&args[1..]).status().expect("run mode");
                std::process::exit(status.code().unwrap_or(1));
            }
            "nest" => {
                let status = me().args(&args[1..]).status().expect("run mode");
                std::process::exit(status.code().unwrap_or(1));
            }
            "alloc-spawn" => {
                let block = vec![1u8; num(args, 1) as usize * 1024 * 1024];
                for _ in 0..num(args, 2) {
                    assert!(me().args(["exit", "0"]).status().expect("spawn").success());
                }
                std::hint::black_box(&block);
            }
            "daemon" => {
                #[allow(clippy::zombie_processes, reason = "the grandchild must outlive us")]
                let _child = me()
                    .args(["setsid", "write-after", "3", arg(args, 1)])
                    .spawn()
                    .expect("spawn daemon");
                // Give it time to leave the session before the parent goes.
                std::thread::sleep(Duration::from_millis(300));
            }
            "untraced" => {
                let null = 0 as c_long;
                // SAFETY: a clone without CLONE_VM and with no new stack behaves like fork.
                let pid =
                    unsafe { syscall(SYS_CLONE, CLONE_UNTRACED | SIGCHLD, null, null, null, null) };
                assert!(pid >= 0, "clone");
                if pid == 0 {
                    if arg(args, 1) == "1" {
                        // SAFETY: no arguments.
                        unsafe { setsid() };
                    }
                    nap(3);
                    let _ = std::fs::write(arg(args, 2), "late");
                    std::process::exit(0);
                }
                std::thread::sleep(Duration::from_millis(300));
            }
            "leader-alloc" => {
                let mb = arg(args, 1).to_string();
                std::thread::spawn(move || {
                    std::thread::sleep(Duration::from_millis(100));
                    alloc_and_hold(&mb);
                    std::process::exit(0);
                });
                // SAFETY: ends only the calling thread, which owns nothing the other one uses.
                unsafe { syscall(SYS_EXIT, 0 as c_long) };
            }
            "vfork-alloc" => {
                let null = 0 as c_long;
                // SAFETY: without CLONE_VM and with no new stack the child has its own copy.
                let pid =
                    unsafe { syscall(SYS_CLONE, CLONE_VFORK | SIGCHLD, null, null, null, null) };
                assert!(pid >= 0, "clone");
                if pid == 0 {
                    alloc_and_hold(arg(args, 1));
                    std::process::exit(0);
                }
                // SAFETY: waits for the child above; no status is wanted.
                unsafe { waitpid(pid as c_int, std::ptr::null_mut(), 0) };
            }
            "vfork-orphan" => {
                let null = 0 as c_long;
                // SAFETY: the parent is suspended until the child ends it, so the child has the
                // memory and the stack to itself from then on.
                let pid = unsafe {
                    let flags = CLONE_VM | CLONE_VFORK | SIGCHLD;
                    syscall(SYS_CLONE, flags, null, null, null, null)
                };
                assert!(pid >= 0, "clone");
                if pid == 0 {
                    // SAFETY: a signal to the parent, the root of this test run.
                    unsafe { kill(getppid(), SIGKILL) };
                    alloc_and_hold(arg(args, 1));
                    std::process::exit(0);
                }
            }
            "vfork-nodump" => {
                // SAFETY: a flag of this process.
                assert_eq!(unsafe { prctl(PR_SET_DUMPABLE, 0 as c_long) }, 0);
                run("vfork-alloc", args);
            }
            "clonevm" => {
                let block = vec![1u8; num(args, 1) as usize * 1024 * 1024];
                let mut stack = vec![0u8; 1 << 16];
                // SAFETY: the stack outlives the child, which is waited for below.
                let pid = unsafe {
                    let top = stack.as_mut_ptr().add(stack.len() & !15);
                    clone(linger, top, (CLONE_VM | SIGCHLD) as c_int, 0)
                };
                assert!(pid > 0, "clone");
                // SAFETY: waits for the child above; no status is wanted.
                unsafe { waitpid(pid, std::ptr::null_mut(), 0) };
                std::hint::black_box((&block, &stack));
            }
            "burn" => {
                let end = num(args, 1);
                let mut x = 0u64;
                while cpu_ms() < end {
                    for i in 0..20_000u64 {
                        x = std::hint::black_box(x.wrapping_add(i));
                    }
                }
            }
            "burn-spawn" => {
                for _ in 0..num(args, 1) {
                    let child = me().args(["burn", arg(args, 2)]).status();
                    assert!(child.expect("spawn").success());
                }
            }
            "stop-parent" => {
                // SAFETY: no arguments.
                let sandbox = unsafe { getppid() };
                let mut child = me().args(["nest", "sleep", "0"]).spawn().expect("warm up");
                let _ = child.wait();
                let null = 0 as c_long;
                // SAFETY: a clone without CLONE_VM and with no new stack behaves like fork.
                let pid = unsafe { syscall(SYS_CLONE, SIGCHLD, null, null, null, null) };
                assert!(pid >= 0, "clone");
                if pid == 0 {
                    // SAFETY: signals to the sandbox that runs this test probe.
                    unsafe { kill(sandbox, SIGSTOP) };
                    nap(4);
                    let _ = std::fs::write(arg(args, 1), "late");
                    // SAFETY: as above.
                    unsafe { kill(sandbox, SIGCONT) };
                    std::process::exit(0);
                }
                nap(30);
            }
            _ => {
                let _ = std::process::Command::new("true").status();
                nap(10);
            }
        }
    }
}
