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
        | "setsid" | "nest" | "alloc-spawn" | "daemon" | "untraced" | "spawn-true") => {
            linux::run(mode, &args)
        }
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

    unsafe extern "C" {
        fn setsid() -> c_int;
        fn signal(sig: c_int, handler: usize) -> usize;
        fn syscall(number: c_long, ...) -> c_long;
    }

    fn sleep(s: u64) {
        std::thread::sleep(Duration::from_secs(s));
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
                sleep(3);
                std::fs::write(arg(args, 1), "late").expect("write file");
                sleep(30);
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
                    sleep(3);
                    let _ = std::fs::write(arg(args, 2), "late");
                    std::process::exit(0);
                }
                std::thread::sleep(Duration::from_millis(300));
            }
            _ => {
                let _ = std::process::Command::new("true").status();
                sleep(10);
            }
        }
    }
}
