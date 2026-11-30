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
