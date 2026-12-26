//! S4 T4-T5 (X9-X14): `agent-auditor sandbox` command contract and exit codes.

#[cfg(any(windows, target_os = "linux"))]
mod common;

use std::path::PathBuf;
use std::process::{Command, Output};

fn run(args: &[&str]) -> Output {
    Command::new(env!("CARGO_BIN_EXE_agent-auditor"))
        .args(args)
        .output()
        .expect("binary runs")
}

fn stdout(o: &Output) -> String {
    String::from_utf8_lossy(&o.stdout).into_owned()
}

fn stderr(o: &Output) -> String {
    String::from_utf8_lossy(&o.stderr).into_owned()
}

fn probe() -> String {
    PathBuf::from(env!("CARGO_BIN_EXE_agent-auditor"))
        .parent()
        .unwrap()
        .join("examples")
        .join(if cfg!(windows) {
            "sandbox_probe.exe"
        } else {
            "sandbox_probe"
        })
        .to_string_lossy()
        .into_owned()
}

#[test]
fn help_lists_flags_and_exit_codes() {
    let o = run(&["sandbox", "--help"]);
    assert_eq!(o.status.code(), Some(0));
    let h = stdout(&o);
    for s in [
        "--memory",
        "--cpu-seconds",
        "--processes",
        "--timeout",
        "--env",
        "--inherit-env",
        "--cwd",
        "--stdin",
        "--policy",
        "--config",
        "--server",
        "--format",
        "--output",
        "default: 512",
        "default: 60",
        "Exit codes",
    ] {
        assert!(h.contains(s), "missing {s}: {h}");
    }
    assert!(stdout(&run(&["--help"])).contains("sandbox"));
}

#[test]
fn usage_errors_exit_two() {
    let p = probe();
    for args in [
        vec!["sandbox"],
        vec!["sandbox", "--"],
        vec!["sandbox", "--memory", "0", "--", &p, "exit", "0"],
        vec!["sandbox", "--memory", "abc", "--", &p, "exit", "0"],
        vec!["sandbox", "--timeout", "-1", "--", &p, "exit", "0"],
        vec!["sandbox", "--processes", "1.5", "--", &p, "exit", "0"],
        vec!["sandbox", "--format", "sarif", "--", &p, "exit", "0"],
        vec!["sandbox", "--env", "NOEQUALS", "--", &p, "exit", "0"],
        vec!["sandbox", "--config", "mcp.json"],
        vec!["sandbox", "--server", "x", "--", &p],
        vec!["sandbox", "--config", "mcp.json", "--server", "x", "--", &p],
        vec!["sandbox", "--bogus", "--", &p],
        vec!["sandbox", "--memory"],
    ] {
        let o = run(&args);
        assert_eq!(o.status.code(), Some(2), "{args:?}: {}", stderr(&o));
        assert!(stdout(&o).is_empty(), "{args:?}");
    }
}

#[cfg(not(any(windows, target_os = "linux")))]
#[test]
fn unsupported_platform_exits_three() {
    let o = run(&["sandbox", "--", "true"]);
    assert_eq!(o.status.code(), Some(3));
    assert!(stderr(&o).contains("ADR 0008"), "{}", stderr(&o));
}

#[cfg(any(windows, target_os = "linux"))]
mod backend {
    use super::common::TempTree;
    use super::*;
    use serde_json::Value;

    /// A host variable the sandbox does not copy as is.
    const HOST_VAR: &str = if cfg!(windows) { "USERPROFILE" } else { "HOME" };

    fn config(t: &TempTree) -> String {
        let probe = probe().replace('\\', "\\\\");
        t.write(
            "mcp.json",
            &format!(
                "{{ \"mcpServers\": {{\n  \"probe\": {{ \"command\": \"{probe}\", \"args\": [\"exit\", \"0\"] }},\n  \"remote\": {{ \"url\": \"https://example.invalid/mcp\" }}\n}} }}\n"
            ),
        )
        .to_string_lossy()
        .into_owned()
    }

    #[test]
    fn exit_zero_prints_text_report() {
        let o = run(&["sandbox", "--", &probe(), "exit", "0"]);
        assert_eq!(o.status.code(), Some(0), "{}", stderr(&o));
        assert!(stdout(&o).starts_with("sandbox: exited"), "{}", stdout(&o));
    }

    #[test]
    fn failing_command_exits_one() {
        let o = run(&["sandbox", "--", &probe(), "exit", "3"]);
        assert_eq!(o.status.code(), Some(1));
        let o = run(&["sandbox", "--timeout", "1", "--", &probe(), "sleep", "30"]);
        assert_eq!(o.status.code(), Some(1));
        assert!(stdout(&o).starts_with("sandbox: timeout"), "{}", stdout(&o));
    }

    #[test]
    fn json_format_and_flags() {
        let t = TempTree::new("cli-sbx-json");
        let input = t.write("in.txt", "hello");
        let o = run(&[
            "sandbox",
            "--format",
            "json",
            "--memory",
            "128",
            "--cpu-seconds",
            "5",
            "--processes",
            "4",
            "--timeout",
            "20",
            "--stdin",
            &input.to_string_lossy(),
            "--",
            &probe(),
            "echo",
        ]);
        assert_eq!(o.status.code(), Some(0), "{}", stderr(&o));
        let v: Value = serde_json::from_str(&stdout(&o)).unwrap();
        assert_eq!(v["schema"], "agent-auditor.sandbox.v1");
        assert_eq!(v["limits"]["memory_mb"], 128);
        assert_eq!(v["limits"]["cpu_seconds"], 5);
        assert_eq!(v["limits"]["processes"], 4);
        assert_eq!(v["limits"]["timeout_seconds"], 20);
        assert_eq!(v["stdout"], "hello");
        assert_eq!(v["server"], "sandbox_probe");
    }

    #[test]
    fn env_and_cwd_flags() {
        let t = TempTree::new("cli-sbx-env");
        let cwd = t.path().to_string_lossy().into_owned();
        let o = run(&[
            "sandbox",
            "--format",
            "json",
            "--env",
            "PROBE_X=1",
            "--env",
            "PROBE_X=2",
            "--inherit-env",
            HOST_VAR,
            "--cwd",
            &cwd,
            "--",
            &probe(),
            "env",
        ]);
        assert_eq!(o.status.code(), Some(0), "{}", stderr(&o));
        let v: Value = serde_json::from_str(&stdout(&o)).unwrap();
        let out = v["stdout"].as_str().unwrap();
        assert!(out.lines().any(|l| l == "PROBE_X=2"), "{out}");
        assert!(
            out.lines()
                .any(|l| l.to_uppercase().starts_with(&format!("{HOST_VAR}="))),
            "{out}"
        );
        assert!(t.path().exists());
    }

    #[test]
    fn output_flag_writes_file() {
        let t = TempTree::new("cli-sbx-out");
        let out = t.path().join("report.json").to_string_lossy().into_owned();
        let o = run(&[
            "sandbox",
            "--format",
            "json",
            "--output",
            &out,
            "--",
            &probe(),
            "exit",
            "0",
        ]);
        assert_eq!(o.status.code(), Some(0), "{}", stderr(&o));
        assert!(stdout(&o).is_empty());
        let v: Value = serde_json::from_str(&std::fs::read_to_string(&out).unwrap()).unwrap();
        assert_eq!(v["outcome"], "exited");
    }

    #[test]
    fn config_server_runs() {
        let t = TempTree::new("cli-sbx-config");
        let cfg = config(&t);
        let o = run(&[
            "sandbox", "--format", "json", "--config", &cfg, "--server", "probe",
        ]);
        assert_eq!(o.status.code(), Some(0), "{}", stderr(&o));
        let v: Value = serde_json::from_str(&stdout(&o)).unwrap();
        assert_eq!(v["server"], "probe");
        assert_eq!(v["exit_code"], 0);
    }

    #[test]
    fn policy_denial_exits_one() {
        let t = TempTree::new("cli-sbx-policy");
        let cfg = config(&t);
        let pol = t
            .write(
                "p.cedar",
                "permit (principal, action, resource);\n\
                 forbid (principal, action == Action::\"run_server\", resource == Server::\"probe\");",
            )
            .to_string_lossy()
            .into_owned();
        let o = run(&[
            "sandbox", "--format", "json", "--policy", &pol, "--config", &cfg, "--server", "probe",
        ]);
        assert_eq!(o.status.code(), Some(1), "{}", stderr(&o));
        let v: Value = serde_json::from_str(&stdout(&o)).unwrap();
        assert_eq!(v["outcome"], "policy-denied");
        assert!(v["exit_code"].is_null());
    }

    #[test]
    fn launch_errors_exit_three() {
        let t = TempTree::new("cli-sbx-err");
        let cfg = config(&t);
        let missing = t.path().join("nope").to_string_lossy().into_owned();
        let bad = t
            .write("bad.cedar", "forbid (")
            .to_string_lossy()
            .into_owned();
        let p = probe();
        for args in [
            vec!["sandbox", "--", "definitely-not-a-real-command-s4"],
            vec!["sandbox", "--config", &missing, "--server", "probe"],
            vec!["sandbox", "--config", &cfg, "--server", "unknown"],
            vec!["sandbox", "--config", &cfg, "--server", "remote"],
            vec!["sandbox", "--policy", &bad, "--", &p, "exit", "0"],
            vec!["sandbox", "--policy", &missing, "--", &p, "exit", "0"],
            vec!["sandbox", "--stdin", &missing, "--", &p, "echo"],
        ] {
            let o = run(&args);
            assert_eq!(o.status.code(), Some(3), "{args:?}: {}", stderr(&o));
            assert!(stdout(&o).is_empty(), "{args:?}");
            assert!(!stderr(&o).is_empty(), "{args:?}");
        }
    }
}
