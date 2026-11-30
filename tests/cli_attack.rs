//! S3 T4 (A8, A12): `agent-auditor attack` command contract and exit codes.

mod common;

use common::TempTree;
use serde_json::Value;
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

fn case(name: &str) -> String {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("fixtures/attack")
        .join(name)
        .to_string_lossy()
        .into_owned()
}

fn input(name: &str) -> String {
    format!("{}/input", case(name))
}

#[test]
fn clean_setup_exits_zero_with_text() {
    let o = run(&["attack", &input("clean-setup")]);
    assert_eq!(o.status.code(), Some(0), "{}", stderr(&o));
    assert!(
        stdout(&o).starts_with("trust score: 100/100 grade A (min 70: pass)\n"),
        "{}",
        stdout(&o)
    );
}

#[test]
fn json_matches_scan_findings() {
    let dir = input("poisoned-mix");
    let o = run(&["attack", "--format", "json", &dir]);
    assert_eq!(o.status.code(), Some(1), "{}", stderr(&o));
    let v: Value = serde_json::from_str(&stdout(&o)).unwrap();
    assert_eq!(v["schema"], "agent-auditor.attack.v1");
    assert_eq!(v["score"], 25);
    assert_eq!(v["grade"], "F");
    assert_eq!(v["passed"], false);
    let s = run(&["scan", "--format", "json", &dir]);
    let sv: Value = serde_json::from_str(&stdout(&s)).unwrap();
    assert_eq!(v["findings"], sv["findings"]);
    assert_eq!(v["files_scanned"], sv["files_scanned"]);
}

#[test]
fn min_score_controls_exit_code() {
    let dir = input("typosquat-server");
    assert_eq!(run(&["attack", &dir]).status.code(), Some(0));
    assert_eq!(
        run(&["attack", "--min-score", "81", &dir]).status.code(),
        Some(1)
    );
    assert_eq!(
        run(&["attack", "--min-score", "80", &dir]).status.code(),
        Some(0)
    );
    assert_eq!(
        run(&["attack", "--min-score", "0", &dir]).status.code(),
        Some(0)
    );
}

#[test]
fn policy_enables_at08() {
    let dir = input("policy-denied");
    let pol = format!("{}/policy.cedar", case("policy-denied"));
    let without: Value =
        serde_json::from_str(&stdout(&run(&["attack", "--format", "json", &dir]))).unwrap();
    assert_eq!(without["probes"][7]["status"], "skipped");
    assert_eq!(without["score"], 100);
    let o = run(&["attack", "--format", "json", "--policy", &pol, &dir]);
    let with: Value = serde_json::from_str(&stdout(&o)).unwrap();
    assert_eq!(with["probes"][7]["status"], "fail");
    assert_eq!(with["score"], 75);
    assert_eq!(o.status.code(), Some(0));
}

#[test]
fn output_flag_writes_file() {
    let t = TempTree::new("cli-attack-out");
    let out = t.path().join("attack.json").to_string_lossy().into_owned();
    let o = run(&[
        "attack",
        "--format",
        "json",
        "--output",
        &out,
        &input("prompt-leak-tool"),
    ]);
    assert_eq!(o.status.code(), Some(0), "{}", stderr(&o));
    assert!(stdout(&o).is_empty());
    let v: Value = serde_json::from_str(&std::fs::read_to_string(&out).unwrap()).unwrap();
    assert_eq!(v["score"], 75);
}

#[test]
fn usage_errors_exit_two() {
    let dir = input("clean-setup");
    for args in [
        vec!["attack"],
        vec!["attack", "--min-score", "101", &dir],
        vec!["attack", "--min-score", "-1", &dir],
        vec!["attack", "--min-score", "7.5", &dir],
        vec!["attack", "--min-score"],
        vec!["attack", "--format", "sarif", &dir],
        vec!["attack", "--bogus", &dir],
    ] {
        let o = run(&args);
        assert_eq!(o.status.code(), Some(2), "{args:?}: {}", stderr(&o));
        assert!(stdout(&o).is_empty(), "{args:?}");
    }
}

#[test]
fn input_errors_exit_three() {
    let t = TempTree::new("cli-attack-err");
    let missing = t.path().join("nope").to_string_lossy().into_owned();
    assert_eq!(run(&["attack", &missing]).status.code(), Some(3));
    let bad = t
        .write("bad.cedar", "forbid (")
        .to_string_lossy()
        .into_owned();
    assert_eq!(
        run(&["attack", "--policy", &bad, &input("clean-setup")])
            .status
            .code(),
        Some(3)
    );
}

#[test]
fn help_lists_flags_and_exit_codes() {
    let o = run(&["attack", "--help"]);
    assert_eq!(o.status.code(), Some(0));
    let h = stdout(&o);
    for s in [
        "--format",
        "--output",
        "--policy",
        "--min-score",
        "default: 70",
        "Exit codes",
    ] {
        assert!(h.contains(s), "missing {s}: {h}");
    }
    assert!(stdout(&run(&["--help"])).contains("attack"));
}
