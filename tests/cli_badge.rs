//! S5 T2 (G3, G5, G6, G14): `agent-auditor badge` command and exit codes.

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

fn input(name: &str) -> String {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("fixtures/attack")
        .join(name)
        .join("input")
        .to_string_lossy()
        .into_owned()
}

fn report_file(t: &TempTree, score: &str, schema: &str) -> String {
    t.write(
        "report.json",
        &format!(
            r#"{{"schema":"{schema}","tool_version":"0.4.0","score":{score},"grade":"F","passed":true,"findings":[]}}"#
        ),
    )
    .to_string_lossy()
    .into_owned()
}

#[test]
fn paths_match_attack_score() {
    for case in ["clean-setup", "poisoned-mix", "typosquat-server"] {
        let dir = input(case);
        let a: Value =
            serde_json::from_str(&stdout(&run(&["attack", "--format", "json", &dir]))).unwrap();
        let o = run(&["badge", "--format", "json", &dir]);
        assert_eq!(o.status.code(), Some(0), "{case}: {}", stderr(&o));
        let b: Value = serde_json::from_str(&stdout(&o)).unwrap();
        let expected = format!("{} {}", a["score"], a["grade"].as_str().unwrap());
        assert_eq!(b["message"], expected.as_str(), "{case}");
        assert_eq!(b["label"], "agent audit");
    }
}

#[test]
fn default_is_svg() {
    let o = run(&["badge", &input("clean-setup")]);
    assert_eq!(o.status.code(), Some(0), "{}", stderr(&o));
    let s = stdout(&o);
    assert!(
        s.starts_with("<svg xmlns=\"http://www.w3.org/2000/svg\""),
        "{s}"
    );
    assert!(s.contains("agent audit: 100 A"), "{s}");
}

#[test]
fn failing_score_still_exits_zero() {
    let o = run(&["badge", &input("poisoned-mix")]);
    assert_eq!(o.status.code(), Some(0), "{}", stderr(&o));
    assert!(stdout(&o).contains("25 F"));
}

#[test]
fn report_input_matches_golden_and_recomputes_grade() {
    let t = TempTree::new("cli-badge-report");
    let f = report_file(&t, "92", "agent-auditor.attack.v1");
    let o = run(&["badge", "--report", &f]);
    assert_eq!(o.status.code(), Some(0), "{}", stderr(&o));
    let golden = include_str!("golden/badge-92-a.svg").replace("\r\n", "\n");
    assert_eq!(stdout(&o), golden);
}

#[test]
fn label_and_output_flags() {
    let t = TempTree::new("cli-badge-out");
    let f = report_file(&t, "61", "agent-auditor.attack.v1");
    let out = t.root.join("badge.svg");
    let o = run(&[
        "badge",
        "--report",
        &f,
        "--label",
        "mcp <trust>",
        "--output",
        &out.to_string_lossy(),
    ]);
    assert_eq!(o.status.code(), Some(0), "{}", stderr(&o));
    assert!(stdout(&o).is_empty());
    let svg = std::fs::read_to_string(out).unwrap();
    assert!(svg.contains("mcp &lt;trust&gt;: 61 C"), "{svg}");
}

#[test]
fn bad_reports_exit_3() {
    let t = TempTree::new("cli-badge-bad");
    for (score, schema) in [
        ("101", "agent-auditor.attack.v1"),
        ("92", "agent-auditor.sandbox.v1"),
    ] {
        let f = report_file(&t, score, schema);
        let o = run(&["badge", "--report", &f]);
        assert_eq!(o.status.code(), Some(3), "{score} {schema}: {}", stderr(&o));
    }
    let f = t
        .write("broken.json", "{ nope")
        .to_string_lossy()
        .into_owned();
    assert_eq!(run(&["badge", "--report", &f]).status.code(), Some(3));
    let missing = t.root.join("missing.json").to_string_lossy().into_owned();
    assert_eq!(run(&["badge", "--report", &missing]).status.code(), Some(3));
    let nopath = t.root.join("no-such-dir").to_string_lossy().into_owned();
    assert_eq!(run(&["badge", &nopath]).status.code(), Some(3));
}

#[test]
fn usage_errors_exit_2() {
    let t = TempTree::new("cli-badge-usage");
    let f = report_file(&t, "92", "agent-auditor.attack.v1");
    let dir = input("clean-setup");
    let long = "x".repeat(41);
    for args in [
        vec!["badge"],
        vec!["badge", "--report", &f, &dir],
        vec!["badge", "--report", &f, "--policy", &f],
        vec!["badge", "--label", "", &dir],
        vec!["badge", "--label", &long, &dir],
        vec!["badge", "--format", "png", &dir],
        vec!["badge", "--bogus", &dir],
        vec!["badge", "--report"],
    ] {
        let o = run(&args);
        assert_eq!(o.status.code(), Some(2), "{args:?}: {}", stderr(&o));
    }
}

#[test]
fn forty_char_label_is_accepted() {
    let label = "x".repeat(40);
    let o = run(&["badge", "--label", &label, &input("clean-setup")]);
    assert_eq!(o.status.code(), Some(0), "{}", stderr(&o));
}

#[test]
fn help_lists_flags() {
    let o = run(&["badge", "--help"]);
    assert_eq!(o.status.code(), Some(0));
    let h = stdout(&o);
    for needle in [
        "--report <FILE>",
        "--format <svg|json>",
        "--label <TEXT>",
        "--policy <FILE>",
        "--output <FILE>",
        "Exit codes:",
    ] {
        assert!(h.contains(needle), "{needle}: {h}");
    }
}
