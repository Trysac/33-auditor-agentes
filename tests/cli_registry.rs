//! S5 T3 (G7, G13, G14): `agent-auditor registry build` command and exit codes.

mod common;

use common::TempTree;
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

fn fixture() -> String {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("fixtures/registry")
        .to_string_lossy()
        .into_owned()
}

fn golden() -> String {
    include_str!("golden/registry.json").replace("\r\n", "\n")
}

#[test]
fn build_prints_golden() {
    let o = run(&["registry", "build", &fixture()]);
    assert_eq!(o.status.code(), Some(0), "{}", stderr(&o));
    assert_eq!(stdout(&o), golden());
}

#[test]
fn output_flag_writes_file() {
    let t = TempTree::new("cli-reg-out");
    let out = t.root.join("registry.json");
    let o = run(&[
        "registry",
        "build",
        &fixture(),
        "--output",
        &out.to_string_lossy(),
    ]);
    assert_eq!(o.status.code(), Some(0), "{}", stderr(&o));
    assert!(stdout(&o).is_empty());
    assert_eq!(std::fs::read_to_string(out).unwrap(), golden());
}

#[test]
fn usage_errors_exit_2() {
    for args in [
        vec!["registry"],
        vec!["registry", "list"],
        vec!["registry", "build"],
        vec!["registry", "build", "a", "b"],
        vec!["registry", "build", "--bogus", "x"],
    ] {
        let o = run(&args);
        assert_eq!(o.status.code(), Some(2), "{args:?}: {}", stderr(&o));
    }
}

#[test]
fn input_errors_exit_3() {
    let o = run(&["registry", "build", &format!("{}/nope", fixture())]);
    assert_eq!(o.status.code(), Some(3), "{}", stderr(&o));

    let t = TempTree::new("cli-reg-bad");
    t.write("bad.json", "{ nope");
    let o = run(&["registry", "build", &t.root.to_string_lossy()]);
    assert_eq!(o.status.code(), Some(3), "{}", stderr(&o));
    assert!(stderr(&o).contains("bad.json"), "{}", stderr(&o));
}

#[test]
fn help_lists_flags() {
    let o = run(&["registry", "--help"]);
    assert_eq!(o.status.code(), Some(0));
    let h = stdout(&o);
    for needle in ["registry build <DIR>", "--output <FILE>", "Exit codes:"] {
        assert!(h.contains(needle), "{needle}: {h}");
    }
    let top = stdout(&run(&["--help"]));
    assert!(top.contains("agent-auditor registry build"), "{top}");
    assert!(top.contains("agent-auditor badge"), "{top}");
}
