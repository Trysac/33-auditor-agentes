//! S6 (H4-H6, H8, H9, H11, H13): CLI side of the hardening stage.

mod common;

use common::TempTree;
use serde_json::Value;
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

const CLEAN_MCP: &str =
    r#"{"mcpServers":{"git":{"command":"uvx","args":["mcp-server-git==2025.7.1"]}}}"#;

/// A tree with one clean config and one oversized AGENTS.md.
fn tree_with_big_file(tag: &str) -> (TempTree, String) {
    let t = TempTree::new(tag);
    t.write(".mcp.json", CLEAN_MCP);
    let mut big = String::from("# Guide\n");
    while (big.len() as u64) <= agent_auditor::scan::MAX_FILE_BYTES {
        big.push_str("filler line for size\n");
    }
    t.write("docs/AGENTS.md", &big);
    let p = t.path().to_string_lossy().into_owned();
    (t, p)
}

#[test]
fn scan_json_has_schema_and_skipped() {
    let (_t, p) = tree_with_big_file("cli-h-json");
    let o = run(&["scan", "--format", "json", "--fail-on", "none", &p]);
    assert_eq!(o.status.code(), Some(0), "{}", stderr(&o));
    let v: Value = serde_json::from_str(&stdout(&o)).unwrap();
    assert_eq!(v["schema"], "agent-auditor.scan.v1");
    assert_eq!(v["tool_version"], env!("CARGO_PKG_VERSION"));
    assert_eq!(v["files_scanned"], 1);
    assert_eq!(v["skipped"][0]["file"], "docs/AGENTS.md");
    assert_eq!(v["skipped"][0]["reason"], "too_large");
}

#[test]
fn scan_json_skipped_present_when_empty() {
    let t = TempTree::new("cli-h-empty");
    t.write(".mcp.json", CLEAN_MCP);
    let o = run(&["scan", "--format", "json", t.path().to_str().unwrap()]);
    assert_eq!(o.status.code(), Some(0), "{}", stderr(&o));
    let v: Value = serde_json::from_str(&stdout(&o)).unwrap();
    assert_eq!(v["skipped"], serde_json::json!([]));
    assert!(stderr(&o).is_empty(), "{}", stderr(&o));
}

#[test]
fn scan_skipped_gates_exit_code() {
    let (_t, p) = tree_with_big_file("cli-h-exit");
    let o = run(&["scan", "--fail-on", "error", &p]);
    assert_eq!(o.status.code(), Some(1), "{}", stderr(&o));
    let o = run(&["scan", &p]);
    assert_eq!(o.status.code(), Some(1), "{}", stderr(&o));
    let o = run(&["scan", "--fail-on", "none", &p]);
    assert_eq!(o.status.code(), Some(0), "{}", stderr(&o));
}

#[test]
fn scan_warns_on_stderr_and_text_summary() {
    let (_t, p) = tree_with_big_file("cli-h-text");
    let o = run(&["scan", "--format", "text", "--fail-on", "none", &p]);
    let err = stderr(&o);
    assert!(
        err.contains("warning: skipped docs/AGENTS.md: too_large"),
        "{err}"
    );
    let out = stdout(&o);
    assert!(out.trim_end().ends_with(", 1 skipped"), "{out}");
}

#[test]
fn scan_sarif_carries_notification() {
    let (_t, p) = tree_with_big_file("cli-h-sarif");
    let o = run(&["scan", "--fail-on", "none", &p]);
    let v: Value = serde_json::from_str(&stdout(&o)).unwrap();
    let n = &v["runs"][0]["invocations"][0]["toolExecutionNotifications"][0];
    assert_eq!(n["level"], "warning");
}

#[test]
fn attack_exits_one_when_skipped() {
    let (_t, p) = tree_with_big_file("cli-h-attack");
    let o = run(&["attack", "--min-score", "0", &p]);
    assert_eq!(o.status.code(), Some(1), "{}", stdout(&o));
    assert!(stderr(&o).contains("warning: skipped docs/AGENTS.md: too_large"));
}

#[test]
fn badge_warns_when_skipped() {
    let (_t, p) = tree_with_big_file("cli-h-badge");
    let o = run(&["badge", &p]);
    assert!(stderr(&o).contains("warning: skipped docs/AGENTS.md: too_large"));
}

#[test]
fn rules_json_is_versioned_object() {
    let o = run(&["rules", "--format", "json"]);
    assert_eq!(o.status.code(), Some(0));
    let v: Value = serde_json::from_str(&stdout(&o)).unwrap();
    assert_eq!(v["schema"], "agent-auditor.rules.v1");
    assert_eq!(v["tool_version"], env!("CARGO_PKG_VERSION"));
    assert_eq!(v["rules"].as_array().unwrap().len(), 14);
}

const POLICY: &str = "forbid (principal, action == Action::\"connect\", resource);\n";
const REQ: &str = r#"[
  {"principal": "Agent::\"a\"", "action": "Action::\"connect\"", "resource": "Host::\"h\""},
  {"principal": "Agent::\"a\"", "action": "Action::\"read\"", "resource": "File::\"f\""}
]"#;

#[test]
fn policy_eval_json_carries_schema() {
    let t = TempTree::new("cli-h-eval");
    let p = t.write("p.cedar", POLICY).to_string_lossy().into_owned();
    let r = t.write("r.json", REQ).to_string_lossy().into_owned();
    let o = run(&["policy", "eval", &p, "--request", &r]);
    assert_eq!(o.status.code(), Some(1), "{}", stderr(&o));
    let v: Value = serde_json::from_str(&stdout(&o)).unwrap();
    for item in v.as_array().unwrap() {
        assert_eq!(item["schema"], "agent-auditor.policy-eval.v1");
    }
    assert!(
        stdout(&o).starts_with(
            "[
  {
    \"schema\""
        ),
        "{}",
        stdout(&o)
    );
}

#[test]
fn policy_check_diagnostics_go_to_stderr() {
    let t = TempTree::new("cli-h-check");
    let p = t
        .write(
            "bad.cedar",
            "permit (principal, action, resource)\nwhen { context.x == };\n",
        )
        .to_string_lossy()
        .into_owned();
    let o = run(&["policy", "check", &p]);
    assert_eq!(o.status.code(), Some(1));
    assert!(stdout(&o).is_empty(), "{}", stdout(&o));
    assert!(stderr(&o).contains(":2:21: error: "), "{}", stderr(&o));
}

#[test]
fn flag_value_starting_with_dashes_is_usage_error() {
    let t = TempTree::new("cli-h-flag");
    t.write(".mcp.json", CLEAN_MCP);
    let p = t.path().to_string_lossy().into_owned();
    let o = run(&["scan", "--output", "--format", "json", &p]);
    assert_eq!(o.status.code(), Some(2), "{}", stderr(&o));
    assert!(!t.path().join("json").exists());
}

#[test]
fn badge_label_with_control_char_is_usage_error() {
    let t = TempTree::new("cli-h-label");
    t.write(".mcp.json", CLEAN_MCP);
    let o = run(&["badge", "--label", "a\u{1}b", t.path().to_str().unwrap()]);
    assert_eq!(o.status.code(), Some(2), "{}", stderr(&o));
}

#[test]
fn help_states_sandbox_and_policy_limits() {
    let s = stdout(&run(&["sandbox", "--help"]));
    assert!(s.contains("not an isolation boundary"), "{s}");
    let s = stdout(&run(&["scan", "--help"]));
    assert!(s.contains("invalid --policy"), "{s}");
}
