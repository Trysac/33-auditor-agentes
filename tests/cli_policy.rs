//! S2 T4-T5 (contracts, P10): `policy check|eval` and `scan --policy`.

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

const GUARD: &str = r#"@id("baseline")
permit (principal, action, resource);

@id("write-inside-repo")
forbid (principal in Group::"agents", action == Action::"write_file", resource)
unless { resource.path like "/repo/*" };

forbid (principal, action == Action::"connect", resource);
"#;

const REQ_OUT: &str = r#"{
  "principal": "Agent::\"coder\"",
  "action": "Action::\"write_file\"",
  "resource": "File::\"out\"",
  "entities": [
    {"uid": "Agent::\"coder\"", "attrs": {}, "parents": ["Group::\"agents\""]},
    {"uid": "File::\"out\"", "attrs": {"path": "/etc/passwd"}, "parents": []}
  ]
}"#;

const REQ_IN: &str = r#"{
  "principal": "Agent::\"coder\"",
  "action": "Action::\"read_file\"",
  "resource": "File::\"in\""
}"#;

fn guard_tree() -> (TempTree, String) {
    let t = TempTree::new("cli-policy");
    let p = t.write("guard.cedar", GUARD).to_string_lossy().into_owned();
    (t, p)
}

#[test]
fn check_valid_policy() {
    let (_t, p) = guard_tree();
    let o = run(&["policy", "check", &p]);
    assert_eq!(o.status.code(), Some(0));
    assert_eq!(stdout(&o), "3 policies OK\n");
}

#[test]
fn check_invalid_policy_prints_diagnostics() {
    let t = TempTree::new("cli-policy-bad");
    let p = t
        .write(
            "bad.cedar",
            "permit (principal, action, resource)\nwhen { context.x == };\n",
        )
        .to_string_lossy()
        .into_owned();
    let o = run(&["policy", "check", &p]);
    assert_eq!(o.status.code(), Some(1));
    let out = String::from_utf8_lossy(&o.stderr).into_owned();
    assert!(out.contains(":2:21: error: "), "{out}");
    assert!(out.starts_with(&p), "{out}");
}

#[test]
fn eval_single_request_json() {
    let (t, p) = guard_tree();
    let deny = t.write("out.json", REQ_OUT).to_string_lossy().into_owned();
    let o = run(&["policy", "eval", &p, "--request", &deny]);
    assert_eq!(o.status.code(), Some(1));
    let v: Value = serde_json::from_str(&stdout(&o)).unwrap();
    assert_eq!(v["decision"], "deny");
    assert_eq!(v["reasons"][0], "write-inside-repo");

    let allow = t.write("in.json", REQ_IN).to_string_lossy().into_owned();
    let o = run(&[
        "policy",
        "eval",
        &p,
        "--request",
        &allow,
        "--format",
        "json",
    ]);
    assert_eq!(o.status.code(), Some(0));
    let v: Value = serde_json::from_str(&stdout(&o)).unwrap();
    assert_eq!(v["decision"], "allow");
}

#[test]
fn eval_array_and_text_format() {
    let (t, p) = guard_tree();
    let connect = r#"{"principal": "Agent::\"ops\"", "action": "Action::\"connect\"", "resource": "Host::\"x\""}"#;
    let arr = format!("[{REQ_IN}, {REQ_OUT}, {connect}]");
    let r = t.write("many.json", &arr).to_string_lossy().into_owned();
    let o = run(&["policy", "eval", &p, "--request", &r]);
    assert_eq!(o.status.code(), Some(1));
    let v: Value = serde_json::from_str(&stdout(&o)).unwrap();
    assert_eq!(v.as_array().unwrap().len(), 3);

    let o = run(&["policy", "eval", &p, "--request", &r, "--format", "text"]);
    assert_eq!(o.status.code(), Some(1));
    assert_eq!(
        stdout(&o),
        "allow: baseline\ndeny: write-inside-repo\ndeny: policy2\n"
    );
}

#[test]
fn eval_text_lists_errors_and_default_deny() {
    let t = TempTree::new("cli-policy-text");
    let p = t
        .write(
            "p.cedar",
            "@id(\"needs-x\") permit (principal, action, resource) when { context.x };\n",
        )
        .to_string_lossy()
        .into_owned();
    let r = t.write("r.json", REQ_IN).to_string_lossy().into_owned();
    let o = run(&["policy", "eval", &p, "--request", &r, "--format", "text"]);
    assert_eq!(o.status.code(), Some(1));
    let out = stdout(&o);
    assert!(
        out.starts_with("deny: no permit\n  error: needs-x: "),
        "{out}"
    );
}

#[test]
fn policy_usage_and_input_errors() {
    let (t, p) = guard_tree();
    assert_eq!(run(&["policy", "--help"]).status.code(), Some(0));
    assert!(stdout(&run(&["policy", "--help"])).contains("policy eval"));
    assert_eq!(run(&["policy"]).status.code(), Some(2));
    assert_eq!(run(&["policy", "frobnicate"]).status.code(), Some(2));
    assert_eq!(run(&["policy", "check"]).status.code(), Some(2));
    assert_eq!(run(&["policy", "eval", &p]).status.code(), Some(2));
    let r = t.write("in.json", REQ_IN).to_string_lossy().into_owned();
    assert_eq!(
        run(&["policy", "eval", &p, "--request", &r, "--format", "xml"])
            .status
            .code(),
        Some(2)
    );
    let missing = t
        .path()
        .join("missing.cedar")
        .to_string_lossy()
        .into_owned();
    assert_eq!(run(&["policy", "check", &missing]).status.code(), Some(3));
    let bad = t
        .write("bad.cedar", "permit (")
        .to_string_lossy()
        .into_owned();
    assert_eq!(
        run(&["policy", "eval", &bad, "--request", &r])
            .status
            .code(),
        Some(3)
    );
    let bad_req = t
        .write("bad.json", "{\"principal\": 1}")
        .to_string_lossy()
        .into_owned();
    assert_eq!(
        run(&["policy", "eval", &p, "--request", &bad_req])
            .status
            .code(),
        Some(3)
    );
}

const MCP: &str = r#"{
  "mcpServers": {
    "shell": {"command": "bash", "args": ["server.sh"]},
    "git": {"command": "uvx", "args": ["mcp-server-git==2025.7.1"]}
  }
}
"#;

const TOOLS: &str = r#"{
  "tools": [
    {"name": "read_file", "description": "Read a file.", "inputSchema": {"type": "object", "properties": {"path": {"type": "string", "maxLength": 200}}, "required": ["path"], "additionalProperties": false}},
    {"name": "delete_file", "description": "Delete a file.", "inputSchema": {"type": "object", "properties": {"path": {"type": "string", "maxLength": 200}}, "required": ["path"], "additionalProperties": false}}
  ]
}
"#;

fn aa011(o: &Output) -> Vec<(String, u64, String)> {
    let v: Value = serde_json::from_str(&stdout(o)).unwrap();
    v["findings"]
        .as_array()
        .unwrap()
        .iter()
        .filter(|f| f["rule_id"] == "AA011")
        .map(|f| {
            (
                f["file"].as_str().unwrap().to_string(),
                f["line"].as_u64().unwrap(),
                f["message"].as_str().unwrap().to_string(),
            )
        })
        .collect()
}

#[test]
fn scan_policy_flags_denied_servers_and_tools() {
    let t = TempTree::new("cli-scan-policy");
    t.write("proj/.mcp.json", MCP);
    t.write("proj/tools.json", TOOLS);
    let p = t
        .write(
            "scan.cedar",
            "@id(\"servers\") permit (principal, action == Action::\"run_server\", resource);\n\
             @id(\"no-shell\") forbid (principal, action, resource) when { resource.command == \"bash\" };\n\
             @id(\"read-only-tools\") permit (principal, action == Action::\"expose_tool\", resource)\n\
             when { resource.description like \"Read*\" && resource.params.contains(\"path\") };\n",
        )
        .to_string_lossy()
        .into_owned();
    let dir = t.path().join("proj").to_string_lossy().into_owned();
    let o = run(&["scan", "--policy", &p, "--format", "json", &dir]);
    assert_eq!(o.status.code(), Some(1), "{}", stdout(&o));
    let found = aa011(&o);
    assert_eq!(found.len(), 2, "{found:?}");
    assert_eq!((found[0].0.as_str(), found[0].1), (".mcp.json", 3));
    assert!(
        found[0].2.contains("'shell'") && found[0].2.contains("no-shell"),
        "{found:?}"
    );
    assert_eq!((found[1].0.as_str(), found[1].1), ("tools.json", 4));
    assert!(
        found[1].2.contains("'delete_file'") && found[1].2.contains("no permit"),
        "{found:?}"
    );

    let without = run(&["scan", "--format", "json", &dir]);
    assert!(aa011(&without).is_empty());
}

#[test]
fn scan_policy_errors() {
    let t = TempTree::new("cli-scan-policy-err");
    t.write("proj/.mcp.json", MCP);
    let dir = t.path().join("proj").to_string_lossy().into_owned();
    let bad = t
        .write("bad.cedar", "forbid (")
        .to_string_lossy()
        .into_owned();
    assert_eq!(
        run(&["scan", "--policy", &bad, &dir]).status.code(),
        Some(3)
    );
    let missing = t.path().join("none.cedar").to_string_lossy().into_owned();
    assert_eq!(
        run(&["scan", "--policy", &missing, &dir]).status.code(),
        Some(3)
    );
    assert_eq!(run(&["scan", &dir, "--policy"]).status.code(), Some(2));
    assert!(stdout(&run(&["scan", "--help"])).contains("--policy"));
}
