//! S5 T3 (G7, G8, G13): registry built from attack and sandbox reports.

mod common;

use agent_auditor::registry::{self, Kind};
use common::TempTree;
use std::path::PathBuf;

fn fixture() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("fixtures/registry")
}

fn golden() -> String {
    include_str!("golden/registry.json").replace("\r\n", "\n")
}

const ATTACK: &str = r#"{"schema":"agent-auditor.attack.v1","tool_version":"0.4.0","score":80,"grade":"B","passed":true,"findings":[]}"#;

#[test]
fn fixture_matches_golden() {
    let r = registry::build(&fixture()).unwrap();
    assert_eq!(r.to_json(), golden());
}

#[test]
fn panel_sample_is_the_golden() {
    let sample = std::fs::read_to_string(
        PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("panel/sample/registry.json"),
    )
    .unwrap()
    .replace("\r\n", "\n");
    assert_eq!(sample, golden());
}

#[test]
fn entries_and_skipped() {
    let r = registry::build(&fixture()).unwrap();
    let ids: Vec<&str> = r.entries.iter().map(|e| e.id.as_str()).collect();
    assert_eq!(ids, ["a-clean", "b-poisoned", "c-fetch-server"]);
    assert_eq!(r.skipped, ["notes.json"]);
    assert_eq!(r.entries[0].kind, Kind::Attack);
    assert_eq!(r.entries[2].kind, Kind::Sandbox);
    assert_eq!(r.entries[1].findings, Some(2));
    assert_eq!(r.entries[2].server.as_deref(), Some("fetch"));
}

#[test]
fn stored_grade_is_not_trusted() {
    let r = registry::build(&fixture()).unwrap();
    assert_eq!(r.entries[1].score, Some(25));
    assert_eq!(r.entries[1].grade, Some('F'));
}

#[test]
fn byte_order_of_file_names() {
    let t = TempTree::new("reg-order");
    // Names differ in more than case: NTFS and APFS fold case, so b.json and B.json collide.
    t.write("a.json", ATTACK);
    t.write("_x.json", ATTACK);
    t.write("Z.json", ATTACK);
    let r = registry::build(&t.root).unwrap();
    let ids: Vec<&str> = r.entries.iter().map(|e| e.id.as_str()).collect();
    assert_eq!(ids, ["Z", "_x", "a"]);
}

#[test]
fn not_recursive_and_ignores_other_extensions() {
    let t = TempTree::new("reg-flat");
    t.write("top.json", ATTACK);
    t.write("sub/inner.json", ATTACK);
    t.write("notes.txt", "{ not json");
    let r = registry::build(&t.root).unwrap();
    assert_eq!(r.entries.len(), 1);
    assert_eq!(r.entries[0].id, "top");
    assert!(r.skipped.is_empty());
}

#[test]
fn missing_tool_version_is_null() {
    let t = TempTree::new("reg-version");
    t.write(
        "x.json",
        r#"{"schema":"agent-auditor.sandbox.v1","server":"s","outcome":"timeout","passed":false}"#,
    );
    let r = registry::build(&t.root).unwrap();
    assert_eq!(r.entries[0].report_version, None);
    assert!(r.to_json().contains("\"report_version\": null"));
}

#[test]
fn empty_dir_gives_empty_registry() {
    let t = TempTree::new("reg-empty");
    let r = registry::build(&t.root).unwrap();
    assert!(r.entries.is_empty());
    let v: serde_json::Value = serde_json::from_str(&r.to_json()).unwrap();
    assert_eq!(v["schema"], "agent-auditor.registry.v1");
    assert_eq!(v["entries"], serde_json::json!([]));
}

#[test]
fn errors() {
    let t = TempTree::new("reg-bad");
    t.write("bad.json", "{ nope");
    assert!(registry::build(&t.root).is_err());

    let t = TempTree::new("reg-missing-score");
    t.write(
        "x.json",
        r#"{"schema":"agent-auditor.attack.v1","passed":true,"findings":[]}"#,
    );
    assert!(registry::build(&t.root).is_err());

    let t = TempTree::new("reg-score-range");
    t.write("x.json", &ATTACK.replace("80", "101"));
    assert!(registry::build(&t.root).is_err());

    let t = TempTree::new("reg-missing-server");
    t.write(
        "x.json",
        r#"{"schema":"agent-auditor.sandbox.v1","outcome":"exited","passed":true}"#,
    );
    assert!(registry::build(&t.root).is_err());

    assert!(registry::build(&fixture().join("does-not-exist")).is_err());
}
