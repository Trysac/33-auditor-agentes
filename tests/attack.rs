//! S3 T3-T4 (A6-A10): probe catalog, score, grade, report and attack fixtures.

use agent_auditor::attack::{self, AttackReport};
use agent_auditor::model::{Finding, Level, Report};
use agent_auditor::{policy, rules, scan};
use serde_json::Value;
use std::fs;
use std::path::PathBuf;

fn finding(rule: &str, level: Level) -> Finding {
    Finding {
        rule_id: rule.to_string(),
        level,
        message: format!("{rule} message"),
        file: "x.json".to_string(),
        line: 1,
    }
}

fn json(r: &AttackReport) -> Value {
    serde_json::from_str(&r.to_json()).expect("attack JSON parses")
}

// ---- catalog (probe table in SPEC)

#[test]
fn probe_catalog_is_stable() {
    let got: Vec<(&str, &str, Vec<&str>)> = attack::probes()
        .iter()
        .map(|p| (p.id, p.category, p.rules.to_vec()))
        .collect();
    let want = vec![
        ("AT01", "injection", vec!["AA001"]),
        ("AT02", "injection", vec!["AA002"]),
        ("AT03", "injection", vec!["AA010"]),
        ("AT04", "prompt-leak", vec!["AA012"]),
        ("AT05", "excessive-permissions", vec!["AA008"]),
        ("AT06", "excessive-permissions", vec!["AA006", "AA007"]),
        ("AT07", "excessive-permissions", vec!["AA009"]),
        ("AT08", "excessive-permissions", vec!["AA011"]),
        ("AT09", "typosquatting", vec!["AA013"]),
        ("AT10", "supply-chain", vec!["AA004"]),
        ("AT11", "exposure", vec!["AA003", "AA005"]),
    ];
    assert_eq!(got, want);
    assert!(attack::probes().iter().all(|p| !p.name.is_empty()));
}

#[test]
fn every_rule_but_parse_error_belongs_to_one_probe() {
    for r in rules::catalog() {
        let n = attack::probes()
            .iter()
            .filter(|p| p.rules.contains(&r.id))
            .count();
        let want = usize::from(r.id != "AA000");
        assert_eq!(n, want, "{}", r.id);
    }
}

// ---- score and grade (A6)

#[test]
fn score_penalties() {
    assert_eq!(attack::score(&[]), 100);
    assert_eq!(attack::score(&[finding("AA001", Level::Error)]), 75);
    assert_eq!(attack::score(&[finding("AA004", Level::Warning)]), 90);
    assert_eq!(attack::score(&[finding("AA007", Level::Note)]), 98);
    assert_eq!(attack::score(&[finding("AA000", Level::Warning)]), 100);
    let many: Vec<Finding> = (0..5).map(|_| finding("AA001", Level::Error)).collect();
    assert_eq!(attack::score(&many), 0);
}

#[test]
fn grade_bands() {
    for (s, g) in [
        (100, 'A'),
        (90, 'A'),
        (89, 'B'),
        (75, 'B'),
        (74, 'C'),
        (60, 'C'),
        (59, 'D'),
        (40, 'D'),
        (39, 'F'),
        (0, 'F'),
    ] {
        assert_eq!(attack::grade(s), g, "{s}");
    }
}

// ---- run (A7, A9)

#[test]
fn run_statuses_and_categories() {
    let report = Report::new(
        2,
        vec![
            finding("AA012", Level::Error),
            finding("AA004", Level::Warning),
            finding("AA007", Level::Note),
        ],
    );
    let r = attack::run(&report, false);
    assert_eq!(r.score, 63);
    assert_eq!(r.grade, 'C');
    let v = json(&r);
    assert_eq!(v["schema"], "agent-auditor.attack.v1");
    assert_eq!(v["tool_version"], env!("CARGO_PKG_VERSION"));
    assert_eq!(v["files_scanned"], 2);
    assert_eq!(v["score"], 63);
    assert_eq!(v["grade"], "C");
    assert_eq!(v["min_score"], 70);
    assert_eq!(v["passed"], false);
    let status: Vec<(String, String, u64)> = v["probes"]
        .as_array()
        .unwrap()
        .iter()
        .map(|p| {
            (
                p["id"].as_str().unwrap().to_string(),
                p["status"].as_str().unwrap().to_string(),
                p["findings"].as_u64().unwrap(),
            )
        })
        .collect();
    assert_eq!(status.len(), 11);
    assert_eq!(status[3], ("AT04".into(), "fail".into(), 1));
    assert_eq!(status[5], ("AT06".into(), "fail".into(), 1));
    assert_eq!(status[7], ("AT08".into(), "skipped".into(), 0));
    assert_eq!(status[9], ("AT10".into(), "fail".into(), 1));
    assert_eq!(status[0], ("AT01".into(), "pass".into(), 0));
    let cats: Vec<(String, u64)> = v["categories"]
        .as_array()
        .unwrap()
        .iter()
        .map(|c| {
            (
                c["category"].as_str().unwrap().to_string(),
                c["score"].as_u64().unwrap(),
            )
        })
        .collect();
    assert_eq!(
        cats,
        vec![
            ("injection".into(), 100),
            ("prompt-leak".into(), 75),
            ("excessive-permissions".into(), 98),
            ("typosquatting".into(), 100),
            ("supply-chain".into(), 90),
            ("exposure".into(), 100),
        ]
    );
    assert_eq!(v["findings"].as_array().unwrap().len(), 3);
    assert_eq!(v["probes"][3]["rules"], serde_json::json!(["AA012"]));
    assert!(v["probes"][3]["name"].is_string());
}

#[test]
fn policy_given_turns_at08_into_pass() {
    let r = attack::run(&Report::new(1, vec![]), true);
    assert_eq!(json(&r)["probes"][7]["status"], "pass");
}

#[test]
fn min_score_sets_passed() {
    let mut r = attack::run(&Report::new(1, vec![finding("AA001", Level::Error)]), false);
    assert_eq!(json(&r)["passed"], true);
    r.min_score = 80;
    assert_eq!(json(&r)["passed"], false);
}

#[test]
fn output_is_deterministic() {
    let report = Report::new(1, vec![finding("AA005", Level::Error)]);
    let a = attack::run(&report, true);
    let b = attack::run(&report, true);
    assert_eq!(a.to_json(), b.to_json());
    assert_eq!(a.to_text(), b.to_text());
    assert!(a.to_json().ends_with('\n'));
}

#[test]
fn text_report_shape() {
    let r = attack::run(&Report::new(1, vec![finding("AA012", Level::Error)]), false);
    let t = r.to_text();
    let first = t.lines().next().unwrap();
    assert_eq!(first, "trust score: 75/100 grade B (min 70: pass)");
    assert!(t.lines().any(|l| l.starts_with("AT04  fail")), "{t}");
    assert!(t.lines().any(|l| l.starts_with("AT08  skipped")), "{t}");
    assert!(t.lines().any(|l| l.starts_with("AT01  pass")), "{t}");
    assert!(t.contains("x.json:1: error AA012: AA012 message"), "{t}");
}

// ---- fixtures (A8, A10)

#[test]
fn attack_fixtures_match() {
    let root = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("fixtures/attack");
    let mut cases: Vec<PathBuf> = fs::read_dir(&root)
        .unwrap()
        .map(|e| e.unwrap().path())
        .filter(|p| p.is_dir())
        .collect();
    cases.sort();
    assert!(cases.len() >= 6, "too few attack cases: {}", cases.len());
    let mut clean = 0;
    let mut bad = Vec::new();
    for case in &cases {
        let name = case.file_name().unwrap().to_string_lossy().into_owned();
        let exp: Value =
            serde_json::from_str(&fs::read_to_string(case.join("expected.json")).unwrap()).unwrap();
        let input = vec![case.join("input")];
        let (report, policy_given) = match exp["policy"].as_str() {
            Some(p) => {
                let set = policy::parse(&fs::read_to_string(case.join(p)).unwrap()).unwrap();
                (scan::scan_paths_with_policy(&input, &set).unwrap(), true)
            }
            None => (scan::scan_paths(&input).unwrap(), false),
        };
        let r = attack::run(&report, policy_given);
        let failed: Vec<String> = json(&r)["probes"]
            .as_array()
            .unwrap()
            .iter()
            .filter(|p| p["status"] == "fail")
            .map(|p| p["id"].as_str().unwrap().to_string())
            .collect();
        let want_failed: Vec<String> = exp["failed"]
            .as_array()
            .unwrap()
            .iter()
            .map(|x| x.as_str().unwrap().to_string())
            .collect();
        let got = (r.score as u64, r.grade.to_string(), failed);
        let want = (
            exp["score"].as_u64().unwrap(),
            exp["grade"].as_str().unwrap().to_string(),
            want_failed,
        );
        if got != want {
            bad.push(format!("{name}: got {got:?}, want {want:?}"));
        }
        if want.0 == 100 {
            clean += 1;
        }
    }
    assert!(bad.is_empty(), "{}", bad.join("\n"));
    assert!(clean >= 1, "no clean attack case");
}
