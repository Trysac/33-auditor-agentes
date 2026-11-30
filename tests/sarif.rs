//! T1 (R10): model ordering and SARIF 2.1.0 renderer.

use agent_auditor::model::{Finding, Level, Report};
use agent_auditor::rules;
use agent_auditor::sarif;
use std::path::PathBuf;

fn finding(rule: &str, level: Level, file: &str, line: usize, msg: &str) -> Finding {
    Finding {
        rule_id: rule.to_string(),
        level,
        message: msg.to_string(),
        file: file.to_string(),
        line,
    }
}

fn sample() -> Report {
    Report::new(
        3,
        vec![
            finding(
                "AA004",
                Level::Warning,
                "b/.mcp.json",
                4,
                "server 'fs' runs npx package without a pinned version",
            ),
            finding(
                "AA010",
                Level::Error,
                "AGENTS.md",
                12,
                "instruction file contains an injection marker",
            ),
            finding(
                "AA001",
                Level::Error,
                "b/.mcp.json",
                4,
                "tool 'add' description contains an injection marker",
            ),
            finding(
                "AA007",
                Level::Note,
                "a/tools.json",
                1,
                "tool 'add' accepts any input",
            ),
        ],
    )
}

#[test]
fn report_sorts_by_file_line_rule() {
    let r = sample();
    let keys: Vec<(String, usize, String)> = r
        .findings
        .iter()
        .map(|f| (f.file.clone(), f.line, f.rule_id.clone()))
        .collect();
    assert_eq!(
        keys,
        vec![
            ("AGENTS.md".into(), 12, "AA010".into()),
            ("a/tools.json".into(), 1, "AA007".into()),
            ("b/.mcp.json".into(), 4, "AA001".into()),
            ("b/.mcp.json".into(), 4, "AA004".into()),
        ]
    );
}

#[test]
fn max_level_is_highest() {
    assert_eq!(sample().max_level(), Some(Level::Error));
    assert_eq!(Report::new(0, vec![]).max_level(), None);
    assert!(Level::Note < Level::Warning && Level::Warning < Level::Error);
}

#[test]
fn sarif_has_required_shape() {
    let v = sarif::to_sarif(&sample());
    assert_eq!(v["version"], "2.1.0");
    assert_eq!(v["$schema"], sarif::SARIF_SCHEMA);
    let runs = v["runs"].as_array().unwrap();
    assert_eq!(runs.len(), 1);
    let driver = &runs[0]["tool"]["driver"];
    assert_eq!(driver["name"], "agent-auditor");
    assert_eq!(driver["version"], env!("CARGO_PKG_VERSION"));
    let drules = driver["rules"].as_array().unwrap();
    assert_eq!(drules.len(), rules::catalog().len());
    for (i, r) in rules::catalog().iter().enumerate() {
        assert_eq!(drules[i]["id"], r.id);
        assert_eq!(drules[i]["defaultConfiguration"]["level"], r.level.as_str());
        assert!(drules[i]["properties"]["security-severity"].is_string());
    }
    let results = runs[0]["results"].as_array().unwrap();
    assert_eq!(results.len(), 4);
    for res in results {
        let id = res["ruleId"].as_str().unwrap();
        assert_eq!(
            res["ruleIndex"].as_u64().unwrap() as usize,
            rules::index_of(id).unwrap()
        );
        assert!(res["level"].is_string());
        assert!(res["message"]["text"].is_string());
        let pl = &res["locations"][0]["physicalLocation"];
        assert!(pl["artifactLocation"]["uri"].is_string());
        assert!(pl["region"]["startLine"].as_u64().unwrap() >= 1);
    }
    assert_eq!(results[0]["ruleId"], "AA010");
    assert_eq!(
        results[0]["locations"][0]["physicalLocation"]["artifactLocation"]["uri"],
        "AGENTS.md"
    );
}

#[test]
fn sarif_render_is_deterministic_and_newline_terminated() {
    let a = sarif::render(&sample());
    let b = sarif::render(&sample());
    assert_eq!(a, b);
    assert!(a.ends_with('\n'));
    let back: serde_json::Value = serde_json::from_str(&a).unwrap();
    assert_eq!(back, sarif::to_sarif(&sample()));
}

#[test]
fn sarif_matches_golden() {
    let golden = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("tests/golden/basic.sarif");
    let got = sarif::render(&sample());
    if std::env::var_os("UPDATE_GOLDEN").is_some() {
        std::fs::write(&golden, &got).unwrap();
    }
    let want = std::fs::read_to_string(&golden)
        .expect("tests/golden/basic.sarif missing: run once with UPDATE_GOLDEN=1 and review it");
    assert_eq!(got, want.replace("\r\n", "\n"));
}

#[test]
fn catalog_is_ordered_and_complete() {
    let ids: Vec<&str> = rules::catalog().iter().map(|r| r.id).collect();
    assert_eq!(
        ids,
        vec![
            "AA000", "AA001", "AA002", "AA003", "AA004", "AA005", "AA006", "AA007", "AA008",
            "AA009", "AA010", "AA011", "AA012", "AA013"
        ]
    );
    assert_eq!(rules::index_of("AA003"), Some(3));
    assert_eq!(rules::index_of("ZZ999"), None);
}
