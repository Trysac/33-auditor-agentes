//! S2 T3 (P3-P9, P11): hand-written Cedar conformance cases in fixtures/policy-cases.

use agent_auditor::policy::{self, Decision, Request};
use serde_json::Value;
use std::fs;
use std::path::Path;

#[test]
fn conformance_cases_pass() {
    let root = Path::new(env!("CARGO_MANIFEST_DIR")).join("fixtures/policy-cases");
    let mut dirs: Vec<_> = fs::read_dir(&root)
        .unwrap()
        .map(|e| e.unwrap().path())
        .collect();
    dirs.sort();
    let mut total = 0;
    let mut failures = Vec::new();
    for dir in dirs {
        let case = dir.file_name().unwrap().to_string_lossy().into_owned();
        let src = fs::read_to_string(dir.join("policy.cedar")).unwrap();
        let set = policy::parse(&src).unwrap_or_else(|e| panic!("{case}: {e:?}"));
        let text = fs::read_to_string(dir.join("cases.json")).unwrap();
        let cases: Value = serde_json::from_str(&text).unwrap();
        for r in cases["requests"].as_array().unwrap() {
            total += 1;
            let name = r["name"].as_str().unwrap();
            let mut req = r.clone();
            req["entities"] = cases["entities"].clone();
            let req = Request::from_json(&req).unwrap_or_else(|e| panic!("{case}/{name}: {e}"));
            let got = set.authorize(&req);
            let want_decision = match r["decision"].as_str().unwrap() {
                "allow" => Decision::Allow,
                _ => Decision::Deny,
            };
            let want_reasons: Vec<String> = serde_json::from_value(r["reasons"].clone()).unwrap();
            let want_errors: Vec<String> = serde_json::from_value(r["errors"].clone()).unwrap();
            let got_errors: Vec<String> = got
                .errors
                .iter()
                .map(|e| e.split(": ").next().unwrap().to_string())
                .collect();
            if got.decision != want_decision
                || got.reasons != want_reasons
                || got_errors != want_errors
            {
                failures.push(format!(
                    "{case}/{name}: want {want_decision:?} {want_reasons:?} {want_errors:?}, \
                     got {:?} {:?} {:?}",
                    got.decision, got.reasons, got.errors
                ));
            }
        }
    }
    assert!(total >= 40, "only {total} conformance requests");
    assert!(failures.is_empty(), "{}", failures.join("\n"));
}
