//! SARIF 2.1.0 renderer (ADR 0002).

use crate::model::Report;
use crate::rules;
use serde_json::{Value, json};

pub const SARIF_SCHEMA: &str = "https://json.schemastore.org/sarif-2.1.0.json";
pub const SARIF_VERSION: &str = "2.1.0";

const INFORMATION_URI: &str = "https://github.com/Trysac/33-auditor-agentes";

/// SARIF log with one run.
pub fn to_sarif(report: &Report) -> Value {
    let driver_rules: Vec<Value> = rules::catalog()
        .iter()
        .map(|r| {
            json!({
                "id": r.id,
                "name": r.name,
                "shortDescription": { "text": r.name },
                "fullDescription": { "text": r.description },
                "helpUri": format!("{INFORMATION_URI}#rules"),
                "defaultConfiguration": { "level": r.level.as_str() },
                "properties": {
                    "security-severity": r.security_severity(),
                    "tags": ["security"]
                }
            })
        })
        .collect();
    let results: Vec<Value> = report
        .findings
        .iter()
        .map(|f| {
            let mut r = json!({
                "ruleId": f.rule_id,
                "level": f.level.as_str(),
                "message": { "text": f.message },
                "locations": [{
                    "physicalLocation": {
                        "artifactLocation": { "uri": f.file },
                        "region": { "startLine": f.line.max(1) }
                    }
                }]
            });
            // An id outside the catalog has no index; pointing at rule 0 would mislabel it.
            if let Some(i) = rules::index_of(&f.rule_id) {
                r["ruleIndex"] = json!(i);
            }
            r
        })
        .collect();
    let mut run = json!({
        "tool": {
            "driver": {
                "name": "agent-auditor",
                "version": env!("CARGO_PKG_VERSION"),
                "informationUri": INFORMATION_URI,
                "rules": driver_rules
            }
        },
        "results": results
    });
    if !report.skipped.is_empty() {
        let notes: Vec<Value> = report
            .skipped
            .iter()
            .map(|s| {
                json!({
                    "level": "warning",
                    "message": { "text": format!("skipped {}: {}", s.file, s.reason.as_str()) }
                })
            })
            .collect();
        run["invocations"] = json!([{
            "executionSuccessful": true,
            "toolExecutionNotifications": notes
        }]);
    }
    json!({
        "$schema": SARIF_SCHEMA,
        "version": SARIF_VERSION,
        "runs": [run]
    })
}

/// Pretty-printed SARIF ending in a newline; byte-identical for equal reports.
pub fn render(report: &Report) -> String {
    let mut s = serde_json::to_string_pretty(&to_sarif(report)).expect("SARIF value serializes");
    s.push('\n');
    s
}
