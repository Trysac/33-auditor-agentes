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
            json!({
                "ruleId": f.rule_id,
                "ruleIndex": rules::index_of(&f.rule_id).unwrap_or(0),
                "level": f.level.as_str(),
                "message": { "text": f.message },
                "locations": [{
                    "physicalLocation": {
                        "artifactLocation": { "uri": f.file },
                        "region": { "startLine": f.line.max(1) }
                    }
                }]
            })
        })
        .collect();
    json!({
        "$schema": SARIF_SCHEMA,
        "version": SARIF_VERSION,
        "runs": [{
            "tool": {
                "driver": {
                    "name": "agent-auditor",
                    "version": env!("CARGO_PKG_VERSION"),
                    "informationUri": INFORMATION_URI,
                    "rules": driver_rules
                }
            },
            "results": results
        }]
    })
}

/// Pretty-printed SARIF ending in a newline; byte-identical for equal reports.
pub fn render(report: &Report) -> String {
    let mut s = serde_json::to_string_pretty(&to_sarif(report)).expect("SARIF value serializes");
    s.push('\n');
    s
}
