//! JSON and text renderers.

use crate::model::Report;
use serde::Serialize;

/// Schema id of the scan JSON output (ADR 0010).
pub const SCAN_SCHEMA: &str = "agent-auditor.scan.v1";

#[derive(Serialize)]
struct Json<'a> {
    schema: &'static str,
    tool_version: &'static str,
    #[serde(flatten)]
    report: &'a Report,
}

/// `{"schema": "agent-auditor.scan.v1", "tool_version", "files_scanned", "findings",
/// "skipped"}` pretty-printed, ending in a newline.
pub fn to_json(report: &Report) -> String {
    let j = Json {
        schema: SCAN_SCHEMA,
        tool_version: env!("CARGO_PKG_VERSION"),
        report,
    };
    let mut s = serde_json::to_string_pretty(&j).expect("report serializes");
    s.push('\n');
    s
}

/// One line per finding `file:line: level RULE: message`, then a summary line that ends in
/// `, K skipped` when K candidates were skipped.
pub fn to_text(report: &Report) -> String {
    let mut s = String::new();
    for f in &report.findings {
        s.push_str(&format!(
            "{}:{}: {} {}: {}\n",
            f.file,
            f.line,
            f.level.as_str(),
            f.rule_id,
            f.message
        ));
    }
    let n = report.findings.len();
    s.push_str(&format!(
        "{} finding{} in {} file{} scanned",
        n,
        if n == 1 { "" } else { "s" },
        report.files_scanned,
        if report.files_scanned == 1 { "" } else { "s" }
    ));
    if !report.skipped.is_empty() {
        s.push_str(&format!(", {} skipped", report.skipped.len()));
    }
    s.push('\n');
    s
}
