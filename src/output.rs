//! JSON and text renderers.

use crate::model::Report;

/// `{"files_scanned": N, "findings": [...]}` pretty-printed, ending in a newline.
pub fn to_json(report: &Report) -> String {
    let mut s = serde_json::to_string_pretty(report).expect("report serializes");
    s.push('\n');
    s
}

/// One line per finding `file:line: level RULE: message`, then a summary line.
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
        "{} finding{} in {} file{} scanned\n",
        n,
        if n == 1 { "" } else { "s" },
        report.files_scanned,
        if report.files_scanned == 1 { "" } else { "s" }
    ));
    s
}
