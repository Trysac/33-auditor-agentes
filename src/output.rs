//! JSON and text renderers.

use crate::model::Report;

/// `{"files_scanned": N, "findings": [...]}` pretty-printed, ending in a newline.
pub fn to_json(report: &Report) -> String {
    let _ = report;
    todo!("T4")
}

/// One line per finding `file:line: level RULE: message`, then a summary line.
pub fn to_text(report: &Report) -> String {
    let _ = report;
    todo!("T4")
}
