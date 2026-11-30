//! SARIF 2.1.0 renderer (ADR 0002).

use crate::model::Report;

pub const SARIF_SCHEMA: &str = "https://json.schemastore.org/sarif-2.1.0.json";
pub const SARIF_VERSION: &str = "2.1.0";

/// SARIF log with one run.
pub fn to_sarif(report: &Report) -> serde_json::Value {
    let _ = report;
    todo!("T1")
}

/// Pretty-printed SARIF ending in a newline; byte-identical for equal reports.
pub fn render(report: &Report) -> String {
    let _ = report;
    todo!("T1")
}
