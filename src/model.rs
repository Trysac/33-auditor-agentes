//! Finding model shared by every stage.

use serde::Serialize;

/// Severity of a finding, ordered `Note < Warning < Error`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum Level {
    Note,
    Warning,
    Error,
}

impl Level {
    /// SARIF / CLI spelling.
    pub fn as_str(self) -> &'static str {
        match self {
            Level::Note => "note",
            Level::Warning => "warning",
            Level::Error => "error",
        }
    }
}

/// One rule violation at one place.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct Finding {
    pub rule_id: String,
    pub level: Level,
    pub message: String,
    /// Path relative to the scanned root, `/` separated.
    pub file: String,
    /// 1-based line.
    pub line: usize,
}

/// Result of a scan. `findings` is sorted by file, line, rule id, message.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize)]
pub struct Report {
    pub files_scanned: usize,
    pub findings: Vec<Finding>,
}

impl Report {
    /// Builds a report with findings in canonical order.
    pub fn new(files_scanned: usize, findings: Vec<Finding>) -> Self {
        let mut findings = findings;
        findings.sort_by(|a, b| {
            (&a.file, a.line, &a.rule_id, &a.message)
                .cmp(&(&b.file, b.line, &b.rule_id, &b.message))
        });
        Report {
            files_scanned,
            findings,
        }
    }

    /// Highest level present, if any.
    pub fn max_level(&self) -> Option<Level> {
        self.findings.iter().map(|f| f.level).max()
    }
}
