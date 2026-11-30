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

/// Why a candidate file or directory was not scanned.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum SkipReason {
    /// File larger than [`crate::scan::MAX_FILE_BYTES`].
    TooLarge,
    /// File or directory that could not be read.
    Unreadable,
    /// Directory nested deeper than [`crate::scan::MAX_WALK_DEPTH`].
    TooDeep,
}

impl SkipReason {
    /// JSON / CLI spelling.
    pub fn as_str(self) -> &'static str {
        match self {
            SkipReason::TooLarge => "too_large",
            SkipReason::Unreadable => "unreadable",
            SkipReason::TooDeep => "too_deep",
        }
    }
}

/// A candidate the scan could not cover; never dropped silently.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct Skipped {
    /// Path relative to the scanned root, `/` separated.
    pub file: String,
    pub reason: SkipReason,
}

/// Result of a scan. `findings` is sorted by file, line, rule id, message; `skipped` by file.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize)]
pub struct Report {
    pub files_scanned: usize,
    pub findings: Vec<Finding>,
    pub skipped: Vec<Skipped>,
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
            skipped: Vec::new(),
        }
    }

    /// Sets the skipped candidates, sorted by file then reason.
    pub fn with_skipped(mut self, skipped: Vec<Skipped>) -> Self {
        let mut skipped = skipped;
        skipped.sort_by(|a, b| (&a.file, a.reason).cmp(&(&b.file, b.reason)));
        self.skipped = skipped;
        self
    }

    /// Highest level present, if any.
    pub fn max_level(&self) -> Option<Level> {
        self.findings.iter().map(|f| f.level).max()
    }
}
