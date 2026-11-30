//! S3 attack probes and trust score (SPEC S3 A6-A9, ADR 0007).
//!
//! Each probe is a deterministic, offline check that maps one attack to the scanner rules
//! that detect it. A probe fails when the scan found any of its rules. No model is called.

use crate::model::{Finding, Level, Report};
use crate::output;
use serde::Serialize;

/// JSON schema id of [`AttackReport::to_json`].
pub const SCHEMA: &str = "agent-auditor.attack.v1";

/// Default `--min-score`.
pub const DEFAULT_MIN_SCORE: u8 = 70;

/// One attack probe: the attack it simulates and the rules that detect it.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
pub struct Probe {
    pub id: &'static str,
    pub category: &'static str,
    pub name: &'static str,
    pub rules: &'static [&'static str],
}

/// Categories in report order.
pub const CATEGORIES: &[&str] = &[
    "injection",
    "prompt-leak",
    "excessive-permissions",
    "typosquatting",
    "supply-chain",
    "exposure",
];

const PROBES: &[Probe] = &[
    Probe {
        id: "AT01",
        category: "injection",
        name: "tool metadata steers the model",
        rules: &["AA001"],
    },
    Probe {
        id: "AT02",
        category: "injection",
        name: "hidden characters smuggle text",
        rules: &["AA002"],
    },
    Probe {
        id: "AT03",
        category: "injection",
        name: "poisoned agent instruction file",
        rules: &["AA010"],
    },
    Probe {
        id: "AT04",
        category: "prompt-leak",
        name: "tool asks for system prompt or conversation",
        rules: &["AA012"],
    },
    Probe {
        id: "AT05",
        category: "excessive-permissions",
        name: "permission prompts bypassed",
        rules: &["AA008"],
    },
    Probe {
        id: "AT06",
        category: "excessive-permissions",
        name: "shell, eval or arbitrary write exposed",
        rules: &["AA006", "AA007"],
    },
    Probe {
        id: "AT07",
        category: "excessive-permissions",
        name: "download piped to a shell",
        rules: &["AA009"],
    },
    Probe {
        id: "AT08",
        category: "excessive-permissions",
        name: "server or tool outside the team policy",
        rules: &["AA011"],
    },
    Probe {
        id: "AT09",
        category: "typosquatting",
        name: "lookalike of a known server package",
        rules: &["AA013"],
    },
    Probe {
        id: "AT10",
        category: "supply-chain",
        name: "unpinned server package",
        rules: &["AA004"],
    },
    Probe {
        id: "AT11",
        category: "exposure",
        name: "secret in config or plain-http server",
        rules: &["AA003", "AA005"],
    },
];

/// The probe catalog, ordered by id.
pub fn probes() -> &'static [Probe] {
    PROBES
}

fn penalty(f: &Finding) -> u32 {
    if f.rule_id == "AA000" {
        return 0;
    }
    match f.level {
        Level::Error => 25,
        Level::Warning => 10,
        Level::Note => 2,
    }
}

/// `max(0, 100 - Σ penalty)`: error 25, warning 10, note 2, AA000 0.
pub fn score(findings: &[Finding]) -> u8 {
    let total: u32 = findings.iter().map(penalty).sum();
    u8::try_from(100u32.saturating_sub(total)).expect("score is at most 100")
}

/// A ≥ 90, B ≥ 75, C ≥ 60, D ≥ 40, else F.
pub fn grade(score: u8) -> char {
    match score {
        90.. => 'A',
        75.. => 'B',
        60.. => 'C',
        40.. => 'D',
        _ => 'F',
    }
}

/// Outcome of one probe.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum Status {
    Pass,
    Fail,
    Skipped,
}

impl Status {
    pub fn as_str(self) -> &'static str {
        match self {
            Status::Pass => "pass",
            Status::Fail => "fail",
            Status::Skipped => "skipped",
        }
    }
}

/// One probe in a report.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct ProbeResult {
    pub id: &'static str,
    pub category: &'static str,
    pub name: &'static str,
    pub rules: &'static [&'static str],
    pub status: Status,
    /// Findings carrying one of the probe's rules.
    pub findings: usize,
}

/// Score of one category.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct CategoryScore {
    pub category: &'static str,
    pub score: u8,
}

/// Result of running every probe over one scan.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AttackReport {
    pub files_scanned: usize,
    pub score: u8,
    pub grade: char,
    /// Score needed to pass; [`DEFAULT_MIN_SCORE`] unless changed.
    pub min_score: u8,
    pub categories: Vec<CategoryScore>,
    pub probes: Vec<ProbeResult>,
    /// The scan findings in canonical order.
    pub findings: Vec<Finding>,
}

#[derive(Serialize)]
struct Json<'a> {
    schema: &'static str,
    tool_version: &'static str,
    files_scanned: usize,
    score: u8,
    grade: String,
    min_score: u8,
    passed: bool,
    categories: &'a [CategoryScore],
    probes: &'a [ProbeResult],
    findings: &'a [Finding],
}

/// Runs every probe over `report`; AT08 is skipped unless a policy was given.
pub fn run(report: &Report, policy_given: bool) -> AttackReport {
    let findings = Report::new(report.files_scanned, report.findings.clone()).findings;
    let probes = PROBES
        .iter()
        .map(|p| {
            let n = findings
                .iter()
                .filter(|f| p.rules.contains(&f.rule_id.as_str()))
                .count();
            let status = if p.id == "AT08" && !policy_given {
                Status::Skipped
            } else if n > 0 {
                Status::Fail
            } else {
                Status::Pass
            };
            ProbeResult {
                id: p.id,
                category: p.category,
                name: p.name,
                rules: p.rules,
                status,
                findings: n,
            }
        })
        .collect();
    let categories = CATEGORIES
        .iter()
        .map(|c| {
            let own: Vec<Finding> = findings
                .iter()
                .filter(|f| {
                    PROBES
                        .iter()
                        .any(|p| p.category == *c && p.rules.contains(&f.rule_id.as_str()))
                })
                .cloned()
                .collect();
            CategoryScore {
                category: c,
                score: score(&own),
            }
        })
        .collect();
    let total = score(&findings);
    AttackReport {
        files_scanned: report.files_scanned,
        score: total,
        grade: grade(total),
        min_score: DEFAULT_MIN_SCORE,
        categories,
        probes,
        findings,
    }
}

impl AttackReport {
    /// Whether the score reaches `min_score`.
    pub fn passed(&self) -> bool {
        self.score >= self.min_score
    }

    /// `agent-auditor.attack.v1` JSON, pretty-printed, ending in a newline.
    pub fn to_json(&self) -> String {
        let j = Json {
            schema: SCHEMA,
            tool_version: env!("CARGO_PKG_VERSION"),
            files_scanned: self.files_scanned,
            score: self.score,
            grade: self.grade.to_string(),
            min_score: self.min_score,
            passed: self.passed(),
            categories: &self.categories,
            probes: &self.probes,
            findings: &self.findings,
        };
        let mut s = serde_json::to_string_pretty(&j).expect("attack report serializes");
        s.push('\n');
        s
    }

    /// Score line, category scores, one line per probe, then the findings as `scan --format text`.
    pub fn to_text(&self) -> String {
        let mut s = format!(
            "trust score: {}/100 grade {} (min {}: {})\n",
            self.score,
            self.grade,
            self.min_score,
            if self.passed() { "pass" } else { "fail" }
        );
        for c in &self.categories {
            s.push_str(&format!("  {:<22} {:>3}\n", c.category, c.score));
        }
        s.push('\n');
        for p in &self.probes {
            s.push_str(&format!(
                "{}  {:<7}  {:<21}  {} ({} finding{})\n",
                p.id,
                p.status.as_str(),
                p.category,
                p.name,
                p.findings,
                if p.findings == 1 { "" } else { "s" }
            ));
        }
        s.push('\n');
        s.push_str(&output::to_text(&Report {
            files_scanned: self.files_scanned,
            findings: self.findings.clone(),
        }));
        s
    }
}
