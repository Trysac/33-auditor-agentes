//! Trust badge (SPEC S5 G1-G6): a flat SVG or a shields.io endpoint JSON for one score.

use crate::attack;
use serde_json::Value;
use std::fmt;

/// Label used when the caller gives none.
pub const DEFAULT_LABEL: &str = "agent audit";
/// Longest label the CLI accepts.
pub const MAX_LABEL: usize = 40;

const CHAR_PX: usize = 7;
const PAD_PX: usize = 10;
const LABEL_BG: &str = "#555";

/// One badge: label, score and grade.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Badge {
    pub label: String,
    pub score: u8,
    pub grade: char,
}

/// Why an attack report could not become a badge.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BadgeError(pub String);

impl fmt::Display for BadgeError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

impl std::error::Error for BadgeError {}

/// Message color per grade (G1).
pub fn color(grade: char) -> &'static str {
    match grade {
        'A' => "#4c1",
        'B' => "#97ca00",
        'C' => "#dfb317",
        'D' => "#fe7d37",
        'F' => "#e05d44",
        _ => "#9f9f9f",
    }
}

/// Badge from an `agent-auditor.attack.v1` JSON; the grade is recomputed from the score (G6).
pub fn from_attack_json(text: &str) -> Result<Badge, BadgeError> {
    let v: Value =
        serde_json::from_str(text).map_err(|e| BadgeError(format!("invalid JSON: {e}")))?;
    if v.get("schema").and_then(Value::as_str) != Some(attack::SCHEMA) {
        return Err(BadgeError(format!(
            "not an {} report (field 'schema')",
            attack::SCHEMA
        )));
    }
    let score = v
        .get("score")
        .and_then(Value::as_u64)
        .filter(|s| *s <= 100)
        .ok_or_else(|| BadgeError("field 'score' must be an integer 0-100".into()))?
        as u8;
    Ok(Badge::new(DEFAULT_LABEL, score, attack::grade(score)))
}

fn escape(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for c in s.chars() {
        match c {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '"' => out.push_str("&quot;"),
            '\'' => out.push_str("&apos;"),
            _ => out.push(c),
        }
    }
    out
}

fn width(text: &str) -> usize {
    text.chars().count() * CHAR_PX + PAD_PX
}

/// `n / 2` without a trailing `.0` (`87` -> `43.5`, `212` -> `106`).
fn half(n: usize) -> String {
    if n.is_multiple_of(2) {
        (n / 2).to_string()
    } else {
        format!("{}.5", n / 2)
    }
}

impl Badge {
    pub fn new(label: &str, score: u8, grade: char) -> Badge {
        Badge {
            label: label.to_string(),
            score,
            grade,
        }
    }

    /// `"<score> <grade>"` (G1).
    pub fn message(&self) -> String {
        format!("{} {}", self.score, self.grade)
    }

    /// Flat two-part SVG; widths from a fixed per-character estimate (G2, G3).
    pub fn to_svg(&self) -> String {
        let message = self.message();
        let lw = width(&self.label);
        let mw = width(&message);
        let label = escape(&self.label);
        let msg = escape(&message);
        let fill = color(self.grade);
        format!(
            "<svg xmlns=\"http://www.w3.org/2000/svg\" width=\"{total}\" height=\"20\" role=\"img\" aria-label=\"{label}: {msg}\">\n  \
<title>{label}: {msg}</title>\n  \
<rect width=\"{lw}\" height=\"20\" fill=\"{LABEL_BG}\"/>\n  \
<rect x=\"{lw}\" width=\"{mw}\" height=\"20\" fill=\"{fill}\"/>\n  \
<g fill=\"#fff\" text-anchor=\"middle\" font-family=\"Verdana,Geneva,DejaVu Sans,sans-serif\" font-size=\"11\">\n    \
<text x=\"{lx}\" y=\"14\">{label}</text>\n    \
<text x=\"{mx}\" y=\"14\">{msg}</text>\n  \
</g>\n\
</svg>\n",
            total = lw + mw,
            lx = half(lw),
            mx = half(2 * lw + mw),
        )
    }

    /// shields.io endpoint JSON, one line plus a newline; color without `#` (G4).
    pub fn to_endpoint_json(&self) -> String {
        #[derive(serde::Serialize)]
        #[serde(rename_all = "camelCase")]
        struct Endpoint<'a> {
            schema_version: u8,
            label: &'a str,
            message: String,
            color: &'a str,
        }
        let e = Endpoint {
            schema_version: 1,
            label: &self.label,
            message: self.message(),
            color: color(self.grade).trim_start_matches('#'),
        };
        let json = serde_json::to_string(&e).expect("badge JSON serializes");
        format!("{json}\n")
    }
}
