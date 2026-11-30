//! Registry (SPEC S5 G7, G8): one deterministic index of the attack and sandbox reports in a folder.

use crate::{attack, sandbox};
use serde::Serialize;
use serde_json::Value;
use std::fmt;
use std::path::Path;

/// JSON schema id of [`Registry::to_json`].
pub const SCHEMA: &str = "agent-auditor.registry.v1";

/// Report files larger than this are refused (1 MiB, the scan file cap).
pub const MAX_REPORT_BYTES: u64 = crate::scan::MAX_FILE_BYTES;

/// Report kind of an entry.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum Kind {
    Attack,
    Sandbox,
}

/// One report in the registry; fields that do not apply to its kind are `None`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct Entry {
    pub id: String,
    pub kind: Kind,
    pub passed: bool,
    pub score: Option<u8>,
    pub grade: Option<char>,
    pub outcome: Option<String>,
    pub server: Option<String>,
    pub findings: Option<usize>,
    pub report_version: Option<String>,
}

/// Entries in file-name byte order, plus the `*.json` files with another schema.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct Registry {
    pub entries: Vec<Entry>,
    pub skipped: Vec<String>,
}

/// Why the registry could not be built; the message names the file.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RegistryError(pub String);

impl fmt::Display for RegistryError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

impl std::error::Error for RegistryError {}

#[derive(Serialize)]
struct Json<'a> {
    schema: &'static str,
    tool_version: &'static str,
    entries: &'a [Entry],
    skipped: &'a [String],
}

impl Registry {
    /// `agent-auditor.registry.v1` JSON, pretty-printed, ending in a newline.
    pub fn to_json(&self) -> String {
        let j = Json {
            schema: SCHEMA,
            tool_version: env!("CARGO_PKG_VERSION"),
            entries: &self.entries,
            skipped: &self.skipped,
        };
        let mut s = serde_json::to_string_pretty(&j).expect("registry JSON serializes");
        s.push('\n');
        s
    }
}

/// Read the `*.json` files directly in `dir` (not recursive), sorted by file name bytes.
pub fn build(dir: &Path) -> Result<Registry, RegistryError> {
    let read = std::fs::read_dir(dir)
        .map_err(|e| RegistryError(format!("cannot read {}: {e}", dir.display())))?;
    let mut files = Vec::new();
    for item in read {
        let item =
            item.map_err(|e| RegistryError(format!("cannot read {}: {e}", dir.display())))?;
        let path = item.path();
        if !path.is_file() || path.extension().and_then(|x| x.to_str()) != Some("json") {
            continue;
        }
        let name = item.file_name().to_string_lossy().into_owned();
        files.push((name, path));
    }
    files.sort_by(|a, b| a.0.as_bytes().cmp(b.0.as_bytes()));

    let mut reg = Registry::default();
    for (name, path) in files {
        let len = std::fs::metadata(&path)
            .map_err(|e| RegistryError(format!("cannot read {name}: {e}")))?
            .len();
        if len > MAX_REPORT_BYTES {
            return Err(RegistryError(format!(
                "{name}: {len} bytes, over the {MAX_REPORT_BYTES}-byte limit for a report"
            )));
        }
        let text = std::fs::read_to_string(&path)
            .map_err(|e| RegistryError(format!("cannot read {name}: {e}")))?;
        let v: Value = serde_json::from_str(&text)
            .map_err(|e| RegistryError(format!("{name}: invalid JSON: {e}")))?;
        let id = name.strip_suffix(".json").unwrap_or(&name).to_string();
        match v.get("schema").and_then(Value::as_str) {
            Some(s) if s == attack::SCHEMA => reg.entries.push(attack_entry(&name, id, &v)?),
            Some(s) if s == sandbox::SCHEMA => reg.entries.push(sandbox_entry(&name, id, &v)?),
            _ => reg.skipped.push(name),
        }
    }
    Ok(reg)
}

fn missing(name: &str, field: &str, want: &str) -> RegistryError {
    RegistryError(format!("{name}: field '{field}' must be {want}"))
}

fn passed(name: &str, v: &Value) -> Result<bool, RegistryError> {
    v.get("passed")
        .and_then(Value::as_bool)
        .ok_or_else(|| missing(name, "passed", "a boolean"))
}

fn version(v: &Value) -> Option<String> {
    v.get("tool_version")
        .and_then(Value::as_str)
        .map(str::to_string)
}

fn attack_entry(name: &str, id: String, v: &Value) -> Result<Entry, RegistryError> {
    let score = v
        .get("score")
        .and_then(Value::as_u64)
        .filter(|s| *s <= 100)
        .ok_or_else(|| missing(name, "score", "an integer 0-100"))? as u8;
    let findings = v
        .get("findings")
        .and_then(Value::as_array)
        .ok_or_else(|| missing(name, "findings", "an array"))?
        .len();
    Ok(Entry {
        id,
        kind: Kind::Attack,
        passed: passed(name, v)?,
        score: Some(score),
        grade: Some(attack::grade(score)),
        outcome: None,
        server: None,
        findings: Some(findings),
        report_version: version(v),
    })
}

fn sandbox_entry(name: &str, id: String, v: &Value) -> Result<Entry, RegistryError> {
    let text = |field: &str| {
        v.get(field)
            .and_then(Value::as_str)
            .map(str::to_string)
            .ok_or_else(|| missing(name, field, "a string"))
    };
    Ok(Entry {
        id,
        kind: Kind::Sandbox,
        passed: passed(name, v)?,
        score: None,
        grade: None,
        outcome: Some(text("outcome")?),
        server: Some(text("server")?),
        findings: None,
        report_version: version(v),
    })
}
