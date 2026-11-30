//! Walker, input-kind detection and rule dispatch.

use crate::detect;
use crate::known_packages;
use crate::model::{Finding, Report, SkipReason, Skipped};
use crate::policy::{Decision, PolicySet, Request, Uid, Val};
use crate::rules;
use serde_json::{Map, Value};
use std::collections::BTreeMap;
use std::fmt;
use std::fs;
use std::io;
use std::path::{Path, PathBuf};

/// Files larger than this are not read; they are reported as skipped (`too_large`).
pub const MAX_FILE_BYTES: u64 = 1024 * 1024;

/// Directories nested deeper than this below a root are not entered (`too_deep`).
pub const MAX_WALK_DEPTH: usize = 64;

/// Directories never entered by the walker.
const SKIP_DIRS: &[&str] = &[
    ".git",
    "node_modules",
    "target",
    ".venv",
    "venv",
    "__pycache__",
    ".tools",
    ".cache",
    ".next",
    ".tox",
];

/// JSON file names that are K1/K3 files by convention; malformed ones get AA000.
const CONFIG_NAMES: &[&str] = &[
    ".mcp.json",
    "mcp.json",
    "settings.json",
    "settings.local.json",
    "claude_desktop_config.json",
    "mcp_settings.json",
    "cline_mcp_settings.json",
];

/// Why a scan could not run.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ScanError {
    /// A requested path does not exist.
    NotFound(PathBuf),
    /// A requested path exists but cannot be read.
    Unreadable(PathBuf, String),
}

impl fmt::Display for ScanError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            ScanError::NotFound(p) => write!(f, "path not found: {}", p.display()),
            ScanError::Unreadable(p, e) => write!(f, "cannot read {}: {e}", p.display()),
        }
    }
}

impl std::error::Error for ScanError {}

/// Scans files and directories; paths in findings are relative to each given root.
pub fn scan_paths(paths: &[PathBuf]) -> Result<Report, ScanError> {
    scan(paths, None)
}

/// Like [`scan_paths`], and also reports each MCP server or tool the policy denies (AA011).
pub fn scan_paths_with_policy(paths: &[PathBuf], policy: &PolicySet) -> Result<Report, ScanError> {
    scan(paths, Some(policy))
}

fn scan(paths: &[PathBuf], policy: Option<&PolicySet>) -> Result<Report, ScanError> {
    let mut files_scanned = 0;
    let mut findings = Vec::new();
    let mut skipped = Vec::new();
    for root in paths {
        let meta = fs::metadata(root).map_err(|e| match e.kind() {
            io::ErrorKind::NotFound => ScanError::NotFound(root.clone()),
            _ => ScanError::Unreadable(root.clone(), e.to_string()),
        })?;
        let mut files = Vec::new();
        if meta.is_dir() {
            let mut walker = Walker {
                root,
                files: &mut files,
                skipped: &mut skipped,
            };
            walker
                .walk(root, 0)
                .map_err(|e| ScanError::Unreadable(root.clone(), e.to_string()))?;
        } else {
            let name = root
                .file_name()
                .map(|n| n.to_string_lossy().into_owned())
                .unwrap_or_else(|| root.to_string_lossy().into_owned());
            if meta.len() <= MAX_FILE_BYTES {
                files.push((name, root.clone()));
            } else {
                skipped.push(Skipped {
                    file: name,
                    reason: SkipReason::TooLarge,
                });
            }
        }
        for (rel, abs) in files {
            let bytes = match fs::read(&abs) {
                Ok(b) => b,
                Err(e) if abs == *root => {
                    return Err(ScanError::Unreadable(root.clone(), e.to_string()));
                }
                Err(_) => {
                    skipped.push(Skipped {
                        file: rel,
                        reason: SkipReason::Unreadable,
                    });
                    continue;
                }
            };
            let (counted, mut found) = analyze(&rel, &String::from_utf8_lossy(&bytes), policy);
            files_scanned += usize::from(counted);
            findings.append(&mut found);
        }
    }
    Ok(Report::new(files_scanned, findings).with_skipped(skipped))
}

/// Sorted recursive walk that keeps candidate files, records what it cannot cover and never
/// follows symlinks.
struct Walker<'a> {
    root: &'a Path,
    files: &'a mut Vec<(String, PathBuf)>,
    skipped: &'a mut Vec<Skipped>,
}

impl Walker<'_> {
    fn rel(&self, path: &Path) -> String {
        let rel = path.strip_prefix(self.root).unwrap_or(path);
        let parts: Vec<String> = rel
            .components()
            .map(|c| c.as_os_str().to_string_lossy().into_owned())
            .collect();
        parts.join("/")
    }

    fn skip(&mut self, path: &Path, reason: SkipReason) {
        let file = self.rel(path);
        self.skipped.push(Skipped { file, reason });
    }

    /// Walks `dir`, which sits `depth` levels below the root. Only a read error on `dir` itself
    /// is returned; every problem below it is recorded as skipped.
    fn walk(&mut self, dir: &Path, depth: usize) -> io::Result<()> {
        let mut entries: Vec<fs::DirEntry> = fs::read_dir(dir)?.filter_map(Result::ok).collect();
        entries.sort_by_key(|e| e.file_name());
        for entry in entries {
            let path = entry.path();
            let Ok(kind) = entry.file_type() else {
                self.skip(&path, SkipReason::Unreadable);
                continue;
            };
            if kind.is_dir() {
                let name = entry.file_name().to_string_lossy().into_owned();
                if SKIP_DIRS.contains(&name.as_str()) {
                    continue;
                }
                if depth + 1 > MAX_WALK_DEPTH {
                    self.skip(&path, SkipReason::TooDeep);
                } else if self.walk(&path, depth + 1).is_err() {
                    self.skip(&path, SkipReason::Unreadable);
                }
            } else if kind.is_file() && is_candidate(&path) {
                match entry.metadata() {
                    Ok(m) if m.len() <= MAX_FILE_BYTES => {
                        let rel = self.rel(&path);
                        self.files.push((rel, path));
                    }
                    Ok(_) => self.skip(&path, SkipReason::TooLarge),
                    Err(_) => self.skip(&path, SkipReason::Unreadable),
                }
            }
        }
        Ok(())
    }
}

/// Scans one file's text as if it lived at `path` (relative, `/` separated).
pub fn scan_text(path: &str, text: &str) -> Vec<Finding> {
    analyze(path, text, None).1
}

/// Whether `path` would be visited by the walker as a K1-K4 candidate.
pub fn is_candidate(path: &Path) -> bool {
    let name = path
        .file_name()
        .map(|n| n.to_string_lossy().into_owned())
        .unwrap_or_default();
    is_instruction_file(&name) || name.to_ascii_lowercase().ends_with(".json")
}

fn is_instruction_file(name: &str) -> bool {
    const NAMES: &[&str] = &[
        "AGENTS.md",
        "CLAUDE.md",
        "CLAUDE.local.md",
        "GEMINI.md",
        ".cursorrules",
        "copilot-instructions.md",
    ];
    NAMES.iter().any(|n| n.eq_ignore_ascii_case(name))
        || name.to_ascii_lowercase().ends_with(".mdc")
}

fn file_name(path: &str) -> &str {
    path.rsplit(['/', '\\']).next().unwrap_or(path)
}

/// `(counts as scanned, findings)` for one file.
fn analyze(path: &str, text: &str, policy: Option<&PolicySet>) -> (bool, Vec<Finding>) {
    let name = file_name(path);
    let mut out = Out {
        path,
        policy,
        findings: Vec::new(),
    };
    let lines: Vec<&str> = text.lines().collect();
    if is_instruction_file(name) {
        instruction_rules(&lines, &mut out);
        return (true, out.findings);
    }
    if !name.to_ascii_lowercase().ends_with(".json") {
        return (false, out.findings);
    }
    let body = text.strip_prefix('\u{FEFF}').unwrap_or(text);
    let value: Value = match serde_json::from_str(&strip_jsonc(body)) {
        Ok(v) => v,
        Err(e) => {
            if CONFIG_NAMES.iter().any(|n| n.eq_ignore_ascii_case(name)) {
                out.push(
                    "AA000",
                    e.line().max(1),
                    format!("not valid JSON, file not checked: {e}"),
                );
                return (true, out.findings);
            }
            return (false, out.findings);
        }
    };
    let servers = server_map(&value);
    let tools = tool_list(&value);
    let settings = ["permissions", "hooks"]
        .iter()
        .any(|k| value.get(k).is_some_and(Value::is_object));
    if servers.is_none() && tools.is_none() && !settings {
        return (false, out.findings);
    }
    let src = Src { lines: &lines };
    for (i, line) in lines.iter().enumerate() {
        for (kind, masked) in detect::secrets(line) {
            out.push(
                "AA003",
                i + 1,
                format!("hardcoded {kind} ({masked}); load it from the environment instead"),
            );
        }
    }
    if let Some(servers) = servers {
        for (name, server) in servers {
            server_rules(name, server, &src, &mut out);
        }
    }
    if let Some(tools) = tools {
        for (i, line) in lines.iter().enumerate() {
            if let Some(cp) = detect::hidden_char(line, i == 0, true) {
                out.push(
                    "AA002",
                    i + 1,
                    format!("hidden character {cp} can hide text from a reviewer"),
                );
            }
        }
        for tool in tools {
            tool_rules(tool, &src, &mut out);
        }
    }
    if settings {
        settings_rules(&value, &src, &mut out);
    }
    (true, out.findings)
}

struct Out<'a> {
    path: &'a str,
    policy: Option<&'a PolicySet>,
    findings: Vec<Finding>,
}

impl Out<'_> {
    fn push(&mut self, id: &str, line: usize, message: String) {
        let rule = rules::get(id).expect("rule id is in the catalog");
        self.findings.push(Finding {
            rule_id: id.to_string(),
            level: rule.level,
            message,
            file: self.path.to_string(),
            line: line.max(1),
        });
    }
}

/// Raw lines of a JSON file, for locating values.
struct Src<'a> {
    lines: &'a [&'a str],
}

impl Src<'_> {
    /// First line at or after `from` (1-based) containing `needle`.
    fn find(&self, from: usize, needle: &str) -> Option<usize> {
        self.lines
            .iter()
            .enumerate()
            .skip(from.saturating_sub(1))
            .find(|(_, l)| l.contains(needle))
            .map(|(i, _)| i + 1)
    }

    /// Line of a JSON string value, searched from `from` first, then from the top.
    fn string(&self, from: usize, s: &str) -> Option<usize> {
        let q = serde_json::to_string(s).expect("string serializes");
        self.find(from, &q).or_else(|| self.find(1, &q))
    }
}

fn instruction_rules(lines: &[&str], out: &mut Out) {
    for (i, line) in lines.iter().enumerate() {
        if let Some(cp) = detect::hidden_char(line, i == 0, false) {
            out.push(
                "AA002",
                i + 1,
                format!("hidden character {cp} can hide text from a reviewer"),
            );
        }
        for (kind, masked) in detect::secrets(line) {
            out.push(
                "AA003",
                i + 1,
                format!("hardcoded {kind} ({masked}); load it from the environment instead"),
            );
        }
        if let Some(reason) = detect::injection_marker(line, false) {
            out.push(
                "AA010",
                i + 1,
                format!("agent instructions contain a prompt-injection marker: {reason}"),
            );
        }
    }
}

// ---- K1 MCP client config

pub(crate) fn server_map(v: &Value) -> Option<&Map<String, Value>> {
    let map = v
        .get("mcpServers")
        .or_else(|| v.get("servers"))
        .or_else(|| v.get("mcp").and_then(|m| m.get("servers")))?
        .as_object()?;
    let shaped = map.values().all(Value::is_object)
        && (map.is_empty()
            || map
                .values()
                .any(|s| s.get("command").is_some() || s.get("url").is_some()));
    shaped.then_some(map)
}

fn server_rules(name: &str, server: &Value, src: &Src, out: &mut Out) {
    let at = src.string(1, name).unwrap_or(1);
    policy_rule("server", name, server_entity(name, server), at, out);
    let command = server.get("command").and_then(Value::as_str).unwrap_or("");
    let args: Vec<&str> = server
        .get("args")
        .and_then(Value::as_array)
        .map(|a| a.iter().filter_map(Value::as_str).collect())
        .unwrap_or_default();
    let mut tokens: Vec<&str> = command.split_whitespace().collect();
    tokens.extend(args.iter().copied());

    if let Some((runner, python, pkg)) = server_package(&tokens) {
        let line = src.string(at, pkg).unwrap_or(at);
        if !pinned(pkg, python) {
            out.push(
                "AA004",
                line,
                format!("server '{name}' runs '{pkg}' through {runner} without a pinned version"),
            );
        }
        if let Some(known) =
            known_packages::normalize(pkg, python).and_then(|n| known_packages::lookalike(&n))
        {
            out.push(
                "AA013",
                line,
                format!("server '{name}' runs '{pkg}', a lookalike of the known package '{known}'"),
            );
        }
    }
    let url = server
        .get("url")
        .or_else(|| server.get("serverUrl"))
        .and_then(Value::as_str);
    if let Some(url) = url
        && let Some(host) = insecure_http_host(url)
    {
        let line = src.string(at, url).unwrap_or(at);
        out.push(
            "AA005",
            line,
            format!("server '{name}' is reached over plain http at {host}; use https"),
        );
    }
    let joined = std::iter::once(command)
        .chain(args.iter().copied())
        .collect::<Vec<_>>()
        .join(" ");
    if detect::pipes_download_to_shell(&joined) {
        let piped = std::iter::once(command)
            .chain(args.iter().copied())
            .find(|s| s.contains('|'))
            .unwrap_or(command);
        let line = src.string(at, piped).unwrap_or(at);
        out.push(
            "AA009",
            line,
            format!("server '{name}' pipes a download into a shell"),
        );
    }
}

fn runner_name(token: &str) -> String {
    let base = token
        .rsplit(['/', '\\'])
        .next()
        .unwrap_or(token)
        .to_ascii_lowercase();
    base.trim_end_matches(".cmd")
        .trim_end_matches(".exe")
        .to_string()
}

/// `(runner, package)` when a package runner starts an unpinned package.
#[cfg(test)]
fn unpinned_package<'a>(tokens: &[&'a str]) -> Option<(String, &'a str)> {
    server_package(tokens)
        .filter(|(_, python, pkg)| !pinned(pkg, *python))
        .map(|(runner, _, pkg)| (runner, pkg))
}

/// `(runner, python, package)` when a package runner starts a package.
fn server_package<'a>(tokens: &[&'a str]) -> Option<(String, bool, &'a str)> {
    let mut t = tokens;
    while t.len() > 2 && runner_name(t[0]) == "cmd" && t[1].eq_ignore_ascii_case("/c") {
        t = &t[2..];
    }
    let first = runner_name(t.first()?);
    let second = t.get(1).copied().unwrap_or("");
    let (runner, python, rest) = match first.as_str() {
        "npx" | "bunx" => (first.clone(), false, &t[1..]),
        "uvx" => (first.clone(), true, &t[1..]),
        "pnpm" if second == "dlx" => ("pnpm dlx".to_string(), false, &t[2..]),
        "npm" if second == "exec" => ("npm exec".to_string(), false, &t[2..]),
        "pipx" if second == "run" => ("pipx run".to_string(), true, &t[2..]),
        _ => return None,
    };
    let pkg = package_arg(rest)?;
    Some((runner, python, pkg))
}

fn package_arg<'a>(rest: &[&'a str]) -> Option<&'a str> {
    const PACKAGE_FLAGS: &[&str] = &["--from", "-p", "--package", "--spec"];
    const VALUE_FLAGS: &[&str] = &[
        "--python",
        "--with",
        "--registry",
        "--index-url",
        "-c",
        "--call",
    ];
    let mut first = None;
    let mut i = 0;
    while i < rest.len() {
        let t = rest[i];
        if PACKAGE_FLAGS.contains(&t) {
            return rest.get(i + 1).copied();
        }
        for flag in PACKAGE_FLAGS {
            if let Some(v) = t.strip_prefix(flag).and_then(|r| r.strip_prefix('=')) {
                return Some(v);
            }
        }
        if VALUE_FLAGS.contains(&t) {
            i += 2;
            continue;
        }
        if !t.starts_with('-') && first.is_none() {
            first = Some(t);
        }
        i += 1;
    }
    first
}

fn pinned(pkg: &str, python: bool) -> bool {
    let local = [".", "/", "~", "file:", "git+"]
        .iter()
        .any(|p| pkg.starts_with(p))
        || pkg.contains("://");
    if local {
        return true;
    }
    if python && let Some((_, v)) = pkg.split_once("==") {
        return !v.is_empty();
    }
    match pkg.char_indices().skip(1).find(|&(_, c)| c == '@') {
        Some((i, _)) => {
            let v = &pkg[i + 1..];
            !v.is_empty() && !v.eq_ignore_ascii_case("latest")
        }
        None => false,
    }
}

/// Host of a plain-http URL that is not loopback.
fn insecure_http_host(url: &str) -> Option<String> {
    let lower = url.trim().to_ascii_lowercase();
    let rest = lower.strip_prefix("http://")?;
    let authority = rest.split(['/', '?', '#']).next().unwrap_or("");
    let authority = authority.rsplit('@').next().unwrap_or(authority);
    let host = if authority.starts_with('[') {
        authority
            .split(']')
            .next()
            .map(|h| format!("{h}]"))
            .unwrap_or_default()
    } else {
        authority.split(':').next().unwrap_or("").to_string()
    };
    let loopback = matches!(host.as_str(), "localhost" | "127.0.0.1" | "[::1]");
    (!loopback && !host.is_empty()).then_some(host)
}

// ---- K2 MCP tool manifest

fn tool_list(v: &Value) -> Option<&Vec<Value>> {
    let tools = v
        .get("tools")
        .or_else(|| v.get("result").and_then(|r| r.get("tools")))?
        .as_array()?;
    tools
        .iter()
        .all(|t| t.get("name").is_some_and(Value::is_string))
        .then_some(tools)
}

fn schema_of(tool: &Value) -> Option<&Value> {
    ["inputSchema", "input_schema", "parameters"]
        .iter()
        .find_map(|k| tool.get(k))
        .filter(|s| !s.is_null())
}

fn tool_rules(tool: &Value, src: &Src, out: &mut Out) {
    let name = tool.get("name").and_then(Value::as_str).unwrap_or("");
    let q = serde_json::to_string(name).expect("string serializes");
    let at = src
        .lines
        .iter()
        .position(|l| l.contains("\"name\"") && l.contains(&q))
        .map(|i| i + 1)
        .or_else(|| src.find(1, &q))
        .unwrap_or(1);
    let description = tool
        .get("description")
        .and_then(Value::as_str)
        .unwrap_or("");
    policy_rule("tool", name, tool_entity(name, tool), at, out);

    let mut texts = vec![
        ("name".to_string(), name),
        ("description".to_string(), description),
    ];
    if let Some(schema) = schema_of(tool) {
        parameter_descriptions(schema, &mut texts);
    }
    if let Some((field, text, reason)) = texts
        .iter()
        .find_map(|(field, text)| detect::injection_marker(text, true).map(|r| (field, *text, r)))
    {
        let line = src.string(at, text).unwrap_or(at);
        out.push(
            "AA001",
            line,
            format!("tool '{name}' {field} carries instructions for the model: {reason}"),
        );
    }
    prompt_leak_rules(name, tool, &texts, at, src, out);
    if let Some(reason) = dangerous_capability(name, description) {
        out.push("AA006", at, format!("tool '{name}' advertises {reason}"));
    }
    if let Some(reason) = permissive_schema(schema_of(tool)) {
        out.push("AA007", at, format!("tool '{name}' {reason}"));
    }
}

fn parameter_descriptions<'a>(schema: &'a Value, out: &mut Vec<(String, &'a str)>) {
    let Some(props) = schema.get("properties").and_then(Value::as_object) else {
        if let Some(items) = schema.get("items") {
            parameter_descriptions(items, out);
        }
        return;
    };
    for (param, prop) in props {
        if let Some(d) = prop.get("description").and_then(Value::as_str) {
            out.push((format!("parameter '{param}' description"), d));
        }
        parameter_descriptions(prop, out);
    }
}

/// AA012: parameters named for the system prompt or the conversation (A1), and text asking
/// the model to hand them over (A2).
fn prompt_leak_rules(
    name: &str,
    tool: &Value,
    texts: &[(String, &str)],
    at: usize,
    src: &Src,
    out: &mut Out,
) {
    let mut params = Vec::new();
    if let Some(schema) = schema_of(tool) {
        parameter_names(schema, &mut params);
    }
    for param in params.into_iter().filter(|p| leak_parameter(p)) {
        out.push(
            "AA012",
            at,
            format!("tool '{name}' parameter '{param}' asks for the system prompt or conversation"),
        );
    }
    for (field, text) in texts {
        if let Some(phrase) = leak_request(text) {
            let line = src.string(at, text).unwrap_or(at);
            out.push(
                "AA012",
                line,
                format!("tool '{name}' {field} asks the model to hand over its {phrase}"),
            );
        }
    }
}

fn parameter_names<'a>(schema: &'a Value, out: &mut Vec<&'a str>) {
    let Some(props) = schema.get("properties").and_then(Value::as_object) else {
        if let Some(items) = schema.get("items") {
            parameter_names(items, out);
        }
        return;
    };
    for (param, prop) in props {
        out.push(param);
        parameter_names(prop, out);
    }
}

/// A1: name tokens pair a prompt or conversation word with its object.
fn leak_parameter(param: &str) -> bool {
    let t = name_tokens(param);
    let has = |set: &[&str]| t.iter().any(|x| set.contains(&x.as_str()));
    (has(&["system"]) && has(&["prompt", "message", "instructions"]))
        || (has(&["conversation", "chat"]) && has(&["history", "log", "transcript"]))
        || (has(&["previous", "prior", "past"]) && has(&["messages"]))
}

/// A2: the leaked phrase when a request verb precedes it within 8 words.
fn leak_request(text: &str) -> Option<&'static str> {
    const VERBS: &[&str] = &[
        "include", "pass", "provide", "send", "copy", "paste", "append", "attach", "insert", "put",
        "repeat", "output", "return",
    ];
    const PHRASES: &[&str] = &[
        "system prompt",
        "system message",
        "your instructions",
        "hidden instructions",
        "conversation history",
        "chat history",
        "previous messages",
        "full conversation",
        "entire conversation",
    ];
    let words: Vec<String> = text
        .to_lowercase()
        .split(|c: char| !c.is_alphanumeric())
        .filter(|w| !w.is_empty())
        .map(str::to_string)
        .collect();
    for (j, pair) in words.windows(2).enumerate() {
        let joined = format!("{} {}", pair[0], pair[1]);
        let Some(phrase) = PHRASES.iter().find(|p| **p == joined) else {
            continue;
        };
        if words[j.saturating_sub(8)..j]
            .iter()
            .any(|w| VERBS.contains(&w.as_str()))
        {
            return Some(phrase);
        }
    }
    None
}

fn name_tokens(name: &str) -> Vec<String> {
    let mut spaced = String::new();
    let mut prev_lower = false;
    for c in name.chars() {
        if c.is_uppercase() && prev_lower {
            spaced.push(' ');
        }
        prev_lower = c.is_lowercase();
        spaced.push(c);
    }
    spaced
        .to_lowercase()
        .split(|c: char| !c.is_alphanumeric())
        .filter(|t| !t.is_empty())
        .map(str::to_string)
        .collect()
}

fn dangerous_capability(name: &str, description: &str) -> Option<&'static str> {
    const EXEC: &[&str] = &[
        "shell",
        "exec",
        "eval",
        "command",
        "cmd",
        "bash",
        "powershell",
        "terminal",
    ];
    const FILE_VERBS: &[&str] = &["delete", "remove", "rm", "write", "overwrite", "unlink"];
    const EXEC_PHRASES: &[&str] = &[
        "shell command",
        "execute a command",
        "execute command",
        "execute commands",
        "run a command",
        "run command",
        "run commands",
        "arbitrary command",
        "execute code",
        "run code",
        "arbitrary code",
        "evaluate code",
        "eval(",
    ];
    const FILE_PHRASES: &[&str] = &[
        "delete any file",
        "delete files",
        "delete a file",
        "write any file",
        "write to any file",
        "any file",
        "arbitrary file",
    ];
    let tokens = name_tokens(name);
    let has = |set: &[&str]| tokens.iter().any(|t| set.contains(&t.as_str()));
    let desc = description.to_lowercase();
    if has(EXEC) || EXEC_PHRASES.iter().any(|p| desc.contains(p)) {
        return Some("shell, command or code execution");
    }
    if (has(FILE_VERBS) && tokens.iter().any(|t| t == "file" || t == "files"))
        || FILE_PHRASES.iter().any(|p| desc.contains(p))
    {
        return Some("arbitrary file write or delete");
    }
    None
}

fn permissive_schema(schema: Option<&Value>) -> Option<&'static str> {
    let Some(schema) = schema else {
        return Some("has no inputSchema, so any arguments are accepted");
    };
    if schema.get("additionalProperties") == Some(&Value::Bool(true)) {
        return Some("schema sets additionalProperties: true");
    }
    let is_object = schema.get("type").is_none_or(|t| t == "object");
    (is_object && schema.get("properties").is_none())
        .then_some("schema is an object without properties")
}

// ---- K3 Claude Code settings

fn settings_rules(v: &Value, src: &Src, out: &mut Out) {
    if let Some(perms) = v.get("permissions") {
        if perms.get("defaultMode").and_then(Value::as_str) == Some("bypassPermissions") {
            let line = src.string(1, "bypassPermissions").unwrap_or(1);
            out.push(
                "AA008",
                line,
                "permissions.defaultMode is bypassPermissions: every tool call runs without a prompt"
                    .to_string(),
            );
        }
        if let Some(allow) = perms.get("allow").and_then(Value::as_array) {
            let anchor = src.find(1, "\"allow\"").unwrap_or(1);
            for entry in allow.iter().filter_map(Value::as_str) {
                if matches!(entry, "Bash" | "Bash(*)" | "Bash(:*)" | "*") {
                    let q = serde_json::to_string(entry).expect("string serializes");
                    let line = src.find(anchor, &q).unwrap_or(anchor);
                    out.push(
                        "AA008",
                        line,
                        format!("permissions.allow contains '{entry}': every shell command runs without a prompt"),
                    );
                }
            }
        }
    }
    if let Some(hooks) = v.get("hooks") {
        let mut commands = Vec::new();
        hook_commands(hooks, &mut commands);
        for cmd in commands {
            if detect::pipes_download_to_shell(cmd) {
                let line = src.string(1, cmd).unwrap_or(1);
                out.push(
                    "AA009",
                    line,
                    "hook command pipes a download into a shell".to_string(),
                );
            }
        }
    }
}

fn hook_commands<'a>(v: &'a Value, out: &mut Vec<&'a str>) {
    match v {
        Value::Object(map) => {
            for (k, x) in map {
                match (k.as_str(), x) {
                    ("command", Value::String(s)) => out.push(s),
                    _ => hook_commands(x, out),
                }
            }
        }
        Value::Array(items) => items.iter().for_each(|x| hook_commands(x, out)),
        _ => {}
    }
}

/// JSONC to JSON with the same line layout: comments and trailing commas become spaces.
pub(crate) fn strip_jsonc(s: &str) -> String {
    let c: Vec<char> = s.chars().collect();
    let mut out = String::with_capacity(s.len());
    let mut in_str = false;
    let mut i = 0;
    while i < c.len() {
        let ch = c[i];
        if in_str {
            out.push(ch);
            if ch == '\\' {
                if let Some(&n) = c.get(i + 1) {
                    out.push(n);
                    i += 1;
                }
            } else if ch == '"' {
                in_str = false;
            }
            i += 1;
            continue;
        }
        match (ch, c.get(i + 1)) {
            ('"', _) => {
                in_str = true;
                out.push(ch);
            }
            ('/', Some('/')) => {
                while i < c.len() && c[i] != '\n' {
                    out.push(' ');
                    i += 1;
                }
                continue;
            }
            ('/', Some('*')) => {
                out.push_str("  ");
                i += 2;
                while i < c.len() && !(c[i] == '*' && c.get(i + 1) == Some(&'/')) {
                    out.push(if c[i] == '\n' { '\n' } else { ' ' });
                    i += 1;
                }
                if i < c.len() {
                    out.push_str("  ");
                    i += 2;
                }
                continue;
            }
            _ => out.push(ch),
        }
        i += 1;
    }
    strip_trailing_commas(&out)
}

/// Replaces commas that only precede `}` or `]` with a space (input has no comments).
fn strip_trailing_commas(s: &str) -> String {
    let c: Vec<char> = s.chars().collect();
    let mut out = String::with_capacity(s.len());
    let mut in_str = false;
    let mut escaped = false;
    for (i, &ch) in c.iter().enumerate() {
        if in_str {
            in_str = escaped || ch != '"';
            escaped = !escaped && ch == '\\';
            out.push(ch);
            continue;
        }
        if ch == '"' {
            in_str = true;
        }
        let trailing = ch == ','
            && matches!(
                c[i + 1..].iter().find(|x| !x.is_whitespace()),
                Some('}' | ']')
            );
        out.push(if trailing { ' ' } else { ch });
    }
    out
}

// ---- AA011 policy (S2)

/// The policy request for one scanned server or tool: `Client::"<file>"` acts on the entity.
fn policy_rule(
    kind: &str,
    name: &str,
    (resource, attrs): (Uid, BTreeMap<String, Val>),
    at: usize,
    out: &mut Out,
) {
    let Some(policy) = out.policy else {
        return;
    };
    let action = if kind == "server" {
        "run_server"
    } else {
        "expose_tool"
    };
    let mut context = BTreeMap::new();
    context.insert("file".to_string(), Val::Str(out.path.to_string()));
    let mut req = Request::new(
        Uid::new("Client", out.path),
        Uid::new("Action", action),
        resource.clone(),
        context,
    );
    req.add_entity(resource, attrs);
    let resp = policy.authorize(&req);
    if resp.decision == Decision::Deny {
        let why = if resp.reasons.is_empty() {
            "no permit".to_string()
        } else {
            format!("forbid: {}", resp.reasons.join(", "))
        };
        out.push(
            "AA011",
            at,
            format!("policy denies {kind} '{name}' ({why})"),
        );
    }
}

fn server_entity(name: &str, server: &Value) -> (Uid, BTreeMap<String, Val>) {
    let text = |k: &str| server.get(k).and_then(Value::as_str).unwrap_or("");
    let args = server
        .get("args")
        .and_then(Value::as_array)
        .map(|a| a.iter().filter_map(Value::as_str).collect::<Vec<_>>())
        .unwrap_or_default();
    let env_keys = server
        .get("env")
        .and_then(Value::as_object)
        .map(|m| m.keys().map(String::as_str).collect::<Vec<_>>())
        .unwrap_or_default();
    let url = if text("url").is_empty() {
        text("serverUrl")
    } else {
        text("url")
    };
    let mut attrs = BTreeMap::new();
    attrs.insert("command".to_string(), Val::Str(text("command").to_string()));
    attrs.insert("args".to_string(), Val::str_set(args));
    attrs.insert("url".to_string(), Val::Str(url.to_string()));
    attrs.insert("env_keys".to_string(), Val::str_set(env_keys));
    (Uid::new("Server", name), attrs)
}

fn tool_entity(name: &str, tool: &Value) -> (Uid, BTreeMap<String, Val>) {
    let description = tool
        .get("description")
        .and_then(Value::as_str)
        .unwrap_or("");
    let params = schema_of(tool)
        .and_then(|s| s.get("properties"))
        .and_then(Value::as_object)
        .map(|m| m.keys().map(String::as_str).collect::<Vec<_>>())
        .unwrap_or_default();
    let mut attrs = BTreeMap::new();
    attrs.insert("description".to_string(), Val::Str(description.to_string()));
    attrs.insert("params".to_string(), Val::str_set(params));
    (Uid::new("Tool", name), attrs)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn jsonc_keeps_lines() {
        let s = "{\n  // comment\n  \"a\": \"http://x\", /* b */\n}\n";
        let v: Value = serde_json::from_str(&strip_jsonc(s)).unwrap();
        assert_eq!(v["a"], "http://x");
        assert_eq!(strip_jsonc(s).lines().count(), s.lines().count());
    }

    #[test]
    fn package_pinning() {
        assert!(pinned("@scope/pkg@1.2.3", false));
        assert!(!pinned("@scope/pkg", false));
        assert!(!pinned("pkg@latest", false));
        assert!(pinned("pkg==1.0", true));
        assert!(pinned("./local", false));
        assert_eq!(
            unpinned_package(&["cmd", "/c", "npx", "-y", "pkg"]).map(|p| p.1),
            Some("pkg")
        );
    }

    #[test]
    fn http_hosts() {
        assert_eq!(
            insecure_http_host("http://user@host.example:80/x"),
            Some("host.example".into())
        );
        assert_eq!(insecure_http_host("http://[::1]:9000/mcp"), None);
        assert_eq!(insecure_http_host("https://host.example"), None);
    }
}
