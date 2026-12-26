//! Stage S4: run one MCP server (or any command) under a Docker-free sandbox (ADR 0008, 0011).
//!
//! Windows backend: a Job Object with memory, CPU-time and process-count limits, the whole
//! tree killed at the end, a scrubbed environment, a throwaway working directory, and the S2
//! policy decided on launch and on every process the command starts. No filesystem or
//! network isolation: the child runs as the same user.
//!
//! Linux backend (64-bit x86 and ARM): every process of the tree is traced, so the same limits
//! and the same policy decisions apply; see ADR 0011 for where it differs.

#[cfg(all(
    target_os = "linux",
    any(target_arch = "x86_64", target_arch = "aarch64")
))]
mod linux;
#[cfg(windows)]
mod windows;

use crate::policy::{Decision, PolicySet, Request, Uid, Val};
use crate::scan::{server_map, strip_jsonc};
use serde::Serialize;
use serde_json::Value;
use std::collections::BTreeMap;
use std::fmt;
use std::path::{Path, PathBuf};

/// JSON schema id of [`SandboxReport::to_json`].
pub const SCHEMA: &str = "agent-auditor.sandbox.v1";
/// Bytes kept of stdout and of stderr; the rest is dropped and flagged.
pub const OUTPUT_CAP: usize = 65536;
/// Backend compiled into this build.
pub const BACKEND: &str = if cfg!(windows) {
    "windows-job-object"
} else if cfg!(all(
    target_os = "linux",
    any(target_arch = "x86_64", target_arch = "aarch64")
)) {
    "linux-ptrace-rlimit"
} else {
    "unsupported"
};

/// Host variables copied into the child environment (X6).
#[cfg(not(target_os = "linux"))]
pub const BASE_ENV: &[&str] = &[
    "SystemRoot",
    "SystemDrive",
    "windir",
    "ComSpec",
    "PATHEXT",
    "PATH",
    "NUMBER_OF_PROCESSORS",
    "PROCESSOR_ARCHITECTURE",
    "OS",
];
/// Host variables copied into the child environment (X6).
#[cfg(target_os = "linux")]
pub const BASE_ENV: &[&str] = &["PATH", "LANG", "LC_ALL", "LC_CTYPE", "TZ"];

/// Resource limits of one run; every value is at least 1.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
pub struct Limits {
    pub memory_mb: u64,
    pub cpu_seconds: u64,
    pub processes: u32,
    pub timeout_seconds: u64,
}

impl Default for Limits {
    fn default() -> Limits {
        Limits {
            memory_mb: 512,
            cpu_seconds: 30,
            processes: 16,
            timeout_seconds: 60,
        }
    }
}

/// What to run and how: command line, environment, working directory and stdin.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Spec {
    /// Server name used in policy requests and the report.
    pub server: String,
    /// Policy principal: the config file path, or `cli`.
    pub client: String,
    pub command: String,
    pub args: Vec<String>,
    /// The config server's `url` (policy attribute only).
    pub url: String,
    /// Variables set after the base environment and `inherit_env`; later wins.
    pub env: Vec<(String, String)>,
    /// Host variables copied as they are.
    pub inherit_env: Vec<String>,
    /// Working directory kept after the run; `None` = fresh temp dir, removed after.
    pub cwd: Option<PathBuf>,
    pub stdin: Vec<u8>,
}

impl Spec {
    /// A command-line spec: server named by the command's file stem, client `cli`.
    pub fn command(program: impl Into<String>, args: &[&str]) -> Spec {
        let command = program.into();
        Spec {
            server: file_stem(&command),
            client: "cli".to_string(),
            args: args.iter().map(|a| a.to_string()).collect(),
            command,
            url: String::new(),
            env: Vec::new(),
            inherit_env: Vec::new(),
            cwd: None,
            stdin: Vec::new(),
        }
    }
}

fn file_stem(command: &str) -> String {
    let name = command.rsplit(['/', '\\']).next().unwrap_or(command);
    Path::new(name)
        .file_stem()
        .map(|s| s.to_string_lossy().into_owned())
        .unwrap_or_else(|| name.to_string())
}

/// Lower-case file name of a path, `""` for an empty path.
pub(crate) fn image_name(path: &str) -> String {
    path.rsplit(['/', '\\']).next().unwrap_or("").to_lowercase()
}

/// Builds a spec from server `name` of a K1 MCP client config (same parsing as `scan`).
pub fn spec_from_config(path: &str, text: &str, name: &str) -> Result<Spec, SandboxError> {
    let value: Value = serde_json::from_str(&strip_jsonc(text))
        .map_err(|e| SandboxError::Config(format!("{path}: invalid JSON: {e}")))?;
    let servers = server_map(&value).ok_or_else(|| {
        SandboxError::Config(format!("{path}: no MCP server map (mcpServers, servers)"))
    })?;
    let server = servers
        .get(name)
        .ok_or_else(|| SandboxError::Config(format!("{path}: no server named '{name}'")))?;
    let text_of = |k: &str| server.get(k).and_then(Value::as_str).unwrap_or("");
    let command = text_of("command");
    if command.is_empty() {
        return Err(SandboxError::Config(format!(
            "{path}: server '{name}' has no command (remote servers cannot be sandboxed)"
        )));
    }
    let args = server
        .get("args")
        .and_then(Value::as_array)
        .map(|a| {
            a.iter()
                .filter_map(Value::as_str)
                .map(String::from)
                .collect()
        })
        .unwrap_or_default();
    let env = server
        .get("env")
        .and_then(Value::as_object)
        .map(|m| {
            m.iter()
                .map(|(k, v)| {
                    let v = v
                        .as_str()
                        .map(String::from)
                        .unwrap_or_else(|| v.to_string());
                    (k.clone(), v)
                })
                .collect()
        })
        .unwrap_or_default();
    let url = if text_of("url").is_empty() {
        text_of("serverUrl")
    } else {
        text_of("url")
    };
    Ok(Spec {
        server: name.to_string(),
        client: path.to_string(),
        command: command.to_string(),
        args,
        url: url.to_string(),
        env,
        inherit_env: Vec::new(),
        cwd: None,
        stdin: Vec::new(),
    })
}

/// How the run ended; the first event seen wins.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "kebab-case")]
pub enum Outcome {
    Exited,
    Timeout,
    MemoryLimit,
    CpuLimit,
    ProcessLimit,
    PolicyDenied,
    PolicyViolation,
}

impl Outcome {
    pub fn as_str(self) -> &'static str {
        match self {
            Outcome::Exited => "exited",
            Outcome::Timeout => "timeout",
            Outcome::MemoryLimit => "memory-limit",
            Outcome::CpuLimit => "cpu-limit",
            Outcome::ProcessLimit => "process-limit",
            Outcome::PolicyDenied => "policy-denied",
            Outcome::PolicyViolation => "policy-violation",
        }
    }
}

/// Resources the job used.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize)]
pub struct Usage {
    pub peak_memory_mb: u64,
    pub cpu_ms: u64,
    pub processes: u32,
    pub elapsed_ms: u64,
}

/// One policy denial: `run_server` on launch or `spawn_process` later.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct Violation {
    pub action: String,
    pub image: String,
    pub reasons: Vec<String>,
}

/// The result of one run.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SandboxReport {
    pub server: String,
    pub command: Vec<String>,
    pub limits: Limits,
    pub outcome: Outcome,
    /// `None` when the sandbox killed the command or never started it.
    pub exit_code: Option<i32>,
    pub usage: Usage,
    pub violations: Vec<Violation>,
    pub stdout: String,
    pub stderr: String,
    pub stdout_truncated: bool,
    pub stderr_truncated: bool,
}

#[derive(Serialize)]
struct Json<'a> {
    schema: &'static str,
    tool_version: &'static str,
    backend: &'static str,
    server: &'a str,
    command: &'a [String],
    limits: &'a Limits,
    outcome: Outcome,
    exit_code: Option<i32>,
    passed: bool,
    usage: &'a Usage,
    violations: &'a [Violation],
    stdout: &'a str,
    stderr: &'a str,
    stdout_truncated: bool,
    stderr_truncated: bool,
}

impl SandboxReport {
    fn new(spec: &Spec, limits: &Limits) -> SandboxReport {
        let mut command = vec![spec.command.clone()];
        command.extend(spec.args.iter().cloned());
        SandboxReport {
            server: spec.server.clone(),
            command,
            limits: *limits,
            outcome: Outcome::Exited,
            exit_code: None,
            usage: Usage::default(),
            violations: Vec::new(),
            stdout: String::new(),
            stderr: String::new(),
            stdout_truncated: false,
            stderr_truncated: false,
        }
    }

    /// True only when the command exited 0 with no limit or policy hit.
    pub fn passed(&self) -> bool {
        self.outcome == Outcome::Exited && self.exit_code == Some(0)
    }

    /// `agent-auditor.sandbox.v1` JSON, pretty-printed, ending in a newline.
    pub fn to_json(&self) -> String {
        let j = Json {
            schema: SCHEMA,
            tool_version: env!("CARGO_PKG_VERSION"),
            backend: BACKEND,
            server: &self.server,
            command: &self.command,
            limits: &self.limits,
            outcome: self.outcome,
            exit_code: self.exit_code,
            passed: self.passed(),
            usage: &self.usage,
            violations: &self.violations,
            stdout: &self.stdout,
            stderr: &self.stderr,
            stdout_truncated: self.stdout_truncated,
            stderr_truncated: self.stderr_truncated,
        };
        let mut s = serde_json::to_string_pretty(&j).expect("sandbox report serializes");
        s.push('\n');
        s
    }

    /// Human report: outcome line, limits, usage, violations, then stdout and stderr.
    pub fn to_text(&self) -> String {
        let code = match self.exit_code {
            Some(c) => format!("exit code {c}"),
            None => "no exit code".to_string(),
        };
        let verdict = if self.passed() { "pass" } else { "fail" };
        let l = &self.limits;
        let u = &self.usage;
        let mut s = format!(
            "sandbox: {} ({code}, {verdict}) server '{}' backend {BACKEND}\n\
             limits: memory {} MB, cpu {} s, processes {}, timeout {} s\n\
             usage: peak memory {} MB, cpu {} ms, processes {}, elapsed {} ms\n",
            self.outcome.as_str(),
            self.server,
            l.memory_mb,
            l.cpu_seconds,
            l.processes,
            l.timeout_seconds,
            u.peak_memory_mb,
            u.cpu_ms,
            u.processes,
            u.elapsed_ms,
        );
        for v in &self.violations {
            s.push_str(&format!(
                "violation: {} '{}' denied by {}\n",
                v.action,
                v.image,
                if v.reasons.is_empty() {
                    "default deny".to_string()
                } else {
                    v.reasons.join(", ")
                }
            ));
        }
        for (name, body, cut) in [
            ("stdout", &self.stdout, self.stdout_truncated),
            ("stderr", &self.stderr, self.stderr_truncated),
        ] {
            let note = if cut { ", truncated" } else { "" };
            s.push_str(&format!("--- {name} ({} bytes{note})\n", body.len()));
            s.push_str(body);
            if !body.is_empty() && !body.ends_with('\n') {
                s.push('\n');
            }
        }
        s
    }
}

/// Why the sandbox could not run the command (CLI exit 3).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SandboxError {
    /// The command could not be started (not found, not executable).
    Launch(String),
    /// The config file or server is unusable.
    Config(String),
    /// No backend on this platform.
    Unsupported(String),
    /// An OS call failed.
    Os(String),
}

impl fmt::Display for SandboxError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            SandboxError::Launch(m) => write!(f, "cannot start command: {m}"),
            SandboxError::Config(m) => write!(f, "config: {m}"),
            SandboxError::Unsupported(m) => write!(f, "{m}"),
            SandboxError::Os(m) => write!(f, "OS call failed: {m}"),
        }
    }
}

impl std::error::Error for SandboxError {}

/// Runs `spec` under `limits`; with a policy, launch and every later process are decided.
pub fn run(
    spec: &Spec,
    limits: &Limits,
    policy: Option<&PolicySet>,
) -> Result<SandboxReport, SandboxError> {
    if BACKEND == "unsupported" {
        return Err(SandboxError::Unsupported(
            "sandbox: no backend on this platform; only Windows and 64-bit Linux ship \
             (ADR 0008 and ADR 0011)"
                .to_string(),
        ));
    }
    let mut report = SandboxReport::new(spec, limits);
    if let Some(p) = policy {
        let resp = p.authorize(&launch_request(spec));
        if resp.decision == Decision::Deny {
            report.outcome = Outcome::PolicyDenied;
            report.violations.push(Violation {
                action: "run_server".to_string(),
                image: image_name(&spec.command),
                reasons: resp.reasons,
            });
            return Ok(report);
        }
    }
    #[cfg(windows)]
    windows::run(spec, limits, policy, &mut report)?;
    #[cfg(all(
        target_os = "linux",
        any(target_arch = "x86_64", target_arch = "aarch64")
    ))]
    linux::run(spec, limits, policy, &mut report)?;
    Ok(report)
}

/// `Client::"<client>"`, `Action::"run_server"`, `Server::"<name>"` with the S2 server attributes.
fn launch_request(spec: &Spec) -> Request {
    let server = Uid::new("Server", spec.server.as_str());
    let mut req = Request::new(
        Uid::new("Client", spec.client.as_str()),
        Uid::new("Action", "run_server"),
        server.clone(),
        BTreeMap::new(),
    );
    let mut attrs = BTreeMap::new();
    attrs.insert("command".to_string(), Val::Str(spec.command.clone()));
    attrs.insert(
        "args".to_string(),
        Val::str_set(spec.args.iter().map(String::as_str)),
    );
    attrs.insert("url".to_string(), Val::Str(spec.url.clone()));
    attrs.insert(
        "env_keys".to_string(),
        Val::str_set(spec.env.iter().map(|(k, _)| k.as_str())),
    );
    req.add_entity(server, attrs);
    req
}

/// `Server::"<name>"`, `Action::"spawn_process"`, `Process::"<image>"` with `image` and `path`.
#[cfg_attr(not(any(windows, target_os = "linux")), allow(dead_code))]
pub(crate) fn spawn_request(server: &str, image: &str, path: &str) -> Request {
    let process = Uid::new("Process", image);
    let mut req = Request::new(
        Uid::new("Server", server),
        Uid::new("Action", "spawn_process"),
        process.clone(),
        BTreeMap::new(),
    );
    let mut attrs = BTreeMap::new();
    attrs.insert("image".to_string(), Val::Str(image.to_string()));
    attrs.insert("path".to_string(), Val::Str(path.to_string()));
    req.add_entity(process, attrs);
    req
}

/// Keeps the first [`OUTPUT_CAP`] bytes, decoded lossy UTF-8, and whether bytes were dropped.
#[cfg_attr(not(any(windows, target_os = "linux")), allow(dead_code))]
pub(crate) fn capped(bytes: &[u8], total: usize) -> (String, bool) {
    let keep = &bytes[..bytes.len().min(OUTPUT_CAP)];
    (
        String::from_utf8_lossy(keep).into_owned(),
        total > OUTPUT_CAP,
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn stem_and_image() {
        assert_eq!(file_stem(r"C:\x\node.exe"), "node");
        assert_eq!(file_stem("/usr/bin/npx"), "npx");
        assert_eq!(file_stem("uvx"), "uvx");
        assert_eq!(image_name(r"C:\Windows\System32\CMD.EXE"), "cmd.exe");
        assert_eq!(image_name(""), "");
    }

    #[test]
    fn capped_flags_overflow() {
        assert_eq!(capped(b"abc", 3), ("abc".to_string(), false));
        let big = vec![b'x'; OUTPUT_CAP + 5];
        let (s, cut) = capped(&big, big.len());
        assert_eq!(s.len(), OUTPUT_CAP);
        assert!(cut);
    }
}
