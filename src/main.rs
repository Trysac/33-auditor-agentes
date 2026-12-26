//! `agent-auditor` command line.

use agent_auditor::badge::{self, Badge};
use agent_auditor::model::{Level, Report};
use agent_auditor::policy::{self, Decision, PolicySet, Request, Response};
use agent_auditor::{attack, output, registry, rules, sandbox, sarif, scan};
use serde::Serialize;
use std::path::PathBuf;
use std::process::ExitCode;

/// Schema id of `rules --format json` (ADR 0010).
const RULES_SCHEMA: &str = "agent-auditor.rules.v1";
/// Schema id of each `policy eval` JSON response (ADR 0010).
const POLICY_EVAL_SCHEMA: &str = "agent-auditor.policy-eval.v1";

const USAGE: &str = "\
agent-auditor: security auditor for AI agent configs and MCP servers

Usage:
  agent-auditor scan [OPTIONS] <PATH>...
  agent-auditor attack [OPTIONS] <PATH>...
  agent-auditor rules [--format text|json]
  agent-auditor policy check <POLICY>
  agent-auditor policy eval <POLICY> --request <FILE> [--format json|text]
  agent-auditor sandbox [OPTIONS] -- <COMMAND> [ARGS]...
  agent-auditor sandbox [OPTIONS] --config <FILE> --server <NAME>
  agent-auditor badge [OPTIONS] <PATH>... | --report <FILE>
  agent-auditor registry build <DIR> [--output <FILE>]
  agent-auditor --help | --version

Commands:
  scan    Scan files or directories for risky agent and MCP configuration
  attack  Run the attack probes over a scan and print a 0-100 trust score
  rules   List the rule catalog
  policy  Check a Cedar-subset policy file or evaluate requests against it
  sandbox Run one MCP server or command under a resource-limit sandbox
  badge   Render the trust score as an SVG badge or a shields.io endpoint JSON
  registry
          Index a folder of attack and sandbox reports for the static panel

Run 'agent-auditor <command> --help' for options.

Exit codes: 0 ok, 1 findings at or above --fail-on or skipped files, 2 usage error,
3 cannot read input.
";

const SCAN_USAGE: &str = "\
Scan files or directories for risky agent and MCP configuration.

Usage:
  agent-auditor scan [OPTIONS] <PATH>...

Options:
  --format <sarif|json|text>         Output format [default: sarif]
  --output <FILE>                    Write the report to FILE instead of stdout
  --fail-on <error|warning|note|none>
                                     Exit 1 when a finding has this level or higher [default: error]
  --policy <FILE>                    Also evaluate each MCP server and tool against a
                                     Cedar-subset policy; denials are AA011 findings
  -h, --help                         Print this help

Files over 1 MiB, unreadable files or directories, and directories nested more than 64
levels deep are not scanned: each one is listed in 'skipped' (JSON), as a SARIF
notification and as 'warning: skipped <file>: <reason>' on stderr.

Exit codes: 0 ok, 1 findings at or above --fail-on, or skipped files (unless
--fail-on none), 2 usage error, 3 cannot read input or invalid --policy.
";

const ATTACK_USAGE: &str = "\
Run the deterministic attack probes over a scan and print a 0-100 trust score.

Usage:
  agent-auditor attack [OPTIONS] <PATH>...

Options:
  --format <text|json>   Output format [default: text]
  --output <FILE>        Write the report to FILE instead of stdout
  --policy <FILE>        Evaluate servers and tools against a Cedar-subset policy;
                         enables probe AT08 (skipped without it)
  --min-score <0-100>    Exit 1 when the score is below this value (default: 70)
  -h, --help             Print this help

Score: 100 minus 25 per error, 10 per warning, 2 per note (AA000 counts 0), floor 0.
Grades: A >= 90, B >= 75, C >= 60, D >= 40, else F.

Exit codes: 0 score >= --min-score, 1 score below it or skipped files (see scan --help),
2 usage error, 3 cannot read input or invalid policy.
";

const POLICY_USAGE: &str = "\
Check a Cedar-subset policy file or evaluate authorization requests against it.

Usage:
  agent-auditor policy check <POLICY>
  agent-auditor policy eval <POLICY> --request <FILE> [--format json|text]

Commands:
  check   Parse POLICY; print '<n> policies OK', or one 'file:line:col: error: ...' per
          error on stderr
  eval    Decide each request in FILE (one JSON object, or an array of them)

Options:
  --request <FILE>        Request JSON: principal, action, resource, context, entities
  --format <json|text>    Output format for eval [default: json]
  -h, --help              Print this help

Exit codes: 0 valid / every request allowed, 1 policy errors (check) or any deny (eval),
2 usage error, 3 cannot read input or invalid policy/request (eval).
";

const SANDBOX_USAGE: &str = "\
Run one MCP server or command under a Docker-free sandbox (Windows Job Object,
or ptrace and rlimits on Linux).

Usage:
  agent-auditor sandbox [OPTIONS] -- <COMMAND> [ARGS]...
  agent-auditor sandbox [OPTIONS] --config <FILE> --server <NAME>

Options:
  --memory <MB>           Job memory limit in MiB (default: 512)
  --cpu-seconds <S>       Job user CPU time limit in seconds (default: 30)
  --processes <N>         Active process limit, the command included (default: 16)
  --timeout <S>           Wall-clock limit in seconds (default: 60)
  --env <KEY=VALUE>       Set a variable in the child; repeatable, later wins
  --inherit-env <KEY>     Copy a host variable into the child; repeatable
  --cwd <DIR>             Working directory, kept after the run
                          (default: a new temp dir, removed after)
  --stdin <FILE>          Feed FILE to the command's stdin (default: empty)
  --policy <FILE>         Decide launch (run_server) and every new process
                          (spawn_process) with a Cedar-subset policy
  --config <FILE>         MCP client config to take the server from (needs --server)
  --server <NAME>         Server name in --config
  --format <text|json>    Output format [default: text]
  --output <FILE>         Write the report to FILE instead of stdout
  -h, --help              Print this help

The child gets a scrubbed environment. Windows: SystemRoot, SystemDrive, windir,
ComSpec, PATHEXT, PATH, NUMBER_OF_PROCESSORS, PROCESSOR_ARCHITECTURE, OS, with TEMP
and TMP set to the working directory. Linux: PATH, LANG, LC_ALL, LC_CTYPE, TZ, with
HOME, TMPDIR, TEMP and TMP set to the working directory. The sandbox limits resources
only; it is not an isolation boundary: no filesystem or network isolation, the command
runs as the current user and can read and write what that user can. On Linux memory
and CPU are sampled every 10 ms; see README for what each limit does not reach.

Exit codes: 0 exited with code 0, 1 non-zero exit, limit hit, timeout or policy
denial, 2 usage error, 3 cannot start the command or read input (also: no backend
on this platform).
";

const BADGE_USAGE: &str = "\
Render the attack trust score as a flat SVG badge or a shields.io endpoint JSON.

Usage:
  agent-auditor badge [OPTIONS] <PATH>...
  agent-auditor badge [OPTIONS] --report <FILE>

Options:
  --report <FILE>        Read an agent-auditor.attack.v1 JSON report instead of scanning
                         (the grade is recomputed from its score)
  --format <svg|json>    Output format [default: svg]
  --label <TEXT>         Left-hand text, 1-40 characters [default: agent audit]
  --policy <FILE>        Cedar-subset policy for the scan (paths only; enables AT08)
  --output <FILE>        Write the badge to FILE instead of stdout
  -h, --help             Print this help

Colors: A #4c1, B #97ca00, C #dfb317, D #fe7d37, F #e05d44.

Exit codes: 0 badge written (whatever the score), 2 usage error,
3 cannot read input, invalid policy or invalid report.
";

const REGISTRY_USAGE: &str = "\
Index the attack and sandbox JSON reports in one folder for the static panel.

Usage:
  agent-auditor registry build <DIR> [--output <FILE>]

Reads the *.json files directly in DIR (not recursive) in file-name order.
Files with another schema are listed under 'skipped'.

Options:
  --output <FILE>   Write the registry to FILE instead of stdout
  -h, --help        Print this help

Exit codes: 0 ok, 2 usage error, 3 cannot read DIR, invalid JSON or a report
missing a required field.
";

const RULES_USAGE: &str = "\
List the rule catalog.

Usage:
  agent-auditor rules [--format text|json]
";

enum Fail {
    Usage(String),
    Input(String),
}

fn main() -> ExitCode {
    let args: Vec<String> = std::env::args().skip(1).collect();
    match run(&args) {
        Ok(code) => ExitCode::from(code),
        Err(Fail::Usage(msg)) => {
            eprintln!("error: {msg}\n\n{USAGE}");
            ExitCode::from(2)
        }
        Err(Fail::Input(msg)) => {
            eprintln!("error: {msg}");
            ExitCode::from(3)
        }
    }
}

fn run(args: &[String]) -> Result<u8, Fail> {
    let Some(cmd) = args.first() else {
        return Err(Fail::Usage("missing command".into()));
    };
    match cmd.as_str() {
        "-h" | "--help" | "help" => {
            print!("{USAGE}");
            Ok(0)
        }
        "-V" | "--version" => {
            println!("agent-auditor {}", env!("CARGO_PKG_VERSION"));
            Ok(0)
        }
        "scan" => scan_cmd(&args[1..]),
        "attack" => attack_cmd(&args[1..]),
        "rules" => rules_cmd(&args[1..]),
        "policy" => policy_cmd(&args[1..]),
        "sandbox" => sandbox_cmd(&args[1..]),
        "badge" => badge_cmd(&args[1..]),
        "registry" => registry_cmd(&args[1..]),
        other => Err(Fail::Usage(format!("unknown command '{other}'"))),
    }
}

fn value<'a>(args: &'a [String], i: &mut usize, flag: &str) -> Result<&'a str, Fail> {
    *i += 1;
    match args.get(*i).map(String::as_str) {
        None => Err(Fail::Usage(format!("{flag} needs a value"))),
        Some(v) if v.starts_with("--") => Err(Fail::Usage(format!(
            "{flag} needs a value, got the option '{v}'"
        ))),
        Some(v) => Ok(v),
    }
}

/// `warning: skipped <file>: <reason>` on stderr for each candidate the scan did not cover.
fn warn_skipped(report: &Report) {
    for s in &report.skipped {
        eprintln!("warning: skipped {}: {}", s.file, s.reason.as_str());
    }
}

fn scan_cmd(args: &[String]) -> Result<u8, Fail> {
    let mut format = "sarif";
    let mut out_file: Option<&str> = None;
    let mut fail_on = Some(Level::Error);
    let mut policy_file: Option<&str> = None;
    let mut paths = Vec::new();
    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "-h" | "--help" => {
                print!("{SCAN_USAGE}");
                return Ok(0);
            }
            "--format" => {
                format = value(args, &mut i, "--format")?;
                if !matches!(format, "sarif" | "json" | "text") {
                    return Err(Fail::Usage(format!("unknown format '{format}'")));
                }
            }
            "--output" => out_file = Some(value(args, &mut i, "--output")?),
            "--policy" => policy_file = Some(value(args, &mut i, "--policy")?),
            "--fail-on" => {
                fail_on = match value(args, &mut i, "--fail-on")? {
                    "error" => Some(Level::Error),
                    "warning" => Some(Level::Warning),
                    "note" => Some(Level::Note),
                    "none" => None,
                    other => return Err(Fail::Usage(format!("unknown --fail-on level '{other}'"))),
                }
            }
            "--" => {
                paths.extend(args[i + 1..].iter().map(PathBuf::from));
                break;
            }
            flag if flag.starts_with('-') && flag.len() > 1 => {
                return Err(Fail::Usage(format!("unknown option '{flag}'")));
            }
            path => paths.push(PathBuf::from(path)),
        }
        i += 1;
    }
    if paths.is_empty() {
        return Err(Fail::Usage("scan needs at least one path".into()));
    }
    let report = match policy_file {
        Some(f) => scan::scan_paths_with_policy(&paths, &load_policy(f)?),
        None => scan::scan_paths(&paths),
    }
    .map_err(|e| Fail::Input(e.to_string()))?;
    warn_skipped(&report);
    let rendered = match format {
        "json" => output::to_json(&report),
        "text" => output::to_text(&report),
        _ => sarif::render(&report),
    };
    match out_file {
        Some(f) => std::fs::write(f, rendered)
            .map_err(|e| Fail::Input(format!("cannot write {f}: {e}")))?,
        None => print!("{rendered}"),
    }
    let failed = matches!((fail_on, report.max_level()), (Some(t), Some(m)) if m >= t);
    let incomplete = fail_on.is_some() && !report.skipped.is_empty();
    Ok(u8::from(failed || incomplete))
}

fn attack_cmd(args: &[String]) -> Result<u8, Fail> {
    let mut format = "text";
    let mut out_file: Option<&str> = None;
    let mut policy_file: Option<&str> = None;
    let mut min_score = attack::DEFAULT_MIN_SCORE;
    let mut paths = Vec::new();
    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "-h" | "--help" => {
                print!("{ATTACK_USAGE}");
                return Ok(0);
            }
            "--format" => {
                format = value(args, &mut i, "--format")?;
                if !matches!(format, "text" | "json") {
                    return Err(Fail::Usage(format!("unknown format '{format}'")));
                }
            }
            "--output" => out_file = Some(value(args, &mut i, "--output")?),
            "--policy" => policy_file = Some(value(args, &mut i, "--policy")?),
            "--min-score" => {
                let v = value(args, &mut i, "--min-score")?;
                min_score = v.parse::<u8>().ok().filter(|n| *n <= 100).ok_or_else(|| {
                    Fail::Usage(format!("--min-score must be an integer 0-100, got '{v}'"))
                })?;
            }
            "--" => {
                paths.extend(args[i + 1..].iter().map(PathBuf::from));
                break;
            }
            flag if flag.starts_with('-') && flag.len() > 1 => {
                return Err(Fail::Usage(format!("unknown option '{flag}'")));
            }
            path => paths.push(PathBuf::from(path)),
        }
        i += 1;
    }
    if paths.is_empty() {
        return Err(Fail::Usage("attack needs at least one path".into()));
    }
    let report = match policy_file {
        Some(f) => scan::scan_paths_with_policy(&paths, &load_policy(f)?),
        None => scan::scan_paths(&paths),
    }
    .map_err(|e| Fail::Input(e.to_string()))?;
    warn_skipped(&report);
    let mut r = attack::run(&report, policy_file.is_some());
    r.min_score = min_score;
    let rendered = if format == "json" {
        r.to_json()
    } else {
        r.to_text()
    };
    match out_file {
        Some(f) => std::fs::write(f, rendered)
            .map_err(|e| Fail::Input(format!("cannot write {f}: {e}")))?,
        None => print!("{rendered}"),
    }
    Ok(u8::from(!r.passed() || !report.skipped.is_empty()))
}

fn positive(args: &[String], i: &mut usize, flag: &str) -> Result<u64, Fail> {
    let v = value(args, i, flag)?;
    v.parse::<u64>()
        .ok()
        .filter(|n| *n >= 1)
        .ok_or_else(|| Fail::Usage(format!("{flag} must be a whole number >= 1, got '{v}'")))
}

fn sandbox_cmd(args: &[String]) -> Result<u8, Fail> {
    let mut limits = sandbox::Limits::default();
    let mut format = "text";
    let mut out_file: Option<&str> = None;
    let mut policy_file: Option<&str> = None;
    let mut config: Option<&str> = None;
    let mut server: Option<&str> = None;
    let mut stdin_file: Option<&str> = None;
    let mut cwd: Option<PathBuf> = None;
    let mut env = Vec::new();
    let mut inherit = Vec::new();
    let mut command: Option<&[String]> = None;
    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "-h" | "--help" => {
                print!("{SANDBOX_USAGE}");
                return Ok(0);
            }
            "--memory" => limits.memory_mb = positive(args, &mut i, "--memory")?,
            "--cpu-seconds" => limits.cpu_seconds = positive(args, &mut i, "--cpu-seconds")?,
            "--timeout" => limits.timeout_seconds = positive(args, &mut i, "--timeout")?,
            "--processes" => {
                let n = positive(args, &mut i, "--processes")?;
                limits.processes = u32::try_from(n)
                    .map_err(|_| Fail::Usage(format!("--processes too large: {n}")))?;
            }
            "--env" => {
                let v = value(args, &mut i, "--env")?;
                let (k, val) = v
                    .split_once('=')
                    .filter(|(k, _)| !k.is_empty())
                    .ok_or_else(|| Fail::Usage(format!("--env needs KEY=VALUE, got '{v}'")))?;
                env.push((k.to_string(), val.to_string()));
            }
            "--inherit-env" => inherit.push(value(args, &mut i, "--inherit-env")?.to_string()),
            "--cwd" => cwd = Some(PathBuf::from(value(args, &mut i, "--cwd")?)),
            "--stdin" => stdin_file = Some(value(args, &mut i, "--stdin")?),
            "--policy" => policy_file = Some(value(args, &mut i, "--policy")?),
            "--config" => config = Some(value(args, &mut i, "--config")?),
            "--server" => server = Some(value(args, &mut i, "--server")?),
            "--output" => out_file = Some(value(args, &mut i, "--output")?),
            "--format" => {
                format = value(args, &mut i, "--format")?;
                if !matches!(format, "text" | "json") {
                    return Err(Fail::Usage(format!("unknown format '{format}'")));
                }
            }
            "--" => {
                command = Some(&args[i + 1..]);
                break;
            }
            other => {
                return Err(Fail::Usage(format!(
                    "unknown option '{other}' (put the command after --)"
                )));
            }
        }
        i += 1;
    }
    let mut spec = match (config, server, command) {
        (Some(_), Some(_), Some(_)) => {
            return Err(Fail::Usage(
                "use either --config/--server or -- COMMAND, not both".into(),
            ));
        }
        (Some(c), Some(s), None) => sandbox::spec_from_config(c, &read_file(c)?, s)
            .map_err(|e| Fail::Input(e.to_string()))?,
        (Some(_), None, _) => return Err(Fail::Usage("--config needs --server".into())),
        (None, Some(_), _) => return Err(Fail::Usage("--server needs --config".into())),
        (None, None, Some([program, rest @ ..])) => {
            let rest: Vec<&str> = rest.iter().map(String::as_str).collect();
            sandbox::Spec::command(program.as_str(), &rest)
        }
        (None, None, _) => {
            return Err(Fail::Usage(
                "sandbox needs -- COMMAND or --config with --server".into(),
            ));
        }
    };
    spec.env.extend(env);
    spec.inherit_env = inherit;
    spec.cwd = cwd;
    if let Some(f) = stdin_file {
        spec.stdin = std::fs::read(f).map_err(|e| Fail::Input(format!("cannot read {f}: {e}")))?;
    }
    let policy = policy_file.map(load_policy).transpose()?;
    let report =
        sandbox::run(&spec, &limits, policy.as_ref()).map_err(|e| Fail::Input(e.to_string()))?;
    let rendered = if format == "json" {
        report.to_json()
    } else {
        report.to_text()
    };
    match out_file {
        Some(f) => std::fs::write(f, rendered)
            .map_err(|e| Fail::Input(format!("cannot write {f}: {e}")))?,
        None => print!("{rendered}"),
    }
    Ok(u8::from(!report.passed()))
}

fn write_out(out_file: Option<&str>, rendered: &str) -> Result<(), Fail> {
    match out_file {
        Some(f) => {
            std::fs::write(f, rendered).map_err(|e| Fail::Input(format!("cannot write {f}: {e}")))
        }
        None => {
            print!("{rendered}");
            Ok(())
        }
    }
}

fn badge_cmd(args: &[String]) -> Result<u8, Fail> {
    let mut format = "svg";
    let mut label = badge::DEFAULT_LABEL;
    let mut out_file: Option<&str> = None;
    let mut policy_file: Option<&str> = None;
    let mut report_file: Option<&str> = None;
    let mut paths = Vec::new();
    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "-h" | "--help" => {
                print!("{BADGE_USAGE}");
                return Ok(0);
            }
            "--format" => {
                format = value(args, &mut i, "--format")?;
                if !matches!(format, "svg" | "json") {
                    return Err(Fail::Usage(format!("unknown format '{format}'")));
                }
            }
            "--label" => {
                label = value(args, &mut i, "--label")?;
                let n = label.chars().count();
                if n == 0 || n > badge::MAX_LABEL {
                    return Err(Fail::Usage(format!(
                        "--label must be 1-{} characters, got {n}",
                        badge::MAX_LABEL
                    )));
                }
                if label.chars().any(char::is_control) {
                    return Err(Fail::Usage(
                        "--label must not contain control characters".into(),
                    ));
                }
            }
            "--report" => report_file = Some(value(args, &mut i, "--report")?),
            "--policy" => policy_file = Some(value(args, &mut i, "--policy")?),
            "--output" => out_file = Some(value(args, &mut i, "--output")?),
            "--" => {
                paths.extend(args[i + 1..].iter().map(PathBuf::from));
                break;
            }
            flag if flag.starts_with('-') && flag.len() > 1 => {
                return Err(Fail::Usage(format!("unknown option '{flag}'")));
            }
            path => paths.push(PathBuf::from(path)),
        }
        i += 1;
    }
    let (score, grade) = match (report_file, paths.is_empty()) {
        (Some(_), false) => {
            return Err(Fail::Usage("use either --report or paths, not both".into()));
        }
        (Some(_), true) if policy_file.is_some() => {
            return Err(Fail::Usage(
                "--policy applies to paths, not --report".into(),
            ));
        }
        (Some(f), true) => {
            let b = badge::from_attack_json(&read_file(f)?)
                .map_err(|e| Fail::Input(format!("{f}: {e}")))?;
            (b.score, b.grade)
        }
        (None, true) => {
            return Err(Fail::Usage("badge needs paths or --report <FILE>".into()));
        }
        (None, false) => {
            let report = match policy_file {
                Some(f) => scan::scan_paths_with_policy(&paths, &load_policy(f)?),
                None => scan::scan_paths(&paths),
            }
            .map_err(|e| Fail::Input(e.to_string()))?;
            warn_skipped(&report);
            let r = attack::run(&report, policy_file.is_some());
            (r.score, attack::grade(r.score))
        }
    };
    let b = Badge::new(label, score, grade);
    let rendered = if format == "json" {
        b.to_endpoint_json()
    } else {
        b.to_svg()
    };
    write_out(out_file, &rendered)?;
    Ok(0)
}

fn registry_cmd(args: &[String]) -> Result<u8, Fail> {
    let Some(sub) = args.first() else {
        return Err(Fail::Usage("registry needs a command: build".into()));
    };
    match sub.as_str() {
        "-h" | "--help" => {
            print!("{REGISTRY_USAGE}");
            return Ok(0);
        }
        "build" => {}
        other => return Err(Fail::Usage(format!("unknown registry command '{other}'"))),
    }
    let args = &args[1..];
    let mut dir: Option<&str> = None;
    let mut out_file: Option<&str> = None;
    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "-h" | "--help" => {
                print!("{REGISTRY_USAGE}");
                return Ok(0);
            }
            "--output" => out_file = Some(value(args, &mut i, "--output")?),
            flag if flag.starts_with('-') && flag.len() > 1 => {
                return Err(Fail::Usage(format!("unknown option '{flag}'")));
            }
            d if dir.is_none() => dir = Some(d),
            other => return Err(Fail::Usage(format!("unexpected argument '{other}'"))),
        }
        i += 1;
    }
    let dir = dir.ok_or_else(|| Fail::Usage("registry build needs a directory".into()))?;
    let reg = registry::build(std::path::Path::new(dir)).map_err(|e| Fail::Input(e.to_string()))?;
    write_out(out_file, &reg.to_json())?;
    Ok(0)
}

fn rules_cmd(args: &[String]) -> Result<u8, Fail> {
    let mut format = "text";
    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "-h" | "--help" => {
                print!("{RULES_USAGE}");
                return Ok(0);
            }
            "--format" => {
                format = value(args, &mut i, "--format")?;
                if !matches!(format, "text" | "json") {
                    return Err(Fail::Usage(format!("unknown format '{format}'")));
                }
            }
            other => return Err(Fail::Usage(format!("unexpected argument '{other}'"))),
        }
        i += 1;
    }
    if format == "json" {
        #[derive(Serialize)]
        struct Json {
            schema: &'static str,
            tool_version: &'static str,
            rules: &'static [rules::Rule],
        }
        let j = Json {
            schema: RULES_SCHEMA,
            tool_version: env!("CARGO_PKG_VERSION"),
            rules: rules::catalog(),
        };
        let s = serde_json::to_string_pretty(&j).expect("catalog serializes");
        println!("{s}");
    } else {
        for r in rules::catalog() {
            println!("{}  {:<7}  {}", r.id, r.level.as_str(), r.name);
        }
    }
    Ok(0)
}

fn read_file(f: &str) -> Result<String, Fail> {
    std::fs::read_to_string(f).map_err(|e| Fail::Input(format!("cannot read {f}: {e}")))
}

fn diagnostics(f: &str, errors: &[policy::PolicyError]) -> String {
    errors.iter().map(|e| format!("{f}:{e}\n")).collect()
}

/// A policy that must be valid (eval, scan): errors are input errors (exit 3).
fn load_policy(f: &str) -> Result<PolicySet, Fail> {
    policy::parse(&read_file(f)?).map_err(|e| {
        let d = diagnostics(f, &e);
        Fail::Input(format!("invalid policy {f}\n{}", d.trim_end()))
    })
}

fn policy_cmd(args: &[String]) -> Result<u8, Fail> {
    let Some(sub) = args.first() else {
        return Err(Fail::Usage("policy needs a command: check or eval".into()));
    };
    match sub.as_str() {
        "-h" | "--help" => {
            print!("{POLICY_USAGE}");
            Ok(0)
        }
        "check" => policy_check(&args[1..]),
        "eval" => policy_eval(&args[1..]),
        other => Err(Fail::Usage(format!("unknown policy command '{other}'"))),
    }
}

fn policy_check(args: &[String]) -> Result<u8, Fail> {
    let file = match args {
        [h] if h == "-h" || h == "--help" => {
            print!("{POLICY_USAGE}");
            return Ok(0);
        }
        [f] => f.as_str(),
        [] => return Err(Fail::Usage("policy check needs a policy file".into())),
        _ => return Err(Fail::Usage("policy check takes one policy file".into())),
    };
    match policy::parse(&read_file(file)?) {
        Ok(set) => {
            println!("{} policies OK", set.len());
            Ok(0)
        }
        Err(errors) => {
            eprint!("{}", diagnostics(file, &errors));
            Ok(1)
        }
    }
}

fn policy_eval(args: &[String]) -> Result<u8, Fail> {
    let mut file = None;
    let mut request = None;
    let mut format = "json";
    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "-h" | "--help" => {
                print!("{POLICY_USAGE}");
                return Ok(0);
            }
            "--request" => request = Some(value(args, &mut i, "--request")?),
            "--format" => {
                format = value(args, &mut i, "--format")?;
                if !matches!(format, "json" | "text") {
                    return Err(Fail::Usage(format!("unknown format '{format}'")));
                }
            }
            flag if flag.starts_with('-') && flag.len() > 1 => {
                return Err(Fail::Usage(format!("unknown option '{flag}'")));
            }
            f if file.is_none() => file = Some(f),
            other => return Err(Fail::Usage(format!("unexpected argument '{other}'"))),
        }
        i += 1;
    }
    let file = file.ok_or_else(|| Fail::Usage("policy eval needs a policy file".into()))?;
    let request =
        request.ok_or_else(|| Fail::Usage("policy eval needs --request <FILE>".into()))?;
    let set = load_policy(file)?;
    let text = read_file(request)?;
    let json: serde_json::Value = serde_json::from_str(&text)
        .map_err(|e| Fail::Input(format!("{request}: not valid JSON: {e}")))?;
    let (items, many) = match &json {
        serde_json::Value::Array(list) => (list.iter().collect::<Vec<_>>(), true),
        one => (vec![one], false),
    };
    let mut responses = Vec::new();
    for (n, item) in items.into_iter().enumerate() {
        let req = Request::from_json(item).map_err(|e| {
            let at = if many {
                format!("[{n}]")
            } else {
                String::new()
            };
            Fail::Input(format!("{request}{at}: {e}"))
        })?;
        responses.push(set.authorize(&req));
    }
    if format == "text" {
        responses
            .iter()
            .for_each(|r| print!("{}", text_response(r)));
    } else {
        #[derive(Serialize)]
        struct Json<'a> {
            schema: &'static str,
            #[serde(flatten)]
            response: &'a Response,
        }
        let tagged: Vec<Json> = responses
            .iter()
            .map(|response| Json {
                schema: POLICY_EVAL_SCHEMA,
                response,
            })
            .collect();
        let s = if many {
            serde_json::to_string_pretty(&tagged)
        } else {
            serde_json::to_string_pretty(&tagged[0])
        };
        println!("{}", s.expect("response serializes"));
    }
    Ok(u8::from(
        responses.iter().any(|r| r.decision == Decision::Deny),
    ))
}

fn text_response(r: &Response) -> String {
    let mut s = match (r.decision, r.reasons.is_empty()) {
        (Decision::Allow, _) => format!("allow: {}\n", r.reasons.join(", ")),
        (Decision::Deny, true) => "deny: no permit\n".to_string(),
        (Decision::Deny, false) => format!("deny: {}\n", r.reasons.join(", ")),
    };
    for e in &r.errors {
        s.push_str(&format!("  error: {e}\n"));
    }
    s
}
