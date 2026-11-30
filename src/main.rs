//! `agent-auditor` command line.

use agent_auditor::model::Level;
use agent_auditor::{output, rules, sarif, scan};
use std::path::PathBuf;
use std::process::ExitCode;

const USAGE: &str = "\
agent-auditor: security auditor for AI agent configs and MCP servers

Usage:
  agent-auditor scan [OPTIONS] <PATH>...
  agent-auditor rules [--format text|json]
  agent-auditor --help | --version

Commands:
  scan    Scan files or directories for risky agent and MCP configuration
  rules   List the rule catalog

Run 'agent-auditor scan --help' for scan options.

Exit codes: 0 ok, 1 findings at or above --fail-on, 2 usage error, 3 cannot read input.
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
  -h, --help                         Print this help

Exit codes: 0 ok, 1 findings at or above --fail-on, 2 usage error, 3 cannot read input.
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
        "rules" => rules_cmd(&args[1..]),
        other => Err(Fail::Usage(format!("unknown command '{other}'"))),
    }
}

fn value<'a>(args: &'a [String], i: &mut usize, flag: &str) -> Result<&'a str, Fail> {
    *i += 1;
    args.get(*i)
        .map(String::as_str)
        .ok_or_else(|| Fail::Usage(format!("{flag} needs a value")))
}

fn scan_cmd(args: &[String]) -> Result<u8, Fail> {
    let mut format = "sarif";
    let mut out_file: Option<&str> = None;
    let mut fail_on = Some(Level::Error);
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
    let report = scan::scan_paths(&paths).map_err(|e| Fail::Input(e.to_string()))?;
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
    Ok(u8::from(failed))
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
        let s = serde_json::to_string_pretty(rules::catalog()).expect("catalog serializes");
        println!("{s}");
    } else {
        for r in rules::catalog() {
            println!("{}  {:<7}  {}", r.id, r.level.as_str(), r.name);
        }
    }
    Ok(0)
}
