//! S4 T1-T4 (X1-X13): the sandbox library on the Windows Job Object backend
//! (Linux: `sandbox_linux.rs`).
//! The child is `examples/sandbox_probe.rs`, built by `cargo test --all-targets`.

#[cfg(windows)]
mod common;

#[cfg(not(any(windows, target_os = "linux")))]
#[test]
fn non_windows_is_unsupported() {
    use agent_auditor::sandbox::{self, Limits, SandboxError, Spec};
    assert_eq!(sandbox::BACKEND, "unsupported");
    let err = sandbox::run(&Spec::command("true", &[]), &Limits::default(), None).unwrap_err();
    match err {
        SandboxError::Unsupported(msg) => {
            assert!(
                msg.contains("ADR 0008") && msg.contains("ADR 0011"),
                "{msg}"
            )
        }
        other => panic!("expected Unsupported, got {other:?}"),
    }
}

#[cfg(windows)]
mod windows {
    use super::common::TempTree;
    use agent_auditor::policy::{self, PolicySet};
    use agent_auditor::sandbox::{self, Limits, Outcome, SandboxError, SandboxReport, Spec};
    use serde_json::Value;
    use std::path::{Path, PathBuf};
    use std::time::{Duration, Instant};

    fn probe() -> String {
        PathBuf::from(env!("CARGO_BIN_EXE_agent-auditor"))
            .parent()
            .unwrap()
            .join("examples")
            .join("sandbox_probe.exe")
            .to_string_lossy()
            .into_owned()
    }

    fn spec(args: &[&str]) -> Spec {
        Spec::command(probe(), args)
    }

    fn limits() -> Limits {
        Limits {
            timeout_seconds: 20,
            ..Limits::default()
        }
    }

    fn run(s: &Spec) -> SandboxReport {
        sandbox::run(s, &limits(), None).expect("sandbox runs")
    }

    fn run_with(s: &Spec, l: &Limits, p: Option<&PolicySet>) -> SandboxReport {
        sandbox::run(s, l, p).expect("sandbox runs")
    }

    fn pol(src: &str) -> PolicySet {
        policy::parse(src).expect("policy parses")
    }

    fn env_of(r: &SandboxReport) -> Vec<(String, String)> {
        r.stdout
            .lines()
            .filter_map(|l| l.split_once('='))
            .map(|(k, v)| (k.to_string(), v.to_string()))
            .collect()
    }

    fn get<'a>(env: &'a [(String, String)], key: &str) -> Option<&'a str> {
        env.iter()
            .find(|(k, _)| k.eq_ignore_ascii_case(key))
            .map(|(_, v)| v.as_str())
    }

    fn same_dir(a: &str, b: &Path) -> bool {
        let canon = |p: &Path| std::fs::canonicalize(p).ok();
        canon(Path::new(a.trim())) == canon(b)
    }

    #[test]
    fn backend_is_job_object() {
        assert_eq!(sandbox::BACKEND, "windows-job-object");
        let d = Limits::default();
        assert_eq!(
            (d.memory_mb, d.cpu_seconds, d.processes, d.timeout_seconds),
            (512, 30, 16, 60)
        );
    }

    #[test]
    fn exit_zero_passes() {
        let r = run(&spec(&["exit", "0"]));
        assert_eq!(r.outcome, Outcome::Exited);
        assert_eq!(r.exit_code, Some(0));
        assert!(r.passed());
        assert!(r.violations.is_empty());
        assert!(r.usage.processes >= 1);
    }

    #[test]
    fn nonzero_exit_fails_with_its_code() {
        let r = run(&spec(&["exit", "3"]));
        assert_eq!(r.outcome, Outcome::Exited);
        assert_eq!(r.exit_code, Some(3));
        assert!(!r.passed());
    }

    #[test]
    fn memory_limit_kills() {
        let l = Limits {
            memory_mb: 64,
            ..limits()
        };
        let r = run_with(&spec(&["alloc", "300"]), &l, None);
        assert_eq!(r.outcome, Outcome::MemoryLimit, "{}", r.to_text());
        assert_eq!(r.exit_code, None);
        assert!(!r.passed());
    }

    #[test]
    fn cpu_limit_kills() {
        let l = Limits {
            cpu_seconds: 1,
            ..limits()
        };
        let start = Instant::now();
        let r = run_with(&spec(&["spin"]), &l, None);
        assert_eq!(r.outcome, Outcome::CpuLimit, "{}", r.to_text());
        assert_eq!(r.exit_code, None);
        assert!(start.elapsed() < Duration::from_secs(15));
    }

    #[test]
    fn process_limit_kills() {
        let l = Limits {
            processes: 2,
            ..limits()
        };
        let r = run_with(&spec(&["spawn", "5"]), &l, None);
        assert_eq!(r.outcome, Outcome::ProcessLimit, "{}", r.to_text());
        assert_eq!(r.exit_code, None);
    }

    #[test]
    fn children_within_limit_run() {
        let r = run(&spec(&["spawn", "2"]));
        assert_eq!(r.outcome, Outcome::Exited, "{}", r.to_text());
        assert_eq!(r.exit_code, Some(0));
        assert!(r.usage.processes >= 3, "{:?}", r.usage);
    }

    #[test]
    fn timeout_kills_whole_tree() {
        let t = TempTree::new("sbx-timeout");
        let late = t.path().join("late.txt");
        let l = Limits {
            timeout_seconds: 1,
            ..limits()
        };
        let start = Instant::now();
        let r = run_with(&spec(&["tree-sleep", &late.to_string_lossy()]), &l, None);
        assert_eq!(r.outcome, Outcome::Timeout, "{}", r.to_text());
        assert_eq!(r.exit_code, None);
        assert!(start.elapsed() < Duration::from_secs(10));
        while start.elapsed() < Duration::from_secs(5) {
            std::thread::sleep(Duration::from_millis(200));
        }
        assert!(!late.exists(), "grandchild survived the sandbox");
    }

    #[test]
    fn environment_is_scrubbed_and_rebuilt() {
        let mut s = spec(&["env"]);
        s.env = vec![
            ("PROBE_A".to_string(), "one".to_string()),
            ("PROBE_A".to_string(), "two".to_string()),
        ];
        let env = env_of(&run(&s));
        assert!(get(&env, "USERPROFILE").is_none(), "host var leaked");
        assert!(get(&env, "SystemRoot").is_some());
        assert!(get(&env, "PATH").is_some());
        assert_eq!(get(&env, "PROBE_A"), Some("two"));
        assert!(get(&env, "TEMP").is_some());
        assert_eq!(get(&env, "TEMP"), get(&env, "TMP"));
    }

    #[test]
    fn inherit_env_copies_host_key() {
        let mut s = spec(&["env"]);
        s.inherit_env = vec!["USERPROFILE".to_string()];
        let env = env_of(&run(&s));
        assert_eq!(
            get(&env, "USERPROFILE"),
            std::env::var("USERPROFILE").ok().as_deref()
        );
    }

    #[test]
    fn default_cwd_is_fresh_and_removed() {
        let r = run(&spec(&["cwd"]));
        let dir = PathBuf::from(r.stdout.trim());
        assert!(!dir.as_os_str().is_empty());
        assert!(!dir.exists(), "temp cwd {} not removed", dir.display());
        let tmp = std::fs::canonicalize(std::env::temp_dir()).unwrap();
        let parent = std::fs::canonicalize(dir.parent().unwrap()).unwrap();
        assert_eq!(parent, tmp);
    }

    #[test]
    fn temp_points_at_cwd() {
        let t = TempTree::new("sbx-temp");
        let mut s = spec(&["env"]);
        s.cwd = Some(t.path().to_path_buf());
        let env = env_of(&run(&s));
        assert!(same_dir(get(&env, "TEMP").unwrap(), t.path()));
    }

    #[test]
    fn given_cwd_is_used_and_kept() {
        let t = TempTree::new("sbx-cwd");
        let mut s = spec(&["cwd"]);
        s.cwd = Some(t.path().to_path_buf());
        let r = run(&s);
        assert!(same_dir(&r.stdout, t.path()), "{}", r.stdout);
        assert!(t.path().exists());
    }

    #[test]
    fn stdin_is_fed_then_eof() {
        let mut s = spec(&["echo"]);
        s.stdin = b"{\"jsonrpc\":\"2.0\"}\n".to_vec();
        let r = run(&s);
        assert_eq!(r.outcome, Outcome::Exited);
        assert_eq!(r.stdout, "{\"jsonrpc\":\"2.0\"}\n");
        let empty = run(&spec(&["echo"]));
        assert_eq!(empty.stdout, "");
        assert_eq!(empty.exit_code, Some(0));
    }

    #[test]
    fn output_is_truncated_at_64_kib() {
        let r = run(&spec(&["print", "100000"]));
        assert_eq!(r.stdout.len(), 65536);
        assert!(r.stdout_truncated);
        assert!(!r.stderr_truncated);
        let small = run(&spec(&["print", "10"]));
        assert_eq!(small.stdout, "xxxxxxxxxx");
        assert!(!small.stdout_truncated);
    }

    #[test]
    fn stderr_is_captured() {
        let r = run(&spec(&["stderr", "boom"]));
        assert_eq!(r.stderr, "boom");
        assert_eq!(r.stdout, "");
    }

    #[test]
    fn missing_command_is_launch_error() {
        let err = sandbox::run(
            &Spec::command("definitely-not-a-real-command-s4", &[]),
            &limits(),
            None,
        )
        .unwrap_err();
        assert!(matches!(err, SandboxError::Launch(_)), "{err:?}");
    }

    fn config(t: &TempTree) -> PathBuf {
        let probe = probe().replace('\\', "\\\\");
        t.write(
            "mcp.json",
            &format!(
                "{{\n  // JSONC comment\n  \"mcpServers\": {{\n    \"probe\": {{ \"command\": \"{probe}\", \"args\": [\"env\"], \"env\": {{ \"CFG_KEY\": \"cfg\" }}, }},\n    \"remote\": {{ \"url\": \"https://example.invalid/mcp\" }}\n  }}\n}}\n"
            ),
        )
    }

    #[test]
    fn spec_from_config_reads_server() {
        let t = TempTree::new("sbx-config");
        let path = config(&t);
        let p = path.to_string_lossy().into_owned();
        let text = std::fs::read_to_string(&path).unwrap();
        let s = sandbox::spec_from_config(&p, &text, "probe").unwrap();
        assert_eq!(s.server, "probe");
        assert_eq!(s.client, p);
        assert_eq!(s.command, probe());
        assert_eq!(s.args, vec!["env".to_string()]);
        assert_eq!(s.env, vec![("CFG_KEY".to_string(), "cfg".to_string())]);
        let env = env_of(&run(&s));
        assert_eq!(get(&env, "CFG_KEY"), Some("cfg"));
    }

    #[test]
    fn spec_from_config_errors() {
        let t = TempTree::new("sbx-config-err");
        let path = config(&t);
        let p = path.to_string_lossy().into_owned();
        let text = std::fs::read_to_string(&path).unwrap();
        for name in ["missing", "remote"] {
            let err = sandbox::spec_from_config(&p, &text, name).unwrap_err();
            assert!(matches!(err, SandboxError::Config(_)), "{name}: {err:?}");
        }
        let err = sandbox::spec_from_config(&p, "{ not json", "probe").unwrap_err();
        assert!(matches!(err, SandboxError::Config(_)), "{err:?}");
    }

    #[test]
    fn command_spec_names_server_by_file_stem() {
        let s = spec(&["exit", "0"]);
        assert_eq!(s.server, "sandbox_probe");
        assert_eq!(s.client, "cli");
        assert_eq!(s.args, vec!["exit".to_string(), "0".to_string()]);
    }

    #[test]
    fn policy_denies_launch() {
        let t = TempTree::new("sbx-deny");
        let marker = t.path().join("started.txt");
        let p = pol("permit (principal, action, resource);\n\
             @id(\"no-probe\")\n\
             forbid (principal, action == Action::\"run_server\", resource == Server::\"sandbox_probe\");");
        let r = run_with(
            &spec(&["write-after", "0", &marker.to_string_lossy()]),
            &limits(),
            Some(&p),
        );
        assert_eq!(r.outcome, Outcome::PolicyDenied);
        assert_eq!(r.exit_code, None);
        assert!(!r.passed());
        assert_eq!(r.violations.len(), 1);
        assert_eq!(r.violations[0].action, "run_server");
        assert_eq!(r.violations[0].reasons, vec!["no-probe".to_string()]);
        std::thread::sleep(Duration::from_millis(500));
        assert!(!marker.exists(), "denied command started");
    }

    #[test]
    fn policy_checks_server_attributes() {
        let p = pol("permit (principal, action, resource);\n\
             forbid (principal, action == Action::\"run_server\", resource)\n\
             when { resource.args.contains(\"spin\") };");
        let r = run_with(&spec(&["spin"]), &limits(), Some(&p));
        assert_eq!(r.outcome, Outcome::PolicyDenied);
        let ok = run_with(&spec(&["exit", "0"]), &limits(), Some(&p));
        assert_eq!(ok.outcome, Outcome::Exited);
    }

    #[test]
    fn policy_violation_on_spawn() {
        let p = pol("permit (principal, action, resource);\n\
             @id(\"no-shell\")\n\
             forbid (principal, action == Action::\"spawn_process\", resource)\n\
             when { resource.image == \"cmd.exe\" };");
        let start = Instant::now();
        let r = run_with(&spec(&["spawn-cmd"]), &limits(), Some(&p));
        assert_eq!(r.outcome, Outcome::PolicyViolation, "{}", r.to_text());
        assert_eq!(r.exit_code, None);
        assert!(start.elapsed() < Duration::from_secs(8));
        let v = &r.violations[0];
        assert_eq!(v.action, "spawn_process");
        assert_eq!(v.image, "cmd.exe");
        assert_eq!(v.reasons, vec!["no-shell".to_string()]);
    }

    #[test]
    fn allowed_spawns_pass_policy() {
        let p = pol("permit (principal, action, resource);");
        let r = run_with(&spec(&["spawn", "2"]), &limits(), Some(&p));
        assert_eq!(r.outcome, Outcome::Exited, "{}", r.to_text());
        assert!(r.violations.is_empty());
        assert!(r.passed());
    }

    #[test]
    fn json_report_contract() {
        let r = run(&spec(&["exit", "0"]));
        let raw = r.to_json();
        let v: Value = serde_json::from_str(&raw).unwrap();
        assert_eq!(v["schema"], "agent-auditor.sandbox.v1");
        assert_eq!(v["tool_version"], env!("CARGO_PKG_VERSION"));
        assert_eq!(v["backend"], "windows-job-object");
        assert_eq!(v["server"], "sandbox_probe");
        assert_eq!(v["command"][1], "exit");
        assert_eq!(v["limits"]["memory_mb"], 512);
        assert_eq!(v["limits"]["timeout_seconds"], 20);
        assert_eq!(v["outcome"], "exited");
        assert_eq!(v["exit_code"], 0);
        assert_eq!(v["passed"], true);
        assert!(v["usage"]["elapsed_ms"].is_u64());
        assert!(v["violations"].as_array().unwrap().is_empty());
        let keys = [
            "\"schema\"",
            "\"tool_version\"",
            "\"backend\"",
            "\"server\"",
            "\"command\"",
            "\"limits\"",
            "\"outcome\"",
            "\"exit_code\"",
            "\"passed\"",
            "\"usage\"",
            "\"violations\"",
            "\"stdout\"",
            "\"stderr\"",
            "\"stdout_truncated\"",
            "\"stderr_truncated\"",
        ];
        let pos: Vec<usize> = keys.iter().map(|k| raw.find(k).expect(k)).collect();
        assert!(pos.windows(2).all(|w| w[0] < w[1]), "field order: {raw}");
        let killed = run_with(
            &spec(&["spin"]),
            &Limits {
                timeout_seconds: 1,
                ..limits()
            },
            None,
        );
        let kv: Value = serde_json::from_str(&killed.to_json()).unwrap();
        assert_eq!(kv["outcome"], "timeout");
        assert!(kv["exit_code"].is_null());
    }

    #[test]
    fn text_report_starts_with_outcome() {
        let r = run(&spec(&["exit", "3"]));
        let text = r.to_text();
        assert!(text.starts_with("sandbox: exited"), "{text}");
        for s in ["limits", "usage", "stdout", "stderr"] {
            assert!(text.contains(s), "missing {s}: {text}");
        }
    }
}
