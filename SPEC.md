# SPEC: agent-auditor (index + active stage)
<!-- Active stage: S4 sandbox without Docker. Closed stage specs live in docs/specs/. -->

## Goal / Why
- Audit an AI agent or MCP server setup before it runs: dangerous permissions, injected instructions, secrets, unpinned supply chain, insecure transport.
- S4: run one MCP server (or any command) under a Docker-free sandbox: resource limits, the whole process tree killed at the end, a scrubbed environment, a throwaway working directory, and the S2 policy enforced on launch and on every process the server starts. Backend: Windows Job Objects; the Linux backend is closed by ADR 0008 (D1).

## Stages (each closed with keystone phases 1-4 before the next)
| Stage | Spec | Status |
|---|---|---|
| S1 static scanner + SARIF | docs/specs/s1-scanner.md | closed |
| S2 policy engine (Cedar subset) | docs/specs/s2-policy.md | closed |
| S3 attack tests + score | docs/specs/s3-attacks.md | closed |
| S4 sandbox without Docker | this file, X1-X14 | active |
| S5 badge, registry, panel | docs/specs/s5-badge-registry.md | pending |

## Out of Scope (S4)
- Linux backend (rlimits, namespaces): designed in ADR 0008, not shipped; running it needs D1.
- Filesystem and network isolation: the child runs as the same user. Job Objects cannot block files or sockets; a restricted token or AppContainer is future work (ADR 0008).
- Speaking MCP to the server: `--stdin` feeds bytes, the sandbox does not parse JSON-RPC.

## Interface Contracts (S1-S3 contracts unchanged; S4 additions are minor-version, 0.4.0)
- CLI `agent-auditor sandbox [OPTIONS] -- <COMMAND> [ARGS]...` or `agent-auditor sandbox [OPTIONS] --config <FILE> --server <NAME>`.
  - `--memory <MB>` default 512; `--cpu-seconds <N>` default 30; `--processes <N>` default 16; `--timeout <SECONDS>` default 60 (all integers ≥ 1).
  - `--env <KEY=VALUE>` and `--inherit-env <KEY>` repeatable; `--cwd <DIR>`; `--stdin <FILE>`; `--policy <FILE>`; `--format <text|json>` default `text`; `--output <FILE>`.
  - Exit 0 the command exited 0 with no limit or policy hit; 1 anything else (non-zero exit, limit, timeout, policy denial); 2 usage error; 3 cannot launch (command not found, unreadable or invalid config / policy / stdin file, unknown server, server without `command`, unsupported platform, OS call failed).
- Library `agent_auditor::sandbox::{Limits, Spec, run(&Spec, &Limits, Option<&PolicySet>) -> Result<SandboxReport, SandboxError>, spec_from_config(path, &str, name) -> Result<Spec, SandboxError>, BACKEND}`; `SandboxReport::{passed() -> bool, to_json() -> String, to_text() -> String}`; `Outcome::{Exited, Timeout, MemoryLimit, CpuLimit, ProcessLimit, PolicyDenied, PolicyViolation}`.
- JSON (`schema: "agent-auditor.sandbox.v1"`): `tool_version`, `backend`, `server`, `command: [argv]`, `limits: {memory_mb, cpu_seconds, processes, timeout_seconds}`, `outcome` (kebab-case), `exit_code` (null when the sandbox killed or never started the command), `passed`, `usage: {peak_memory_mb, cpu_ms, processes, elapsed_ms}`, `violations: [{action, image, reasons}]`, `stdout`, `stderr`, `stdout_truncated`, `stderr_truncated`.

## Requirements
- X1 The command SHALL start suspended, be assigned to a new Job Object, then resume, so no process of the tree runs outside the job. Breakaway is not allowed.
- X2 The job SHALL set: job memory limit `--memory`, job user CPU time `--cpu-seconds`, active process limit `--processes`, kill-on-job-close, die-on-unhandled-exception, and UI restrictions (desktop, display settings, exit windows, global atoms, USER handles, clipboard read/write, system parameters).
- X3 GIVEN the job hits a limit (memory, CPU, process count) or `--timeout` passes THEN the whole tree SHALL be terminated, `outcome` set to the first event seen, `exit_code` null.
- X4 GIVEN the command exits and no process of the job is left THEN `outcome` SHALL be `exited` with its exit code; `passed` is true only for `exited` with code 0.
- X5 GIVEN any end THEN no process of the tree SHALL survive `run` (a grandchild that sleeps past the end never acts).
- X6 The environment SHALL be cleared and rebuilt from: `SystemRoot`, `SystemDrive`, `windir`, `ComSpec`, `PATHEXT`, `PATH`, `NUMBER_OF_PROCESSORS`, `PROCESSOR_ARCHITECTURE`, `OS` from the host; `TEMP` and `TMP` set to the working directory; then `--inherit-env` keys from the host; then the config server's `env`; then `--env` (later wins).
- X7 Without `--cwd` the working directory SHALL be a new empty directory under the system temp dir, removed after the run; with `--cwd` it SHALL be used as is and kept.
- X8 stdin SHALL be the `--stdin` file's bytes then end of file, or empty. stdout and stderr SHALL be captured, decoded lossy UTF-8, each cut at 65536 bytes with its `*_truncated` flag.
- X9 GIVEN `--config FILE --server NAME` THEN `command`, `args` and `env` SHALL come from that server in the K1 config (same parsing and JSONC handling as `scan`); a server with no `command` is exit 3.
- X10 GIVEN `--policy` THEN before launch the request `Client::"<config file or 'cli'>"`, `Action::"run_server"`, `Server::"<name>"` with the S2 server attributes (`command`, `args`, `url`, `env_keys`) SHALL be decided; deny → `outcome: policy-denied`, nothing started. Without `--config` the server name is the command's file stem.
- X11 GIVEN `--policy` THEN each process created in the job other than the first SHALL be decided as `Server::"<name>"`, `Action::"spawn_process"`, `Process::"<image>"` with attrs `image` (lower-case file name, "" when it exited before it could be read) and `path`; deny → the tree is terminated, `outcome: policy-violation`, the denial listed in `violations`. Detection follows creation: a denied process may run briefly before it is killed (README says so).
- X12 GIVEN a non-Windows build THEN `run` SHALL return `SandboxError::Unsupported` naming ADR 0008 and D1 (CLI exit 3); `BACKEND` is `"windows-job-object"` or `"unsupported"`.
- X13 The text report SHALL start `sandbox: <outcome> ...` and list limits, usage, violations, stdout and stderr; JSON field order is the contract order.
- X14 `--help`, README (sandbox section, limits, what it does not isolate, exit codes) and CHANGELOG 0.4.0 SHALL match the binary; README examples run as written.

## Task plan (atomic)
- [x] T1 (X1-X5) Job Object backend: FFI, suspended start, limits, event loop, tree kill, usage — verify: `make test`
- [x] T2 (X6-X8) environment, working directory, stdin, capture with truncation — verify: `make test`
- [x] T3 (X9-X11) config server spec, policy on launch and on process creation — verify: `make test`
- [x] T4 (X12, X13) report JSON/text, non-Windows stub, CLI `sandbox` and exit codes — verify: `make test`
- [x] T5 (X14) README, CHANGELOG, version 0.4.0, help sync — verify: `make ci`

## Test plan
- Child program `examples/sandbox_probe.rs` (built by `cargo test --all-targets`): modes exit N, allocate MB, spin, spawn N, spawn `cmd`, sleep, grandchild writes a file late, print env, print cwd, echo stdin, print N bytes.
- `tests/sandbox.rs` (Windows only) drives the library; `tests/cli_sandbox.rs` drives the binary for every exit code and usage error.
- Timing tests use wide margins (timeout 1 s, grandchild writes at 3 s, check at 5 s); no test asserts exact times or pids.

## Invariants
- `scan`, `attack`, `rules` and `policy` output is unchanged. The sandbox report holds times and memory figures, so it is not byte-reproducible; tests check fields, not bytes.
- Runtime deps stay `serde` + `serde_json` (ADR 0001); Windows calls are `extern "system"` declarations of documented kernel32 functions (ADR 0008).
- No network in tests. stdout = data, stderr = diagnostics.
