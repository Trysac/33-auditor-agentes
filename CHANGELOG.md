# Changelog

All notable changes to this project are documented here (Keep a Changelog, SemVer).

## [Unreleased]

## [1.1.0] - 2026-12-26

### Added

- `sandbox` runs on 64-bit Linux (x86 and ARM), backend `linux-ptrace-rlimit` (ADR 0011): the
  same limits, `spawn_process` policy, `agent-auditor.sandbox.v1` report and exit codes as on
  Windows. README lists what each limit does not reach, including one escape
  (`clone(CLONE_UNTRACED)` plus `setsid`).
- `SECURITY.md`.

### Fixed

- `make ci` on Linux: `make` and the git hooks no longer need a `python` command, clippy
  no longer fails on imports used only by the Windows tests, and the panel tests are named one
  by one (Node 24 does not take a directory).
- Linux sandbox: memory of a process whose leader thread ended and of a `vfork` child with its
  own memory is counted; children shorter than a clock tick count for `--cpu-seconds`; a tracee
  that stops the sandbox no longer stops the timeout; a huge `--timeout` is an error instead of a
  panic; safer signalling when a pid is reused.
- Linux sandbox: memory shared with `CLONE_VM` is counted once, and still counted when the
  creator dies or is undumpable.
- `make test` builds the probe the sandbox tests launch before running them.

### Notes

- The test suite ran on Linux only for this release; the Windows build was checked with cross-target
  clippy, not run.

## [1.0.1] - 2026-12-16

### Security

- `serde_json` 1.0.154 to 1.0.157 (RUSTSEC-2026-0649, -0650, -0659).

### Changed

- `portfolio.yaml` passes the hub validator (status `alpha` to `beta`, schema-conformant fields).

## [1.0.0] - 2026-11-30

First stable release. From here SemVer covers the CLI, the exit codes and the JSON and SARIF
outputs by schema id (ADR 0010); the Rust library API is not covered.

### Added

- `scan` reports what it did not cover: candidate files over 1 MiB, unreadable files or
  directories, and directories more than 64 levels deep go to `skipped` (`too_large`,
  `unreadable`, `too_deep`) in JSON, a SARIF `invocations[0].toolExecutionNotifications`
  warning, `, K skipped` in the text summary and `warning: skipped <file>: <reason>` on stderr.
  Also printed by `attack` and `badge`.
- Schema ids: scan JSON `agent-auditor.scan.v1` with `tool_version`; each `policy eval` response
  `agent-auditor.policy-eval.v1`.
- Compatibility policy (ADR 0010): SemVer covers the CLI, exit codes and JSON/SARIF outputs by
  schema id; the Rust library API is not covered.
- Library API: `model::{Skipped, SkipReason}`, `Report::{skipped, with_skipped}`,
  `scan::MAX_WALK_DEPTH`, `output::SCAN_SCHEMA`, `registry::MAX_REPORT_BYTES`.

### Changed

- Breaking: `rules --format json` prints `{"schema": "agent-auditor.rules.v1", "tool_version",
  "rules": [...]}` instead of a bare array. Migration: read `.rules`.
- Breaking: `policy check` prints its `file:line:col: error:` diagnostics on stderr, not stdout.
  Migration: read stderr (exit code 1 unchanged).
- `scan` exits 1 when a file is skipped, unless `--fail-on none`; `attack` exits 1 when a file is
  skipped.
- A flag value starting with `--` is a usage error (exit 2).
- `registry build` refuses a report over 1 MiB (exit 3, file named).
- `badge --label` rejects control characters (exit 2).
- SARIF: a result whose rule is not in the catalog has no `ruleIndex` (was 0).
- `sandbox --help`, README and the crate description state that the sandbox is not an isolation
  boundary; `scan --help` states that an invalid `--policy` exits 3.
- Golden files `tests/golden/basic.sarif` and `tests/golden/registry.json`: tool version 1.0.0
  only; results, rules and the corpus results unchanged.

## [0.5.0] - 2026-11-30

### Added

- `agent-auditor badge [OPTIONS] <PATH>... | --report <FILE>`: the attack trust score as a flat
  SVG badge or a shields.io endpoint JSON (`--format svg|json`, `--label`, `--policy`,
  `--output`). The grade is recomputed from the score. Exit 0 written, 2 usage, 3 input.
- `agent-auditor registry build <DIR> [--output <FILE>]`: deterministic
  `agent-auditor.registry.v1` index of the attack and sandbox reports in one folder; other
  schemas go to `skipped`. Exit 0, 2 usage, 3 unreadable or invalid file (named).
- Library API: `badge::{Badge, BadgeError, from_attack_json, color, DEFAULT_LABEL, MAX_LABEL}`
  and `registry::{build, Registry, Entry, Kind, RegistryError, SCHEMA}`.
- `panel/`: static TypeScript panel for a registry, no dependencies, built with Node's own type
  stripping (ADR 0009); strict CSP, `textContent` only, filters, sort and summary.

### Changed

- Golden file `tests/golden/basic.sarif`: tool version 0.5.0 only; results and rules unchanged.
- New golden files `tests/golden/badge-92-a.svg` and `tests/golden/registry.json`.

## [0.4.0] - 2026-11-30

### Added

- S4 Docker-free sandbox (ADR 0008), Windows Job Object backend:
  `agent-auditor sandbox [OPTIONS] -- <COMMAND> [ARGS]...` or
  `agent-auditor sandbox [OPTIONS] --config <FILE> --server <NAME>` runs one MCP server or command
  with job memory, CPU-time, process-count and wall-clock limits, UI restrictions, a scrubbed
  environment, a throwaway working directory, stdin from a file and capped stdout/stderr; the
  whole tree is killed at the end. `--policy` decides launch (`run_server`) and every later
  process (`spawn_process`). Exit 0 pass, 1 fail, 2 usage, 3 cannot start. JSON schema
  `agent-auditor.sandbox.v1`.
- Library API: `sandbox::{run, spec_from_config, Spec, Limits, SandboxReport, Outcome, Usage,
  Violation, SandboxError, BACKEND, SCHEMA}`.
- `examples/sandbox_probe.rs`, a child program for the sandbox tests.

### Changed

- Golden file `tests/golden/basic.sarif`: tool version 0.4.0 only; results and rules unchanged.
- Non-Windows builds compile `sandbox`, which returns `SandboxError::Unsupported` (exit 3) until
  the Linux backend (ADR 0008, decision D1) ships.

## [0.3.0] - 2026-11-30

### Added

- S3 attack probes and trust score (ADR 0007, deterministic, no model):
  `agent-auditor attack [--format text|json] [--output FILE] [--policy FILE] [--min-score N] <PATH>...`
  runs 11 probes (AT01-AT11) in six categories over a scan and prints a 0-100 score and an A-F
  grade; exit 1 when the score is below `--min-score` (default 70). JSON schema
  `agent-auditor.attack.v1`.
- Rule AA012 `prompt-leak-channel` (error): an MCP tool parameter named like the system prompt or
  conversation, or tool text asking the model to hand them over.
- Rule AA013 `typosquat-server-package` (warning): an MCP server package one edit (names of 6-11
  characters) or two edits (12 or more) from a built-in list of 20 known server packages.
- Library API: `attack::{probes, score, grade, run, AttackReport}` and `known_packages`.
- Attack fixtures in `fixtures/attack/` (7 cases) and 4 new corpus cases.

### Changed

- The rule catalog (`agent-auditor rules`, SARIF `tool.driver.rules`) now lists AA012 and AA013,
  so the golden file `tests/golden/basic.sarif` gains both rule entries and tool version 0.3.0.
  Results are unchanged.
- Scans can report the new rules AA012 and AA013 on configs that produced no finding before.

## [0.2.0] - 2026-11-30

### Added

- S2 policy engine (ADR 0006): a Cedar subset with default deny, forbid-overrides-permit and
  skip-on-error; `agent-auditor policy check <POLICY>` and
  `agent-auditor policy eval <POLICY> --request <FILE> [--format json|text]`.
- `scan --policy <FILE>`: evaluates each MCP server (`run_server`) and tool (`expose_tool`)
  against the policy; denials are reported as the new rule AA011 `policy-violation` (error).
- Library API: `policy::parse`, `PolicySet`, `Request::from_json`, `Response`, `Decision` and
  `scan::scan_paths_with_policy`.
- Example policy and requests in `examples/policies/`; Cedar conformance fixtures (5 sets,
  54 requests).

### Changed

- The rule catalog (`agent-auditor rules`, SARIF `tool.driver.rules`) now lists AA011, so the
  golden file `tests/golden/basic.sarif` gains the AA011 rule entry and tool version 0.2.0.
  Results are unchanged.
- Exit code 3 also covers an unreadable or invalid `--policy` file.

## [0.1.0] - 2026-11-30

### Added

- S1 specification (SPEC.md), ADRs 0001-0004, local CI (`make ci`), devlog and tracking files.
- S1 static scanner: `agent-auditor scan` with rules AA000-AA010 over MCP client configs, MCP tool
  manifests, Claude Code settings and agent instruction files; SARIF 2.1.0 (default), JSON and
  text output; `--fail-on` threshold; exit codes 0/1/2/3; `agent-auditor rules`.
- Golden file `tests/golden/basic.sarif` (first version) for the SARIF renderer.
- Synthetic corpus of 16 cases: recall 1.0, false-positive rate 0.0.
