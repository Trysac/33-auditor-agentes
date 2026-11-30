# Changelog

All notable changes to this project are documented here (Keep a Changelog, SemVer).

## [Unreleased]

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
