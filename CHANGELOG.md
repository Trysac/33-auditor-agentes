# Changelog

All notable changes to this project are documented here (Keep a Changelog, SemVer).

## [Unreleased]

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
