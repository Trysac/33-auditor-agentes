# Changelog

All notable changes to this project are documented here (Keep a Changelog, SemVer).

## [Unreleased]

### Added

- S1 specification (SPEC.md), ADRs 0001-0004, local CI (`make ci`), devlog and tracking files.
- S1 static scanner: `agent-auditor scan` with rules AA000-AA010 over MCP client configs, MCP tool
  manifests, Claude Code settings and agent instruction files; SARIF 2.1.0 (default), JSON and
  text output; `--fail-on` threshold; exit codes 0/1/2/3; `agent-auditor rules`.
- Golden file `tests/golden/basic.sarif` (first version) for the SARIF renderer.
- Synthetic corpus of 16 cases: recall 1.0, false-positive rate 0.0.
