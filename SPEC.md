# SPEC: agent-auditor (index + active stage)
<!-- Active stage: S6 hardening before 1.0.0. Closed stage specs live in docs/specs/. -->

## Goal / Why
- Audit an AI agent or MCP server setup before it runs: dangerous permissions, injected instructions, secrets, unpinned supply chain, insecure transport.
- S6: close the gaps the three pre-1.0 reviews found (docs/reviews/2026-11-30-*.md) so 1.0.0 can be frozen. No silent fail-open in `scan`, a schema id on every JSON output, a written compatibility policy (ADR 0010), and the small CLI and limit fixes.

## Stages (each closed with keystone phases 1-4 before the next)
| Stage | Spec | Status |
|---|---|---|
| S1 static scanner + SARIF | docs/specs/s1-scanner.md | closed |
| S2 policy engine (Cedar subset) | docs/specs/s2-policy.md | closed |
| S3 attack tests + score | docs/specs/s3-attacks.md | closed |
| S4 sandbox without Docker | docs/specs/s4-sandbox.md | closed |
| S5 badge, registry, panel | docs/specs/s5-badge-panel.md | closed |
| S6 hardening before 1.0.0 | this file, H1-H14 | active |

## Out of Scope (S6)
- Splitting `main.rs` into `cli/`, SARIF fingerprints, JSON Schema files, `cargo-semver-checks`, Cedar conformance: follow-ups (STATE.md). The Linux sandbox backend shipped later (ADR 0011).
- Narrowing the library API: ADR 0010 declares it outside SemVer instead.
- Version 1.0.0 itself: bumped in the §9 release commit, not in S6.

## Interface Contracts (changes; everything else unchanged)
- Library `model::Report` gains `skipped: Vec<Skipped>`; `model::Skipped { file: String, reason: SkipReason }`; `SkipReason` serializes as `too_large` | `unreadable` | `too_deep`. `Report::new` keeps its signature (empty `skipped`); `Report::with_skipped(self, Vec<Skipped>) -> Report` sorts by file.
- `scan::MAX_WALK_DEPTH = 64`: directories nested deeper than 64 levels below a root are not entered.
- Scan JSON (`--format json`): `{"schema": "agent-auditor.scan.v1", "tool_version", "files_scanned", "findings", "skipped": [{file, reason}]}` (`skipped` always present).
- Rules JSON (`rules --format json`): `{"schema": "agent-auditor.rules.v1", "tool_version", "rules": [...]}` (was a bare array: breaking, noted in CHANGELOG).
- Policy eval JSON: each response object starts with `"schema": "agent-auditor.policy-eval.v1"` (additive).
- Exit codes: `scan` and `attack` return 1 when any file was skipped and a gate is active (`scan` with `--fail-on` other than `none`; `attack` always).

## Requirements
- H1 GIVEN a candidate file over 1 MiB (root argument or found by the walk) THEN `scan` SHALL list it in `skipped` with reason `too_large` instead of dropping it.
- H2 GIVEN a candidate file or subdirectory that cannot be read THEN it SHALL be listed in `skipped` with reason `unreadable`; an unreadable root argument stays exit 3.
- H3 GIVEN a directory deeper than `MAX_WALK_DEPTH` THEN it SHALL be listed in `skipped` with reason `too_deep` and not entered.
- H4 For every skipped item `scan`, `attack` and `badge` SHALL write `warning: skipped <file>: <reason>` to stderr; text output SHALL end the summary with `, <K> skipped` when K > 0; SARIF SHALL add `invocations[0]` with `executionSuccessful: true` and one `toolExecutionNotifications` entry (level `warning`) per skipped item, only when K > 0 (the golden stays byte-identical).
- H5 `scan` SHALL exit 1 when K > 0 and `--fail-on` is not `none`; `attack` SHALL exit 1 when K > 0.
- H6 Scan, rules and policy eval JSON SHALL carry the schema ids above, and `tool_version` where the contract says so.
- H7 ADR 0010 SHALL state that SemVer covers CLI commands and flags, exit codes and the `agent-auditor.*.v1` output schemas, and that the Rust library API is unstable; `src/lib.rs` docs and README SHALL say the same.
- H8 `policy check` SHALL print diagnostics to stderr (exit 1 unchanged; `N policies OK` stays on stdout).
- H9 A flag value that starts with `--` SHALL be a usage error (exit 2), e.g. `scan --output --format json x`.
- H10 `registry build` SHALL refuse a `*.json` file over 1 MiB with exit 3 and a message naming the file.
- H11 `badge --label` SHALL reject control characters (exit 2).
- H12 SARIF SHALL omit `ruleIndex` for a rule id not in the catalog instead of pointing at rule 0.
- H13 `sandbox --help`, README and the Cargo description SHALL say the sandbox limits resources only and is not an isolation boundary; scan `--help` SHALL say an invalid `--policy` exits 3.
- H14 README status line, `--help`, CHANGELOG `[Unreleased]` SHALL match the binary.

## Task plan (atomic)
- [x] T1 (H1-H5) skipped files in model, scan walk, outputs, exit codes — verify: `make test`
- [x] T2 (H6) schema ids for scan, rules, policy eval JSON — verify: `make test`
- [x] T3 (H8-H12) CLI and limit fixes — verify: `make test`
- [x] T4 (H7, H13, H14) ADR 0010, docs, help, CHANGELOG — verify: `make ci`

## Test plan
- `tests/hardening.rs` (library): oversized root file and oversized walked file → `too_large`; 65 nested directories → `too_deep`; `with_skipped` sorts; SARIF notifications only when skipped; unknown rule has no `ruleIndex`; registry over 1 MiB errors with the file name.
- `tests/cli_hardening.rs`: scan JSON schema and `skipped`; exit 1 with `--fail-on error`, 0 with `--fail-on none`; stderr warning; text summary suffix; attack exit 1; rules JSON object; policy eval `schema`; policy check diagnostics on stderr; `--output --format` exit 2; badge label `\u{1}` exit 2; sandbox help warning.
- Unreadable files are not portable to create on Windows: H2 is covered by code review and the `unreadable` reason unit test of `Skipped` serialization.
- Existing tests that pin the rules JSON array are updated to the new object (intended break).

## Invariants
- `tests/golden/basic.sarif` and the corpus stay byte-identical (no skipped files there).
- Runtime deps stay `serde` + `serde_json` (ADR 0001). No network in tests. stdout = data, stderr = diagnostics.
