# B1 — Static scanner and SARIF

Objective: Scan MCP manifests, MCP client configs, Claude Code settings and agent instruction files and report SARIF 2.1.0.
Branch: `feat/s1-scanner`
Delivery: merge --no-ff to main after `make ci` green
Runner: `make ci`

## Specs
- S1 SPEC.md R1, R12 (walker and detection)
- S2 SPEC.md R2-R9 (rules AA000-AA010)
- S3 SPEC.md R10 (SARIF, text, json output)
- S4 SPEC.md R11 (labelled corpus and false-positive rate)
- S5 SPEC.md Interface Contracts (CLI, exit codes)

## Tasks
| ID | Task | Specs | Route | Status | Commit |
|---|---|---|---|---|---|
| T0 | SPEC, ADR 0001-0005, tracking, toolchain, scaffold | all | inline | done | 9be6397 |
| T1 | Model and SARIF renderer | S3 | inline | done | a3a0fb0 |
| T2 | Walker and detection | S1 | inline | done | a3a0fb0 |
| T3 | Rules AA000-AA010 | S2 | inline | done | a3a0fb0 |
| T4 | CLI, formats, exit codes | S5 | inline | done | a3a0fb0 |
| T5 | Corpus and metrics | S4 | inline | done | a3a0fb0 |
| T6 | Phase 3 review and close | all | inline | done | diff-reviewer PASS, test-runner PASS |
