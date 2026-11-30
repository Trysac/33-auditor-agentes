# B4 — Sandbox without Docker

Objective: Run an MCP server or command under a Windows Job Object sandbox with limits, tree kill, scrubbed environment and S2 policy on launch and on process creation.
Branch: `feat/s4-sandbox`
Delivery: merge --no-ff to main after `make ci` green
Runner: `make ci`

## Specs
- S1 SPEC.md X1-X5 (Job Object backend)
- S2 SPEC.md X6-X8 (environment, cwd, stdin, capture)
- S3 SPEC.md X9-X11 (config server, policy)
- S4 SPEC.md X12, X13 (report, stub, CLI)
- S5 SPEC.md X14 (docs, 0.4.0)

## Tasks
| ID | Task | Specs | Route | Status | Commit |
|---|---|---|---|---|---|
| T0 | SPEC S4, ADR 0008, S3 spec archived | all | inline | done | a699d1d |
| T1 | Job Object backend | S1 | inline | done | f5b11bb |
| T2 | Environment, cwd, stdin, capture | S2 | inline | done | f5b11bb |
| T3 | Config server and policy | S3 | inline | done | f5b11bb |
| T4 | Report, stub, CLI sandbox | S4 | inline | done | f5b11bb |
| T5 | README, CHANGELOG 0.4.0 | S5 | inline | done | f5b11bb |
| T6 | Phase 3 review and close | all | inline | done | this commit |
