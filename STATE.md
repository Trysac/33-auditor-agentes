# Auditor de agentes y MCP — state

Last update: 2026-11-30 (S1 GREEN pushed a3a0fb0; phase 3 review)
Phase: F2 — S1 static scanner with SARIF output

## Waiting on Miguel
- D1 (odd/tasks/docker-phase.md): authorize Docker or WSL to run the Linux sandbox backend end to end. needs-miguel.

## Blocked
none

## Next step
- Resume point: S1 phase 3 review on `feat/s1-scanner` (a3a0fb0): diff-reviewer + test-runner, then
  phase 4 close (STATE, feature_list passes, b1 tasks, merge --no-ff to main, delete branch).

## Blocks
| Block | Content | Status | Verify |
|---|---|---|---|
| B1 | S1 static scanner (MCP, agent configs) with SARIF 2.1.0 | in-progress | `make ci` |
| B2 | S2 policy engine (cedar-like) | pending | `make ci` |
| B3 | S3 attack tests and score | pending | `make ci` |
| B4 | S4 sandbox without Docker | pending | `make ci` |
| B5 | S5 badge, registry and static panel | pending | `make ci` |
