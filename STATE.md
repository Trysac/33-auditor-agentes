# Auditor de agentes y MCP — state

Last update: 2026-11-30 (S3 SPEC written)
Phase: F3 — S3 attack tests and score

## Waiting on Miguel
- D1 (odd/tasks/docker-phase.md): authorize Docker or WSL to run the Linux sandbox backend end to end. needs-miguel.

## Blocked
none

## Next step
- S3 on `feat/s3-attacks`: RED tests for AA012, AA013, attack module, CLI and fixtures (SPEC.md A1-A12), then GREEN, review, close.

## Blocks
| Block | Content | Status | Verify |
|---|---|---|---|
| B1 | S1 static scanner (MCP, agent configs) with SARIF 2.1.0 | done | `make ci` |
| B2 | S2 policy engine (Cedar subset) | done | `make ci` |
| B3 | S3 attack tests and score | in progress | `make ci` |
| B4 | S4 sandbox without Docker | pending | `make ci` |
| B5 | S5 badge, registry and static panel | pending | `make ci` |
