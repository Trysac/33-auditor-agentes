# Auditor de agentes y MCP — state

Last update: 2026-11-30 (S2 SPEC written)
Phase: F2 — S2 policy engine

## Waiting on Miguel
- D1 (odd/tasks/docker-phase.md): authorize Docker or WSL to run the Linux sandbox backend end to end. needs-miguel.

## Blocked
none

## Next step
- S2 on `feat/s2-policy`: RED tests for parser, evaluator, conformance corpus, CLI and `scan --policy` (SPEC.md P1-P12), then GREEN, review, close.

## Blocks
| Block | Content | Status | Verify |
|---|---|---|---|
| B1 | S1 static scanner (MCP, agent configs) with SARIF 2.1.0 | done | `make ci` |
| B2 | S2 policy engine (Cedar subset) | in progress | `make ci` |
| B3 | S3 attack tests and score | pending | `make ci` |
| B4 | S4 sandbox without Docker | pending | `make ci` |
| B5 | S5 badge, registry and static panel | pending | `make ci` |
