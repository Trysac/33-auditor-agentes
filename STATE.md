# Auditor de agentes y MCP — state

Last update: 2026-11-30 (S1 closed and merged to main)
Phase: F2 — S2 policy engine

## Waiting on Miguel
- D1 (odd/tasks/docker-phase.md): authorize Docker or WSL to run the Linux sandbox backend end to end. needs-miguel.

## Blocked
none

## Next step
- S2: SPEC section for the policy engine on `feat/s2-policy`, then RED, GREEN, review, close.

## Blocks
| Block | Content | Status | Verify |
|---|---|---|---|
| B1 | S1 static scanner (MCP, agent configs) with SARIF 2.1.0 | done | `make ci` |
| B2 | S2 policy engine (cedar-like) | pending | `make ci` |
| B3 | S3 attack tests and score | pending | `make ci` |
| B4 | S4 sandbox without Docker | pending | `make ci` |
| B5 | S5 badge, registry and static panel | pending | `make ci` |
