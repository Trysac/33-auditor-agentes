# Auditor de agentes y MCP — state

Last update: 2026-11-30 (S4 closed)
Phase: F5 — S5 badge, registry and static panel

## Waiting on Miguel
- D1 (odd/tasks/docker-phase.md): authorize Docker or WSL to run the Linux sandbox backend end to end. needs-miguel.

## Blocked
none

## Next step
- S5 on `feat/s5-badge-panel`: SPEC (badge, registry, static TS panel), then RED, GREEN, review, close.

## Blocks
| Block | Content | Status | Verify |
|---|---|---|---|
| B1 | S1 static scanner (MCP, agent configs) with SARIF 2.1.0 | done | `make ci` |
| B2 | S2 policy engine (Cedar subset) | done | `make ci` |
| B3 | S3 attack tests and score | done | `make ci` |
| B4 | S4 sandbox without Docker | done | `make ci` |
| B5 | S5 badge, registry and static panel | in progress | `make ci` |
