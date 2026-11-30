# Auditor de agentes y MCP — state

Last update: 2026-11-30 (1.0.0 released, closed)
Phase: closed — 1.0.0 tagged `v1.0.0`

## Waiting on Miguel
- D1 (odd/tasks/docker-phase.md): authorize Docker or WSL to run the Linux sandbox backend end to end. needs-miguel.
- R1 (odd/tasks/b6-hardening.md): GitHub release, crates.io publish and panel deploy for v1.0.0 (docs/handoff/miguel-checklist.md). needs-miguel.

## Blocked
none

## Next step
- none for the agent; project closed. Items for Miguel above.

## Blocks
| Block | Content | Status | Verify |
|---|---|---|---|
| B1 | S1 static scanner (MCP, agent configs) with SARIF 2.1.0 | done | `make ci` |
| B2 | S2 policy engine (Cedar subset) | done | `make ci` |
| B3 | S3 attack tests and score | done | `make ci` |
| B4 | S4 sandbox without Docker | done | `make ci` |
| B5 | S5 badge, registry and static panel | done | `make ci` |
| B6 | S6 hardening before 1.0.0 | done | `make ci` |
