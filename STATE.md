# Auditor de agentes y MCP — state

Last update: 2026-11-30 (S6 SPEC)
Phase: §9 — S6 hardening before 1.0.0 (reviews BLOCK: architecture, code)

## Waiting on Miguel
- D1 (odd/tasks/docker-phase.md): authorize Docker or WSL to run the Linux sandbox backend end to end. needs-miguel.

## Blocked
none

## Next step
- S6 hardening on `chore/release-1.0.0`: SPEC done (H1-H14, ADR 0010); next RED tests `tests/hardening.rs`, `tests/cli_hardening.rs`, then GREEN, review, close; then §9 release commit 1.0.0 and tag v1.0.0 (no GitHub release, no crates.io publish, no panel deploy).

## Blocks
| Block | Content | Status | Verify |
|---|---|---|---|
| B1 | S1 static scanner (MCP, agent configs) with SARIF 2.1.0 | done | `make ci` |
| B2 | S2 policy engine (Cedar subset) | done | `make ci` |
| B3 | S3 attack tests and score | done | `make ci` |
| B4 | S4 sandbox without Docker | done | `make ci` |
| B5 | S5 badge, registry and static panel | done | `make ci` |
| B6 | S6 hardening before 1.0.0 | in progress | `make ci` |
