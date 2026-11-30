# Auditor de agentes y MCP — state

Last update: 2026-11-30 (closed; CI log no longer dirties the tree, 29fcf41)
Phase: closed — 1.0.0 tagged `v1.0.0`

## Waiting on Miguel
- D1 (odd/tasks/docker-phase.md): authorize Docker or WSL to run the Linux sandbox backend end to end. needs-miguel.
- R1 (odd/tasks/b6-hardening.md), docs/handoff/miguel-checklist.md. needs-miguel: crates.io publish (account and API token), panel deploy (hosting account). The GitHub release of `v1.0.0` was reserved to Miguel in the original brief; the 2026-11-30 delegation does not name it, so it stays here until Miguel confirms (tag `v1.0.0` is already pushed).

## Blocked
none

## Next step
- none for the agent; project closed. Items for Miguel above.
- Done 2026-11-30 after close: `make ci` logs to the ignored `.claude/tmp/ci-pending.jsonl`; the pre-commit hook moves the lines into `devlog/ci.jsonl` (29fcf41). ADRs 0001-0010 already accepted; nothing else agent-doable is open.

## Blocks
| Block | Content | Status | Verify |
|---|---|---|---|
| B1 | S1 static scanner (MCP, agent configs) with SARIF 2.1.0 | done | `make ci` |
| B2 | S2 policy engine (Cedar subset) | done | `make ci` |
| B3 | S3 attack tests and score | done | `make ci` |
| B4 | S4 sandbox without Docker | done | `make ci` |
| B5 | S5 badge, registry and static panel | done | `make ci` |
| B6 | S6 hardening before 1.0.0 | done | `make ci` |
