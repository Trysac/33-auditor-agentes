# B6 — Hardening before 1.0.0

Objective: Fix the review findings that block 1.0.0: no silent skip in `scan`, schema ids on every JSON output, the compatibility policy, and small CLI and limit fixes.
Branch: `chore/release-1.0.0`
Delivery: merge --no-ff to main after `make ci` green, then the §9 release commit and tag
Runner: `make ci`

## Specs
- S1 SPEC.md H1-H5 (skipped files)
- S2 SPEC.md H6 (schema ids)
- S3 SPEC.md H8-H12 (CLI and limits)
- S4 SPEC.md H7, H13, H14 (ADR 0010, docs)

## Tasks
| ID | Task | Specs | Route | Status | Commit |
|---|---|---|---|---|---|
| T0 | Reviews saved, SPEC S6, ADR 0010, S5 spec archived | all | inline | done | 37ad05c |
| T1 | Skipped files in model, walk, outputs, exit codes | S1 | inline | done | fe2e742, c929675 |
| T2 | Schema ids for scan, rules, policy eval JSON | S2 | inline | done | fe2e742, c929675 |
| T3 | CLI and limit fixes | S3 | inline | done | fe2e742, c929675 |
| T4 | ADR 0010 in docs, help, README, CHANGELOG | S4 | inline | done | fe2e742, c929675 |
| T5 | Phase 3 review and close | all | inline | done | this commit |
| T6 | Release 1.0.0: version, CHANGELOG, handoff checklist, merge and tag v1.0.0 | all | inline | done | this commit |
| R1 | GitHub release, crates.io publish, panel deploy (docs/handoff/miguel-checklist.md) | all | user | needs-miguel | |
