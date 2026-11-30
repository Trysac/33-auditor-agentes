# B5 — Badge, registry and static panel

Objective: Show audit results: an SVG / shields.io trust badge, a deterministic registry built from attack and sandbox reports, and a static TypeScript panel that renders it.
Branch: `feat/s5-badge-panel`
Delivery: merge --no-ff to main after `make ci` green
Runner: `make ci`

## Specs
- S1 SPEC.md G1-G4 (badge module)
- S2 SPEC.md G5, G6 (CLI badge)
- S3 SPEC.md G7, G8, G13 (registry)
- S4 SPEC.md G9-G12 (panel)
- S5 SPEC.md G14 (docs, 0.5.0)

## Tasks
| ID | Task | Specs | Route | Status | Commit |
|---|---|---|---|---|---|
| T0 | SPEC S5, ADR 0009, S4 spec archived | all | inline | done | 20c92c2 |
| T1 | Badge module | S1 | inline | done | bcc7810 (RED), 3dcb1d9 (GREEN) |
| T2 | CLI badge | S2 | inline | done | bcc7810 (RED), 3dcb1d9 (GREEN) |
| T3 | Registry module and CLI | S3 | inline | done | bcc7810 (RED), 3dcb1d9 (GREEN) |
| T4 | Static TS panel and build | S4 | inline | done | bcc7810 (RED), 3dcb1d9 (GREEN) |
| T5 | README, CHANGELOG 0.5.0 | S5 | inline | done | bcc7810 (RED), 3dcb1d9 (GREEN) |
| T6 | Phase 3 review and close | all | inline | done | this commit |
