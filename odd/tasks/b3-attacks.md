# B3 — Attack tests and trust score

Objective: Run a deterministic attack-probe suite (injection, prompt leak, excessive permissions, typosquatting) over an agent setup and report a trust score.
Branch: `feat/s3-attacks`
Delivery: merge --no-ff to main after `make ci` green
Runner: `make ci`

## Specs
- S1 SPEC.md A1, A2 (AA012 prompt-leak channel)
- S2 SPEC.md A3-A5 (AA013 typosquat, known list)
- S3 SPEC.md A6, A7, A9 (probes, score, report)
- S4 SPEC.md A8, A10 (CLI `attack`, attack fixtures)
- S5 SPEC.md A11, A12 (corpus, docs, 0.3.0)

## Tasks
| ID | Task | Specs | Route | Status | Commit |
|---|---|---|---|---|---|
| T0 | SPEC S3, ADR 0007, S2 spec archived | all | inline | done | d746609 |
| T1 | AA012 prompt-leak channel | S1 | inline | done | 1659c4d |
| T2 | AA013 typosquat and known list | S2 | inline | done | 1659c4d |
| T3 | Attack module, score, report | S3 | inline | done | 1659c4d |
| T4 | CLI attack and fixtures | S4 | inline | done | 1659c4d |
| T5 | Corpus, docs, CHANGELOG 0.3.0 | S5 | inline | done | 1659c4d |
| T6 | Phase 3 review and close | all | inline | done | diff-reviewer PASS, test-runner PASS |
