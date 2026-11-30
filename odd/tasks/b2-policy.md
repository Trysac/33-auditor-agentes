# B2 — Policy engine (Cedar subset)

Objective: Parse, check and evaluate Cedar-style policies over agent requests, and enforce them on scanned MCP configs and tool manifests.
Branch: `feat/s2-policy`
Delivery: merge --no-ff to main after `make ci` green
Runner: `make ci`

## Specs
- S1 SPEC.md P1, P2, P12 (parser, ids, limits)
- S2 SPEC.md P3-P9 (evaluator semantics)
- S3 SPEC.md P11 (conformance corpus)
- S4 SPEC.md Interface Contracts (`policy check|eval`, exit codes)
- S5 SPEC.md P10 (`scan --policy`, AA011)

## Tasks
| ID | Task | Specs | Route | Status | Commit |
|---|---|---|---|---|---|
| T0 | SPEC S2, ADR 0006, S1 spec archived | all | inline | done | efb2085 |
| T1 | Lexer, parser, errors | S1 | inline | done | 7fa9a5f |
| T2 | Evaluator, entities, request JSON | S2 | inline | done | 7fa9a5f |
| T3 | Conformance corpus | S3 | inline | done | e00038e |
| T4 | CLI policy check/eval | S4 | inline | done | 7fa9a5f |
| T5 | scan --policy and AA011 | S5 | inline | done | 7fa9a5f |
| T6 | Phase 3 review and close | all | inline | done | diff-reviewer PASS, test-runner PASS |
