# Journal

## 2026-11-30

- Session open 08:05 -05:00; account usage at open: 35 % of the weekly allowance (all models).
- Read protocol, ficha 33, doc 32 and keystone rules. Verified the current MCP revision
  (2026-07-28) and SARIF 2.1.0 before writing SPEC.md → ADR 0002.
- No Rust on this PC → official rustup installed project-local in `.tools/` → ADR 0003.
- S1 SPEC: kinds K1-K4, rules AA000-AA010, R1-R12, tasks T1-T5; detection by shape → ADR 0004.
- S1 RED 08:20: 60 failing tests (model, SARIF, walker, rules, CLI, corpus); `.claude/.tdd-green` set.
- S1 GREEN 10:22: all tests pass. Three slips fixed in code: byte slicing in the middle of a
  UTF-8 character in the secret scanner (panic on emoji lines), a trailing comma followed by a
  JSONC comment, and a clippy `collapsible_if`. `cargo fmt` reflowed the frozen test files;
  layout only, committed apart as `style(tests)` so the TDD lock stays auditable.
- Corpus: 16 cases, recall 1.0, false-positive rate 0.0 → evidence/2026-11-30/corpus-metrics.json.
