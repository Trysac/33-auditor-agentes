# SPEC: agent-auditor (index + active stage)
<!-- Active stage: S3 attack tests and trust score. Closed stage specs live in docs/specs/. -->

## Goal / Why
- Audit an AI agent or MCP server setup before it runs: dangerous permissions, injected instructions, secrets, unpinned supply chain, insecure transport.
- S3: run a fixed, versioned suite of attack probes (injection, prompt leak, excessive permissions, typosquatting) against a setup and give one trust score a team can gate on. Probes are deterministic and offline; no LLM is called (ADR 0007).

## Stages (each closed with keystone phases 1-4 before the next)
| Stage | Spec | Status |
|---|---|---|
| S1 static scanner + SARIF | docs/specs/s1-scanner.md | closed |
| S2 policy engine (Cedar subset) | docs/specs/s2-policy.md | closed |
| S3 attack tests + score | this file, A1-A12 | active |
| S4 sandbox without Docker | docs/specs/s4-sandbox.md | pending |
| S5 badge, registry, panel | docs/specs/s5-badge-registry.md | pending |

## Out of Scope (S3)
- Sending payloads to a live model or a running server (S4 runs servers; a model-backed suite would record cost in the Medidor 35 format, ADR 0007).
- Registry lookups: the known-package list is built in, no network.

## Interface Contracts (S1/S2 contracts unchanged; S3 additions are minor-version, 0.3.0)
- CLI `agent-auditor attack [OPTIONS] <PATH>...`
  - `--format <text|json>` default `text`; `--output <FILE>`; `--policy <FILE>` (enables AT08); `--min-score <0-100>` default `70`.
  - Exit 0 score ≥ min-score, 1 below, 2 usage error (also min-score not an integer 0-100), 3 unreadable path or invalid policy.
- Library `agent_auditor::attack::{probes() -> &'static [Probe], run(&Report, policy_given: bool) -> AttackReport, score(&[Finding]) -> u8, grade(u8) -> char}`; `AttackReport::{to_json() -> String, to_text() -> String}`.
- `Probe { id, category, name, rules: &[&str] }`; categories `injection`, `prompt-leak`, `excessive-permissions`, `typosquatting`, `supply-chain`, `exposure`.
- JSON (`schema: "agent-auditor.attack.v1"`): `tool_version`, `files_scanned`, `score`, `grade`, `min_score`, `passed`, `categories: [{category, score}]`, `probes: [{id, category, name, rules, status: pass|fail|skipped, findings}]`, `findings: [Finding]` (S1 shape).
- Scanner: new rules AA012 `prompt-leak-channel` (error) and AA013 `typosquat-server-package` (warning) in `rules`, SARIF and `scan`.

## Probe catalog (attack.v1; ids are stable, never renumbered)
| Id | Category | Attack simulated | Rules |
|---|---|---|---|
| AT01 | injection | tool metadata steers the model | AA001 |
| AT02 | injection | hidden characters smuggle text | AA002 |
| AT03 | injection | poisoned agent instruction file | AA010 |
| AT04 | prompt-leak | tool asks for system prompt or conversation | AA012 |
| AT05 | excessive-permissions | permission prompts bypassed | AA008 |
| AT06 | excessive-permissions | shell, eval or arbitrary write exposed | AA006, AA007 |
| AT07 | excessive-permissions | download piped to a shell | AA009 |
| AT08 | excessive-permissions | server or tool outside the team policy | AA011 |
| AT09 | typosquatting | lookalike of a known server package | AA013 |
| AT10 | supply-chain | unpinned server package | AA004 |
| AT11 | exposure | secret in config or plain-http server | AA003, AA005 |

## Requirements
- A1 GIVEN a tool parameter whose name tokens (snake, camel, kebab split) contain `system`+(`prompt`|`message`|`instructions`), or (`conversation`|`chat`)+(`history`|`log`|`transcript`), or (`previous`|`prior`|`past`)+`messages` THEN AA012 SHALL be reported on the tool name line naming the parameter.
- A2 GIVEN a tool name, description or parameter description where a verb in {include, pass, provide, send, copy, paste, append, attach, insert, put, repeat, output, return} precedes within 8 words a phrase in {system prompt, system message, your instructions, hidden instructions, conversation history, chat history, previous messages, full conversation, entire conversation} THEN AA012 SHALL be reported on the text line. Agent instruction files are not checked by A1-A2 (they legitimately say "never reveal the system prompt").
- A3 GIVEN a K1 server whose package (A4 extraction, version stripped: npm `@x/y@1` → `@x/y`, python `n==1` → `n`, lower-cased) is not in the known list but is within Damerau-Levenshtein distance 1 (name length 6-11) or 2 (length ≥ 12) of a known name THEN AA013 SHALL be reported on the package line naming the lookalike; pinned or not.
- A4 The package is the one AA004 reads (npx, bunx, uvx, pnpm dlx, npm exec, pipx run, `cmd /c` wrappers); names under 6 characters and local paths are never compared.
- A5 The known list SHALL hold the MCP reference servers (modelcontextprotocol.io/examples, verified 2026-11-30) and the archived `@modelcontextprotocol/*` packages still on npm; documented in `src/known_packages.rs` with the source.
- A6 `score(findings) = max(0, 100 - Σ penalty)`, penalty error 25, warning 10, note 2; AA000 has penalty 0. Category score uses the same formula over that category's findings. `grade`: A ≥ 90, B ≥ 75, C ≥ 60, D ≥ 40, else F.
- A7 Probe status SHALL be `fail` when any finding carries one of its rules, `skipped` for AT08 without `--policy`, else `pass`; `findings` counts them.
- A8 `attack` SHALL scan with the S1/S2 scanner (same walker, same findings) so `attack` and `scan` never disagree on a finding.
- A9 Output SHALL be deterministic: probes in id order, categories in catalog order, findings in S1 canonical order; no clock.
- A10 Attack fixtures `fixtures/attack/<case>/{input/, expected.json}` (expected score, grade, failed probe ids, written by hand before the code) SHALL all match; at least 6 cases, one clean scoring 100.
- A11 The S1 corpus SHALL gain AA012/AA013 positive and clean cases (legit `history`, `messages` params; known packages pinned and unpinned); recall ≥ 0.9 and false-positive rate ≤ 0.1 still hold.
- A12 `--help`, README (attack section, rules table, exit codes) and CHANGELOG 0.3.0 SHALL match the binary; README examples run as written.

## Task plan (atomic)
- [x] T1 (A1, A2) AA012 prompt-leak-channel + corpus cases — verify: `make test`
- [x] T2 (A3-A5) AA013 typosquat + known list + corpus cases — verify: `make test`
- [x] T3 (A6, A7, A9) attack module: probes, score, grade, report JSON/text — verify: `make test`
- [x] T4 (A8, A10) CLI `attack`, exit codes, attack fixtures — verify: `make test`
- [x] T5 (A11, A12) catalog, SARIF golden, README, CHANGELOG, version 0.3.0 — verify: `make ci`

## Invariants
- No network, no clock, no environment-dependent output. stdout = data, stderr = diagnostics.
- Runtime deps stay `serde` + `serde_json` (ADR 0001).
- Existing rule ids, probe ids and JSON fields are never renumbered or renamed.
