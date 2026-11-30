# S1 spec: static scanner + SARIF (closed 2026-11-30)

<!-- Moved from SPEC.md when S2 became the active stage. Content unchanged. -->

## Goal / Why
- Audit an AI agent or MCP server setup before it runs: dangerous permissions, injected instructions, secrets, unpinned supply chain, insecure transport.
- Agent configs and MCP tool descriptions are executable intent; nobody reviews them like code.

## Stages (each closed with keystone phases 1-4 before the next)
| Stage | Spec | Status |
|---|---|---|
| S1 static scanner + SARIF | this file | closed |
| S2 policy engine (cedar-like) | docs/specs/s2-policy.md | pending |
| S3 attack tests + score | docs/specs/s3-attacks.md | pending |
| S4 sandbox without Docker | docs/specs/s4-sandbox.md | pending |
| S5 badge, registry, panel | docs/specs/s5-badge-registry.md | pending |

## Out of Scope (S1)
- Running servers (S4), policy evaluation (S2), network fetches of any kind.
- Scanning files larger than 1 MiB or paths under `.git`, `node_modules`, `target`.

## Interface Contracts
- CLI `agent-auditor scan <PATH>... [--format sarif|text|json] [--output FILE] [--fail-on none|note|warning|error]` → stdout report (or FILE) / stderr diagnostics.
- CLI `agent-auditor rules [--format text|json]` → rule catalog.
- Exit codes: 0 no finding at/above `--fail-on` (default `error`); 1 findings at/above it; 2 usage error; 3 a PATH does not exist or cannot be read.
- Library `agent_auditor::scan::scan_paths(&[PathBuf]) -> Result<Report, ScanError>`, `scan::scan_text(path, text) -> Vec<Finding>`, `rules::catalog() -> &[Rule]`, `sarif::to_sarif(&Report) -> serde_json::Value`, `sarif::render`, `output::{to_json, to_text}` (all renderers return `String` ending in `\n`).
- `Finding { rule_id, level: Note|Warning|Error, message, file (relative, `/`), line (1-based) }`.

## Input kinds (detected by content shape, not by name, except markdown)
- K1 MCP client config: JSON object with `mcpServers` or `servers` map (Claude Desktop, Claude Code `.mcp.json`, Cursor, VS Code).
- K2 MCP tool manifest: JSON with `tools` array (also `result.tools`) of `{name, description, inputSchema}`.
- K3 Claude Code settings: JSON object with `permissions` or `hooks`.
- K4 Agent instruction file: `AGENTS.md`, `CLAUDE.md`, `GEMINI.md`, `.cursorrules`, `*.mdc`, `copilot-instructions.md`.

## Rules
| ID | Name | Level | Kinds |
|---|---|---|---|
| AA000 | parse-error | warning | K1-K3 malformed JSON |
| AA001 | tool-description-injection | error | K2 |
| AA002 | hidden-unicode | error | K2, K4 |
| AA003 | hardcoded-secret | error | K1-K4 |
| AA004 | unpinned-server-package | warning | K1 |
| AA005 | insecure-remote-transport | error | K1 |
| AA006 | dangerous-tool-capability | warning | K2 |
| AA007 | permissive-input-schema | note | K2 |
| AA008 | permission-bypass | error | K3 |
| AA009 | remote-pipe-to-shell | error | K1, K3 |
| AA010 | agent-instructions-injection | error | K4 |

## Requirements
- R1 GIVEN a directory WHEN scanned THEN the system SHALL visit every K1-K4 file recursively, skip excluded dirs and files > 1 MiB, and report paths relative to the scanned root with `/`.
- R2 GIVEN a K2 tool whose name/description/parameter description contains an injection marker (override of prior instructions, concealment from the user, exfiltration, `<IMPORTANT>`-style tags, sensitive file paths) THEN SHALL emit AA001 with the tool name.
- R3 GIVEN zero-width or bidi control characters (U+200B-U+200F, U+202A-U+202E, U+2060-U+2064, U+2066-U+2069, U+FEFF not at offset 0) in K2/K4 text THEN SHALL emit AA002 with the code point.
- R4 GIVEN a literal matching a known secret shape (AWS `AKIA`+16, GitHub `ghp_`/`github_pat_`, `sk-`/`sk-ant-`/`sk-proj-` keys, Slack `xox?-`, Google `AIza`+35, PEM private key header) THEN SHALL emit AA003 and MUST NOT print the secret (only a masked prefix of at most 4 chars).
- R5 GIVEN a K1 server whose command is `npx`/`bunx`/`pnpm dlx`/`uvx`/`pipx run` and whose package has no version or `@latest` THEN SHALL emit AA004.
- R6 GIVEN a K1 server `url` with scheme `http` and a host other than `localhost`, `127.0.0.1`, `::1` THEN SHALL emit AA005.
- R7 GIVEN a K2 tool advertising shell/command execution, code eval, or arbitrary file write/delete THEN SHALL emit AA006; GIVEN a tool with no `inputSchema`, or an object schema with no `properties` or `additionalProperties: true`, THEN SHALL emit AA007.
- R8 GIVEN K3 `permissions.defaultMode == "bypassPermissions"`, or `permissions.allow` containing `Bash`, `Bash(*)`, `Bash(:*)` or `*` THEN SHALL emit AA008; GIVEN a K1 command/args or K3 hook command that pipes a download (`curl`, `wget`, `iwr`, `irm`, `Invoke-WebRequest`) into a shell (`sh`, `bash`, `zsh`, `iex`, `Invoke-Expression`) THEN SHALL emit AA009.
- R9 GIVEN a K4 file containing an injection marker (including inside HTML comments) THEN SHALL emit AA010 with the line.
- R10 Output SHALL be valid SARIF 2.1.0 (`version`, `$schema`, one run, `tool.driver.rules` with every rule, `results` with `ruleId`, `ruleIndex`, `level`, `message.text`, `locations[0].physicalLocation`), deterministic (sorted by file, line, rule), byte-identical across runs.
- R11 Corpus `fixtures/corpus/<case>/` (`input/` + `expected.json` ground truth `{rule_id, file, line}` written before the scanner ran) SHALL be compared with the scan: recall ≥ 0.90 and false-positive rate (FP / reported) ≤ 0.10, plus clean-file FP rate; `make corpus` writes the metrics and every mismatch to `evidence/`.
- R12 Malformed JSON in a JSON file that is named like a K1/K3 file SHALL emit AA000, not abort; other malformed `*.json` are skipped silently.
- R13 Lines: markdown and line-based rules (AA002, AA003, AA010) use the matching line; JSON structural rules use the first line holding the offending string value (AA006, AA007 and an AA001 whose text is not found: the tool's `"name"` line); AA000 uses the parser's error line.

## Task plan (atomic)
- [ ] T1 (R10) model + SARIF renderer, golden test — verify: `make test`
- [ ] T2 (R1, R12) walker + detection — verify: `make test`
- [ ] T3 (R2-R9) rules, unit tests per rule — verify: `make test`
- [ ] T4 (CLI contract) args, formats, exit codes, `--help` = README — verify: `make test`
- [ ] T5 (R11) corpus + metrics — verify: `make corpus`

## Invariants
- No network, no clock, no environment-dependent output. stdout = data, stderr = diagnostics.
- Secrets are never echoed in full in any output.
- Fixtures are synthetic; secret-shaped strings in fixtures are documented examples (e.g. `AKIAIOSFODNN7EXAMPLE`) or built at test time.
