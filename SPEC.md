# SPEC: agent-auditor (index + active stage)
<!-- Active stage: S5 badge, registry and static panel. Closed stage specs live in docs/specs/. -->

## Goal / Why
- Audit an AI agent or MCP server setup before it runs: dangerous permissions, injected instructions, secrets, unpinned supply chain, insecure transport.
- S5: make results easy to show and compare. A trust badge (SVG, or a shields.io endpoint JSON) a repo can put in its README; a registry that folds many attack and sandbox reports into one deterministic JSON index; a static TypeScript panel that renders that index in a browser with no server and no runtime dependencies (ADR 0009).

## Stages (each closed with keystone phases 1-4 before the next)
| Stage | Spec | Status |
|---|---|---|
| S1 static scanner + SARIF | docs/specs/s1-scanner.md | closed |
| S2 policy engine (Cedar subset) | docs/specs/s2-policy.md | closed |
| S3 attack tests + score | docs/specs/s3-attacks.md | closed |
| S4 sandbox without Docker | docs/specs/s4-sandbox.md | closed |
| S5 badge, registry, panel | this file, G1-G14 | active |

## Out of Scope (S5)
- Hosting: the panel is built to `panel/dist/`; deploying it (demo domain) is a Miguel decision.
- A public registry service, uploads or accounts: the registry is a local file built from local reports.
- Fetching reports over the network: the panel reads `registry.json` next to it or a file the user picks.

## Interface Contracts (S1-S4 contracts unchanged; S5 additions are minor-version, 0.5.0)
- CLI `agent-auditor badge [OPTIONS] <PATH>...` (scans and runs the attack probes) or `agent-auditor badge [OPTIONS] --report <FILE>` (reads an `agent-auditor.attack.v1` JSON).
  - `--format <svg|json>` default `svg`; `--label <TEXT>` default `agent audit`; `--policy <FILE>` (paths only); `--output <FILE>`.
  - Exit 0 badge written; 2 usage error (paths and `--report` together, neither, empty label, unknown flag); 3 unreadable path, report or policy, or a report that is not valid `agent-auditor.attack.v1`.
- CLI `agent-auditor registry build <DIR> [--output <FILE>]`.
  - Exit 0 written; 2 usage error; 3 DIR unreadable, or a `*.json` in DIR that is not valid JSON, or a known-schema report missing a required field.
- Library `agent_auditor::badge::{Badge, color(grade: char) -> &'static str, from_attack_json(&str) -> Result<Badge, BadgeError>}`; `Badge::{new(label, score, grade), message() -> String, to_svg() -> String, to_endpoint_json() -> String}`.
- Library `agent_auditor::registry::{build(dir: &Path) -> Result<Registry, RegistryError>, Entry, Kind}`; `Registry::to_json() -> String`.
- Registry JSON (`schema: "agent-auditor.registry.v1"`): `tool_version`, `entries: [{id, kind: attack|sandbox, passed, score, grade, outcome, server, findings, report_version}]` (fields that do not apply are `null`), `skipped: [file name]`.
- Panel `panel/`: `src/registry.ts` exports `parseRegistry(data: unknown): Registry`, `filterEntries(entries, {kind, passed, query})`, `sortEntries(entries)`, `gradeColor(grade)`, `summary(entries)`; `src/main.ts` renders; `build.mjs` writes `dist/`.

## Requirements
- G1 `Badge::message()` SHALL be `"<score> <grade>"` (e.g. `92 A`); `color(grade)` SHALL be A `#4c1`, B `#97ca00`, C `#dfb317`, D `#fe7d37`, F `#e05d44`, anything else `#9f9f9f`.
- G2 `to_svg()` SHALL be a flat two-part badge (label on `#555`, message on the grade color), with `role="img"`, `aria-label="<label>: <message>"` and a `<title>`; widths from a fixed per-character estimate (no font metrics), so the same input gives the same bytes on every OS.
- G3 The label and message SHALL be XML-escaped (`& < > " '`); a label longer than 40 characters is a usage error (exit 2).
- G4 `to_endpoint_json()` SHALL be the shields.io endpoint schema `{"schemaVersion":1,"label":...,"message":...,"color":...}` with the color as hex without `#`.
- G5 GIVEN `badge <PATH>...` THEN the score and grade SHALL equal `attack <PATH>...` for the same paths and policy.
- G6 GIVEN `badge --report FILE` THEN `schema` SHALL be `agent-auditor.attack.v1` and `score` an integer 0-100; `grade` is recomputed from `score` with the S3 rule (a stored grade is not trusted); else exit 3.
- G7 `registry build DIR` SHALL read the `*.json` files directly in DIR (not recursive), in byte order of file name. `agent-auditor.attack.v1` → kind `attack` (score, grade from score, passed, `findings` = length of `findings`); `agent-auditor.sandbox.v1` → kind `sandbox` (outcome, server, passed); any other or missing `schema` → file name in `skipped`. `id` = file stem; `report_version` = the report's `tool_version` or `null`.
- G8 The registry JSON SHALL be deterministic: no timestamps or absolute paths, entries in file-name order, field order as the contract.
- G9 `parseRegistry` SHALL accept only `schema: "agent-auditor.registry.v1"` with an `entries` array and SHALL throw an `Error` naming the first bad field otherwise; unknown extra fields are ignored.
- G10 `sortEntries` SHALL order failing entries first, then by score ascending (`null` last), then by `id`; `filterEntries` matches `query` case-insensitively against `id` and `server`; `summary` counts total, passed, failed and the mean score of attack entries (rounded, `null` when none).
- G11 The panel SHALL render report data only through `textContent` / attributes (never `innerHTML` with data), ship a CSP `default-src 'self'` meta tag, load `registry.json` from its own folder, and accept a local file via an `<input type="file">`.
- G12 `node panel/build.mjs` SHALL write `panel/dist/` with `index.html`, `main.js`, `registry.js` (types stripped by `node:module` `stripTypeScriptTypes`, relative `.ts` imports rewritten to `.js`) and copy `panel/sample/registry.json`; every `.js` file in `dist/` passes `node --check`.
- G13 `panel/sample/registry.json` SHALL equal `registry build fixtures/registry` byte for byte (`tests/golden/registry.json` is the same file).
- G14 `--help`, README (badge, registry, panel sections) and CHANGELOG 0.5.0 SHALL match the binary; README examples run as written.

## Task plan (atomic)
- [ ] T1 (G1-G4) badge module: message, colors, SVG, endpoint JSON, escaping — verify: `make test`
- [ ] T2 (G5, G6) CLI `badge` from paths or an attack report, exit codes — verify: `make test`
- [ ] T3 (G7, G8, G13) registry module and CLI `registry build`, fixtures, golden — verify: `make test`
- [ ] T4 (G9-G12) panel: registry.ts, main.ts, index.html, build.mjs, node tests — verify: `make panel`
- [ ] T5 (G14) README, CHANGELOG, version 0.5.0, help sync — verify: `make ci`

## Test plan
- `tests/badge.rs`: message, colors per grade, escaping, golden `tests/golden/badge-92-a.svg`, endpoint JSON.
- `tests/cli_badge.rs`: paths vs `attack` score (G5), `--report` (valid, wrong schema, score 101), usage errors, `--format json`.
- `tests/registry.rs` + `tests/cli_registry.rs`: `fixtures/registry/` (two attack reports, one sandbox report, one unrelated JSON, one non-JSON file ignored), golden, bad JSON exit 3, missing dir exit 3.
- `panel/test/registry.test.ts`: parse (valid golden, wrong schema, missing entries), sort, filter, summary, colors. `panel/test/build.test.ts`: build into a temp dir, files present, no `: string` style annotations left, `node --check` passes.

## Invariants
- `scan`, `attack`, `rules`, `policy` and `sandbox` output is unchanged.
- Runtime deps stay `serde` + `serde_json` (ADR 0001); the panel has no npm dependencies (ADR 0009).
- No network in tests. stdout = data, stderr = diagnostics.
