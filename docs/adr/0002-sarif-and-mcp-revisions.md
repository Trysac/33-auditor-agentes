# ADR 0002 — SARIF 2.1.0 output and MCP 2026-07-28 as the reference revision

Date: 2026-11-30 · Status: accepted · Stage: S1

## Context
Findings must be consumable by code-scanning tools. MCP keeps evolving; the scanner must know
which revision's shapes it reads.

## Options
1. Own JSON only. 2. SARIF 2.1.0 (OASIS standard, the version GitHub code scanning ingests)
plus own JSON and text.

## Decision
- SARIF 2.1.0 with `$schema` `https://json.schemastore.org/sarif-2.1.0.json`; one run, full rule
  catalog in `tool.driver.rules`, `security-severity` property for each rule.
- MCP reference revision: **2026-07-28** (checked 2026-11-30 on modelcontextprotocol.io: latest
  revision, stateless, previous 2025-11-25). Tool shape read: `name`, `description`,
  `inputSchema`, `annotations`. Client configs: `mcpServers` (Claude, Cursor) and `servers` (VS Code).
- Also `--format json` (own, stable) and `--format text`.

## Consequences
- Output is ingestable by GitHub code scanning when Miguel enables it (no Actions used here).
- A future MCP revision changing tool shapes needs a minor release and a new ADR.
