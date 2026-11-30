# ADR 0004 — Detect inputs by content shape; marker lists for injection

Date: 2026-11-30 · Status: accepted · Stage: S1

## Context
MCP configs live under many names (`.mcp.json`, `mcp.json`, `claude_desktop_config.json`,
`.cursor/mcp.json`, `.vscode/mcp.json`). Injection detection without a model must stay precise.

## Decision
- JSON files are classified by shape (`mcpServers`/`servers`, `tools`, `permissions`/`hooks`);
  markdown instruction files by name.
- Injection = curated, case-insensitive phrase markers grouped by intent (override, concealment,
  exfiltration, tag smuggling, sensitive paths). No model in S1; S3 adds attack tests.
- Precision is measured on a labelled corpus (`make corpus`); a marker that causes a false positive
  in the benign corpus is narrowed, never the corpus label.

## Consequences
- Zero cost, deterministic, explainable findings. Paraphrased injections can be missed; recall
  is reported honestly per corpus.
