# agent-auditor

Security auditor for AI agents and MCP servers: static scan of manifests and agent configs, policy
engine, attack tests and a Docker-free sandbox, with SARIF output and a trust badge.

> Status: under construction (stage S1, static scanner). See [SPEC.md](SPEC.md).

## What it checks (S1)

| Rule | What | Level |
|---|---|---|
| AA000 | Malformed agent config JSON | warning |
| AA001 | Instruction injection in an MCP tool description | error |
| AA002 | Hidden Unicode (zero-width, bidi controls) | error |
| AA003 | Hardcoded secret (masked in output) | error |
| AA004 | MCP server package run without a pinned version | warning |
| AA005 | Remote MCP server over plain `http` | error |
| AA006 | Tool advertising shell, eval or file deletion | warning |
| AA007 | Tool input schema that accepts anything | note |
| AA008 | Claude Code permission bypass | error |
| AA009 | Download piped into a shell | error |
| AA010 | Injection in AGENTS.md, CLAUDE.md, .cursorrules and similar | error |

## Development

- Toolchain: Rust is installed project-local in `.tools/` (ADR 0003). Run everything through
  `make` (or `python scripts/ci.py <target>`); builds use `-j 2`.
- `make setup` enables the git hooks (`.githooks/pre-push` runs `make ci`).
- `make ci` = format check, clippy with `-D warnings`, the test suite, corpus metrics and
  gitleaks. No GitHub Actions: every check runs locally.
- Tracking: follow seguimiento-v2 (Trysac/00c-mirador/standard/seguimiento-v2.md). Keep
  mirador.yaml, STATE.md and odd/tasks/*.md in that exact shape; update them in the same commit
  that changes the state. Anything that needs Miguel is `needs-miguel`, never a note inside `done`.
  No secrets or client data in these files (ADR 0005).
- Public repo: no secrets, personal paths or real configs in commits, fixtures or logs.

## License

MIT, see [LICENSE](LICENSE).
