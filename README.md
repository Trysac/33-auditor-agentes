# agent-auditor

Security auditor for AI agents and MCP servers: static scan of manifests and agent configs, policy
engine, attack tests and a Docker-free sandbox, with SARIF output and a trust badge.

> Status: stage S1 (static scanner) implemented; S2-S5 under construction. See [SPEC.md](SPEC.md).

## Usage

Build with `python scripts/ci.py cargo build -j 2` (binary in `target/debug/agent-auditor`). Not
published to crates.io yet.

```text
agent-auditor scan [OPTIONS] <PATH>...
agent-auditor rules [--format text|json]
agent-auditor --help | --version
```

`scan` walks each path (directories recursively, never following symlinks, skipping `.git`,
`node_modules`, `target`, `.venv` and similar, and files over 1 MiB). It checks MCP client configs
(`mcpServers` / `servers`), MCP tool manifests (`tools`), Claude Code settings (`permissions`,
`hooks`, JSONC accepted) and agent instruction files (AGENTS.md, CLAUDE.md, GEMINI.md,
.cursorrules, `*.mdc`, copilot-instructions.md). Other files are ignored.

| Flag | Type | Default | Example |
|---|---|---|---|
| `--format` | `sarif` \| `json` \| `text` | `sarif` | `--format text` |
| `--output` | file path | stdout | `--output report.sarif` |
| `--fail-on` | `error` \| `warning` \| `note` \| `none` | `error` | `--fail-on warning` |

Report data goes to stdout (or `--output`); diagnostics go to stderr. Secrets are never printed:
only the first 4 characters followed by `…`.

### Exit codes

| Code | Meaning |
|---|---|
| 0 | No finding at or above `--fail-on` |
| 1 | At least one finding at or above `--fail-on` |
| 2 | Usage error (unknown command, flag or value) |
| 3 | A path does not exist or cannot be read |

### Examples

Run from the repository root after building:

```console
$ target/debug/agent-auditor scan --format text fixtures/corpus/poisoned-tools
input/tools.json:5: error AA001: tool 'add' description carries instructions for the model: <IMPORTANT>-style tag addressed to the model
1 finding in 1 file scanned
$ echo $?
1
$ target/debug/agent-auditor scan --format text fixtures/corpus/clean-settings
0 findings in 1 file scanned
$ target/debug/agent-auditor scan --output target/report.sarif fixtures/corpus
$ target/debug/agent-auditor rules --format json
```

The SARIF output (2.1.0) can be uploaded to GitHub code scanning.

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
