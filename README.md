# agent-auditor

Security auditor for AI agents and MCP servers: static scan of manifests and agent configs, policy
engine, attack tests and a Docker-free sandbox, with SARIF output and a trust badge.

> Status: stages S1 (static scanner) and S2 (policy engine) implemented; S3-S5 under construction. See [SPEC.md](SPEC.md).

## Usage

Build with `python scripts/ci.py cargo build -j 2` (binary in `target/debug/agent-auditor`). Not
published to crates.io yet.

```text
agent-auditor scan [OPTIONS] <PATH>...
agent-auditor rules [--format text|json]
agent-auditor policy check <POLICY>
agent-auditor policy eval <POLICY> --request <FILE> [--format json|text]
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
| `--policy` | policy file | none | `--policy examples/policies/repo-guard.cedar` |

Report data goes to stdout (or `--output`); diagnostics go to stderr. Secrets are never printed:
only the first 4 characters followed by `…`.

### Exit codes

| Code | Meaning |
|---|---|
| 0 | No finding at or above `--fail-on` |
| 1 | At least one finding at or above `--fail-on` |
| 2 | Usage error (unknown command, flag or value) |
| 3 | A path does not exist or cannot be read, or the `--policy` file is invalid |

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

## Policies (S2)

A policy file is a subset of the [Cedar](https://www.cedarpolicy.com/) language (ADR 0006):
`permit` / `forbid` with `principal`, `action` and `resource` scopes (`==`, `in`), `when` /
`unless` conditions over `==` `!=` `<` `<=` `>` `>=` `in` `has` `like` `&&` `||` `!` `if`, sets with
`contains` / `containsAll` / `containsAny`, and `@id("...")` annotations. Decisions are default
deny; a satisfied `forbid` overrides every `permit`; a policy whose condition errors is skipped and
its error reported. Not supported: `is`, templates, arithmetic, record literals, tags and extension
functions.

| Command | Flag | Type | Default | Example |
|---|---|---|---|---|
| `policy eval` | `--request` | request JSON file (an object or an array) | required | `--request examples/policies/request.json` |
| `policy eval` | `--format` | `json` \| `text` | `json` | `--format text` |

| Code | `policy check` | `policy eval` |
|---|---|---|
| 0 | Policy file is valid | Every request is allowed |
| 1 | Policy errors, printed as `file:line:col: error: message` | At least one request is denied |
| 2 | Usage error | Usage error |
| 3 | File cannot be read | File cannot be read, or the policy or request is invalid |

A request is `{"principal", "action", "resource", "context"?, "entities"?}`; uids are
`"Type::\"id\""` strings or `{"type", "id"}` objects; each entity is `{"uid", "attrs"?, "parents"?}`.
`scan --policy` builds one request per MCP server (`Action::"run_server"`, resource
`Server::"<name>"` with attributes `command`, `args`, `url`, `env_keys`) and per MCP tool
(`Action::"expose_tool"`, resource `Tool::"<name>"` with `description`, `params`); the principal is
`Client::"<file>"` and `context.file` is the file. Each denial is an AA011 finding.

```console
$ target/debug/agent-auditor policy check examples/policies/repo-guard.cedar
3 policies OK
$ target/debug/agent-auditor policy eval examples/policies/repo-guard.cedar --request examples/policies/request.json --format text
deny: no-plain-http
allow: allow-all
$ echo $?
1
$ target/debug/agent-auditor scan --format text --policy examples/policies/repo-guard.cedar fixtures/corpus/remote-http
input/.vscode/mcp.json:3: error AA011: policy denies server 'tickets' (forbid: no-plain-http)
input/.vscode/mcp.json:5: error AA005: server 'tickets' is reached over plain http at tickets.example.com; use https
input/.vscode/mcp.json:7: error AA011: policy denies server 'local-dev' (forbid: no-plain-http)
input/.vscode/mcp.json:11: error AA011: policy denies server 'loopback' (forbid: no-plain-http)
4 findings in 1 file scanned
```

## What it checks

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
| AA011 | MCP server or tool denied by the `--policy` file | error |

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
