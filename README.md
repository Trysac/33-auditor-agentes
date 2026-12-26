# agent-auditor

Security auditor for AI agents and MCP servers: static scan of manifests and agent configs, policy
engine, attack tests and a Docker-free sandbox, with SARIF output and a trust badge.

> Status: 1.0.0. Stages S1-S6 implemented (static scanner, policy engine, attack probes and trust score, Windows and Linux sandbox, badge, registry and panel, hardening). See [SPEC.md](SPEC.md) and [Compatibility](#compatibility).

![agent-auditor scanning a sample MCP config and exiting with the --fail-on status](docs/assets/demo.gif)

The GIF replays a real run of `scan` on `fixtures/corpus/unpinned-servers` (captured output, not edited).

## Usage

Build with `python scripts/ci.py cargo build -j 2` (binary in `target/debug/agent-auditor`). Not
published to crates.io yet.

```text
agent-auditor scan [OPTIONS] <PATH>...
agent-auditor attack [OPTIONS] <PATH>...
agent-auditor rules [--format text|json]
agent-auditor policy check <POLICY>
agent-auditor policy eval <POLICY> --request <FILE> [--format json|text]
agent-auditor sandbox [OPTIONS] -- <COMMAND> [ARGS]...
agent-auditor sandbox [OPTIONS] --config <FILE> --server <NAME>
agent-auditor badge [OPTIONS] <PATH>... | --report <FILE>
agent-auditor registry build <DIR> [--output <FILE>]
agent-auditor --help | --version
```

`scan` walks each path (directories recursively, never following symlinks, skipping `.git`,
`node_modules`, `target`, `.venv` and similar). It checks MCP client configs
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

A candidate file over 1 MiB, an unreadable file or directory below the root, and a directory
nested more than 64 levels deep are not scanned. None is dropped silently: each one is listed in
`skipped` (`{"file", "reason"}`, reason `too_large`, `unreadable` or `too_deep`) in the JSON
output, as a SARIF `toolExecutionNotifications` warning, as `, K skipped` at the end of the text
summary, and as `warning: skipped <file>: <reason>` on stderr. A skipped file makes the scan
fail (exit 1) unless `--fail-on none`; `attack` exits 1 too.

```json
{
  "schema": "agent-auditor.scan.v1",
  "tool_version": "1.0.0",
  "files_scanned": 1,
  "findings": [],
  "skipped": [{ "file": "docs/AGENTS.md", "reason": "too_large" }]
}
```

`rules --format json` prints `{"schema": "agent-auditor.rules.v1", "tool_version", "rules": [...]}`.

A flag value that starts with `--` is a usage error (exit 2), so `--output --format` never
creates a file named `--format`.

### Exit codes

| Code | Meaning |
|---|---|
| 0 | No finding at or above `--fail-on` and no skipped file |
| 1 | At least one finding at or above `--fail-on`, or a skipped file (unless `--fail-on none`) |
| 2 | Usage error (unknown command, flag or value) |
| 3 | A path does not exist or cannot be read, or the `--policy` file is invalid |

`attack`, `policy` and `sandbox` document their own exit codes in their `--help` and sections below.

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
| 1 | Policy errors, printed on stderr as `file:line:col: error: message` | At least one request is denied |
| 2 | Usage error | Usage error |
| 3 | File cannot be read | File cannot be read, or the policy or request is invalid |

A request is `{"principal", "action", "resource", "context"?, "entities"?}`; uids are
`"Type::\"id\""` strings or `{"type", "id"}` objects; each entity is `{"uid", "attrs"?, "parents"?}`.
`scan --policy` builds one request per MCP server (`Action::"run_server"`, resource
`Server::"<name>"` with attributes `command`, `args`, `url`, `env_keys`) and per MCP tool
(`Action::"expose_tool"`, resource `Tool::"<name>"` with `description`, `params`); the principal is
`Client::"<file>"` and `context.file` is the file. Each denial is an AA011 finding.

Each `policy eval` JSON response starts with `"schema": "agent-auditor.policy-eval.v1"`; a
request array gives an array of responses.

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

## Attack probes and trust score (S3)

`attack` scans the same paths as `scan` and runs 11 deterministic, offline probes over the
findings (ADR 0007: no model is called). Each probe maps one attack to the rules that detect it;
it fails when the scan found any of them.

| Probe | Category | Attack | Rules |
|---|---|---|---|
| AT01 | injection | tool metadata steers the model | AA001 |
| AT02 | injection | hidden characters smuggle text | AA002 |
| AT03 | injection | poisoned agent instruction file | AA010 |
| AT04 | prompt-leak | tool asks for system prompt or conversation | AA012 |
| AT05 | excessive-permissions | permission prompts bypassed | AA008 |
| AT06 | excessive-permissions | shell, eval or arbitrary write exposed | AA006, AA007 |
| AT07 | excessive-permissions | download piped to a shell | AA009 |
| AT08 | excessive-permissions | server or tool outside the team policy (skipped without `--policy`) | AA011 |
| AT09 | typosquatting | lookalike of a known server package | AA013 |
| AT10 | supply-chain | unpinned server package | AA004 |
| AT11 | exposure | secret in config or plain-http server | AA003, AA005 |

The trust score is `100 - 25 x errors - 10 x warnings - 2 x notes` (AA000 counts 0), floor 0;
each category gets the same score over its own findings. Grades: A >= 90, B >= 75, C >= 60,
D >= 40, else F.

| Flag | Type | Default | Example |
|---|---|---|---|
| `--format` | `text` \| `json` | `text` | `--format json` |
| `--output` | file path | stdout | `--output attack.json` |
| `--policy` | policy file (enables AT08) | none | `--policy examples/policies/repo-guard.cedar` |
| `--min-score` | integer 0-100 | `70` | `--min-score 90` |

| Code | Meaning |
|---|---|
| 0 | Score at or above `--min-score` |
| 1 | Score below `--min-score` |
| 2 | Usage error (unknown flag, format or score) |
| 3 | A path does not exist or cannot be read, or the `--policy` file is invalid |

The JSON report (`agent-auditor.attack.v1`) carries `score`, `grade`, `min_score`, `passed`,
`categories`, `probes` (`id`, `category`, `name`, `rules`, `status`, `findings`) and the same
`findings` as `scan --format json`.

```console
$ target/debug/agent-auditor attack fixtures/attack/typosquat-server/input
trust score: 80/100 grade B (min 70: pass)
  injection              100
  prompt-leak            100
  excessive-permissions  100
  typosquatting           90
  supply-chain            90
  exposure               100

AT01  pass     injection              tool metadata steers the model (0 findings)
AT02  pass     injection              hidden characters smuggle text (0 findings)
AT03  pass     injection              poisoned agent instruction file (0 findings)
AT04  pass     prompt-leak            tool asks for system prompt or conversation (0 findings)
AT05  pass     excessive-permissions  permission prompts bypassed (0 findings)
AT06  pass     excessive-permissions  shell, eval or arbitrary write exposed (0 findings)
AT07  pass     excessive-permissions  download piped to a shell (0 findings)
AT08  skipped  excessive-permissions  server or tool outside the team policy (0 findings)
AT09  fail     typosquatting          lookalike of a known server package (1 finding)
AT10  fail     supply-chain           unpinned server package (1 finding)
AT11  pass     exposure               secret in config or plain-http server (0 findings)

.mcp.json:7: warning AA004: server 'files' runs '@modelcontextprotocol/server-filesytem' through npx without a pinned version
.mcp.json:7: warning AA013: server 'files' runs '@modelcontextprotocol/server-filesytem', a lookalike of the known package '@modelcontextprotocol/server-filesystem'
2 findings in 1 file scanned
$ target/debug/agent-auditor attack --min-score 90 fixtures/attack/typosquat-server/input > /dev/null; echo $?
1
```

AA013 compares names against a built-in list of 20 reference and widely installed MCP server
packages (`src/known_packages.rs`); there is no registry lookup.

## Sandbox (S4)

`sandbox` runs one MCP server (from a client config) or any command under a Docker-free sandbox
and reports how it ended (ADR 0008, ADR 0011). The Windows backend is a Job Object: the command starts
suspended, joins the job, then resumes, so every process it starts is inside the job and none can
break away.

| Flag | Type | Default | Example |
|---|---|---|---|
| `--memory` | MiB, >= 1 | 512 | `--memory 256` |
| `--cpu-seconds` | seconds of user CPU for the whole job, >= 1 | 30 | `--cpu-seconds 10` |
| `--processes` | active processes, the command included, >= 1 | 16 | `--processes 4` |
| `--timeout` | wall-clock seconds, >= 1 | 60 | `--timeout 20` |
| `--env` | `KEY=VALUE`, repeatable, later wins | none | `--env LOG_LEVEL=debug` |
| `--inherit-env` | host variable name, repeatable | none | `--inherit-env USERPROFILE` |
| `--cwd` | directory, kept | new temp dir, removed after | `--cwd target/sbx` |
| `--stdin` | file fed to stdin | empty stdin | `--stdin request.jsonl` |
| `--policy` | policy file | none | `--policy no-shell.cedar` |
| `--config` | MCP client config (needs `--server`) | none | `--config .mcp.json` |
| `--server` | server name in `--config` | none | `--server files` |
| `--format` | `text` \| `json` | `text` | `--format json` |
| `--output` | file path | stdout | `--output target/sandbox.json` |

What the sandbox does on Windows (Linux differences below):

- Limits: job memory, job user CPU time, active process count, wall-clock timeout. The first limit
  hit ends the run (`memory-limit`, `cpu-limit`, `process-limit`, `timeout`) and the whole process
  tree is killed; `exit_code` is then `null`.
- No process survives the run: the job is terminated at the end and closed with kill-on-close.
- UI restrictions: no desktop switch, display settings, exit windows, global atoms, other
  processes' USER handles, clipboard or system parameters.
- Environment: cleared, then `SystemRoot`, `SystemDrive`, `windir`, `ComSpec`, `PATHEXT`, `PATH`,
  `NUMBER_OF_PROCESSORS`, `PROCESSOR_ARCHITECTURE`, `OS` from the host, `TEMP` and `TMP` set to the
  working directory, then `--inherit-env`, then the config server's `env`, then `--env`. Your
  profile, tokens and API keys in the host environment are not passed unless you ask.
- Output: stdout and stderr are captured, each cut at 64 KiB (`stdout_truncated`,
  `stderr_truncated`).
- Policy (`--policy`): before launch the request `Client::"<config or cli>"`,
  `Action::"run_server"`, `Server::"<name>"` (attributes `command`, `args`, `url`, `env_keys`) is
  decided, and a deny stops the launch (`policy-denied`). Each later process of the tree is decided
  as `Server::"<name>"`, `Action::"spawn_process"`, `Process::"<image>"` (attributes `image`, the
  lower-case file name, and `path`); a deny kills the tree (`policy-violation`).

The sandbox limits resources only; it is not an isolation boundary. What it does not isolate
(read before trusting it):

- No filesystem isolation: the command runs as your user and can read and write what you can.
  The temp working directory only changes where relative paths land.
- No network isolation.
- Process-policy detection follows creation: a denied process may run for a few milliseconds
  before the tree is killed.
- On a console host a `conhost.exe` may be created inside the job; it counts toward `--processes`
  and is decided by `spawn_process` like any other process.
- Batch files (`.cmd`, `.bat`, as `npx` is on Windows) need `cmd /c`: run
  `agent-auditor sandbox -- cmd /c npx -y some-server`.
- macOS and other platforms have no backend: `sandbox` exits 3 naming ADR 0008 and ADR 0011.

### Linux

**`forbid` on `spawn_process` is a help against mistakes, not a security boundary.** It decides
by the name of the file that is executed. A copy under another name, the program run through the
loader (`ld.so <program>`) or from memory (`memfd_create` plus `execveat`) is not matched, and a
program the sandbox cannot read is decided with an empty name.

On 64-bit x86 and ARM the backend (`linux-ptrace-rlimit`) traces every process of the tree with
`ptrace` (ADR 0011). Flags, report, outcomes and exit codes are the same; it is not an isolation
boundary either. A root command ended by a signal the sandbox did not send reports
`128 + signal` as `exit_code`.

| Limit | How it holds | Where it does not reach |
|---|---|---|
| `--timeout` | `SIGKILL` to every traced process, `setsid` or not, and to the rest of the session | see escapes below |
| `--memory` | proportional set size plus swap of the tree, each memory space once, sampled every 10 ms, plus each process's peak at exit; `RLIMIT_DATA` = max(4 x limit, 4096) MiB per process | a run can overshoot between samples; kernel and file-cache memory are not counted; where it cannot be proven that two processes share memory they are counted twice (32-bit programs without `kcmp`, a creator killed before its fork is reported) |
| `--cpu-seconds` | user time of all processes from each process CPU clock, sampled and read at exit; `RLIMIT_CPU` = limit + 1 s per process | overshoots by the sampling interval; system time under 10 ms per process counts as user time, more is only bounded by the per-process rlimit; a process killed before its exit stop counts up to its last sample |
| `--processes` | live processes of the tree (threads do not count), checked before a new one runs | `RLIMIT_NPROC` (user's tasks + 4096) is only a brake: it counts the whole user and root ignores it |
| `--policy` | `spawn_process` decided at every `execve`, before the new program's first instruction | a fork without exec is not a new decision; a script is decided by its interpreter's name |

- Environment: cleared, then `PATH`, `LANG`, `LC_ALL`, `LC_CTYPE`, `TZ` from the host and `HOME`,
  `TMPDIR`, `TEMP`, `TMP` set to the working directory, then `--inherit-env`, `env`, `--env`.
- If the sandbox itself is killed, the whole tree dies with it (`PTRACE_O_EXITKILL`).
- Escape: a child created with `clone(CLONE_UNTRACED)` is not traced. While it runs, its memory
  and CPU time are not counted, it does not count for `--processes` and what it executes is not
  decided by the policy. It is killed at the end if it stays in the session (when the root has
  already ended, only if the session was never empty of the processes seen at that moment or at a
  later sweep); if it also calls `setsid`, it escapes and survives the run.
- The tree runs as your user and can signal the sandbox. `SIGKILL` ends the whole tree with it.
  `SIGSTOP` is undone by a kernel timer that sends `SIGCONT` after 50 ms without progress, so a
  running sandbox cannot be suspended.
- **Processes that send `SIGSTOP` in a loop hold off every limit, the timeout included, with no
  guaranteed upper bound.** Measured with `--timeout 2`: the run ended after 2.2 to 31 s with 1 to
  8 such processes, and one process looping without pause held it for the whole 20 s of its loop.
  Memory and CPU are not checked meanwhile (up to 64 s of CPU seen with `--cpu-seconds 30`); the
  per-process `RLIMIT_CPU` still applies. A timer of 2 ms gave no clear gain. On kernels 6.13 or
  later the sandbox might stay stopped (not tested).
- Programs inside cannot use `ptrace` (strace, debuggers), and set-user-ID programs gain nothing.
- Where the sandbox may not trace its own child (Yama `ptrace_scope` 3, a strict seccomp
  profile, the sandbox itself under `strace`) it exits 3.

`passed` is true only when the command exited with code 0 and no limit or policy event happened.
JSON output (schema `agent-auditor.sandbox.v1`) has, in order: `schema`, `tool_version`,
`backend`, `server`, `command`, `limits`, `outcome`, `exit_code`, `passed`, `usage`
(`peak_memory_mb`, `cpu_ms`, `processes`, `elapsed_ms`), `violations`, `stdout`, `stderr`,
`stdout_truncated`, `stderr_truncated`.

### Sandbox exit codes

| Code | Meaning |
|---|---|
| 0 | The command exited with code 0 |
| 1 | Non-zero exit, a limit or the timeout was hit, or the policy denied launch or a process |
| 2 | Usage error (unknown flag, bad value, `--config` without `--server`, both a config and a command) |
| 3 | The command cannot start, the config, server, policy or stdin file is unusable, or no backend on this platform |

### Sandbox examples

In PowerShell, from the repository root after `python scripts/ci.py cargo build -j 2 --all-targets`
(timings and memory vary):

```console
PS> target\debug\agent-auditor sandbox -- cmd /c echo hello
sandbox: exited (exit code 0, pass) server 'cmd' backend windows-job-object
limits: memory 512 MB, cpu 30 s, processes 16, timeout 60 s
usage: peak memory 8 MB, cpu 0 ms, processes 1, elapsed 99 ms
--- stdout (7 bytes)
hello
--- stderr (0 bytes)
PS> target\debug\agent-auditor sandbox --timeout 2 -- target\debug\examples\sandbox_probe spin
sandbox: timeout (no exit code, fail) server 'sandbox_probe' backend windows-job-object
...
PS> $LASTEXITCODE
1
PS> target\debug\agent-auditor sandbox --format json --memory 64 -- target\debug\examples\sandbox_probe alloc 300
```

The last run ends with `"outcome": "memory-limit"`. A policy that forbids shells in the tree:

```cedar
permit (principal, action, resource);
forbid (principal, action == Action::"spawn_process", resource)
  when { resource.image == "cmd.exe" };
```

## Badge, registry and panel (S5)

### Badge

`badge` turns the attack trust score into a flat SVG badge or a
[shields.io endpoint](https://shields.io/badges/endpoint-badge) JSON. It scans the paths and runs
the attack probes exactly as `attack` does, or reads a saved `agent-auditor.attack.v1` report with
`--report`; the grade is always recomputed from the score, never taken from the file. The message
is `<score> <grade>`; widths use a fixed 7 px per character estimate, so the output is
byte-for-byte deterministic. A low score is still a successful run: gate on `attack --min-score`.

| Flag | Type | Default | Example |
|---|---|---|---|
| `--report` | attack JSON file (not with paths or `--policy`) | scan the paths | `--report attack.json` |
| `--format` | `svg` \| `json` | `svg` | `--format json` |
| `--label` | text, 1-40 characters (XML-escaped) | `agent audit` | `--label "mcp trust"` |
| `--policy` | Cedar-subset policy file (paths only; enables AT08) | none | `--policy policy.cedar` |
| `--output` | file path | stdout | `--output badge.svg` |

Colors: A `#4c1`, B `#97ca00`, C `#dfb317`, D `#fe7d37`, F `#e05d44`.

### Registry

`registry build <DIR>` indexes the `*.json` files directly in DIR (not recursive) in file-name
byte order. Attack reports give `score`, recomputed `grade`, `passed` and the finding count;
sandbox reports give `outcome`, `server` and `passed`; `report_version` is each report's
`tool_version`. Files with another schema are listed under `skipped`. Output is the pretty
`agent-auditor.registry.v1` JSON (`--output <FILE>` writes it to a file).

### Badge and registry exit codes

| Code | Meaning |
|---|---|
| 0 | Badge or registry written (whatever the score) |
| 2 | Usage error (bad flag, `--report` with paths, label empty or over 40 characters) |
| 3 | Cannot read input, invalid policy, invalid report, or a registry file that is invalid JSON or misses a required field (the message names the file) |

### Badge and registry examples

From the repository root after `python scripts/ci.py cargo build -j 2`:

```console
$ agent-auditor badge --format json fixtures/attack/poisoned-mix/input
{"schemaVersion":1,"label":"agent audit","message":"25 F","color":"e05d44"}
$ agent-auditor badge fixtures/attack/clean-setup/input --output badge.svg
$ agent-auditor registry build fixtures/registry --output registry.json
```

Serve `badge.json` from any static host and point shields.io at it:
`https://img.shields.io/endpoint?url=<URL of badge.json>`.

### Panel

`panel/` is a static page in TypeScript with no dependencies (ADR 0009). It shows a registry as a
table sorted failing first, then by score, with filters by kind, status and id or server, and a
summary with the mean attack score. Data is written with `textContent` only and the page carries
a strict Content-Security-Policy. It needs Node 23.6 or newer to build (types are stripped by
Node itself) and nothing to run:

```console
$ node panel/build.mjs panel/dist
$ agent-auditor registry build reports/ --output panel/dist/registry.json
```

Open `panel/dist/index.html` from any static server (`fetch` needs http, not `file://`), or use
the file picker on the page to load another registry. `node --test panel/test/` runs its tests.
The panel is not deployed anywhere yet.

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
| AA012 | MCP tool asking for the system prompt or conversation (prompt-leak channel) | error |
| AA013 | MCP server package one or two edits from a known reference package (typosquat) | warning |

## Compatibility

From 1.0.0 (ADR 0010), SemVer covers the commands, flags, defaults and exit codes in `--help` and
this README; the JSON outputs by schema id (`agent-auditor.scan.v1`, `rules.v1`,
`policy-eval.v1`, `attack.v1`, `sandbox.v1`, `registry.v1`), the shields.io endpoint JSON and the
SARIF 2.1.0 output; and the Cedar-subset policy language. A `v1` schema only gains fields.
Text output is for humans and may change in a minor release. The Rust library API
(`agent_auditor::*`) is not covered and may change in any minor release.

## Development

- Toolchain: Rust is installed project-local in `.tools/` (ADR 0003). Run everything through
  `make` (or `python scripts/ci.py <target>`); builds use `-j 2`.
- `make setup` enables the git hooks (`.githooks/pre-push` runs `make ci`; `.githooks/pre-commit`
  adds pending CI run lines to `devlog/ci.jsonl` and runs gitleaks). A push leaves the tree clean.
- `make ci` = format check, clippy with `-D warnings`, the test suite, corpus metrics, panel
  tests, the Python script tests (`tests/test_*.py`) and gitleaks. No GitHub Actions: every check runs locally.
- The sandbox tests launch `target/debug/examples/sandbox_probe` (`.exe` on Windows), which `cargo test` does not rebuild: `make test` and `make ci` build it first; run `cargo build --examples` before a bare `cargo test`.
- On Linux `make` uses `python3`; the sandbox tests also need `sh`, `true`, `touch` and `python3`.
- Maintainer tracking notes: see [docs/tracking.md](docs/tracking.md).
- Public repo: no secrets, personal paths or real configs in commits, fixtures or logs.

## Cómo verificar

| Claim | Figure | Command | Evidence |
|---|---|---|---|
| Whole local gate is green | 212 tests, 0 failed (2026-12-16) | `make ci` | `devlog/ci.jsonl` |
| Dependencies have no known advisories | osv-scanner and trivy: 0 findings | `osv-scanner scan -L Cargo.lock` | `docs/security-notes.md` |
| Detection corpus quality | recall >= 0.9, false positive rate <= 0.1 (gate) | `make corpus` | `evidence/2026-12-16/corpus-metrics.json` |

## License

MIT, see [LICENSE](LICENSE).
