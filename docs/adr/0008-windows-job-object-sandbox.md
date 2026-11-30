# ADR 0008 — Sandbox on Windows Job Objects; Linux backend closed

Date: 2026-11-30 · Status: accepted · Stage: S4 · revisable-por-miguel

## Context
S4 runs an MCP server without Docker (protocol §3.0: no Docker, no resident services). The ficha
allows closing one OS by ADR. The only machine is Windows 11 with no WSL or Docker, so a Linux
backend cannot be run here (D1, needs-miguel). ADR 0001 keeps runtime deps to serde + serde_json.

## Options
1. `windows-sys` / `libc` crates for the OS calls: typed, but new runtime dependencies.
2. `extern "system"` declarations of the ~15 documented kernel32 functions the sandbox needs,
   in one module with `#[repr(C)]` structs and a safe wrapper; Linux backend shipped untested.
3. Option 2 for Windows; the Linux backend designed here but not shipped.

## Decision
Option 3. Windows: start suspended, assign to a Job Object, resume (no window outside the job);
limits for job memory, job CPU time and active processes; kill-on-close; UI restrictions; an I/O
completion port reports limits and new processes, which S2 policy decides (`spawn_process`).
Linux (not shipped, needs D1 to verify): `pre_exec` with `setrlimit` (`RLIMIT_AS`, `RLIMIT_CPU`,
`RLIMIT_NPROC`), `setsid` and `kill(-pgid)` on timeout, optional `unshare(CLONE_NEWNET)`.
A non-Windows build returns `Unsupported` (exit 3). Untested code is not published.

## Consequences
- No new dependency; the unsafe surface is one reviewed module.
- No filesystem or network isolation: the child runs as the same user. A restricted token or
  AppContainer launch (CreateProcessAsUser) is the next step if needed; README says so.
- A denied child process is detected after creation and killed, not prevented.
