# ADR 0003 — Project-local Rust toolchain

Date: 2026-11-30 · Status: accepted · Stage: S1

## Context
The ficha assumed a laptop with Rust; since 2026-11-30 everything runs on the main PC, which had no
Rust. The protocol forbids global installs that change the machine.

## Decision
Install the official `rustup-init` (static.rust-lang.org) with `RUSTUP_HOME` and `CARGO_HOME` under
`.tools/` (gitignored), `--no-modify-path`, profile minimal + clippy + rustfmt, toolchain stable
1.100.1 pinned in `rust-toolchain.toml`. The `Makefile` sets the variables. MSVC linker from the
existing Visual Studio install.

## Consequences
- No change to PATH or the user profile; deleting `.tools/` removes it.
- A fresh clone runs `make setup` to install the toolchain the same way (documented in README).
