# ADR 0001 — One Rust crate (lib + bin) with minimal dependencies

Date: 2026-11-30 · Status: accepted · Stage: S1

## Context
The ficha fixes a Rust core (library + CLI) and a static TypeScript panel. The shared PC compiles
many projects at once, so compile time and memory matter. The profile asks for an ADR per new
runtime dependency.

## Options
1. Workspace with several crates, `clap`, `regex`, `walkdir`, `sarif` crates.
2. One crate `agent-auditor` (lib + bin), `serde` + `serde_json` only; hand-written argument parsing,
   directory walk with `std::fs`, matchers written by hand.

## Decision
Option 2. Runtime dependencies: `serde` (derive) and `serde_json`. Anything else needs a new ADR.
Builds run with `cargo -j 2`. MSRV = the pinned toolchain in `rust-toolchain.toml`.

## Consequences
- Fast, small build; fewer supply-chain risks for a security tool.
- Matchers are explicit code with unit tests instead of regexes; more code, easier to audit.
- `--help` is hand-written and kept in sync with README by a test.
