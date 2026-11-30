# ADR 0010 — Compatibility policy for 1.0

Date: 2026-11-30 · Status: accepted · Stage: S6

## Context
1.0.0 freezes a public contract. The architecture review (docs/reviews/2026-11-30-architecture.md)
found the library surface too wide to freeze: every module is `pub`, no type is
`#[non_exhaustive]`, and planned work (a Linux sandbox backend, new registry fields) would add
variants and fields. Three JSON outputs (scan, rules, policy eval) had no schema id.

## Options
1. Freeze the library: narrow visibility, add `#[non_exhaustive]` everywhere, run
   `cargo-semver-checks`. Large change late in the project, and nobody consumes the crate yet.
2. Freeze the tool, not the library: SemVer covers what users script against, and the library
   is documented as unstable until a consumer asks for it.

## Decision
Option 2. From 1.0.0, SemVer covers:
- CLI commands, flags, defaults and exit codes, as in `--help` and README;
- the JSON outputs by schema id: `agent-auditor.scan.v1`, `rules.v1`, `policy-eval.v1`,
  `attack.v1`, `sandbox.v1`, `registry.v1`, the shields.io endpoint JSON and SARIF 2.1.0 output;
- the Cedar-subset policy language accepted by `policy check`.

A `v1` schema only gains fields (minor). Removing or changing a field means a `v2` id and a major
release. The Rust library API (`agent_auditor::*`) is not covered: it may change in any minor
release. `src/lib.rs` and README say so.

## Consequences
- Adding an `Outcome` variant or a registry field is a minor release.
- Text output is for humans and may change in a minor release; scripts use JSON or SARIF.
- Follow-up: JSON Schema files under `schemas/` and `cargo-semver-checks` once a library
  consumer exists.
