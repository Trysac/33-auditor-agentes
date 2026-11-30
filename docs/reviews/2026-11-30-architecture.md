# Architecture review — agent-auditor before 1.0.0 (2026-11-30)

Reviewer: fresh-context general-purpose subagent, read-only (no build, no run, no edits).
Scope: whole repository at main 5a9fb99 (S5 merged), before tagging 1.0.0.

**Verdict: BLOCK.** The architecture is sound. Two contract gaps are cheap to fix now and need a 2.0 to fix after the 1.0 tag.

**Overall:** The library and CLI are separated correctly. `src/main.rs` only imports `agent_auditor::*`. Inside the crate, dependencies form a DAG: `model` is the leaf, `scan`/`sandbox` → `policy`, `registry` → `attack`/`sandbox`, `badge` → `attack`. `Cargo.toml` has only serde and serde_json, as ADR 0001 requires. Determinism is good:
- the walk is sorted (`scan.rs:110-111`) and findings are put in a fixed order (`model.rs` `Report::new`);
- `registry.rs:91` sorts by file-name bytes;
- `json!` output uses BTreeMap, so keys come out in a fixed order (`preserve_order` is off);
- `HashMap`/`HashSet` are used only for lookups, never iterated to produce output.

### High
1. **The public API is too wide to freeze under SemVer.** `src/lib.rs:7-18` makes all 12 modules `pub`.
   - Internal helpers that should become `pub(crate)` or be hidden: the whole `detect` and `known_packages` modules (`detect.rs:9,118,179,270`; `known_packages.rs:12,40,64`), `scan::is_candidate` and `MAX_FILE_BYTES` (`scan.rs:143,16`), `sandbox::BASE_ENV`/`OUTPUT_CAP` (`sandbox/mod.rs:31,22`), `policy::MAX_DEPTH`/`MAX_POLICY_BYTES` (`policy/mod.rs:19-21`) and `attack::CATEGORIES` (`attack.rs:26`).
   - None of the public enums and structs are `#[non_exhaustive]`, and their fields are all `pub`: `Level`, `Finding`, `Report` (`model.rs:8,27,39`), `Outcome`, `Spec`, `Limits`, `SandboxError` (`sandbox/mod.rs:177,65,45,355`), `Status`, `AttackReport` (`attack.rs:140,177`), `Kind`, `Entry` (`registry.rs:15,22`), `ScanError` (`scan.rs:45`), `Decision` (`policy/mod.rs:71`).
   - Two planned changes would then be SemVer-major: a Linux backend (ADR 0008) adding an `Outcome` or `SandboxError` variant, and adding any field to `Spec` or `Entry`.
   - Fix one way or the other before tagging. Either add `#[non_exhaustive]` and narrow the visibility, or state in the README and a new ADR that SemVer covers only the CLI, the exit codes and the output schemas, and that the library is unstable (`#[doc(hidden)]`).
2. **The `scan --format json` output has no schema id** (`output.rs:6-11`). It is plain `{files_scanned, findings}`, while `attack.v1`, `sandbox.v1` and `registry.v1` each carry `schema` and `tool_version`. ADR 0002 calls this format "own, stable", so this is an inconsistency between the ADR and the code. The same gap applies to `rules --format json` (`main.rs:617`) and the `policy eval` JSON (`main.rs:732-737`). Add `agent-auditor.scan.v1` (and ids for the other two) before 1.0, or they can never be versioned.

### Medium
- **SARIF rule index fallback:** `sarif.rs:215` uses `ruleIndex: index_of(..).unwrap_or(0)`, so an unknown rule id silently points at rule 0. It should leave `ruleIndex` out instead.
- **SARIF results have no stable identity:** there are no `partialFingerprints`, and `artifactLocation` has no `uriBaseId`. GitHub code scanning dedupes results less well across runs because of this.
- **Several roots can produce the same path:** paths are relative to each root (`scan.rs:79-100`). `scan a b`, where both contain `.mcp.json`, gives the same `file` value twice, which is ambiguous in SARIF and JSON output.
- **Silent skip of large files:** a single file argument over `MAX_FILE_BYTES` is skipped without a message and reports `files_scanned: 0` (`scan.rs:84`).
- **`main.rs` is 754 lines.** About 175 of them are usage strings (`main.rs:10-183`); there are 7 hand-written parsers that repeat the same `--format` and `--output` handling.
  - `write_out` (`main.rs:465`) exists, but `scan`, `attack` and `sandbox` don't use it; each repeats the same write block (`main.rs:286,348,458`).
  - Not a blocker, but it is the place most likely to drift.
- **Stale README status:** `README.md:6` still says "S4-S5 under construction", and `Cargo.toml:3` is still `0.5.0`.
  - Every output embeds `tool_version`, so the goldens (`tests/golden/basic.sarif:373`, `tests/golden/registry.json:3`) must be bumped together with the version.

### Low
- `BadgeError(pub String)` and `RegistryError(pub String)` (`badge.rs:26`, `registry.rs:43`) make the error message text part of the public API.
- Grades are passed around as a bare `char` (`attack.rs:127`, `registry.rs:27`); an enum would be safer.
- `sandbox::BACKEND` differs by platform, so the `sandbox.v1` output is not portable across platforms. That is expected, but it isn't documented.
- No ADR records the 1.0 compatibility policy: what SemVer covers, and how the `.v1` → `.v2` schema bump works.
- ADR 0006: the cross-check against the reference Cedar CLI is still open.
- **ADRs otherwise match the code:** sandbox `Unsupported` on non-Windows (`sandbox/mod.rs:385`, ADR 0008), probes AT01-AT11 / `attack.v1` (ADR 0007), and the dependency set (ADR 0001).

### Follow-ups after 1.0
- Add ADR 0010 on the compatibility policy, and add golden JSON Schema files for every `*.v1` output (`schemas/*.json`) checked in CI.
- Split `main.rs` into a `cli/` module with one file per command and a shared options helper.
- Add SARIF `partialFingerprints`, `automationDetails.id` and `uriBaseId`, and make paths unique across roots.
- Run the Cedar reference conformance cross-check (ADR 0006), and ship the Linux sandbox backend once decision D1 is settled.
- Add `cargo-semver-checks` to CI once the library surface is frozen.

### Critical Files for Implementation
- src/lib.rs
- src/output.rs
- src/sarif.rs
- src/sandbox/mod.rs
- src/main.rs

## Disposition

High 1 resolved by ADR 0010 (SemVer covers CLI, exit codes and `*.v1` output schemas; the Rust library API is unstable). High 2 resolved in S6 (schema ids for scan, rules and policy eval JSON). SARIF ruleIndex fallback and README status fixed in S6; the rest are follow-ups in STATE.md.
