# ADR 0006 — Cedar syntax subset evaluated in-crate

Date: 2026-11-30 · Status: accepted · Stage: S2

## Context
The ficha asks for a policy engine based on K18 (a Cedar-compatible evaluator, not built yet).
The policies answer "may this agent run this server, expose this tool, write this path". Cedar is
the reference language for fine-grained authorization, and its semantics (default deny, forbid
overrides permit, skip-on-error) fit an auditor. ADR 0001 limits runtime dependencies to serde.

## Options
1. Depend on the `cedar-policy` crate: full language and schema validation, but a large
   dependency tree for a security tool and a heavy compile on a shared PC.
2. Own parser and evaluator for a documented subset of Cedar 4 syntax, with Cedar semantics.
3. Own policy format (YAML/JSON rules): simpler, but nothing reusable and no reference semantics.

## Decision
Option 2. The subset is listed in SPEC.md (scope `==`/`in`, `when`/`unless`, boolean logic,
comparisons, `in`, `has`, `like`, sets and their methods, `if`). Everything outside it is a parse
error that names the feature, so a policy never runs with part of it silently ignored. Policies
written in the subset are valid Cedar and should give the same decisions under the reference.

## Oracle
The conformance cases in `fixtures/policy-cases/` are written by hand from the Cedar
documentation before the evaluator exists. Running them against the reference `cedar` CLI was
not done in S2: installing it means compiling a large dependency tree, and the PC was above the
80 % memory limit when S2 started. That cross-check is a follow-up, recorded in the journal.

## Consequences
- No new dependency; small binary; full control over error messages and limits (depth 64, 1 MiB).
- Schema validation, templates, extension types and entity tags are out of scope until a stage
  needs them; each would be a new ADR.
