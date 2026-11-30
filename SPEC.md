# SPEC: agent-auditor (index + active stage)
<!-- Active stage: S2 policy engine. Closed stage specs live in docs/specs/. -->

## Goal / Why
- Audit an AI agent or MCP server setup before it runs: dangerous permissions, injected instructions, secrets, unpinned supply chain, insecure transport.
- S2: let a team state what an agent may do ("this agent cannot write outside `/repo`") as Cedar-style policies, check them, evaluate requests, and enforce them on scanned configs. S4 reuses the same evaluator on live sandbox events.

## Stages (each closed with keystone phases 1-4 before the next)
| Stage | Spec | Status |
|---|---|---|
| S1 static scanner + SARIF | docs/specs/s1-scanner.md | closed |
| S2 policy engine (Cedar subset) | this file, P1-P12 | active |
| S3 attack tests + score | docs/specs/s3-attacks.md | pending |
| S4 sandbox without Docker | docs/specs/s4-sandbox.md | pending |
| S5 badge, registry, panel | docs/specs/s5-badge-registry.md | pending |

## Out of Scope (S2)
- Schema validation, templates (`?principal`), `is`, record literals, arithmetic, extension types (`ip`, `decimal`, `datetime`), entity tags, partial evaluation (ADR 0006).
- Live enforcement on running servers (S4). Network access of any kind.

## Interface Contracts (S1 contracts unchanged; S2 additions are minor-version)
- CLI `agent-auditor policy check <POLICY>` → stdout `<n> policies OK` (exit 0) or one diagnostic per error `<file>:<line>:<col>: error: <msg>` (exit 1).
- CLI `agent-auditor policy eval <POLICY> --request <REQUEST.json> [--format json|text]` → one decision per request; exit 0 when every decision is allow, 1 when any is deny.
- CLI `agent-auditor scan --policy <POLICY> ...` → adds AA011 findings; S1 output is unchanged when `--policy` is absent.
- Exit 2 usage error; exit 3 a file cannot be read, or a policy / request file is malformed (for `eval` and `scan --policy`).
- Library `agent_auditor::policy::{parse(&str) -> Result<PolicySet, Vec<PolicyError>>, PolicySet::authorize(&Request) -> Response, Request::from_json(&Value) -> Result<Request, String>}`.
- Library `agent_auditor::scan::scan_paths_with_policy(&[PathBuf], &PolicySet)` (amended in GREEN: the CLI needs it; RED commits stayed local because the pre-push hook runs `make ci`).
- `PolicyError { line, col, message }`; `Response { decision: Allow|Deny, reasons: Vec<String>, errors: Vec<String> }` (JSON: `{"decision":"allow","reasons":[..],"errors":[..]}`).

## Policy language (Cedar 4 syntax subset)
- Policy = annotations* effect `(` scope `)` condition* `;`. Effect `permit` | `forbid`. `//` line comments.
- Scope: `principal` [`==` E | `in` E], `action` [`==` E | `in` E | `in [E, ...]`], `resource` [`==` E | `in` E].
- Condition: `when { expr }` | `unless { expr }`.
- Expr, lowest to highest precedence: `if e then e else e`; `||`; `&&`; `== != < <= > >= in`, `has`, `like`; unary `!` `-`; member `.attr`, `["attr"]`, `.contains(e)`, `.containsAll(e)`, `.containsAny(e)`; primary: `true`/`false`, integer, string, entity `T::"id"` (`A::B::"id"` namespaced), `principal`/`action`/`resource`/`context`, `(e)`, set `[e, ...]`.
- Entity uid in JSON: `"T::\"id\""` string or `{"type": "T", "id": "id"}`. Attribute values: string, integer, bool, array (set), object (record), `{"__entity": {"type", "id"}}`.

## Requirements
- P1 GIVEN a policy file WHEN parsed THEN every syntax error SHALL be reported with 1-based line and column; unsupported Cedar features SHALL fail with a message naming the feature, never be silently ignored.
- P2 Policy ids SHALL be the `@id("...")` annotation when present, else `policy<N>` with N the 0-based position in the file; duplicate ids SHALL be a parse error.
- P3 Decision SHALL be Allow iff at least one permit is satisfied and no forbid is satisfied (default deny, forbid overrides permit).
- P4 `reasons` SHALL list the satisfied forbid ids when denied by forbid, the satisfied permit ids when allowed, and be empty on default deny; ids in file order.
- P5 An evaluation error (missing attribute, missing entity on attribute access, type mismatch, overflow) SHALL make only that policy unsatisfied and add `"<id>: <message>"` to `errors` (skip-on-error).
- P6 `&&`, `||` and `if` SHALL short-circuit; the unevaluated side never raises an error.
- P7 `==`/`!=` SHALL compare structurally and return false (not an error) across different types; `< <= > >=` and unary `-` SHALL require integers (i64, checked).
- P8 `a in b` SHALL hold when entity `a` equals `b` or `b` is a transitive ancestor through request `entities[].parents`; with a set on the right, when it holds for any element; cycles SHALL terminate.
- P9 `e has attr` SHALL be false for a missing attribute or an entity absent from `entities`; `like` SHALL match `*` as any sequence and `\*` as a literal star.
- P10 GIVEN `scan --policy` THEN each K1 server SHALL be evaluated as principal `Client::"<file>"`, action `Action::"run_server"`, resource `Server::"<name>"` with attrs `command` (string), `args` (set of strings), `url` (string, `""` if none), `env_keys` (set); each K2 tool as action `Action::"expose_tool"`, resource `Tool::"<name>"` with attrs `description` (string), `params` (set of property names); context `{ "file": "<file>" }`. A Deny SHALL emit AA011 (error) on the name line with the reasons or `no permit`.
- P11 Conformance cases `fixtures/policy-cases/<case>/{policy.cedar, cases.json}` (expected decision, reasons, error count written by hand from Cedar semantics before the evaluator) SHALL all pass; at least 40 requests.
- P12 Nesting deeper than 64 or a policy file over 1 MiB SHALL be a parse error, never a stack overflow.

## Task plan (atomic)
- [ ] T1 (P1, P2, P12) lexer + parser + errors — verify: `make test`
- [ ] T2 (P3-P9) evaluator, entity store, request JSON — verify: `make test`
- [ ] T3 (P11) conformance corpus — verify: `make test`
- [ ] T4 (contracts) CLI `policy check|eval`, `--help` = README, exit codes — verify: `make test`
- [ ] T5 (P10) `scan --policy`, AA011 in catalog and SARIF golden (CHANGELOG) — verify: `make ci`

## Invariants
- No network, no clock, no environment-dependent output. stdout = data, stderr = diagnostics.
- Deterministic: same policy + request → byte-identical output.
- Runtime deps stay `serde` + `serde_json` (ADR 0001, ADR 0006).
