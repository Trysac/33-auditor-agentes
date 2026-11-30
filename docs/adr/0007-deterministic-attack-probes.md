# ADR 0007 — Deterministic attack probes, no LLM

Date: 2026-11-30 · Status: accepted · Stage: S3 · revisable-por-miguel

## Context
The ficha asks for attack tests (injection, prompt leak, excessive permissions, typosquatting)
with a score, and says that an attack test that calls an LLM records its cost in the Medidor (35)
format. S3 runs before the sandbox (S4), so nothing can launch the servers yet, and the repo is
public with no API keys.

## Options
1. Model-backed red team: send payloads through a model with the scanned tools attached and judge
the replies. Realistic, but needs keys, costs money per run, and is not reproducible in `make ci`.
2. Deterministic probes over the scanned setup: each probe names the attack it simulates and the
rules whose findings prove the setup is open to it; a fixed penalty table gives the score.
3. Both, with the model suite behind a flag and a demo adapter.

## Decision
Option 2. Probes are a versioned catalog (`attack.v1`, ids AT01-AT11) on top of the S1/S2 scanner,
plus two new rules: AA012 prompt-leak channel and AA013 typosquatted server package (built-in list
of known packages, no registry lookup). No LLM is called, so there is no cost to record in the
Medidor format; the format stays the plan if option 3 is ever added.

## Consequences
- `make ci` stays offline, free and byte-reproducible; the score can gate CI.
- The score measures exposure, not exploit success; README says so.
- Typosquat detection only knows the built-in list; new popular servers need a list update.
