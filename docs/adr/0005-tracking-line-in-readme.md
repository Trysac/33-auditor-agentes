# ADR-0005: seguimiento-v2 line lives in README, not in CLAUDE.md

- Status: accepted · revisable-por-miguel
- Date: 2026-11-30

## Context
- seguimiento-v2 asks for its instruction line in `CLAUDE.md`.
- `CLAUDE.md` is keystone-managed; editing it causes keystone drift.

## Decision
- We will put the tracking line and project notes in `README.md` (section "Development") and
  keep `mirador.yaml`, `STATE.md`, `odd/tasks/*.md` in the exact seguimiento-v2 shape.
- Same choice as Medidor (35), ADR 0005.

## Alternatives
- Edit `CLAUDE.md` — rejected: keystone drift.
- `CLAUDE.local.md` — rejected: gitignored, invisible to Mirador.

## Consequences
- + keystone stays in sync.
- − Mirador lint may flag the missing `CLAUDE.md` line until keystone supports project lines.
