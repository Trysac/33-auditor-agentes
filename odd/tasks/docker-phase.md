# Docker phase

Objective: List every task that would need Docker or a resident service (protocol §3.0.5).
Branch: `feat/linux-sandbox`
Delivery: branch pushed; merge is Miguel's
Runner: `make ci`

## Specs
- S1 Protocol §3.0: no Docker, no resident services on the shared PC.

## Tasks
| ID | Task | Specs | Route | Status | Commit |
|---|---|---|---|---|---|
| D1 | Run the Linux sandbox backend (namespaces/rlimits) in a Linux container to exercise it end to end | S1 | user | done 2026-12-26 on branch `feat/linux-sandbox` (WSL2 and `rust:1.100.1` container, as user and root; ADR 0011) | see branch |
