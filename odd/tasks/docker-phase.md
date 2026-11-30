# Docker phase

Objective: List every task that would need Docker or a resident service (protocol §3.0.5).
Branch: `main`
Delivery: none until Miguel authorizes Docker
Runner: `make ci`

## Specs
- S1 Protocol §3.0: no Docker, no resident services on the shared PC.

## Tasks
| ID | Task | Specs | Route | Status | Commit |
|---|---|---|---|---|---|
| D1 | Run the Linux sandbox backend (namespaces/rlimits) in a Linux container to exercise it end to end | S1 | user | needs-miguel (authorize Docker or WSL; RAM estimated: 1 GB) | |
