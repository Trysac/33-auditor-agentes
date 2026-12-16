# Auditor de agentes y MCP — state

Last update: 2026-12-16 (v1.0.1 closure: scans clean, handoff; before: v1.0.0)
Phase: closed — 1.0.0 tagged `v1.0.0`

## Estado: CERRADO EN CÓDIGO (2026-12-16)

## Falta (Miguel)
- [ ] CI en Linux — ejecutar `make ci` en un Linux real (WSL Ubuntu o servidor) — la máquina principal es Windows y no hay Linux disponible para el agente
- [ ] Backend de sandbox en Linux — ejecutar las pruebas del sandbox en Linux real (WSL Ubuntu o Docker con permisos) — el sandbox de Linux solo se puede probar en Linux
- [ ] Publicar en crates.io y desplegar el panel — `cargo publish` con tu token y el despliegue del panel — credenciales y cuentas solo de Miguel
- [ ] Visibilidad del repositorio — está PÚBLICO; decidir si se mantiene — decisión del propietario (no se cambió)
- [ ] Revisión independiente (diff-reviewer) de `v1.0.0..v1.0.1` — lanzarla desde la sesión gestora y sustituir `docs/review/independent-review-2026-12-16.md` — los subagentes no pueden lanzar subagentes

## Waiting on Miguel
- D1 (odd/tasks/docker-phase.md): authorize Docker or WSL to run the Linux sandbox backend end to end. needs-miguel.
- R1 (odd/tasks/b6-hardening.md), docs/handoff/miguel-checklist.md. needs-miguel: crates.io publish (account and API token), panel deploy (hosting account). The GitHub release of `v1.0.0` was reserved to Miguel in the original brief; the 2026-11-30 delegation does not name it, so it stays here until Miguel confirms (tag `v1.0.0` is already pushed).

## Blocked
none

## Next step
- none for the agent; project closed. Items for Miguel above.
- Done 2026-11-30 after close: `make ci` logs to the ignored `.claude/tmp/ci-pending.jsonl`; the pre-commit hook moves the lines into `devlog/ci.jsonl` (29fcf41). ADRs 0001-0010 already accepted; nothing else agent-doable is open.

## Blocks
| Block | Content | Status | Verify |
|---|---|---|---|
| B1 | S1 static scanner (MCP, agent configs) with SARIF 2.1.0 | done | `make ci` |
| B2 | S2 policy engine (Cedar subset) | done | `make ci` |
| B3 | S3 attack tests and score | done | `make ci` |
| B4 | S4 sandbox without Docker | done | `make ci` |
| B5 | S5 badge, registry and static panel | done | `make ci` |
| B6 | S6 hardening before 1.0.0 | done | `make ci` |
