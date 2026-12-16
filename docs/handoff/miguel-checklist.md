# 1.0.0 handoff — Miguel checklist

## Estado: CERRADO EN CÓDIGO (2026-12-16)

## Falta (Miguel)
- [ ] CI en Linux — ejecutar `make ci` en un Linux real (WSL Ubuntu o servidor) — la máquina principal es Windows y no hay Linux disponible para el agente
- [ ] Backend de sandbox en Linux — ejecutar las pruebas del sandbox en Linux real (WSL Ubuntu o Docker con permisos) — el sandbox de Linux solo se puede probar en Linux
- [ ] Publicar en crates.io y desplegar el panel — `cargo publish` con tu token y el despliegue del panel — credenciales y cuentas solo de Miguel
- [ ] Visibilidad del repositorio — está PÚBLICO; decidir si se mantiene — decisión del propietario (no se cambió)
- [ ] Revisión independiente (diff-reviewer) de `v1.0.0..v1.0.1` — lanzarla desde la sesión gestora y sustituir `docs/review/independent-review-2026-12-16.md` — los subagentes no pueden lanzar subagentes

Release: tag `v1.0.0` on `main` (2026-11-30). Every check runs locally: `make ci`.

Not done by the agent; each one needs your decision:

- [ ] GitHub release for `v1.0.0` (notes: CHANGELOG `[1.0.0]`).
- [ ] `cargo publish` to crates.io (crate name `agent-auditor`; check the name is free first).
- [ ] Deploy of the static panel (`panel/`, built with `node panel/build.mjs`).
- [ ] D1 (odd/tasks/docker-phase.md): authorize Docker or WSL to run the Linux sandbox backend
      end to end (RAM estimated: 1 GB). The Linux backend is not built yet (ADR 0008).

Known limits, documented in README:

- The sandbox limits resources only; it is not an isolation boundary.
- Windows only for the sandbox backend.
- Size checks in `registry build` and on a root file passed to `scan` read metadata before the
  file; a file that grows in between is read whole (low risk, local files).
