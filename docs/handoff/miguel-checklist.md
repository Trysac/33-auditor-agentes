# 1.0.0 handoff — Miguel checklist

## Estado: CERRADO EN CÓDIGO (2026-12-16)

## Falta (Miguel)
- [x] CI en Linux — `make ci` verde en WSL2 Ubuntu (2026-12-26, rama `feat/linux-sandbox`)
- [x] Backend de sandbox en Linux — construido y probado en WSL2 y en contenedor `rust:1.100.1` (usuario normal y root), ADR 0011
- [ ] Revisar y fusionar la rama `feat/linux-sandbox` — sin PR ni merge por el agente
- [ ] Publicar en crates.io y desplegar el panel — `cargo publish` con tu token y el despliegue del panel — credenciales y cuentas solo de Miguel
- [ ] Visibilidad del repositorio — está PÚBLICO; decidir si se mantiene — decisión del propietario (no se cambió)
- [ ] Revisión independiente (diff-reviewer) de `v1.0.0..v1.0.1` — lanzarla desde la sesión gestora y sustituir `docs/review/independent-review-2026-12-16.md` — los subagentes no pueden lanzar subagentes

Release: tag `v1.0.0` on `main` (2026-11-30). Every check runs locally: `make ci`.

Not done by the agent; each one needs your decision:

- [ ] GitHub release for `v1.0.0` (notes: CHANGELOG `[1.0.0]`).
- [ ] `cargo publish` to crates.io (crate name `agent-auditor`; check the name is free first).
- [ ] Deploy of the static panel (`panel/`, built with `node panel/build.mjs`).
- [x] D1 (odd/tasks/docker-phase.md): Linux sandbox backend built and run (ADR 0011).
- [ ] Review and merge `feat/linux-sandbox`; the Windows tests of the sandbox were not run on
      that branch (type check only).

Known limits, documented in README:

- The sandbox limits resources only; it is not an isolation boundary.
- Sandbox backends: Windows and 64-bit Linux; no macOS.
- Linux sandbox: a child cloned with `CLONE_UNTRACED` that also calls `setsid` escapes.
- Size checks in `registry build` and on a root file passed to `scan` read metadata before the
  file; a file that grows in between is read whole (low risk, local files).
