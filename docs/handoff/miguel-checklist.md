# 1.0.0 handoff — Miguel checklist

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
