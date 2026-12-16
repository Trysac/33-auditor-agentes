# Security notes

Scan results at closure (2026-12-16, main PC, Windows). Critical and high findings: none open.

| Tool | Scope | Result |
|---|---|---|
| gitleaks | full history (44 commits) | no leaks |
| osv-scanner | Cargo.lock | no issues after the serde_json bump |
| trivy 0.76.2 (docker) | Cargo.lock, vuln, MEDIUM+ | 0 |
| semgrep p/default | source | 0 findings |
| forbidden terms | tree and 44 commits, 69 terms | clean (list kept outside the repo) |

## Fixed in this closure

- `serde_json` 1.0.154 to 1.0.157 in `Cargo.lock`: osv-scanner reported RUSTSEC-2026-0649, -0650 and
  -0659 (unknown severity). Re-scan is clean; `make ci` passes (212 tests, 0 failed).
- `portfolio.yaml` status `alpha` to `beta` (`alpha` is not a hub status; no real deployment evidence
  for `production-ready`).
