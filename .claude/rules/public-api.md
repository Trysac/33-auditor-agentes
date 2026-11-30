---
paths:
  - "**/src/lib.*"
  - "**/index.*"
  - "**/__init__.py"
  - "**/api/**"
---
# Public API / SemVer
- Public surface = exported symbols + CLI flags + config formats + output formats.
- Patch: bugfix only. Minor: additive, backward compatible. Major: any removal/rename/behavior change.
- Never remove or rename in place → deprecate (warn) one minor, remove in next major.
- New required parameter = breaking → add optional with default.
- Mark internals private (`_name`, `pub(crate)`, `internal/`).
- Document every public symbol: purpose, params, errors, example.
- Record every change in `CHANGELOG.md` under Added/Changed/Deprecated/Removed/Fixed.
- Version bump only in release commit.
