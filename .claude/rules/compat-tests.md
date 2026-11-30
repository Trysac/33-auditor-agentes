---
paths:
  - "**/tests/**"
  - "**/*_test.*"
  - "**/*.test.*"
  - "**/compat/**"
---
# Compat tests
- Before changing behavior: add test pinning current behavior (golden input → output).
- Golden files in `tests/golden/`; update only with explicit changelog entry.
- Test through public interface only.
- Cover: documented defaults, error cases, exit codes, output format.
- Deterministic: no clock, network, locale, or ordering dependence.
- Old-version fixtures stay; never delete to make tests pass.
- Run `python scripts/test-compact.py`; never raw runners.
