# Profile: library-cli (variant B)
- Always B: SPEC ≤120, interface contract, ADR ≤40, TDD lock, diff-reviewer.
- Public API = contract; classify each change patch/minor/major. Break → major + CHANGELOG migration note.
- Compat tests pin old behavior before code changes.
- Flag/command change → `--help` + docs in same commit.
- Exit codes documented + tested; stdout data, stderr diagnostics.
- LSP: rust-analyzer, pyright, typescript, gopls. `target/` `dist/` `build/` `.venv/` denied.
- New runtime dependency → ADR first.
- Verify: `python scripts/test-compact.py`, then docs-sync.
- Rules: `.claude/rules/public-api.md` `compat-tests.md` `cli-docs-sync.md`.
