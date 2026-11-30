---
paths:
  - "**/cli/**"
  - "**/main.*"
  - "**/README.md"
  - "docs/**"
---
# CLI docs sync
- Add/change command, flag, or message → update `--help` text and docs in same commit.
- `--help` is source of truth; generate docs from it where tooling exists.
- Each flag: name, type, default, example in docs.
- Exit codes table in README.
- Error messages: what failed + how to fix; never stack traces by default (`--verbose`).
- Verify: run `<cmd> --help` and diff against docs snippet.
- README examples must run as written; test them.
