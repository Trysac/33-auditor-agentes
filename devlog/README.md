# devlog — how agent-auditor was built

This folder follows the `devlog.v1` schema of the portfolio protocol (§4). Every line is measured;
anything estimated carries `"estimated": true` and the method. Dates are ISO 8601 with `-05:00`.

| File             | Content                                                         | Written by                  |
| ---------------- | --------------------------------------------------------------- | --------------------------- |
| `sessions.jsonl` | One line per work session (time, phase, tokens, tests, commits) | the agent, at session close |
| `errors.jsonl`   | One line per error, failure or rework that cost time            | the agent, when fixed       |
| `phases.jsonl`   | One line per closed keystone phase of each stage                | the agent, at phase close   |
| `ci.jsonl`       | One line per local validation (`make ci`, `make corpus`); runs wait in the ignored `.claude/tmp/ci-pending.jsonl` and land with the next commit | `scripts/ci.py` (pre-commit hook) |
| `journal.md`     | Daily diary: done, failed, learned, decisions (links ADRs)      | the agent                   |

## Report

```sh
make report
```

`scripts/devlog-report.py` aggregates the JSONL files into `docs/development-report.md` with SVG
charts under `docs/img/devlog/` (no external services).

## Token source

Account usage comes from the Claude desktop app usage meter (percent of the weekly allowance) at
session open and close; per-session token counts are recorded only when measurable, otherwise
`"token_source": "unavailable"` with no numbers.
