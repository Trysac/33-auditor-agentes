"""Aggregate devlog/*.jsonl into docs/development-report.md and SVG charts in docs/img/devlog/.

Usage: python scripts/devlog-report.py   (or `make report`). Standard library only.
Output is deterministic for a given devlog: no clock reads, sorted keys.
"""

from __future__ import annotations

import json
from collections import Counter
from datetime import datetime
from pathlib import Path
from xml.sax.saxutils import escape

ROOT = Path(__file__).resolve().parent.parent
DEVLOG = ROOT / "devlog"
IMG = ROOT / "docs" / "img" / "devlog"


def jsonl(name: str) -> list[dict]:
    path = DEVLOG / name
    if not path.exists():
        return []
    rows = []
    for line in path.read_text(encoding="utf-8").splitlines():
        line = line.strip()
        if line:
            rows.append(json.loads(line))
    return rows


def hours(start: str, end: str) -> float:
    return (datetime.fromisoformat(end) - datetime.fromisoformat(start)).total_seconds() / 3600


def fmt(v) -> str:
    if v is None:
        return "n/a"
    if isinstance(v, float):
        return f"{v:.2f}"
    return str(v)


def table(head: list[str], rows: list[list]) -> str:
    out = ["| " + " | ".join(head) + " |", "|" + "|".join("---" for _ in head) + "|"]
    out += ["| " + " | ".join(fmt(c) for c in r) + " |" for r in rows]
    return "\n".join(out)


def bar_chart(title: str, data: list[tuple[str, float]]) -> str:
    """Horizontal bar chart; fixed geometry so the SVG is byte-stable."""
    w, row, left, pad = 520, 26, 170, 12
    h = pad * 2 + 24 + row * max(len(data), 1)
    peak = max((v for _, v in data), default=0) or 1
    parts = [
        f'<svg xmlns="http://www.w3.org/2000/svg" width="{w}" height="{h}" '
        f'viewBox="0 0 {w} {h}" role="img" aria-label="{escape(title)}">',
        f'<rect width="{w}" height="{h}" fill="#fff"/>',
        f'<text x="{pad}" y="{pad + 14}" font-family="sans-serif" font-size="14" '
        f'font-weight="600" fill="#222">{escape(title)}</text>',
    ]
    for i, (label, value) in enumerate(data):
        y = pad + 24 + i * row
        bw = round((w - left - 60) * value / peak)
        parts += [
            f'<text x="{left - 8}" y="{y + 17}" font-family="sans-serif" font-size="12" '
            f'text-anchor="end" fill="#333">{escape(label)}</text>',
            f'<rect x="{left}" y="{y + 5}" width="{bw}" height="16" fill="#4c78a8"/>',
            f'<text x="{left + bw + 6}" y="{y + 17}" font-family="sans-serif" font-size="12" '
            f'fill="#333">{fmt(value)}</text>',
        ]
    parts.append("</svg>\n")
    return "\n".join(parts)


def main() -> None:
    phases = jsonl("phases.jsonl")
    errors = jsonl("errors.jsonl")
    ci = jsonl("ci.jsonl")
    sessions = jsonl("sessions.jsonl")

    total_h = sum(hours(p["start"], p["end"]) for p in phases)
    ci_ok = sum(1 for c in ci if c.get("conclusion") == "success")
    fixes = [e["minutes_to_fix"] for e in errors if e.get("minutes_to_fix") is not None]
    recurrent = sum(1 for e in errors if e.get("recurrence_of"))
    first_green = 0
    seen: set[tuple] = set()
    for c in ci:
        key = (c.get("sha"), c.get("target"))
        if key not in seen:
            seen.add(key)
            first_green += c.get("conclusion") == "success"

    totals = [
        ["Hours (sum of phases)", round(total_h, 2)],
        ["Phases", len(phases)],
        ["Sessions logged", len(sessions)],
        ["Errors logged", len(errors)],
        ["Mean minutes to fix", round(sum(fixes) / len(fixes), 1) if fixes else None],
        ["Recurrence rate", f"{round(100 * recurrent / len(errors)) if errors else 0} %"],
        ["Local ci runs", len(ci)],
        ["Local ci runs green", f"{ci_ok} of {len(ci)}"],
        ["Green at the first run (per commit and target)", f"{round(100 * first_green / len(seen)) if seen else 0} % of {len(seen)}"],
    ]

    per_phase = [
        [p["phase"], p.get("block"), round(hours(p["start"], p["end"]), 2), p.get("errors"),
         p.get("tests_total"), p.get("exit_criteria")]
        for p in phases
    ]
    per_block: dict[str, float] = {}
    for p in phases:
        per_block[p.get("block", "?")] = per_block.get(p.get("block", "?"), 0) + hours(p["start"], p["end"])

    by_cat = sorted(Counter(e.get("category", "?") for e in errors).items())
    by_det = sorted(Counter(e.get("detected_by", "?") for e in errors).items())
    tests_by_block: dict[str, int] = {}
    for p in phases:
        if isinstance(p.get("tests_total"), int):
            tests_by_block[p.get("block", "?")] = p["tests_total"]

    IMG.mkdir(parents=True, exist_ok=True)
    charts = {
        "hours-by-block.svg": bar_chart("Hours by block", [(k, round(v, 2)) for k, v in sorted(per_block.items())]),
        "errors-by-category.svg": bar_chart("Errors by category", by_cat),
        "tests-by-block.svg": bar_chart("Tests at block close", sorted(tests_by_block.items())),
    }
    for name, svg in charts.items():
        (IMG / name).write_text(svg, encoding="utf-8", newline="\n")

    err_rows = [[e["id"], e.get("phase"), e.get("category"), e.get("detected_by"), e.get("symptom"),
                 e.get("fix"), e.get("minutes_to_fix")] for e in errors]
    md = [
        "# Development report",
        "",
        "Generated by `make report` (`scripts/devlog-report.py`) from `devlog/*.jsonl`. Do not edit by hand.",
        "",
        "## Totals",
        "",
        table(["Metric", "Value"], totals),
        "",
        "Token and cost figures are not in the devlog: usage was read with get_usage at session open",
        "and close (weekly plan percentage), see `devlog/journal.md`.",
        "",
        "## Per block",
        "",
        "![Hours by block](img/devlog/hours-by-block.svg)",
        "",
        "![Tests at block close](img/devlog/tests-by-block.svg)",
        "",
        "## Per phase",
        "",
        table(["Phase", "Block", "Hours", "Errors", "Tests", "Exit"], per_phase),
        "",
        "## Errors",
        "",
        "![Errors by category](img/devlog/errors-by-category.svg)",
        "",
        table(["Detected by", "Errors"], [list(r) for r in by_det]),
        "",
        table(["Id", "Phase", "Category", "Detected by", "Symptom", "Fix", "Minutes"], err_rows),
        "",
    ]
    (ROOT / "docs" / "development-report.md").write_text("\n".join(md), encoding="utf-8", newline="\n")
    print("report: docs/development-report.md, docs/img/devlog/*.svg")


if __name__ == "__main__":
    main()
