#!/usr/bin/env python3
"""Local validation runner (protocol 3.4). No GitHub Actions: every check runs here.

Usage: python scripts/ci.py <setup|fmt|lint|test|corpus|security|panel|ci|consolidate|cargo ARGS...>
Each run of ci/corpus appends one line to the ignored .claude/tmp/ci-pending.jsonl, so the
pre-push run leaves the tracked tree clean. `consolidate` (pre-commit hook) moves those lines
into devlog/ci.jsonl and stages it with the next commit.
"""
from __future__ import annotations

import datetime as dt
import json
import os
import re
import shutil
import subprocess
import sys
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
TOOLS = ROOT / ".tools"
JOBS = "2"  # shared PC: never more than 2 parallel jobs


def env() -> dict[str, str]:
    e = dict(os.environ)
    e["RUSTUP_HOME"] = str(TOOLS / "rustup")
    e["CARGO_HOME"] = str(TOOLS / "cargo")
    e["PATH"] = str(TOOLS / "cargo" / "bin") + os.pathsep + e.get("PATH", "")
    e["CARGO_BUILD_JOBS"] = JOBS
    e.setdefault("RUST_TEST_THREADS", JOBS)
    return e


def run(cmd: list[str], capture: bool = False) -> subprocess.CompletedProcess:
    print("$ " + " ".join(cmd), file=sys.stderr, flush=True)
    exe = shutil.which(cmd[0], path=env()["PATH"]) or cmd[0]
    return subprocess.run([exe, *cmd[1:]], cwd=ROOT, env=env(), text=True,
                          capture_output=capture, encoding="utf-8", errors="replace")


def cargo(*args: str, capture: bool = False) -> subprocess.CompletedProcess:
    return run(["cargo", *args], capture=capture)


def setup() -> int:
    if not (TOOLS / "cargo" / "bin").exists():
        print("Rust toolchain missing: install rustup with RUSTUP_HOME/CARGO_HOME under .tools/"
              " (see README 'Development' and docs/adr/0003).", file=sys.stderr)
        return 1
    run(["git", "config", "core.hooksPath", ".githooks"])
    return cargo("fetch").returncode


def test_counts(out: str) -> tuple[int, int]:
    passed = sum(int(m) for m in re.findall(r"(\d+) passed", out))
    failed = sum(int(m) for m in re.findall(r"(\d+) failed", out))
    return passed + failed, failed


def step_test() -> tuple[int, int, int]:
    # The sandbox tests launch examples/sandbox_probe; `test --all-targets` does not rebuild it.
    if cargo("build", "-j", JOBS, "--examples").returncode != 0:
        return 1, 0, 0
    p = cargo("test", "-j", JOBS, "--all-targets", "--no-fail-fast", "--", "--test-threads", JOBS, capture=True)
    out = (p.stdout or "") + (p.stderr or "")
    log = ROOT / ".claude" / "tmp" / "last-test.log"
    log.parent.mkdir(parents=True, exist_ok=True)
    log.write_text(out, encoding="utf-8")
    total, failed = test_counts(out)
    for line in out.splitlines():
        if "FAILED" in line or "panicked" in line or line.startswith("error"):
            print(line)
    print(f"tests: {total} total, {failed} failed (log .claude/tmp/last-test.log)")
    return p.returncode, total, failed


def step_corpus() -> int:
    if not (ROOT / "tests" / "corpus.rs").exists():
        print("corpus: no tests/corpus.rs yet, skipped", file=sys.stderr)
        return 0
    p =cargo("test", "-j", JOBS, "--test", "corpus", "--", "--test-threads", "1", capture=True)
    out = (p.stdout or "") + (p.stderr or "")
    metrics = ROOT / "target" / "corpus-metrics.json"
    if p.returncode == 0 and metrics.exists():
        day = dt.date.today().isoformat()
        dest = ROOT / "evidence" / day / "corpus-metrics.json"
        dest.parent.mkdir(parents=True, exist_ok=True)
        shutil.copyfile(metrics, dest)
        print(f"corpus metrics -> {dest.relative_to(ROOT).as_posix()}")
        print(metrics.read_text(encoding="utf-8"))
    else:
        print(out[-4000:])
    return p.returncode


def step_security() -> int:
    if not shutil.which("gitleaks"):
        print("gitleaks not found: install it (winget install Gitleaks.Gitleaks)", file=sys.stderr)
        return 1
    return run(["gitleaks", "detect", "--no-banner", "--redact", "--config", ".gitleaks.toml",
                "--source", "."]).returncode


def step_panel() -> int:
    panel = ROOT / "panel"
    if not (panel / "package.json").exists():
        return 0
    # Node 21+ reads the arguments as files, not directories: name the test files.
    tests = sorted(p.relative_to(ROOT).as_posix() for p in (panel / "test").glob("*.test.*"))
    return run(["node", "--test", *tests]).returncode


def step_scripts() -> int:
    """Unit tests of the Python helper scripts (tests/test_*.py)."""
    return run([sys.executable, "-m", "unittest", "discover", "-s", "tests", "-p", "test_*.py"]).returncode


def git(*args: str) -> str:
    p = subprocess.run(["git", *args], cwd=ROOT, text=True, capture_output=True)
    return p.stdout.strip()


def log_ci(target: str, ok: bool, minutes: float, failed_step: str | None,
           total: int | None, failed: int | None) -> None:
    now = dt.datetime.now(dt.timezone(dt.timedelta(hours=-5))).isoformat(timespec="seconds")
    line = {"type": "ci", "at": now, "branch": git("rev-parse", "--abbrev-ref", "HEAD"),
            "sha": git("rev-parse", "--short", "HEAD"), "target": target,
            "conclusion": "success" if ok else "failure", "minutes": round(minutes, 2),
            "failed_step": failed_step, "tests_total": total, "tests_failed": failed}
    pending = pending_log()
    pending.parent.mkdir(parents=True, exist_ok=True)
    with pending.open("a", encoding="utf-8", newline="\n") as f:
        f.write(json.dumps(line, ensure_ascii=False) + "\n")


def pending_log() -> Path:
    """Ignored file that collects CI runs, so a pre-push run leaves the tracked tree clean."""
    return ROOT / ".claude" / "tmp" / "ci-pending.jsonl"


def consolidate() -> int:
    """Append pending CI runs to devlog/ci.jsonl and stage it (called by the pre-commit hook)."""
    pending = pending_log()
    if not pending.exists():
        return 0
    text = pending.read_text(encoding="utf-8")
    if text:
        with (ROOT / "devlog" / "ci.jsonl").open("a", encoding="utf-8", newline="\n") as f:
            f.write(text if text.endswith("\n") else text + "\n")
        rc = subprocess.run(["git", "add", "devlog/ci.jsonl"], cwd=ROOT).returncode
        if rc != 0:
            return rc
    pending.unlink()
    return 0


def ci() -> int:
    start = time.monotonic()
    total = failed = None
    steps = ["fmt", "clippy", "test", "corpus", "panel", "scripts", "security"]
    for name in steps:
        if name == "fmt":
            rc = cargo("fmt", "--all", "--check").returncode
        elif name == "clippy":
            rc = cargo("clippy", "-j", JOBS, "--all-targets", "--", "-D", "warnings").returncode
        elif name == "test":
            rc, total, failed = step_test()
        elif name == "corpus":
            rc = step_corpus()
        elif name == "panel":
            rc = step_panel()
        elif name == "scripts":
            rc = step_scripts()
        else:
            rc = step_security()
        if rc != 0:
            print(f"make ci: FAILED at {name}", file=sys.stderr)
            log_ci("ci", False, (time.monotonic() - start) / 60, name, total, failed)
            return 1
    log_ci("ci", True, (time.monotonic() - start) / 60, None, total, failed)
    print("make ci: success")
    return 0


def main() -> int:
    target = sys.argv[1] if len(sys.argv) > 1 else "ci"
    simple = {
        "setup": setup,
        "fmt": lambda: cargo("fmt", "--all").returncode,
        "lint": lambda: cargo("clippy", "-j", JOBS, "--all-targets", "--", "-D", "warnings").returncode,
        "test": lambda: step_test()[0],
        "security": step_security,
        "panel": step_panel,
        "ci": ci,
        "consolidate": consolidate,
    }
    if target in simple:
        return simple[target]()
    if target == "corpus":
        start = time.monotonic()
        rc = step_corpus()
        log_ci("corpus", rc == 0, (time.monotonic() - start) / 60,
               None if rc == 0 else "corpus", None, None)
        return rc
    if target == "cargo":
        return cargo(*sys.argv[2:]).returncode
    print(__doc__, file=sys.stderr)
    return 2


if __name__ == "__main__":
    sys.exit(main())
