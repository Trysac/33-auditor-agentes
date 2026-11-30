"""CI log: runs write to an ignored pending file; the next commit consolidates it.

Run: python -m unittest discover -s tests -p "test_*.py"
"""
from __future__ import annotations

import importlib.util
import subprocess
import tempfile
import unittest
from pathlib import Path

SCRIPT = Path(__file__).resolve().parent.parent / "scripts" / "ci.py"


def load_ci():
    spec = importlib.util.spec_from_file_location("ci_under_test", SCRIPT)
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def git(root: Path, *args: str) -> str:
    return subprocess.run(["git", *args], cwd=root, text=True, capture_output=True, check=True).stdout


class CiLogTest(unittest.TestCase):
    def setUp(self) -> None:
        self.tmp = tempfile.TemporaryDirectory()
        self.root = Path(self.tmp.name)
        git(self.root, "init", "-q")
        git(self.root, "config", "user.email", "test@example.invalid")
        git(self.root, "config", "user.name", "test")
        (self.root / "devlog").mkdir()
        (self.root / "devlog" / "ci.jsonl").write_text('{"old": 1}\n', encoding="utf-8")
        (self.root / ".gitignore").write_text(".claude/tmp/\n", encoding="utf-8")
        git(self.root, "add", "-A")
        git(self.root, "commit", "-q", "-m", "init")
        self.ci = load_ci()
        self.ci.ROOT = self.root

    def tearDown(self) -> None:
        self.tmp.cleanup()

    def test_run_leaves_tracked_tree_clean(self) -> None:
        self.ci.log_ci("ci", True, 1.0, None, 3, 0)
        self.assertEqual(git(self.root, "status", "--porcelain"), "")
        pending = (self.root / ".claude" / "tmp" / "ci-pending.jsonl").read_text(encoding="utf-8")
        self.assertIn('"target": "ci"', pending)

    def test_consolidate_appends_stages_and_clears(self) -> None:
        self.ci.log_ci("ci", True, 1.0, None, 3, 0)
        self.ci.log_ci("corpus", False, 0.5, "corpus", None, None)
        self.assertEqual(self.ci.consolidate(), 0)
        lines = (self.root / "devlog" / "ci.jsonl").read_text(encoding="utf-8").splitlines()
        self.assertEqual(len(lines), 3)
        self.assertEqual(lines[0], '{"old": 1}')
        self.assertIn('"target": "corpus"', lines[2])
        self.assertEqual(git(self.root, "diff", "--cached", "--name-only").strip(), "devlog/ci.jsonl")
        self.assertFalse((self.root / ".claude" / "tmp" / "ci-pending.jsonl").exists())

    def test_consolidate_without_pending_is_a_no_op(self) -> None:
        self.assertEqual(self.ci.consolidate(), 0)
        self.assertEqual(git(self.root, "status", "--porcelain"), "")


if __name__ == "__main__":
    unittest.main()
