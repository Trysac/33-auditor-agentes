#!/usr/bin/env python3
"""keystone verify hook: compact test run through the project-local toolchain."""
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.exit(subprocess.call([sys.executable, str(ROOT / "scripts" / "ci.py"), "test"]))
