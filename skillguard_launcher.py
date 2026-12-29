"""Standalone desktop and PyInstaller entry point for SkillGuard."""

from __future__ import annotations

import os
import sys

# Ensure frozen PyInstaller builds resolve package imports cleanly.
if getattr(sys, "frozen", False) and hasattr(sys, "_MEIPASS"):
    bundle_root = str(sys._MEIPASS)
    if bundle_root not in sys.path:
        sys.path.insert(0, bundle_root)
else:
    here = os.path.dirname(os.path.realpath(__file__))
    if here not in sys.path:
        sys.path.insert(0, here)

from skillguard.cli import main


if __name__ == "__main__":
    raise SystemExit(main(["serve"] if len(sys.argv) == 1 else sys.argv[1:]))
