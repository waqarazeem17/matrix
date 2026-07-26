"""CLI for start-with-Windows registration. Same code the settings tab uses.

    python scripts\\startup.py --install
    python scripts\\startup.py --uninstall
    python scripts\\startup.py --status
"""
from __future__ import annotations

import argparse
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from matrix import startup  # noqa: E402

if __name__ == "__main__":
    ap = argparse.ArgumentParser(description=__doc__)
    group = ap.add_mutually_exclusive_group(required=True)
    group.add_argument("--install", action="store_true")
    group.add_argument("--uninstall", action="store_true")
    group.add_argument("--status", action="store_true")
    args = ap.parse_args()

    if args.install:
        print("installed:", startup.install())
    elif args.uninstall:
        print("removed" if startup.uninstall() else "was not installed")
    else:
        print(startup.status() or "not installed")
