"""Register Matrix to start with Windows (current user, no admin needed).

    python scripts\\startup.py --install
    python scripts\\startup.py --uninstall
    python scripts\\startup.py --status
"""
from __future__ import annotations

import argparse
import sys
import winreg
from pathlib import Path

RUN_KEY = r"Software\Microsoft\Windows\CurrentVersion\Run"
NAME = "Matrix"  # persistence.py skips this name so we don't alert on ourselves


def command() -> str:
    launcher = Path(__file__).resolve().parent.parent / "run.pyw"
    pythonw = Path(sys.executable).with_name("pythonw.exe")
    exe = pythonw if pythonw.exists() else Path(sys.executable)
    return f'"{exe}" "{launcher}"'


def install() -> str:
    value = command()
    with winreg.CreateKey(winreg.HKEY_CURRENT_USER, RUN_KEY) as key:
        winreg.SetValueEx(key, NAME, 0, winreg.REG_SZ, value)
    return value


def uninstall() -> bool:
    try:
        with winreg.OpenKey(winreg.HKEY_CURRENT_USER, RUN_KEY, 0, winreg.KEY_SET_VALUE) as key:
            winreg.DeleteValue(key, NAME)
        return True
    except FileNotFoundError:
        return False


def status() -> str | None:
    try:
        with winreg.OpenKey(winreg.HKEY_CURRENT_USER, RUN_KEY) as key:
            return winreg.QueryValueEx(key, NAME)[0]
    except FileNotFoundError:
        return None


if __name__ == "__main__":
    ap = argparse.ArgumentParser(description=__doc__)
    group = ap.add_mutually_exclusive_group(required=True)
    group.add_argument("--install", action="store_true")
    group.add_argument("--uninstall", action="store_true")
    group.add_argument("--status", action="store_true")
    args = ap.parse_args()

    if args.install:
        print("installed:", install())
    elif args.uninstall:
        print("removed" if uninstall() else "was not installed")
    else:
        print(status() or "not installed")
