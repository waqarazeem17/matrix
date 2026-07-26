"""Start-with-Windows registration (HKCU, no admin needed).

Lives in the package so both the CLI (scripts/startup.py) and the dashboard's settings
tab drive the same code.
"""
from __future__ import annotations

import sys
import winreg
from pathlib import Path

RUN_KEY = r"Software\Microsoft\Windows\CurrentVersion\Run"
NAME = "Matrix"  # collectors/persistence.py skips this name so we don't alert on ourselves


def command() -> str:
    """pythonw + the repo-root launcher. Python puts the launcher's directory on sys.path,
    so this works regardless of the working directory the registry hands us."""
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
    """The registered command, or None if Matrix does not start with Windows."""
    try:
        with winreg.OpenKey(winreg.HKEY_CURRENT_USER, RUN_KEY) as key:
            return winreg.QueryValueEx(key, NAME)[0]
    except FileNotFoundError:
        return None


def set_enabled(on: bool) -> bool:
    if on:
        install()
    else:
        uninstall()
    return status() is not None
