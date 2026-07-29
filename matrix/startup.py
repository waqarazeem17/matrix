"""Start-with-Windows registration (HKCU, no admin needed).

Lives in the package so both the CLI (scripts/startup.py) and the dashboard's settings
tab drive the same code.
"""
from __future__ import annotations

import sys
import winreg
from pathlib import Path

from .appdir import launch_command

RUN_KEY = r"Software\Microsoft\Windows\CurrentVersion\Run"
NAME = "Matrix"  # collectors/persistence.py skips this name so we don't alert on ourselves


def command() -> str:
    """What gets written into the Run key.

    matrix.exe when frozen; pythonw plus the repo launcher when running from source, so
    neither case pops a console window at logon. See appdir.launch_command().
    """
    return launch_command()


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


def ensure_registered(cfg: dict) -> tuple[bool, str]:
    """Register Matrix to start with Windows on first run.

    Runs once. If you later untick it in Settings, that writes `autostart = false` to
    config.toml, and this leaves it alone from then on -- a monitor that silently
    reinstates its own autostart entry after you removed it is malware behaviour, not
    security software.

    Returns (registered, why) for the startup banner.
    """
    if not cfg.get("autostart", True):
        return status() is not None, "autostart disabled in settings"
    existing = status()
    if existing is None:
        try:
            return True, f"registered to start with Windows: {install()}"
        except OSError as exc:
            return False, f"could not register autostart: {exc}"
    # Already there, but pointing somewhere else -- e.g. you built matrix.exe after having
    # run from source. Repoint it rather than leaving a stale command behind.
    wanted = command()
    if existing.strip() != wanted.strip():
        try:
            install()
            return True, f"autostart updated to {wanted}"
        except OSError as exc:
            return True, f"autostart entry is stale and could not be updated: {exc}"
    return True, "already starts with Windows"
