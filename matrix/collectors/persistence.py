"""Autostart / persistence watch: how something survives a reboot.

Almost everything unwanted that lands on a Windows box has to register itself somewhere
in here to come back after you restart, which makes this the highest-signal collector in
Matrix per line of code.
"""
from __future__ import annotations

import os
import subprocess
import winreg
from pathlib import Path

import psutil

from . import Poller

RUN_KEYS = [
    (winreg.HKEY_CURRENT_USER, r"Software\Microsoft\Windows\CurrentVersion\Run", "HKCU\\Run"),
    (winreg.HKEY_CURRENT_USER, r"Software\Microsoft\Windows\CurrentVersion\RunOnce", "HKCU\\RunOnce"),
    (winreg.HKEY_LOCAL_MACHINE, r"Software\Microsoft\Windows\CurrentVersion\Run", "HKLM\\Run"),
    (winreg.HKEY_LOCAL_MACHINE, r"Software\Microsoft\Windows\CurrentVersion\RunOnce", "HKLM\\RunOnce"),
    (winreg.HKEY_LOCAL_MACHINE,
     r"Software\Wow6432Node\Microsoft\Windows\CurrentVersion\Run", "HKLM32\\Run"),
]

# Classic hijack points: the value itself changing matters, not just new names appearing.
WINLOGON = (winreg.HKEY_LOCAL_MACHINE,
            r"Software\Microsoft\Windows NT\CurrentVersion\Winlogon",
            ("Shell", "Userinit", "AppInit_DLLs"))

STARTUP_DIRS = [
    Path(os.environ.get("APPDATA", "")) / r"Microsoft\Windows\Start Menu\Programs\Startup",
    Path(os.environ.get("PROGRAMDATA", "")) / r"Microsoft\Windows\Start Menu\Programs\Startup",
]

SELF_NAME = "Matrix"  # our own Run entry; flagging ourselves every boot would be silly


def _read_run_key(hive, subkey) -> dict[str, str]:
    out = {}
    try:
        with winreg.OpenKey(hive, subkey) as key:
            for i in range(winreg.QueryInfoKey(key)[1]):
                name, value, _ = winreg.EnumValue(key, i)
                out[name] = str(value)
    except OSError:
        pass  # missing key or no read access -- nothing to report either way
    return out


class PersistenceWatcher(Poller):
    interval = 60.0

    def _collect(self) -> dict[str, str]:
        current: dict[str, str] = {}
        for hive, subkey, label in RUN_KEYS:
            for name, value in _read_run_key(hive, subkey).items():
                if name == SELF_NAME:
                    continue
                current[f"{label}\\{name}"] = value

        hive, subkey, names = WINLOGON
        winlogon = _read_run_key(hive, subkey)
        for name in names:
            if name in winlogon:
                current[f"HKLM\\Winlogon\\{name}"] = winlogon[name]

        for d in STARTUP_DIRS:
            if d.is_dir():
                for entry in d.iterdir():
                    if entry.name.lower() != "desktop.ini":
                        current[f"StartupFolder\\{entry.name}"] = str(entry)

        for svc in psutil.win_service_iter():
            try:
                info = svc.as_dict()
            except (psutil.Error, OSError):
                continue
            if info.get("start_type") in ("automatic", "auto"):
                current[f"Service\\{info['name']}"] = info.get("binpath") or ""

        for task, cmd in _scheduled_tasks().items():
            current[f"Task\\{task}"] = cmd
        return current

    def poll(self) -> None:
        added, removed = self.store.snapshot_diff("persistence", self._collect())
        for kind, items in (("added", added), ("removed", removed)):
            for key, value in items:
                where, _, name = key.partition("\\")
                self.store.add_event(
                    "persistence", kind, path=key, process_path=value or None,
                    detail={"location": where, "name": name, "target": value},
                )


def _scheduled_tasks() -> dict[str, str]:
    """Task name -> task path. schtasks is the boring way in; no COM threading dance."""
    try:
        out = subprocess.run(
            ["schtasks", "/query", "/fo", "csv", "/nh"],
            capture_output=True, text=True, timeout=45,
            creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0),
        ).stdout
    except (OSError, subprocess.SubprocessError):
        return {}
    tasks = {}
    for line in out.splitlines():
        name = line.split('","')[0].strip('" ')
        # Microsoft ships ~200 of its own tasks; watching them all is pure noise.
        if name and not name.startswith("\\Microsoft\\"):
            tasks[name] = name
    return tasks
