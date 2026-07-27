"""File activity in the watched folders, via ReadDirectoryChangesW (watchdog).

Gives exact paths and timestamps. Does NOT tell you which process did it -- that needs
Sysmon (see collectors/sysmon.py), which backfills process_name onto these rows.
"""
from __future__ import annotations

import os
import time
from collections import deque

from watchdog.events import FileSystemEventHandler
from watchdog.observers import Observer

from .. import rules

MASS_DELETE_COUNT = 25      # deletes inside the window that trip the alarm
MASS_DELETE_WINDOW = 60.0
MODIFY_DEBOUNCE = 3.0       # editors and syncers fire modify repeatedly per save

try:
    import win32file
    def _is_removable(path: str) -> bool:
        drive = os.path.splitdrive(os.path.abspath(path))[0]
        return bool(drive) and win32file.GetDriveType(drive + "\\") == 2  # DRIVE_REMOVABLE
except Exception:
    def _is_removable(path: str) -> bool:
        return False


class _Handler(FileSystemEventHandler):
    def __init__(self, store, cfg, scanner=None):
        self.store = store
        self.scanner = scanner
        self.ignore = cfg["ignore_globs"]
        self._last_modify: dict[str, float] = {}
        self._deletes: deque[float] = deque(maxlen=MASS_DELETE_COUNT * 4)
        self._last_mass_alert = 0.0

    def _emit(self, kind: str, path: str, **kw) -> None:
        if not path or rules.should_ignore(path, self.ignore):
            return
        size = None
        try:
            if kind != "deleted":
                size = os.path.getsize(path)
        except OSError:
            pass
        if kind in ("created", "modified") and _is_removable(path):
            kind = "removable_write"
            # A document copied to a USB stick is routine; a keyfile or a passport scan is
            # the thing you actually want to be told about.
            score, why = rules.sensitivity(path)
            if score >= 2:
                kw.setdefault("severity", "high")
                kw["detail"] = {"sensitive": why}
        event = self.store.add_event("files", kind, path=path, bytes=size, **kw)
        # An executable appearing in a watched folder is exactly what the PE model is for.
        if self.scanner is not None and kind in ("created", "modified", "removable_write"):
            self.scanner.submit(path, event_id=(event or {}).get("id"))

    def on_created(self, event):
        self._emit("created", event.src_path)

    def on_modified(self, event):
        if event.is_directory:
            return
        now = time.time()
        if now - self._last_modify.get(event.src_path, 0) < MODIFY_DEBOUNCE:
            return
        self._last_modify[event.src_path] = now
        if len(self._last_modify) > 5000:
            self._last_modify.clear()
        self._emit("modified", event.src_path)

    def on_moved(self, event):
        self._emit("moved", event.dest_path,
                   detail={"from": event.src_path, "to": event.dest_path})

    def on_deleted(self, event):
        self._emit("deleted", event.src_path)
        now = time.time()
        self._deletes.append(now)
        recent = [t for t in self._deletes if now - t <= MASS_DELETE_WINDOW]
        if len(recent) >= MASS_DELETE_COUNT and now - self._last_mass_alert > 300:
            self._last_mass_alert = now
            self.store.add_event(
                "files", "mass_delete", path=event.src_path,
                detail=f"{len(recent)} files deleted in {int(MASS_DELETE_WINDOW)}s",
            )


class FileWatcher:
    def __init__(self, store, cfg, scanner=None):
        self.store = store
        self.cfg = cfg
        self.observer = Observer()
        self.handler = _Handler(store, cfg, scanner)
        self.watches: dict[str, object] = {}

    def start(self) -> None:
        for d in self.cfg["watch_dirs"]:
            self.add_dir(d)
        self.observer.start()

    def add_dir(self, path: str) -> bool:
        if path in self.watches or not os.path.isdir(path):
            return False
        try:
            self.watches[path] = self.observer.schedule(self.handler, path, recursive=True)
            return True
        except OSError:
            return False

    def remove_dir(self, path: str) -> None:
        watch = self.watches.pop(path, None)
        if watch:
            try:
                self.observer.unschedule(watch)
            except Exception:
                pass

    def stop(self) -> None:
        self.observer.stop()
        self.observer.join(timeout=3)
