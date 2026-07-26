"""Removable drive arrival/removal, and optionally start watching what lands on them.

Scope note: this watches removable *volumes*, which is what "did someone plug a USB stick
in and copy my files" actually means. Non-storage USB (HID, network adapters) is not
covered -- see the deferred list in the README.
"""
from __future__ import annotations

from . import Poller

import psutil

try:
    import win32api
except ImportError:
    win32api = None


def _label(root: str) -> str:
    if not win32api:
        return ""
    try:
        return win32api.GetVolumeInformation(root)[0] or ""
    except Exception:
        return ""


class DeviceWatcher(Poller):
    interval = 5.0

    def __init__(self, store, cfg, on_added=None, on_removed=None):
        super().__init__(store, cfg)
        self.on_added = on_added
        self.on_removed = on_removed

    def poll(self) -> None:
        current = {}
        for part in psutil.disk_partitions(all=False):
            opts = part.opts or ""
            if "removable" not in opts and "cdrom" not in opts:
                continue
            size = ""
            try:
                size = str(psutil.disk_usage(part.mountpoint).total)
            except OSError:
                pass
            current[part.mountpoint] = f"{_label(part.mountpoint)}|{part.fstype}|{size}"

        added, removed = self.store.snapshot_diff("devices", current)
        for mount, value in added:
            label, fstype, size = (value.split("|") + ["", "", ""])[:3]
            self.store.add_event(
                "devices", "usb_added", path=mount,
                bytes=int(size) if size.isdigit() else None,
                detail={"label": label, "fs": fstype},
            )
            if self.cfg["watch_removable"] and self.on_added:
                self.on_added(mount)
        for mount, _ in removed:
            self.store.add_event("devices", "usb_removed", path=mount)
            if self.on_removed:
                self.on_removed(mount)
