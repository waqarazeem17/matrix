"""Starts and stops collectors on demand, so the settings tab can toggle trackers live
instead of asking you to restart the app.

Pollers are threads and a stopped thread cannot be restarted, so re-enabling a collector
builds a fresh instance. Those instances re-baseline on their first poll, which is the
point: re-enabling 'procs' must not report every running process as newly started.
"""
from __future__ import annotations

from .collectors import devices, downloads, files, network, persistence, procs, sysmon


class Supervisor:
    def __init__(self, store, cfg, scanner=None):
        self.store = store
        self.cfg = cfg
        self.scanner = scanner   # PEScanner, or None when the AI layer is off
        self.running: dict[str, object] = {}
        self.file_watcher = None
        self.sysmon_state = {"enabled": False, "reason": "not started"}

    # Looked up at call time, so enabling 'files' after 'devices' still wires up.
    def _on_drive(self, add: bool):
        def handler(mount):
            if self.file_watcher:
                (self.file_watcher.add_dir if add else self.file_watcher.remove_dir)(mount)
        return handler

    def _build(self, name: str):
        store, cfg = self.store, self.cfg
        if name == "files":
            self.file_watcher = files.FileWatcher(store, cfg, scanner=self.scanner)
            return self.file_watcher
        if name == "network":
            return network.NetworkWatcher(store, cfg)
        if name == "downloads":
            return downloads.DownloadWatcher(store, cfg)
        if name == "persistence":
            return persistence.PersistenceWatcher(store, cfg)
        if name == "devices":
            return devices.DeviceWatcher(store, cfg, on_added=self._on_drive(True),
                                         on_removed=self._on_drive(False))
        if name == "procs":
            return procs.ProcessWatcher(store, cfg, scanner=self.scanner)
        if name == "sysmon":
            watcher = sysmon.SysmonWatcher(store, cfg)
            self.sysmon_state = {"enabled": watcher.enabled, "reason": watcher.reason}
            return watcher if watcher.enabled else None
        return None

    def apply(self, names) -> list[str]:
        """Make the running set match `names`. Returns what is actually running."""
        wanted = set(names)
        for name in list(self.running):
            if name not in wanted:
                self.stop_one(name)
        for name in wanted - set(self.running):
            worker = self._build(name)
            if worker is None:
                continue  # e.g. sysmon requested but not available
            worker.start()
            self.running[name] = worker
        if "sysmon" not in wanted:
            self.sysmon_state = {"enabled": False, "reason": "disabled in settings"}
        return sorted(self.running)

    def stop_one(self, name: str) -> None:
        worker = self.running.pop(name, None)
        if worker is None:
            return
        worker.stop()
        if name == "files":
            self.file_watcher = None

    def stop_all(self) -> None:
        for name in list(self.running):
            self.stop_one(name)
