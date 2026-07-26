"""Shared collector plumbing."""
from __future__ import annotations

import threading


class Poller(threading.Thread):
    """A daemon thread that calls self.poll() every `interval` seconds until stopped.

    Four of the collectors are snapshot-diff pollers, so the thread + error handling
    lives here once instead of four times.
    """

    interval = 5.0

    def __init__(self, store, cfg):
        super().__init__(daemon=True, name=type(self).__name__)
        self.store = store
        self.cfg = cfg
        self._stop = threading.Event()

    def poll(self) -> None:
        raise NotImplementedError

    def stop(self) -> None:
        self._stop.set()

    def run(self) -> None:
        while True:
            try:
                self.poll()
            except Exception as exc:
                self.store.add_event(
                    "system", "error",
                    detail=f"{type(self).__name__}: {type(exc).__name__}: {exc}",
                )
            if self._stop.wait(self.interval):
                return
