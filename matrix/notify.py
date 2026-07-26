"""Windows toast notifications, gated by severity and rate-limited.

Rate limiting is load-bearing, not polish: unzipping an archive into Downloads produces
hundreds of file events, and hundreds of toasts would make you uninstall this on day one.
"""
from __future__ import annotations

import threading
import time
from collections import deque

from . import rules

try:
    from windows_toasts import Toast, WindowsToaster
except Exception:  # not installed, or non-Windows
    Toast = WindowsToaster = None


class Notifier:
    def __init__(self, cfg):
        # Held by reference, read per event: the settings tab mutates this dict in place,
        # so changes take effect immediately instead of at the next restart.
        self.cfg = cfg
        self._sent: deque[float] = deque()
        self._suppressed = 0
        self._lock = threading.Lock()
        self._toaster = None
        if WindowsToaster:
            try:
                self._toaster = WindowsToaster("Matrix")
            except Exception:
                pass

    def on_event(self, row: dict) -> None:
        cfg = self.cfg
        min_rank = rules.SEV_RANK.get(cfg.get("toast_min_severity", "medium"), 1)
        if rules.SEV_RANK.get(row["severity"], 0) < min_rank:
            return
        if rules.is_muted(row["source"], row["kind"], cfg.get("mute", ())):
            return  # recorded, just not popped up
        with self._lock:
            now = time.time()
            while self._sent and now - self._sent[0] > 60:
                self._sent.popleft()
            if len(self._sent) >= cfg.get("toast_max_per_min", 3):
                self._suppressed += 1
                return
            self._sent.append(now)
            extra, self._suppressed = self._suppressed, 0
        title, body = rules.describe(row)
        if extra:
            body = f"{body}  (+{extra} more suppressed)"
        self.show(f"{title}", body)

    def show(self, title: str, body: str) -> None:
        if not self._toaster:
            return
        try:
            toast = Toast()
            toast.text_fields = [title, body]
            self._toaster.show(toast)
        except Exception:
            pass  # a failed toast is never worth taking the monitor down
