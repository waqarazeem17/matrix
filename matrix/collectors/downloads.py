"""Downloads, read straight from the browsers' own history databases.

This is the only source in Matrix that knows a real filename AND a real remote URL for
the same transfer, because the browser wrote both down itself. No inference needed.

The history DB is locked while the browser runs, so we copy it (plus its -wal) to temp
and read the copy -- the standard trick, and read-only by construction.
"""
from __future__ import annotations

import os
import shutil
import sqlite3
import tempfile
from datetime import datetime, timezone
from pathlib import Path
from urllib.parse import unquote, urlparse

from . import Poller
from .. import rules

LOCAL = Path(os.environ.get("LOCALAPPDATA", ""))
APPDATA = Path(os.environ.get("APPDATA", ""))

# Chromium family: same schema everywhere.
CHROMIUM_ROOTS = {
    "chrome": LOCAL / "Google/Chrome/User Data",
    "edge": LOCAL / "Microsoft/Edge/User Data",
    "brave": LOCAL / "BraveSoftware/Brave-Browser/User Data",
    "vivaldi": LOCAL / "Vivaldi/User Data",
    "opera": APPDATA / "Opera Software/Opera Stable",
}

CHROMIUM_SQL = """
SELECT d.id, d.target_path, d.start_time, d.received_bytes, d.total_bytes,
       d.tab_url, d.mime_type, d.state
FROM downloads d WHERE d.start_time > ? ORDER BY d.start_time
"""

FIREFOX_SQL = """
SELECT a.id, a.content AS target_uri, a.dateAdded, p.url
FROM moz_annos a
JOIN moz_places p ON p.id = a.place_id
JOIN moz_anno_attributes t ON t.id = a.anno_attribute_id
WHERE t.name = 'downloads/destinationFileURI' AND a.dateAdded > ?
ORDER BY a.dateAdded
"""


WEBKIT_EPOCH_OFFSET = 11_644_473_600  # seconds between 1601-01-01 and 1970-01-01


def _webkit_to_dt(micros: int) -> datetime:
    """Chromium timestamps are microseconds since 1601-01-01 UTC."""
    secs = micros / 1_000_000 - WEBKIT_EPOCH_OFFSET
    if secs <= 0:  # unset/garbage timestamp
        return datetime.now(timezone.utc)
    return datetime.fromtimestamp(secs, tz=timezone.utc)


def _unix_micros_to_dt(micros: int) -> datetime:
    return datetime.fromtimestamp(micros / 1_000_000, tz=timezone.utc)


def _read_locked(db: Path, sql: str, args) -> list[sqlite3.Row]:
    """Copy a live browser DB aside and query the copy."""
    with tempfile.TemporaryDirectory() as tmp:
        copy = Path(tmp) / db.name
        shutil.copy2(db, copy)
        for suffix in ("-wal", "-shm"):
            side = db.with_name(db.name + suffix)
            if side.exists():
                shutil.copy2(side, copy.with_name(copy.name + suffix))
        conn = sqlite3.connect(copy)
        conn.row_factory = sqlite3.Row
        try:
            return conn.execute(sql, args).fetchall()
        finally:
            conn.close()


class DownloadWatcher(Poller):
    interval = 20.0

    def __init__(self, store, cfg):
        super().__init__(store, cfg)
        # First pass imports what the browsers already remember, silently, so the
        # dashboard has real history on day one without a wall of toasts about last month.
        self.first_pass = not self.store.get_meta("downloads_seeded")

    def poll(self) -> None:
        for name, root in CHROMIUM_ROOTS.items():
            if root.is_dir():
                for hist in sorted(root.glob("*/History")) + sorted(root.glob("History")):
                    self._chromium(name, hist)
        for prof in (APPDATA / "Mozilla/Firefox/Profiles").glob("*"):
            places = prof / "places.sqlite"
            if places.exists():
                self._firefox(f"firefox:{prof.name}", places)
        if self.first_pass:
            self.first_pass = False
            self.store.set_meta("downloads_seeded", 1)

    def _emit(self, browser: str, *, path: str, url: str | None, size, ts, extra) -> None:
        host = urlparse(url).netloc if url else None
        self.store.add_event(
            "downloads", "download",
            severity="medium" if rules.is_executable(path) else "low",
            ts_utc=ts.isoformat(timespec="seconds"),
            path=path, url=url, dest_host=host or None, bytes=size,
            process_name=browser.split(":")[0] + ".exe",
            detail={"browser": browser, **extra},
            notify=not self.first_pass,
        )

    def _chromium(self, browser: str, hist) -> None:
        key = f"dl_hwm:{browser}:{hist.parent.name}"
        hwm = int(self.store.get_meta(key, 0))
        try:
            rows = _read_locked(hist, CHROMIUM_SQL, (hwm,))
        except (sqlite3.Error, OSError):
            return
        for r in rows:
            if not r["target_path"]:
                continue
            self._emit(
                browser, path=r["target_path"], url=r["tab_url"],
                size=r["total_bytes"] or r["received_bytes"],
                ts=_webkit_to_dt(r["start_time"]),
                extra={"mime": r["mime_type"], "received": r["received_bytes"],
                       "complete": r["state"] == 1, "profile": hist.parent.name},
            )
            hwm = max(hwm, r["start_time"])
        self.store.set_meta(key, hwm)

    def _firefox(self, browser: str, places) -> None:
        key = f"dl_hwm:{browser}"
        hwm = int(self.store.get_meta(key, 0))
        try:
            rows = _read_locked(places, FIREFOX_SQL, (hwm,))
        except (sqlite3.Error, OSError):
            return
        for r in rows:
            target = unquote(urlparse(r["target_uri"]).path).lstrip("/").replace("/", "\\")
            size = None
            try:
                size = os.path.getsize(target)
            except OSError:
                pass
            self._emit(browser, path=target, url=r["url"], size=size,
                       ts=_unix_micros_to_dt(r["dateAdded"]), extra={})
            hwm = max(hwm, r["dateAdded"])
        self.store.set_meta(key, hwm)
