"""Severity, noise filtering, human-readable labels, and the upload correlation.

The correlation here is the one genuinely uncertain thing Matrix does, so it is
confined to this file and everything it emits is stamped confidence='inferred'.
"""
from __future__ import annotations

import os
import time
from collections import deque
from fnmatch import fnmatch

SEVERITIES = ("low", "medium", "high")
SEV_RANK = {s: i for i, s in enumerate(SEVERITIES)}

# Extensions that can execute or auto-run. A downloaded one of these is worth a look.
EXEC_EXTS = {
    ".exe", ".msi", ".bat", ".cmd", ".com", ".scr", ".ps1", ".vbs", ".vbe", ".js",
    ".jse", ".wsf", ".wsh", ".hta", ".jar", ".reg", ".lnk", ".dll", ".cpl", ".msc",
}

_SEVERITY = {
    ("files", "created"): "low",
    ("files", "modified"): "low",
    ("files", "deleted"): "medium",
    ("files", "moved"): "low",
    ("files", "mass_delete"): "high",
    ("files", "removable_write"): "medium",
    ("downloads", "download"): "low",
    ("network", "connect"): "low",
    ("network", "listen_added"): "medium",
    ("network", "listen_removed"): "low",
    ("correlate", "possible_upload"): "medium",
    ("persistence", "added"): "high",
    ("persistence", "removed"): "medium",
    ("devices", "usb_added"): "medium",
    ("devices", "usb_removed"): "low",
    ("procs", "started"): "low",
    ("procs", "suspicious"): "high",
    ("sysmon", "process_create"): "low",
    ("sysmon", "network_connect"): "low",
    ("sysmon", "file_create"): "low",
    ("sysmon", "dns_query"): "low",
    ("sysmon", "file_delete"): "medium",
    ("system", "start"): "low",
    ("system", "stop"): "low",
    ("system", "settings"): "low",
    ("system", "error"): "medium",
}


def severity_for(source: str, kind: str) -> str:
    return _SEVERITY.get((source, kind), "low")


def catalog() -> dict[str, list[dict]]:
    """Every event type Matrix can emit, grouped by source.

    Derived from the severity table so the settings tab can never drift out of sync with
    what the collectors actually produce.
    """
    out: dict[str, list[dict]] = {}
    for (source, kind), severity in _SEVERITY.items():
        out.setdefault(source, []).append({"kind": kind, "severity": severity})
    return out


def is_muted(source: str, kind: str, mute) -> bool:
    """A mute entry is either a whole source ("downloads") or one type ("files/created")."""
    return source in mute or f"{source}/{kind}" in mute


def is_executable(path: str | None) -> bool:
    return bool(path) and os.path.splitext(path)[1].lower() in EXEC_EXTS


def should_ignore(path: str, globs) -> bool:
    p = path.replace("/", "\\").lower()
    return any(fnmatch(p, g.lower()) for g in globs)


def describe(row: dict) -> tuple[str, str]:
    """(title, body) for a toast. Kept blunt -- a toast has about two lines of attention."""
    src, kind = row["source"], row["kind"]
    name = os.path.basename(row.get("path") or "") or row.get("path") or ""
    who = row.get("process_name") or ""
    dest = row.get("dest_host") or row.get("dest_ip") or ""

    if src == "correlate":
        return "Possible upload", f"{name or 'a watched file'} -> {dest} via {who} (inferred)"
    if src == "downloads":
        return "Download", f"{name} from {row.get('dest_host') or row.get('url') or '?'}"
    if src == "persistence":
        verb = "added itself to" if kind == "added" else "removed from"
        return f"Startup entry {kind}", f"{row.get('path')} {verb} startup"
    if src == "devices":
        return ("USB connected" if kind == "usb_added" else "USB removed"), row.get("path") or "device"
    if src == "procs":
        return ("Suspicious process" if kind == "suspicious" else "Process started"), \
               f"{who} {row.get('detail') or ''}".strip()
    if src == "network":
        return "New listening port", f"{who} is listening on {row.get('dest_port')}"
    if src == "files":
        if kind == "mass_delete":
            return "Mass file deletion", row.get("detail") or ""
        if kind == "removable_write":
            return "File written to removable drive", name
        return f"File {kind}", name
    return f"{src}/{kind}", name or dest or ""


class Correlator:
    """Ties a recent watched-file event to a new outbound connection.

    This is a heuristic, deliberately: without Sysmon nothing tells us which process
    touched a file, so 'file changed, then a browser opened a socket' is the strongest
    honest claim available. Sysmon mode narrows the same window by pid.
    """

    def __init__(self, store, cfg):
        self.store = store
        self.window = cfg["correlate_window_sec"]
        self.upload_procs = cfg["upload_procs"]
        self.recent_files: deque[tuple[float, str, int | None]] = deque(maxlen=200)
        self._last_emit: dict[str, float] = {}

    # Both an unattributed and a Sysmon-attributed feed can supply each half of the pair.
    FILE_KINDS = {("files", "created"), ("files", "modified"), ("files", "moved"),
                  ("sysmon", "file_create")}
    CONN_KINDS = {("network", "connect"), ("sysmon", "network_connect")}

    def on_event(self, row: dict) -> None:
        sig = (row["source"], row["kind"])
        if sig in self.FILE_KINDS and row.get("path"):
            self.recent_files.append((time.time(), row["path"], row.get("pid")))
        elif sig in self.CONN_KINDS:
            self._maybe_upload(row)

    def _maybe_upload(self, conn: dict) -> None:
        proc = (conn.get("process_name") or "").lower()
        if proc not in self.upload_procs:
            return
        cutoff = time.time() - self.window
        # Prefer a pid match (Sysmon mode gives us one); fall back to pure timing.
        candidates = [(t, p, pid) for t, p, pid in self.recent_files if t >= cutoff]
        if not candidates:
            return
        exact = [c for c in candidates if c[2] and c[2] == conn.get("pid")]
        chosen = exact or candidates
        dest = conn.get("dest_host") or conn.get("dest_ip")
        # One event per (file, dest) per window, not one per socket.
        key = f"{chosen[-1][1]}|{dest}"
        if time.time() - self._last_emit.get(key, 0) < self.window:
            return
        self._last_emit[key] = time.time()
        self.store.add_event(
            "correlate", "possible_upload",
            confidence="exact" if exact else "inferred",
            pid=conn.get("pid"), process_name=conn.get("process_name"),
            process_path=conn.get("process_path"),
            path=chosen[-1][1],
            dest_host=conn.get("dest_host"), dest_ip=conn.get("dest_ip"),
            dest_port=conn.get("dest_port"),
            detail={
                "matched_by": "pid+time" if exact else "time only",
                "window_sec": self.window,
                "other_candidates": [p for _, p, _ in chosen[:-1]][-5:],
            },
        )
