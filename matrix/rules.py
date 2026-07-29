"""Severity, noise filtering, human-readable labels, and the upload correlation.

The correlation here is the one genuinely uncertain thing Matrix does, so it is
confined to this file and everything it emits is stamped confidence='inferred'.
"""
from __future__ import annotations

import json
import os
import re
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

# ---------- sensitive file scoring ----------
# Not machine learning, and not described as such: a keyword table. It exists because
# "a file moved" and "your passport scan moved" deserve different severities, and this is
# the whole of what it takes to tell them apart.

# Two weights, because one flat weight is wrong in both directions: "passport" alone should
# be enough, and "backup" alone should not be (project_backup.zip is not an incident).
STRONG_WORDS = {
    "passport", "aadhaar", "aadhar", "socialsecurity", "nationalid", "birthcertificate",
    "password", "passwords", "credential", "credentials", "privatekey", "apikey",
    "seedphrase", "mnemonic", "recoveryphrase", "keystore",
    "payslip", "salary", "payroll", "bankstatement", "creditcard", "cardnumber",
    "taxreturn", "incometax", "confidential", "prescription",
}

WEAK_WORDS = {
    "ssn", "iban", "visa", "license", "licence", "invoice", "tax", "itr", "statement",
    "bank", "secret", "secrets", "wallet", "nda", "contract", "agreement", "medical",
    "resume", "cv", "backup", "recovery", "private",
}

SENSITIVE_EXTS = {
    ".kdbx", ".kdb", ".psafe3", ".agilekeychain", ".opvault",   # password managers
    ".pem", ".ppk", ".pfx", ".p12", ".jks", ".keystore", ".key", ".asc", ".gpg", ".ovpn",
    ".dat",   # wallet.dat and friends -- weak on its own, hence a low weight below
}

SENSITIVE_BASENAMES = {
    "id_rsa", "id_dsa", "id_ecdsa", "id_ed25519", ".env", ".npmrc", ".pypirc",
    ".git-credentials", "wallet.dat", "credentials", "secrets.json", "shadow", "ntds.dit",
    ".htpasswd", "known_hosts",
}


def sensitivity(path: str | None) -> tuple[int, list[str]]:
    """(score, reasons). score >= 2 is treated as sensitive by callers.

    Weighted so a single weak hint (".dat", the word "statement") is not enough on its own,
    but an exact filename or a password-manager database is.
    """
    if not path:
        return 0, []
    base = os.path.basename(path.replace("/", "\\")).lower()
    stem, ext = os.path.splitext(base)
    score, reasons = 0, []

    if base in SENSITIVE_BASENAMES:
        score += 3
        reasons.append(f"'{base}' is a known secret file")
    if ext in SENSITIVE_EXTS:
        weight = 1 if ext == ".dat" else 3
        score += weight
        reasons.append(f"'{ext}' holds keys or credentials")

    # Word split handles "bank_statement 2024"; the squashed form handles "TaxReturn2024",
    # where no separator exists. Substrings are only trusted for long words, so "cv" cannot
    # match inside "archive".
    words = {w for w in re.split(r"[^a-z]+", stem) if w}
    squashed = re.sub(r"[^a-z]", "", stem)

    def hits(vocabulary):
        return sorted(w for w in vocabulary
                      if w in words or (len(w) >= 6 and w in squashed))

    strong, weak = hits(STRONG_WORDS), hits(WEAK_WORDS)
    if strong:
        score += 2
    score += min(len(weak), 2)  # two weak hints together are worth as much as one strong
    if strong or weak:
        reasons.append("name mentions " + ", ".join(strong + weak))
    return score, reasons


def is_sensitive(path: str | None) -> bool:
    return sensitivity(path)[0] >= 2


def dest_key(host: str | None, ip: str | None) -> str | None:
    """Collapse a destination to something novelty can be measured against.

    Full hostnames are useless here -- CDNs mint a fresh one per request
    (r3---sn-8pxuuxa.googlevideo.com), so every single connection would look novel. The
    last two labels, or the IP's /24, are stable enough to have a "usual set".
    """
    if host:
        labels = host.rstrip(".").split(".")
        return ".".join(labels[-2:]) if len(labels) >= 2 else host
    if ip:
        if ":" in ip:                       # IPv6: first four groups
            return ":".join(ip.split(":")[:4]) + "::/64"
        parts = ip.split(".")
        return ".".join(parts[:3]) + ".0/24" if len(parts) == 4 else ip
    return None


# Processes that legitimately contact hosts they have never contacted before, constantly.
# Destination novelty is meaningless for these and would bury the signal from everything else.
NOISY_DEST_PROCS = {
    "chrome.exe", "msedge.exe", "firefox.exe", "brave.exe", "opera.exe", "vivaldi.exe",
    "iexplore.exe", "msedgewebview2.exe", "svchost.exe", "searchapp.exe", "searchhost.exe",
    "backgroundtaskhost.exe", "runtimebroker.exe", "smartscreen.exe", "wwahost.exe",
    "teams.exe", "ms-teams.exe", "discord.exe", "slack.exe", "spotify.exe", "steam.exe",
    "steamwebhelper.exe", "epicgameslauncher.exe", "onedrive.exe", "dropbox.exe",
    "widgets.exe", "phoneexperiencehost.exe", "gamebar.exe", "nvcontainer.exe",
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
    ("analysis", "novel_destination"): "medium",
    ("analysis", "volume_spike"): "high",
    ("ml", "pe_malware"): "high",
    ("ml", "pe_suspicious"): "medium",
    ("ml", "anomalous_window"): "medium",
    ("ml", "anomalous_sequence"): "medium",
    ("persistence", "added"): "high",
    ("persistence", "removed"): "medium",
    ("devices", "usb_added"): "medium",
    ("devices", "usb_removed"): "low",
    ("procs", "started"): "low",
    ("procs", "suspicious"): "high",
    ("profile", "deviation"): "medium",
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
        lead = "Possible upload of a sensitive file" if is_sensitive(row.get("path")) \
            else "Possible upload"
        # Only an explicit 'exact' earns "pid match". Absent or unknown confidence is
        # described as inferred -- never claim certainty we cannot prove.
        certainty = "pid match" if row.get("confidence") == "exact" else "inferred"
        return lead, f"{name or 'a watched file'} -> {dest} via {who} ({certainty})"
    if src == "analysis":
        if kind == "novel_destination":
            return "First contact with a new host", f"{who} -> {dest}, never seen before"
        return "Unusual activity volume", row.get("detail") or ""
    if src == "ml":
        try:
            probability = json.loads(row.get("detail") or "{}").get("malware_probability")
        except ValueError:
            probability = None
        verdict = "likely malicious" if kind == "pe_malware" else "suspicious"
        pct = f" ({probability:.0%})" if isinstance(probability, (int, float)) else ""
        return f"Executable {verdict}{pct}", name or row.get("path") or ""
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
        path = chosen[-1][1]
        # "a file moved" is medium. "your passport scan may have moved" is not.
        score, why = sensitivity(path)
        self.store.add_event(
            "correlate", "possible_upload",
            severity="high" if score >= 2 else "medium",
            confidence="exact" if exact else "inferred",
            pid=conn.get("pid"), process_name=conn.get("process_name"),
            process_path=conn.get("process_path"),
            path=path,
            dest_host=conn.get("dest_host"), dest_ip=conn.get("dest_ip"),
            dest_port=conn.get("dest_port"),
            detail={
                "matched_by": "pid+time" if exact else "time only",
                "window_sec": self.window,
                "other_candidates": [p for _, p, _ in chosen[:-1]][-5:],
                **({"sensitive": why} if why else {}),
            },
        )
