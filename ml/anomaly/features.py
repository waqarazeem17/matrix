"""Behavioural window features. Imported by training AND by live scoring -- never copied.

The unit is a fixed 5-minute window of Matrix events. Every feature is a **pure function of
the events inside that window**, which is what makes the training path and the live path
provably identical: both call window_features(list_of_event_dicts).

Deliberately NOT included: cross-window novelty ("first time this process has ever run").
matrix/analyze.py already owns novelty and writes it into the event stream as
`analysis/novel_destination` rows, so this featuriser just counts those. Recomputing
novelty here would mean two implementations of the same idea drifting apart -- and would
need a rolling "everything seen before" set that behaves differently in batch training than
in live scoring, which is exactly how train/serve skew gets in.

Reuses matrix.rules (stdlib-only) for sensitivity scoring and destination keys, so the
anomaly model and the deterministic rules agree on what "sensitive" and "a destination"
mean.
"""
from __future__ import annotations

import json
import math
import os
from collections import Counter
from datetime import datetime, timedelta, timezone

from matrix.rules import dest_key, is_executable, sensitivity

from ..common.schemas import FeatureSchema

WINDOW_MINUTES = 5
WINDOW_SECONDS = WINDOW_MINUTES * 60

# Sources counted individually. Fixed list, in order: a source appearing or disappearing
# must not silently change the feature vector's meaning.
SOURCES = ("files", "network", "downloads", "persistence", "devices", "procs",
           "correlate", "analysis", "sysmon", "ml")

# Ports a desktop legitimately talks to constantly. Anything else counts as unusual.
COMMON_PORTS = frozenset({80, 443, 53, 123, 22, 587, 993, 995, 465, 8080, 8443, 3478})

FEATURE_NAMES = (
    # --- when ---
    "hour_sin", "hour_cos", "dow_sin", "dow_cos", "is_weekend",
    # --- how much (log1p of counts: these distributions are extremely heavy-tailed) ---
    "log_n_events", "n_sources", "log_distinct_processes", "log_distinct_paths",
    "log_distinct_dests",
    # --- per source ---
    *[f"log_n_{s}" for s in SOURCES],
    # --- severity mix ---
    "frac_medium", "frac_high",
    # --- file behaviour ---
    "log_n_created", "log_n_modified", "log_n_deleted", "log_n_moved",
    "log_n_removable_write", "n_sensitive", "log_n_executable",
    "max_path_depth", "max_name_entropy", "log_total_bytes",
    # --- network behaviour ---
    "log_n_connect", "log_distinct_dest_keys", "n_public_dests", "n_private_dests",
    "log_distinct_ports", "n_uncommon_ports", "n_listen_added",
    # --- process behaviour ---
    "log_n_proc_started", "n_proc_suspicious",
    # --- signals the deterministic layer already produced ---
    "n_novel_dest", "n_volume_spike", "n_persist_added", "n_usb", "n_possible_upload",
    "n_ml_malware",
)


def _log(n) -> float:
    return math.log1p(max(float(n or 0), 0.0))


def name_entropy(path: str | None) -> float:
    """Shannon entropy over the filename's characters.

    Randomly-named droppers (`a8f3k2m9.exe`) score high; `invoice_march.pdf` scores low.
    """
    if not path:
        return 0.0
    name = os.path.basename(path.replace("/", "\\"))
    if len(name) < 2:
        return 0.0
    counts = Counter(name.lower())
    total = len(name)
    return -sum((c / total) * math.log2(c / total) for c in counts.values())


def path_depth(path: str | None) -> int:
    if not path:
        return 0
    return path.replace("/", "\\").strip("\\").count("\\")


def window_start(ts: datetime) -> datetime:
    """Floor a timestamp to its 5-minute window boundary (UTC)."""
    return ts.replace(minute=(ts.minute // WINDOW_MINUTES) * WINDOW_MINUTES,
                      second=0, microsecond=0)


def window_key(ts: datetime) -> str:
    return window_start(ts).strftime("%Y-%m-%dT%H:%M")


def parse_ts(value) -> datetime:
    if isinstance(value, datetime):
        return value if value.tzinfo else value.replace(tzinfo=timezone.utc)
    text = str(value)
    dt = datetime.fromisoformat(text.replace("Z", "+00:00"))
    return dt if dt.tzinfo else dt.replace(tzinfo=timezone.utc)


def _detail(row) -> dict:
    raw = row.get("detail")
    if not raw or not isinstance(raw, str) or not raw.startswith("{"):
        return {}
    try:
        parsed = json.loads(raw)
        return parsed if isinstance(parsed, dict) else {}
    except ValueError:
        return {}


def window_features(events: list, when: datetime | None = None) -> dict:
    """Feature dict for one window. `when` defaults to the first event's timestamp.

    An empty window is legal and returns the time features with zero volume -- quiet
    windows are information, and dropping them would bias the model towards believing the
    machine is always busy.
    """
    if when is None:
        when = parse_ts(events[0]["ts_utc"]) if events else datetime.now(timezone.utc)
    start = window_start(when)

    kinds = Counter((e.get("source"), e.get("kind")) for e in events)
    sources = Counter(e.get("source") for e in events)
    severities = Counter(e.get("severity") for e in events)
    total = len(events)

    processes, paths, dests, dest_keys, ports = set(), set(), set(), set(), set()
    public = private = uncommon = sensitive_count = executable = 0
    max_depth = max_entropy = 0.0
    total_bytes = 0

    for event in events:
        if event.get("process_name"):
            processes.add(str(event["process_name"]).lower())
        path = event.get("path")
        if path:
            paths.add(path)
            max_depth = max(max_depth, path_depth(path))
            max_entropy = max(max_entropy, name_entropy(path))
            if sensitivity(path)[0] >= 2:
                sensitive_count += 1
            if is_executable(path):
                executable += 1
        if event.get("bytes"):
            try:
                total_bytes += int(event["bytes"])
            except (TypeError, ValueError):
                pass

        host, ip = event.get("dest_host"), event.get("dest_ip")
        if host or ip:
            dests.add(host or ip)
            key = dest_key(host, ip)
            if key:
                dest_keys.add(key)
            scope = _detail(event).get("scope")
            if scope == "public":
                public += 1
            elif scope == "private":
                private += 1
        port = event.get("dest_port")
        if port:
            ports.add(int(port))
            if int(port) not in COMMON_PORTS:
                uncommon += 1

    minutes = start.hour * 60 + start.minute
    features = {
        "hour_sin": math.sin(2 * math.pi * minutes / 1440),
        "hour_cos": math.cos(2 * math.pi * minutes / 1440),
        "dow_sin": math.sin(2 * math.pi * start.weekday() / 7),
        "dow_cos": math.cos(2 * math.pi * start.weekday() / 7),
        "is_weekend": 1.0 if start.weekday() >= 5 else 0.0,

        "log_n_events": _log(total),
        "n_sources": float(len(sources)),
        "log_distinct_processes": _log(len(processes)),
        "log_distinct_paths": _log(len(paths)),
        "log_distinct_dests": _log(len(dests)),

        # Fractions, not counts: "half of this window was high severity" is the signal,
        # and it stays comparable between a 10-event window and a 500-event one.
        "frac_medium": (severities.get("medium", 0) / total) if total else 0.0,
        "frac_high": (severities.get("high", 0) / total) if total else 0.0,

        "log_n_created": _log(kinds[("files", "created")]),
        "log_n_modified": _log(kinds[("files", "modified")]),
        "log_n_deleted": _log(kinds[("files", "deleted")]),
        "log_n_moved": _log(kinds[("files", "moved")]),
        "log_n_removable_write": _log(kinds[("files", "removable_write")]),
        "n_sensitive": float(sensitive_count),
        "log_n_executable": _log(executable),
        "max_path_depth": float(max_depth),
        "max_name_entropy": float(max_entropy),
        "log_total_bytes": _log(total_bytes),

        "log_n_connect": _log(kinds[("network", "connect")]
                              + kinds[("sysmon", "network_connect")]),
        "log_distinct_dest_keys": _log(len(dest_keys)),
        "n_public_dests": float(public),
        "n_private_dests": float(private),
        "log_distinct_ports": _log(len(ports)),
        "n_uncommon_ports": float(uncommon),
        "n_listen_added": float(kinds[("network", "listen_added")]),

        "log_n_proc_started": _log(kinds[("procs", "started")]
                                   + kinds[("sysmon", "process_create")]),
        "n_proc_suspicious": float(kinds[("procs", "suspicious")]),

        "n_novel_dest": float(kinds[("analysis", "novel_destination")]),
        "n_volume_spike": float(kinds[("analysis", "volume_spike")]),
        "n_persist_added": float(kinds[("persistence", "added")]),
        "n_usb": float(kinds[("devices", "usb_added")]),
        "n_possible_upload": float(kinds[("correlate", "possible_upload")]),
        "n_ml_malware": float(kinds[("ml", "pe_malware")] + kinds[("ml", "pe_suspicious")]),
    }
    for source in SOURCES:
        features[f"log_n_{source}"] = _log(sources.get(source, 0))

    missing = set(FEATURE_NAMES) - set(features)
    extra = set(features) - set(FEATURE_NAMES)
    if missing or extra:
        raise RuntimeError(f"feature drift: missing={missing} extra={extra}")
    return features


def to_vector(features: dict) -> list:
    """Ordered vector. Never rely on dict ordering for this."""
    return [float(features[name]) for name in FEATURE_NAMES]


def schema(version: str = "1.0") -> FeatureSchema:
    return FeatureSchema(
        name="Matrix-BehaviourWindow", version=version, features=list(FEATURE_NAMES),
        notes=f"{WINDOW_MINUTES}-minute windows of Matrix events, "
              f"{len(FEATURE_NAMES)} features, pure function of the window's own events")


def group_windows(events: list) -> dict:
    """Bucket chronologically-ordered event dicts into {window_key: [events]}."""
    windows: dict[str, list] = {}
    for event in events:
        windows.setdefault(window_key(parse_ts(event["ts_utc"])), []).append(event)
    return windows


def fill_empty_windows(windows: dict, start: datetime, end: datetime) -> dict:
    """Insert empty windows across the whole span.

    Without this the model only ever sees windows that had activity, and would treat a
    quiet 3 a.m. as unprecedented rather than as the norm.
    """
    filled = dict(windows)
    cursor = window_start(start)
    limit = window_start(end)
    while cursor <= limit:
        filled.setdefault(cursor.strftime("%Y-%m-%dT%H:%M"), [])
        cursor += timedelta(minutes=WINDOW_MINUTES)
    return filled
