"""Turn Matrix's event history into a window feature matrix.

    python -m ml.anomaly.build_dataset
    python -m ml.anomaly.build_dataset --days 30 --db path\\to\\matrix.db

Reads matrix.db READ-ONLY (the tray app may be running and holding it). Writes
ml/anomaly/models/windows.npz containing X, the window keys, and the event counts.

There are no labels. That is the point: this trains on your machine's ordinary behaviour,
and the model's job is to recognise departures from it.
"""
from __future__ import annotations

import argparse
import sqlite3
import sys
from datetime import datetime, timedelta, timezone
from pathlib import Path

from ..common.paths import matrix_db, models_dir
from .features import (FEATURE_NAMES, WINDOW_MINUTES, fill_empty_windows, group_windows,
                       parse_ts, to_vector, window_features)

# Below this a model would describe noise. Not a hard failure here -- build_dataset reports
# it and train.py refuses -- because seeing the number is how you know to wait.
MIN_WINDOWS = 500


def read_events(db_path: Path, days: int | None = None, exclude_ml=True) -> list[dict]:
    """Events, oldest first. Opened read-only so a running Matrix is unaffected."""
    uri = f"file:{db_path.as_posix()}?mode=ro"
    conn = sqlite3.connect(uri, uri=True)
    conn.row_factory = sqlite3.Row
    sql = "SELECT * FROM events"
    args: list = []
    clauses = []
    if days:
        cutoff = (datetime.now(timezone.utc) - timedelta(days=days)).isoformat(timespec="seconds")
        clauses.append("ts_utc >= ?")
        args.append(cutoff)
    if exclude_ml:
        # The model's own output must not become its own input on the next retrain.
        clauses.append("source NOT IN ('system')")
    if clauses:
        sql += " WHERE " + " AND ".join(clauses)
    sql += " ORDER BY ts_utc"
    try:
        return [dict(r) for r in conn.execute(sql, args)]
    finally:
        conn.close()


def observed_intervals(db_path: Path) -> list[tuple[datetime, datetime]]:
    """Periods when Matrix was actually running, from its own system/start events.

    This matters more than it sounds. The downloads collector backfills months of browser
    history using the ORIGINAL download timestamps, so the event table can span 100+ days
    while the monitor has only run for an hour. Filling that span with empty windows would
    teach the model that "normal" is a window with nothing in it -- and it would then flag
    every genuinely ordinary minute of activity.

    A window only counts if Matrix was watching when it happened.
    """
    uri = f"file:{db_path.as_posix()}?mode=ro"
    conn = sqlite3.connect(uri, uri=True)
    conn.row_factory = sqlite3.Row
    try:
        marks = [dict(r) for r in conn.execute(
            "SELECT ts_utc, kind FROM events WHERE source='system' "
            "AND kind IN ('start','stop') ORDER BY ts_utc")]
        last_seen = conn.execute("SELECT MAX(ts_utc) t FROM events").fetchone()["t"]
    finally:
        conn.close()

    intervals: list[tuple[datetime, datetime]] = []
    start = None
    for mark in marks:
        when = parse_ts(mark["ts_utc"])
        if mark["kind"] == "start":
            if start is not None:          # a start with no stop: the process was killed
                intervals.append((start, when))
            start = when
        elif start is not None:
            intervals.append((start, when))
            start = None
    if start is not None:
        # Still-open session: it extends to the newest event we have.
        intervals.append((start, parse_ts(last_seen) if last_seen else start))
    return [(a, b) for a, b in intervals if b > a]


def inside(when: datetime, intervals) -> bool:
    return any(a <= when <= b for a, b in intervals)


def build(events: list[dict], fill_gaps=True, intervals=None) -> tuple:
    import numpy as np

    if not events:
        return np.zeros((0, len(FEATURE_NAMES)), dtype=np.float32), [], []

    windows = group_windows(events)
    if fill_gaps:
        windows = fill_empty_windows(windows, parse_ts(events[0]["ts_utc"]),
                                    parse_ts(events[-1]["ts_utc"]))
    if intervals:
        windows = {k: v for k, v in windows.items()
                   if inside(datetime.strptime(k, "%Y-%m-%dT%H:%M")
                             .replace(tzinfo=timezone.utc), intervals)}

    keys = sorted(windows)
    rows, counts = [], []
    for key in keys:
        bucket = windows[key]
        when = datetime.strptime(key, "%Y-%m-%dT%H:%M").replace(tzinfo=timezone.utc)
        rows.append(to_vector(window_features(bucket, when=when)))
        counts.append(len(bucket))
    return np.asarray(rows, dtype=np.float32), keys, counts


def main(argv=None) -> int:
    import numpy as np

    ap = argparse.ArgumentParser(description=__doc__,
                                 formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--db", help="path to matrix.db (default: %%LOCALAPPDATA%%\\Matrix)")
    ap.add_argument("--days", type=int, help="only use the last N days of history")
    ap.add_argument("--no-fill", action="store_true",
                    help="skip empty windows (not recommended -- biases towards 'busy')")
    ap.add_argument("--all-history", action="store_true",
                    help="include windows from before Matrix was running. Almost always "
                         "wrong: backfilled download history spans months the monitor "
                         "never observed, and those empty windows teach the model that "
                         "'normal' means 'nothing happened'.")
    ap.add_argument("--out")
    args = ap.parse_args(argv)

    db_path = Path(args.db) if args.db else matrix_db()
    if not db_path.exists():
        raise SystemExit(f"{db_path} not found. Run Matrix first: python -m matrix")

    events = read_events(db_path, args.days)
    if not events:
        raise SystemExit("no events in the database yet -- let Matrix run for a while")

    intervals = None if args.all_history else observed_intervals(db_path)
    X, keys, counts = build(events, fill_gaps=not args.no_fill, intervals=intervals)
    span = parse_ts(events[-1]["ts_utc"]) - parse_ts(events[0]["ts_utc"])
    active = sum(1 for c in counts if c)

    out = Path(args.out) if args.out else models_dir("anomaly") / "windows.npz"
    np.savez_compressed(out, X=X, keys=np.array(keys), counts=np.array(counts),
                        feature_names=np.array(FEATURE_NAMES))

    print(f"database      {db_path}")
    print(f"events        {len(events):,}")
    print(f"event span    {span.days} days {span.seconds // 3600} hours "
          f"(includes backfilled browser history)")
    if intervals is not None:
        observed = sum((b - a).total_seconds() for a, b in intervals)
        print(f"observed      {len(intervals)} session(s), "
              f"{observed/3600:.1f} hours Matrix was actually running")
    else:
        print("observed      (ignored -- --all-history)")
    print(f"windows       {len(keys):,} of {WINDOW_MINUTES} min "
          f"({active:,} with activity, {len(keys) - active:,} empty)")
    print(f"features      {X.shape[1]}")
    print(f"saved         {out}")

    if len(keys) < MIN_WINDOWS:
        print(f"\nWARNING: {len(keys)} windows is well below the {MIN_WINDOWS} needed for a")
        print("model that describes your behaviour rather than noise. Let Matrix run for")
        print("a few days and rebuild. train.py will refuse until then (--force overrides).")
    return 0


if __name__ == "__main__":
    sys.exit(main())
