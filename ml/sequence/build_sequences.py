"""Turn Matrix's event history into next-event training pairs.

    python -m ml.sequence.build_sequences
    python -m ml.sequence.build_sequences --days 30

Reads matrix.db READ-ONLY. Reuses the anomaly module's observed-period reconstruction so
sequences only come from stretches when Matrix was actually running -- backfilled browser
history spans months the monitor never watched, and a "sequence" spliced across that gap
would be pure fiction.
"""
from __future__ import annotations

import argparse
import sys
from datetime import datetime, timezone
from pathlib import Path

from ..anomaly.build_dataset import inside, observed_intervals, read_events
from ..common.paths import matrix_db, models_dir
from .sequences import VOCAB_SIZE, WINDOW, encode, split_sessions, windows

# Below this the model memorises rather than generalises. Reported here, enforced in train.
MIN_PAIRS = 2000


def build(events: list[dict], intervals=None, window: int = WINDOW):
    """-> (X contexts, y next tokens, session count)."""
    import numpy as np

    for event in events:
        event["_ts"] = datetime.fromisoformat(
            str(event["ts_utc"]).replace("Z", "+00:00"))
    if intervals:
        events = [e for e in events if inside(e["_ts"], intervals)]

    contexts, targets, sessions = [], [], 0
    for session in split_sessions(events):
        tokens = encode(session)
        if len(tokens) <= window:
            continue
        sessions += 1
        for context, target in windows(tokens, window):
            contexts.append(context)
            targets.append(target)
    X = np.asarray(contexts, dtype=np.int64) if contexts else np.zeros((0, window), np.int64)
    y = np.asarray(targets, dtype=np.int64) if targets else np.zeros((0,), np.int64)
    return X, y, sessions


def main(argv=None) -> int:
    import numpy as np

    ap = argparse.ArgumentParser(description=__doc__,
                                 formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--db")
    ap.add_argument("--days", type=int)
    ap.add_argument("--window", type=int, default=WINDOW)
    ap.add_argument("--all-history", action="store_true",
                    help="include periods when Matrix was not running (almost always wrong)")
    ap.add_argument("--out")
    args = ap.parse_args(argv)

    db_path = Path(args.db) if args.db else matrix_db()
    if not db_path.exists():
        raise SystemExit(f"{db_path} not found. Run Matrix first: python -m matrix")

    events = read_events(db_path, args.days)
    if not events:
        raise SystemExit("no events yet -- let Matrix run for a while")

    intervals = None if args.all_history else observed_intervals(db_path)
    X, y, sessions = build(events, intervals, args.window)

    out = Path(args.out) if args.out else models_dir("sequence") / "sequences.npz"
    np.savez_compressed(out, X=X, y=y, window=args.window, vocab_size=VOCAB_SIZE)

    print(f"database   {db_path}")
    print(f"events     {len(events):,}")
    if intervals is not None:
        observed = sum((b - a).total_seconds() for a, b in intervals)
        print(f"observed   {len(intervals)} session(s), {observed/3600:.1f} hours running")
    print(f"sessions   {sessions} (split on gaps > 15 min)")
    print(f"pairs      {len(X):,} of window {args.window}")
    print(f"vocab      {VOCAB_SIZE} event types")
    print(f"saved      {out}")

    if len(X) < MIN_PAIRS:
        print(f"\nWARNING: {len(X)} pairs is far below the {MIN_PAIRS} a sequence model")
        print("needs. With this little data an LSTM memorises the handful of orderings it")
        print("saw and calls everything else anomalous. Let Matrix run for several days.")
        print("train.py will refuse until then (--force overrides).")
    return 0


if __name__ == "__main__":
    sys.exit(main())
