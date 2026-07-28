"""Measure what Matrix actually detected. Stdlib only.

    python -m ml.emulate.evaluate

Joins ground_truth.json (what was really done, and exactly when) against matrix.db (what
Matrix noticed) and produces the numbers this project has not been able to state until now:

* **Detection rate per technique** -- real recall against real behaviour, not synthetic
  probes.
* **Detection latency** -- seconds between the action and the first event that caught it.
* **Which layer caught it** -- deterministic rules, the PE model, the behaviour model, the
  sequence model, or incident fusion. This is the coverage matrix, and it is the most
  useful output here: it shows which parts of the system are earning their keep.
* **False positives per day** -- medium-or-higher events during a quiet period outside every
  emulation window, extrapolated. Without this, a detector that alerts on everything would
  score 100%.

A technique counts as detected when an event matching its `expects` patterns lands inside
its window plus a grace period. Anything else is a miss, including "something fired but not
the thing we were testing for".
"""
from __future__ import annotations

import argparse
import json
import sqlite3
import sys
from datetime import datetime, timedelta, timezone
from pathlib import Path

from ..common.paths import REPORTS_DIR, matrix_db

# The slowest collector polls once a minute, so detection is not "missed" before then.
GRACE_SECONDS = 90

LAYERS = {
    "rules": lambda s, k: s in ("files", "network", "persistence", "devices", "procs",
                                "downloads"),
    "pe_model": lambda s, k: s == "ml" and k in ("pe_malware", "pe_suspicious"),
    "behaviour_model": lambda s, k: s == "ml" and k == "anomalous_window",
    "sequence_model": lambda s, k: s == "ml" and k == "anomalous_sequence",
    "analytics": lambda s, k: s in ("analysis", "correlate"),
}


def parse(value: str) -> datetime:
    dt = datetime.fromisoformat(str(value).replace("Z", "+00:00"))
    return dt if dt.tzinfo else dt.replace(tzinfo=timezone.utc)


def read_events(db: Path, start: datetime, end: datetime) -> list[dict]:
    conn = sqlite3.connect(f"file:{db.as_posix()}?mode=ro", uri=True)
    conn.row_factory = sqlite3.Row
    try:
        return [dict(r) for r in conn.execute(
            "SELECT * FROM events WHERE ts_utc >= ? AND ts_utc <= ? ORDER BY id",
            (start.isoformat(timespec="seconds"), end.isoformat(timespec="seconds")))]
    finally:
        conn.close()


def read_incidents(db: Path, start: datetime, end: datetime) -> list[dict]:
    conn = sqlite3.connect(f"file:{db.as_posix()}?mode=ro", uri=True)
    conn.row_factory = sqlite3.Row
    try:
        return [dict(r) for r in conn.execute(
            "SELECT * FROM security_incidents WHERE updated_utc >= ? AND opened_utc <= ?",
            (start.isoformat(timespec="seconds"), end.isoformat(timespec="seconds")))]
    finally:
        conn.close()


def layer_of(source: str, kind: str) -> str:
    for name, matches in LAYERS.items():
        if matches(source, kind):
            return name
    return "other"


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(description=__doc__,
                                 formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--ground-truth")
    ap.add_argument("--db")
    ap.add_argument("--grace", type=int, default=GRACE_SECONDS)
    ap.add_argument("--quiet-hours", type=float, default=1.0,
                    help="window before the run used to measure the false-positive rate")
    args = ap.parse_args(argv)

    gt_path = Path(args.ground_truth) if args.ground_truth \
        else REPORTS_DIR / "ground_truth.json"
    if not gt_path.exists():
        raise SystemExit(f"{gt_path} not found. Run:  python -m ml.emulate.runner --run")
    truth = json.loads(gt_path.read_text(encoding="utf-8"))

    db = Path(args.db) if args.db else matrix_db()
    if not db.exists():
        raise SystemExit(f"{db} not found")

    run_start = parse(truth["run_started_utc"])
    run_end = parse(truth["run_finished_utc"]) + timedelta(seconds=args.grace)
    events = read_events(db, run_start - timedelta(seconds=5), run_end)
    incidents = read_incidents(db, run_start, run_end)

    rows, detected_count = [], 0
    layer_hits: dict[str, int] = {}
    for technique in truth["techniques"]:
        start = parse(technique["start_utc"])
        end = parse(technique["end_utc"]) + timedelta(seconds=args.grace)
        expected = set(technique["expects"])

        window = [e for e in events if start <= parse(e["ts_utc"]) <= end]

        # Matching on event type alone credits coincidences: an unrelated svchost.exe
        # starting inside the window would "detect" a temp-path execution test. When a
        # technique declares an attribution string, the event must actually refer to it.
        attribution = [a.lower() for a in technique.get("attribution") or []]

        def attributable(event) -> bool:
            if not attribution:
                return True
            haystack = " ".join(str(event.get(f) or "") for f in
                                ("path", "process_path", "process_name", "detail",
                                 "dest_host", "dest_ip")).lower()
            return any(a in haystack for a in attribution)

        typed = [e for e in window if f"{e['source']}/{e['kind']}" in expected]
        matches = [e for e in typed if attributable(e)]
        coincidental = [e for e in typed if not attributable(e)]
        detected = bool(matches)
        detected_count += detected

        latency = None
        if matches:
            latency = round((parse(matches[0]["ts_utc"]) - start).total_seconds(), 1)
        layers = sorted({layer_of(e["source"], e["kind"]) for e in matches})
        for layer in layers:
            layer_hits[layer] = layer_hits.get(layer, 0) + 1

        rows.append({
            "id": technique["id"], "name": technique["name"],
            "detected": detected,
            "latency_seconds": latency,
            "expected": sorted(expected),
            "matched": sorted({f"{e['source']}/{e['kind']}" for e in matches}),
            "other_activity": sorted({f"{e['source']}/{e['kind']}" for e in window}
                                     - expected)[:8],
            "events_in_window": len(window),
            # Right event type, wrong subject. Counting these would inflate the score.
            "coincidental_type_matches": sorted(
                {f"{e['source']}/{e['kind']}:{e.get('process_name') or e.get('path') or ''}"
                 for e in coincidental})[:5],
            "error": technique.get("error"),
        })

    # --- false positives, from a quiet stretch before the run ---
    quiet_end = run_start - timedelta(seconds=5)
    quiet_start = quiet_end - timedelta(hours=args.quiet_hours)
    quiet_raw = read_events(db, quiet_start, quiet_end)
    # Matrix's own startup emits a burst: every snapshot collector records its first
    # baseline, and per-user services / listening ports all look new. Counting that as a
    # false-positive rate would be measuring the monitor booting, not the monitor being
    # wrong.
    starts = [parse(e["ts_utc"]) for e in quiet_raw
              if e["source"] == "system" and e["kind"] == "start"]
    settle_until = max(starts) + timedelta(minutes=3) if starts else None
    quiet = [e for e in quiet_raw
             if e["severity"] in ("medium", "high") and e["source"] != "system"
             and (settle_until is None or parse(e["ts_utc"]) > settle_until)]
    excluded = len([e for e in quiet_raw if e["severity"] in ("medium", "high")
                    and e["source"] != "system"]) - len(quiet)

    # Extrapolating a per-day figure from a few minutes is arithmetic, not measurement.
    measurable = args.quiet_hours >= 0.5 and (settle_until is None or excluded == 0
                                              or args.quiet_hours >= 0.5)
    per_day = (round(len(quiet) / max(args.quiet_hours, 0.01) * 24, 1)
               if args.quiet_hours >= 0.5 else None)

    total = len(rows)
    result = {
        "evaluated_utc": datetime.now(timezone.utc).isoformat(timespec="seconds"),
        "grace_seconds": args.grace,
        "techniques_run": total,
        "techniques_detected": detected_count,
        "detection_rate": round(detected_count / total, 4) if total else None,
        "mean_latency_seconds": round(
            sum(r["latency_seconds"] for r in rows if r["latency_seconds"] is not None)
            / max(sum(1 for r in rows if r["latency_seconds"] is not None), 1), 1),
        "layer_coverage": layer_hits,
        "incidents_opened": len(incidents),
        "incident_bands": sorted({i.get("risk_band") for i in incidents if i.get("risk_band")}),
        "max_incident_score": max([i.get("risk_score") or 0 for i in incidents], default=0),
        "quiet_window_hours": args.quiet_hours,
        "quiet_medium_plus_events": len(quiet),
        "quiet_excluded_startup_burst": excluded,
        "false_positives_per_day": per_day,
        "false_positive_note": (None if per_day is not None else
                                f"quiet window of {args.quiet_hours}h is too short to "
                                f"extrapolate a daily rate; use --quiet-hours 1 or more"),
        "techniques": rows,
        "caveat": ("Detection rate is against emulated BEHAVIOUR, not real malware. A high "
                   "score means Matrix notices these patterns; it does not mean it would "
                   "catch a real adversary who is trying not to be noticed."),
    }

    print("Emulation detection results")
    print("=" * 74)
    print(f"{'technique':14}{'name':34}{'caught':>8}{'latency':>9}")
    for row in rows:
        latency = f"{row['latency_seconds']}s" if row["latency_seconds"] is not None else "-"
        print(f"{row['id']:14}{row['name'][:33]:34}{'YES' if row['detected'] else 'no':>8}"
              f"{latency:>9}")
        if row["matched"]:
            print(f"{'':14}  via {', '.join(row['matched'])}")
        elif row["other_activity"]:
            print(f"{'':14}  expected {', '.join(row['expected'])}; "
                  f"saw only {', '.join(row['other_activity'][:4])}")
        else:
            print(f"{'':14}  expected {', '.join(row['expected'])}; nothing recorded")

    print()
    print(f"detection rate        {detected_count}/{total} = "
          f"{result['detection_rate']:.0%}" if total else "no techniques run")
    print(f"mean latency          {result['mean_latency_seconds']}s")
    print(f"layer coverage        " + (", ".join(f"{k} x{v}" for k, v in
                                                 sorted(layer_hits.items())) or "none"))
    print(f"incidents opened      {len(incidents)}"
          + (f"  (max score {result['max_incident_score']}, "
             f"{', '.join(result['incident_bands'])})" if incidents else ""))
    if per_day is None:
        print(f"false positives       {len(quiet)} medium+ in {args.quiet_hours}h "
              f"-- too short a window to extrapolate; re-run with --quiet-hours 1")
    else:
        print(f"false positives       {len(quiet)} medium+ in the quiet "
              f"{args.quiet_hours}h before the run  ->  ~{per_day}/day"
              + (f"  ({excluded} startup-burst events excluded)" if excluded else ""))
    print()
    print("Detection here is against emulated behaviour, not real malware. It measures")
    print("whether Matrix notices these patterns -- not whether it would catch an adversary")
    print("who is actively trying to avoid being noticed.")

    REPORTS_DIR.mkdir(parents=True, exist_ok=True)
    out = REPORTS_DIR / "emulation_metrics.json"
    out.write_text(json.dumps(result, indent=2), encoding="utf-8")
    print(f"\nreport  {out}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
