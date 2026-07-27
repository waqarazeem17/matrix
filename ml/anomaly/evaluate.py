"""Evaluate the behavioural anomaly model, honestly.

    python -m ml.anomaly.evaluate

There are no labels, so **precision and recall are not computable here** and this script
will not print them. What it does measure:

1. **Alert budget.** Flag rate on a chronologically held-out stretch, converted to
   alerts/day. For a monitor this is the number that decides whether the tool is usable.
2. **Stability.** Holdout flag rate versus the training flag rate. If the holdout rate is
   far higher, either your behaviour changed or the model is fitting noise.
3. **Synthetic probes.** Windows constructed to look like behaviour we *want* caught --
   mass deletion, a sensitive-file exfil pattern, a USB dump, a persistence burst, randomly
   named droppers, a port sweep. No malware involved; these are hand-built event lists.
   Detection rate over them is a real number, but it measures "does the model react to
   extremes we designed", NOT "does it catch real attacks".

Real precision/recall needs labelled attack behaviour on your own machine -- that is the
Phase 8 injection harness, not this file.
"""
from __future__ import annotations

import argparse
import json
import sys
from datetime import datetime, timezone
from pathlib import Path

from ..common.model_registry import Registry
from ..common.paths import REGISTRY_PATH, REPORTS_DIR, models_dir
from ..common.schemas import now_iso
from .features import (FEATURE_NAMES, WINDOW_MINUTES, to_vector, window_features)
from .train import MODEL_NAME, load_windows

WINDOWS_PER_DAY = (24 * 60) // WINDOW_MINUTES


def _event(source, kind, **kw) -> dict:
    row = {"source": source, "kind": kind, "severity": kw.pop("severity", "low"),
           "ts_utc": "2026-01-01T03:00:00+00:00", "detail": None, "path": None,
           "process_name": None, "dest_host": None, "dest_ip": None, "dest_port": None,
           "bytes": None}
    row.update(kw)
    return row


def probes() -> dict[str, list]:
    """Synthetic windows representing behaviour worth catching. Hand-built, not malware."""
    at_3am = datetime(2026, 1, 1, 3, 0, tzinfo=timezone.utc)
    return {
        "mass_delete": [
            _event("files", "deleted", path=f"C:\\Users\\me\\Documents\\doc{i}.docx",
                   severity="medium") for i in range(300)
        ] + [_event("files", "mass_delete", severity="high")],

        "sensitive_exfil": [
            _event("files", "modified", path=f"C:\\Users\\me\\Documents\\passport_{i}.pdf")
            for i in range(6)
        ] + [
            _event("network", "connect", process_name="rclone.exe", dest_ip=f"203.0.113.{i}",
                   dest_port=443, detail='{"scope": "public"}') for i in range(25)
        ] + [
            _event("correlate", "possible_upload", severity="high",
                   path="C:\\Users\\me\\Documents\\passport_1.pdf", dest_host="mega.nz"),
            _event("analysis", "novel_destination", severity="medium", dest_host="mega.nz"),
        ],

        "usb_dump": [
            _event("files", "removable_write", severity="medium",
                   path=f"E:\\backup\\bank_statement_{i}.pdf", bytes=2_000_000)
            for i in range(200)
        ] + [_event("devices", "usb_added", severity="medium", path="E:\\")],

        "persistence_burst": [
            _event("persistence", "added", severity="high", path=f"HKCU\\Run\\svc{i}")
            for i in range(4)
        ] + [
            _event("procs", "suspicious", severity="high",
                   process_name="updater.exe", path="C:\\Users\\me\\AppData\\Local\\Temp\\updater.exe"),
            _event("ml", "pe_malware", severity="high",
                   path="C:\\Users\\me\\AppData\\Local\\Temp\\updater.exe"),
        ],

        "random_droppers": [
            _event("files", "created", path=f"C:\\Users\\me\\AppData\\Local\\Temp\\{h}.exe")
            for h in ("a8f3k2m9x", "q7zv1nb4t", "k9p2wr8je", "m4xc7ty1q", "z3nb8vk5r",
                      "t6yh2qw9p", "j1kd5mz8v", "b7fg3xn2c", "r9wq4tv6y", "n2mz8kj5b",
                      "v5tc1yq7x", "h8jn3bk9m", "p4xw7zv2t", "c6ky9mn1j", "w3vb5tz8q")
        ],

        "port_sweep": [
            _event("network", "connect", process_name="scan.exe", dest_ip="198.51.100.7",
                   dest_port=1000 + i, detail='{"scope": "public"}') for i in range(300)
        ],
    }, at_3am


def deviating_features(vector, train_mean, train_std, top=5) -> list[dict]:
    import numpy as np

    z = (np.asarray(vector) - train_mean) / np.where(train_std > 1e-9, train_std, 1.0)
    order = np.argsort(np.abs(z))[::-1][:top]
    return [{"feature": FEATURE_NAMES[i], "z": round(float(z[i]), 2),
             "value": round(float(vector[i]), 3),
             "normal": round(float(train_mean[i]), 3)} for i in order]


def main(argv=None) -> int:
    import numpy as np

    ap = argparse.ArgumentParser(description=__doc__,
                                 formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--windows")
    ap.add_argument("--top", type=int, default=8)
    args = ap.parse_args(argv)

    try:
        import joblib
    except ImportError as exc:
        raise SystemExit("joblib missing. Run ml\\setup_venv.bat.") from exc

    out = models_dir("anomaly")
    artifact = out / "isolation_forest.joblib"
    if not artifact.exists():
        raise SystemExit(f"{artifact} not found. Run:  python -m ml.anomaly.train")
    model = joblib.load(artifact)
    metadata = json.loads((out / "metadata.json").read_text(encoding="utf-8"))
    threshold = float(metadata["threshold"])

    X, keys, counts = load_windows(Path(args.windows) if args.windows
                                  else out / "windows.npz")
    cut = int(X.shape[0] * (1 - metadata["holdout_rows"] / max(X.shape[0], 1))) \
        if metadata.get("holdout_rows") else int(X.shape[0] * 0.8)
    cut = X.shape[0] - int(metadata.get("holdout_rows") or 0) or cut
    X_train, X_hold = X[:cut], X[cut:]
    keys_hold = keys[cut:]

    train_scores = model.decision_function(X_train)
    hold_scores = model.decision_function(X_hold) if len(X_hold) else np.array([])

    flag_train = float((train_scores < threshold).mean())
    flag_hold = float((hold_scores < threshold).mean()) if len(hold_scores) else float("nan")
    alerts_per_day = flag_hold * WINDOWS_PER_DAY if len(hold_scores) else float("nan")

    print(f"model      {artifact.name}  threshold {threshold:.6f}")
    print(f"train      {len(X_train):,} windows, flagged {flag_train:.2%}")
    if len(hold_scores):
        print(f"holdout    {len(X_hold):,} windows (most recent), flagged {flag_hold:.2%}")
        print(f"           -> about {alerts_per_day:.1f} alerts/day at {WINDOW_MINUTES}-min "
              f"windows")
    else:
        print("holdout    empty -- not enough history to hold any back")

    # --- synthetic probes ---
    scenarios, when = probes()
    train_mean, train_std = X_train.mean(axis=0), X_train.std(axis=0)
    probe_rows, detected = [], 0
    print(f"\nsynthetic probes (constructed windows, NOT malware, NOT real attacks):")
    for name, events in scenarios.items():
        vector = to_vector(window_features(events, when=when))
        score = float(model.decision_function([vector])[0])
        hit = score < threshold
        detected += hit
        probe_rows.append({"probe": name, "score": round(score, 6), "detected": bool(hit),
                           "top_deviations": deviating_features(vector, train_mean, train_std)})
        marker = "DETECTED" if hit else "missed  "
        print(f"  {marker}  {name:20} score {score:+.5f}")
        for d in probe_rows[-1]["top_deviations"][:3]:
            print(f"              {d['feature']:24} z={d['z']:+7.2f}  "
                  f"{d['value']} vs normal {d['normal']}")
    probe_rate = detected / len(scenarios)
    print(f"\n  probe detection rate {detected}/{len(scenarios)} = {probe_rate:.0%}")

    # --- most anomalous real windows ---
    top_real = []
    if len(hold_scores):
        order = np.argsort(hold_scores)[:args.top]
        print(f"\nmost anomalous real windows in the holdout:")
        for i in order:
            entry = {"window": keys_hold[i], "score": round(float(hold_scores[i]), 6),
                     "events": int(counts[cut + i]),
                     "top_deviations": deviating_features(X_hold[i], train_mean, train_std)}
            top_real.append(entry)
            print(f"  {entry['window']}  score {entry['score']:+.5f}  "
                  f"{entry['events']} events")
            for d in entry["top_deviations"][:3]:
                print(f"      {d['feature']:24} z={d['z']:+7.2f}  {d['value']}")

    result = {
        "model": MODEL_NAME,
        "evaluated_utc": now_iso(),
        "window_minutes": WINDOW_MINUTES,
        "threshold": threshold,
        "train_windows": int(len(X_train)),
        "holdout_windows": int(len(X_hold)),
        "flag_rate_train": round(flag_train, 5),
        "flag_rate_holdout": None if not len(hold_scores) else round(flag_hold, 5),
        "alerts_per_day": None if not len(hold_scores) else round(alerts_per_day, 2),
        "probe_detection_rate": round(probe_rate, 4),
        "probes_detected": f"{detected}/{len(scenarios)}",
        "probes": probe_rows,
        "top_anomalous_windows": top_real,
        "thin_history": bool(metadata.get("thin_history")),
        "caveat": ("No labels exist for this data, so precision and recall are NOT "
                   "measured. probe_detection_rate is over hand-built synthetic windows "
                   "and is not an estimate of real-world detection."),
    }
    REPORTS_DIR.mkdir(parents=True, exist_ok=True)
    (REPORTS_DIR / "anomaly_metrics.json").write_text(json.dumps(result, indent=2),
                                                      encoding="utf-8")
    metadata["metrics"] = result
    (out / "metadata.json").write_text(json.dumps(metadata, indent=2), encoding="utf-8")

    registry = Registry(REGISTRY_PATH)
    if registry.get(MODEL_NAME) is None:
        raise SystemExit(f"{MODEL_NAME} not in the registry -- run train.py first")
    registry.update_metrics(MODEL_NAME, {
        "flag_rate_holdout": result["flag_rate_holdout"],
        "alerts_per_day": result["alerts_per_day"],
        "probe_detection_rate": result["probe_detection_rate"],
        "threshold": round(threshold, 6),
        "train_windows": result["train_windows"],
        "holdout_windows": result["holdout_windows"],
        "evaluated_utc": result["evaluated_utc"],
    })
    # A model built on a thin history stays in shadow: it may record and display, but it
    # must not drive severity until there is enough history to mean anything.
    registry.set_status(MODEL_NAME, "shadow" if result["thin_history"] else "active")

    print(f"\nreport  {REPORTS_DIR/'anomaly_metrics.json'}")
    print(f"status  {registry.get(MODEL_NAME).status}"
          + ("  (thin history -- shadow only)" if result["thin_history"] else ""))
    return 0


if __name__ == "__main__":
    sys.exit(main())
