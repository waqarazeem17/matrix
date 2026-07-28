"""Evaluate the sequence model, honestly.

    python -m ml.sequence.evaluate

Next-event prediction has one genuinely label-free metric: **can it predict the next event
on data it has never seen?** That is measured here on a chronological holdout as top-1 and
top-k accuracy, which is a real number and not a proxy for anything.

Everything else is stated for what it is:

* The **surprisal threshold** is picked from the holdout distribution as an alert budget,
  exactly like the anomaly model's contamination -- not from any belief about attacks.
* **Injected sequences** are hand-built orderings that should look wrong (a document
  process spawning an executable that immediately beacons out, a persistence write in the
  middle of ordinary file activity). Detection over them is real, but it measures reaction
  to designed anomalies, not real-world attack detection.

No labels exist for real attacks on this machine, so precision and recall are not reported.
"""
from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

from ..common.model_registry import Registry
from ..common.paths import REGISTRY_PATH, REPORTS_DIR, models_dir
from ..common.schemas import now_iso
from .sequences import STOI, VOCAB_SIZE, WINDOW
from .train import MODEL_NAME

DEFAULT_TOP_K = 5

# Orderings that should look wrong on a normal desktop. Hand-built, no malware involved.
INJECTED = {
    "office_spawns_beacon": ["procs/started", "files/created", "procs/suspicious",
                             "network/connect", "analysis/novel_destination"],
    "persistence_midstream": ["files/created", "files/modified", "persistence/added",
                              "files/modified"],
    "exfil_burst": ["files/modified", "correlate/possible_upload",
                    "analysis/novel_destination", "correlate/possible_upload"],
    "dropper_then_run": ["ml/pe_malware", "procs/started", "network/connect",
                         "persistence/added"],
    "mass_destruction": ["files/deleted", "files/deleted", "files/mass_delete",
                         "devices/usb_added"],
}


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(description=__doc__,
                                 formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--sequences")
    ap.add_argument("--top-k", type=int, default=DEFAULT_TOP_K)
    ap.add_argument("--budget", type=float, default=0.01,
                    help="fraction of holdout predictions to treat as anomalous")
    args = ap.parse_args(argv)

    try:
        import numpy as np
        import torch
    except ImportError as exc:
        raise SystemExit("torch is not installed. Run ml\\setup_venv.bat.") from exc

    out = models_dir("sequence")
    if not (out / "deeplog.pt").exists():
        raise SystemExit(f"{out/'deeplog.pt'} not found. Run:  python -m ml.sequence.train")

    from .inference import SequenceScorer
    scorer = SequenceScorer()
    metadata = json.loads((out / "metadata.json").read_text(encoding="utf-8"))

    path = Path(args.sequences) if args.sequences else out / "sequences.npz"
    data = np.load(path)
    X, y = data["X"], data["y"]
    cut = len(X) - int(metadata.get("holdout_rows") or 0)
    cut = max(1, min(cut, len(X)))
    Xho, yho = X[cut:], y[cut:]

    result = {
        "model": MODEL_NAME, "evaluated_utc": now_iso(),
        "window": int(data["window"]), "vocab_size": VOCAB_SIZE,
        "train_pairs": int(cut), "holdout_pairs": int(len(Xho)),
        "top_k": args.top_k,
        "thin_history": bool(metadata.get("thin_history")),
        "caveat": ("No labelled attacks exist for this machine, so precision and recall "
                   "are not reported. Injected-sequence detection measures reaction to "
                   "hand-built orderings, not real-world detection."),
    }

    if len(Xho):
        with torch.no_grad():
            logits = scorer.model(torch.from_numpy(Xho))
            probs = torch.softmax(logits, dim=-1)
        actual = torch.from_numpy(yho)
        top1 = (probs.argmax(dim=-1) == actual).float().mean().item()
        k = min(args.top_k, VOCAB_SIZE)
        topk = (probs.topk(k, dim=-1).indices == actual.unsqueeze(1)).any(1).float().mean().item()
        picked = probs.gather(1, actual.unsqueeze(1)).squeeze(1).clamp_min(1e-12)
        surprisal = (-picked.log()).numpy()
        threshold = float(np.quantile(surprisal, 1 - args.budget))

        # The baseline that matters: how far does "always predict the most common next
        # event" get you? An event stream dominated by one token makes any model look
        # accurate, so top-1 is meaningless without this alongside it.
        values, counts = np.unique(yho, return_counts=True)
        majority = float(counts.max() / counts.sum())
        from .sequences import decode as _decode
        majority_token = _decode([int(values[counts.argmax()])])[0]
        lift = float(top1) - majority

        result.update({
            "top1_accuracy": round(float(top1), 5),
            f"top{k}_accuracy": round(float(topk), 5),
            "majority_class_accuracy": round(majority, 5),
            "majority_class_token": majority_token,
            "lift_over_majority": round(lift, 5),
            "distinct_tokens_in_holdout": int(len(values)),
            "mean_surprisal": round(float(surprisal.mean()), 5),
            "median_surprisal": round(float(np.median(surprisal)), 5),
            "surprisal_threshold": round(threshold, 5),
            "alerts_per_1000_events": round(float(args.budget * 1000), 2),
        })
        print(f"holdout {len(Xho):,} predictions, {len(values)} distinct next-events")
        print(f"  top-1 accuracy       {top1:.4f}")
        print(f"  majority-class base  {majority:.4f}  (always predict {majority_token})")
        print(f"  lift over majority   {lift:+.4f}"
              + ("   <- at or below baseline: the model has learned nothing useful"
                 if lift <= 0.02 else ""))
        print(f"  top-{k} accuracy       {topk:.4f}")
        print(f"  mean surprisal       {surprisal.mean():.4f}")
        print(f"  threshold @ {args.budget:.0%} budget  {threshold:.4f}")
        scorer.threshold = threshold
        scorer.top_k = k
    else:
        print("holdout is empty -- not enough history to hold any back")
        result["surprisal_threshold"] = None

    # --- injected sequences ---
    detected, rows = 0, []
    print("\ninjected sequences (hand-built orderings, NOT malware):")
    for name, tokens in INJECTED.items():
        ids = [STOI.get(t, STOI["<unk>"]) for t in tokens]
        scored = scorer.score(ids[:-1], ids[-1])
        detected += bool(scored["anomalous"])
        rows.append({"name": name, "sequence": tokens,
                     "surprisal": scored.get("surprisal"),
                     "in_top_k": scored.get("in_top_k"),
                     "detected": bool(scored["anomalous"])})
        marker = "DETECTED" if scored["anomalous"] else "missed  "
        print(f"  {marker}  {name:24} surprisal {scored.get('surprisal', 0):7.3f}  "
              f"expected {', '.join(scored['expected'][:2])}")
    rate = detected / len(INJECTED)
    result["injected_detection_rate"] = round(rate, 4)
    result["injected_detected"] = f"{detected}/{len(INJECTED)}"
    result["injected"] = rows
    print(f"\n  injected detection {detected}/{len(INJECTED)} = {rate:.0%}")

    REPORTS_DIR.mkdir(parents=True, exist_ok=True)
    (REPORTS_DIR / "sequence_metrics.json").write_text(json.dumps(result, indent=2),
                                                       encoding="utf-8")
    metadata["metrics"] = result
    (out / "metadata.json").write_text(json.dumps(metadata, indent=2), encoding="utf-8")

    registry = Registry(REGISTRY_PATH)
    if registry.get(MODEL_NAME) is None:
        raise SystemExit(f"{MODEL_NAME} not in the registry -- run train.py first")
    summary = {k: v for k, v in result.items()
               if k in ("top1_accuracy", f"top{args.top_k}_accuracy",
                        "majority_class_accuracy", "lift_over_majority", "mean_surprisal",
                        "surprisal_threshold", "injected_detection_rate", "holdout_pairs",
                        "train_pairs", "evaluated_utc")}
    registry.update_metrics(MODEL_NAME, summary)
    registry.set_status(MODEL_NAME, "shadow" if result["thin_history"] else "active")

    print(f"\nreport  {REPORTS_DIR/'sequence_metrics.json'}")
    print(f"status  {registry.get(MODEL_NAME).status}"
          + ("  (thin history -- shadow only)" if result["thin_history"] else ""))
    return 0


if __name__ == "__main__":
    sys.exit(main())
