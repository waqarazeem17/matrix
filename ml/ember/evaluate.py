"""Evaluate the trained EMBER model on the held-out test set and record REAL metrics.

    python -m ml.ember.evaluate

This is the only code in the project permitted to write a metrics field. Every number the
dashboard shows for this model originates here, from predictions on EMBER's test split.

Also picks the operating threshold. On a personal machine the default 0.5 is the wrong
choice -- one false positive a day is intolerable for a desktop tool -- so the threshold at
a target false-positive rate (default 1%) is computed from the ROC and stored with the
model. Matrix uses that stored threshold, not a hardcoded one.
"""
from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

import numpy as np

from ..common.model_registry import Registry
from ..common.paths import REGISTRY_PATH, REPORTS_DIR, models_dir
from ..common.schemas import now_iso
from .download import find_data_dir
from .train import MODEL_NAME, labelled_only, read_vectorized


def confusion(y_true, y_pred) -> dict:
    tp = int(((y_pred == 1) & (y_true == 1)).sum())
    tn = int(((y_pred == 0) & (y_true == 0)).sum())
    fp = int(((y_pred == 1) & (y_true == 0)).sum())
    fn = int(((y_pred == 0) & (y_true == 1)).sum())
    return {"tp": tp, "tn": tn, "fp": fp, "fn": fn}


def metrics_at(y_true, scores, threshold: float) -> dict:
    from sklearn.metrics import accuracy_score, f1_score, precision_score, recall_score

    y_pred = (scores >= threshold).astype(np.int8)
    cm = confusion(y_true, y_pred)
    return {
        "threshold": float(threshold),
        "accuracy": float(accuracy_score(y_true, y_pred)),
        "precision": float(precision_score(y_true, y_pred, zero_division=0)),
        "recall": float(recall_score(y_true, y_pred, zero_division=0)),
        "f1": float(f1_score(y_true, y_pred, zero_division=0)),
        "confusion_matrix": cm,
        "false_positive_rate": float(cm["fp"] / max(cm["fp"] + cm["tn"], 1)),
    }


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(description=__doc__,
                                 formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--data-dir")
    ap.add_argument("--target-fpr", type=float, default=0.01,
                    help="false-positive rate the operating threshold is chosen for")
    ap.add_argument("--no-plots", action="store_true")
    args = ap.parse_args(argv)

    try:
        import lightgbm as lgb
        from sklearn.metrics import (average_precision_score, precision_recall_curve,
                                     roc_auc_score, roc_curve)
    except ImportError as exc:
        raise SystemExit("lightgbm/scikit-learn missing. Run ml\\setup_venv.bat.") from exc

    out = models_dir("ember")
    artifact = out / "ember_lightgbm.txt"
    if not artifact.exists():
        raise SystemExit(f"{artifact} not found. Run:  python -m ml.ember.train")

    root = Path(args.data_dir) if args.data_dir else find_data_dir()
    if root is None:
        raise SystemExit("EMBER data not found. Run:  python -m ml.ember.download")

    booster = lgb.Booster(model_file=str(artifact))
    X, y = read_vectorized(root, "test")
    X, y = labelled_only(X, y)
    print(f"test rows: {X.shape[0]:,}  (malicious {int(y.sum()):,})")

    scores = np.zeros(X.shape[0], dtype=np.float64)
    step = 50_000                      # the test matrix is ~2 GB; predict in chunks
    for start in range(0, X.shape[0], step):
        chunk = np.asarray(X[start:start + step])
        scores[start:start + step] = booster.predict(chunk)
        print(f"\r  scored {min(start+step, X.shape[0]):,}/{X.shape[0]:,}", end="", flush=True)
    print()

    roc_auc = float(roc_auc_score(y, scores))
    pr_auc = float(average_precision_score(y, scores))
    fpr, tpr, thresholds = roc_curve(y, scores)

    # Threshold at the target FPR: the last point whose FPR is still within budget.
    index = int(np.searchsorted(fpr, args.target_fpr, side="right") - 1)
    index = max(index, 0)
    operating_threshold = float(thresholds[index])
    tpr_at_target = float(tpr[index])

    result = {
        "model": MODEL_NAME,
        "evaluated_utc": now_iso(),
        "dataset": f"EMBER test split ({root.name})",
        "test_rows": int(X.shape[0]),
        "test_malicious": int(y.sum()),
        "roc_auc": roc_auc,
        "pr_auc": pr_auc,
        f"tpr_at_{args.target_fpr:g}_fpr": tpr_at_target,
        "operating_threshold": operating_threshold,
        "at_0.5": metrics_at(y, scores, 0.5),
        "at_operating_threshold": metrics_at(y, scores, operating_threshold),
    }

    REPORTS_DIR.mkdir(parents=True, exist_ok=True)
    (REPORTS_DIR / "ember_metrics.json").write_text(json.dumps(result, indent=2),
                                                    encoding="utf-8")

    if not args.no_plots:
        try:
            import matplotlib
            matplotlib.use("Agg")
            import matplotlib.pyplot as plt

            precision, recall, _ = precision_recall_curve(y, scores)
            fig, axes = plt.subplots(1, 2, figsize=(11, 4.5))
            axes[0].plot(fpr, tpr)
            axes[0].set(xscale="log", xlabel="false positive rate", ylabel="true positive rate",
                        title=f"ROC (AUC={roc_auc:.5f})")
            axes[0].axvline(args.target_fpr, ls="--", lw=1)
            axes[1].plot(recall, precision)
            axes[1].set(xlabel="recall", ylabel="precision", title=f"PR (AP={pr_auc:.5f})")
            fig.tight_layout()
            fig.savefig(REPORTS_DIR / "ember_curves.png", dpi=120)
            print(f"curves  {REPORTS_DIR/'ember_curves.png'}")
        except Exception as exc:
            print(f"(plots skipped: {exc})")

    # Fold the chosen threshold into the artifact metadata so inference uses it.
    meta_path = out / "metadata.json"
    metadata = json.loads(meta_path.read_text(encoding="utf-8")) if meta_path.exists() else {}
    metadata["operating_threshold"] = operating_threshold
    metadata["metrics"] = result
    meta_path.write_text(json.dumps(metadata, indent=2), encoding="utf-8")

    registry = Registry(REGISTRY_PATH)
    if registry.get(MODEL_NAME) is None:
        raise SystemExit(f"{MODEL_NAME} is not in the registry -- run train.py first")
    summary = {
        "roc_auc": round(roc_auc, 5),
        "pr_auc": round(pr_auc, 5),
        "accuracy": round(result["at_operating_threshold"]["accuracy"], 5),
        "precision": round(result["at_operating_threshold"]["precision"], 5),
        "recall": round(result["at_operating_threshold"]["recall"], 5),
        "f1": round(result["at_operating_threshold"]["f1"], 5),
        "operating_threshold": round(operating_threshold, 6),
        "test_rows": int(X.shape[0]),
        "evaluated_utc": result["evaluated_utc"],
    }
    registry.update_metrics(MODEL_NAME, summary)
    registry.set_status(MODEL_NAME, "active")

    print("\n--- EMBER test-set results ---")
    for key, value in summary.items():
        print(f"  {key:22} {value}")
    print(f"\nreport  {REPORTS_DIR/'ember_metrics.json'}")
    print("registry updated; model is now active. Matrix will pick it up on next start,")
    print("or immediately via the dashboard's AI page (Reload models).")
    return 0


if __name__ == "__main__":
    sys.exit(main())
