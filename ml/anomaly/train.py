"""Train the personalised behavioural anomaly model (IsolationForest).

    python -m ml.anomaly.train
    python -m ml.anomaly.train --contamination 0.005
    python -m ml.anomaly.train --force        # train anyway on a thin history

No labels are used or needed. IsolationForest learns the shape of *your* ordinary
5-minute windows; anything structurally unlike them scores as anomalous.

`contamination` is not an estimate of how often you are attacked. It is the alert budget:
0.01 means "flag the most unusual 1% of windows", which at 288 windows a day is roughly 3
alerts a day. Choose it by how much noise you will tolerate, not by belief about threats.

Registers the model with NO metrics. Run `python -m ml.anomaly.evaluate` for those.
"""
from __future__ import annotations

import argparse
import json
import platform
import sys
from pathlib import Path

from ..common.model_registry import ModelInfo, Registry
from ..common.paths import REGISTRY_PATH, REPO_ROOT, models_dir
from ..common.schemas import now_iso
from .build_dataset import MIN_WINDOWS
from .features import FEATURE_NAMES, WINDOW_MINUTES, schema

MODEL_NAME = "IsolationForest"
MODEL_KIND = "behaviour_anomaly"


def load_windows(path: Path):
    import numpy as np

    if not path.exists():
        raise SystemExit(f"{path} not found. Run:  python -m ml.anomaly.build_dataset")
    data = np.load(path, allow_pickle=False)
    names = [str(n) for n in data["feature_names"]]
    if names != list(FEATURE_NAMES):
        raise SystemExit(
            "windows.npz was built with a different feature set than the current "
            "features.py. Rebuild it:  python -m ml.anomaly.build_dataset")
    return data["X"], [str(k) for k in data["keys"]], data["counts"]


def main(argv=None) -> int:
    import numpy as np

    ap = argparse.ArgumentParser(description=__doc__,
                                 formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--windows", help="path to windows.npz")
    ap.add_argument("--contamination", type=float, default=0.01,
                    help="alert budget: fraction of windows to treat as anomalous")
    ap.add_argument("--n-estimators", type=int, default=200)
    ap.add_argument("--holdout", type=float, default=0.2,
                    help="final fraction of the timeline kept back for evaluate.py")
    ap.add_argument("--seed", type=int, default=42)
    ap.add_argument("--version", default="1.0")
    ap.add_argument("--force", action="store_true", help="train on a thin history anyway")
    args = ap.parse_args(argv)

    try:
        import joblib
        from sklearn.ensemble import IsolationForest
        from sklearn.pipeline import Pipeline
        from sklearn.preprocessing import StandardScaler
    except ImportError as exc:
        raise SystemExit("scikit-learn/joblib missing. Run ml\\setup_venv.bat.") from exc

    out = models_dir("anomaly")
    X, keys, counts = load_windows(Path(args.windows) if args.windows
                                   else out / "windows.npz")
    print(f"windows {X.shape[0]:,} x {X.shape[1]}   "
          f"({int((counts > 0).sum()):,} with activity)")

    if X.shape[0] < MIN_WINDOWS and not args.force:
        raise SystemExit(
            f"\nonly {X.shape[0]} windows -- below the {MIN_WINDOWS} needed for a model that\n"
            f"describes behaviour rather than noise. Let Matrix run for a few days, then\n"
            f"rebuild and retrain. Pass --force to train anyway (the result will be weak,\n"
            f"and evaluate.py will say so).")

    # Chronological split, never random: windows are a time series, and a random split
    # would let the model see the future. The holdout is the *last* stretch of time.
    cut = int(X.shape[0] * (1 - args.holdout))
    X_train, X_hold = X[:cut], X[cut:]
    print(f"train   {X_train.shape[0]:,} windows (oldest)   "
          f"holdout {X_hold.shape[0]:,} (most recent)")

    # StandardScaler in front: IsolationForest splits on raw values, and these features
    # differ by orders of magnitude (log counts vs sin/cos vs entropy).
    model = Pipeline([
        ("scale", StandardScaler()),
        ("iforest", IsolationForest(
            n_estimators=args.n_estimators, contamination=args.contamination,
            random_state=args.seed, n_jobs=-1)),
    ])
    model.fit(X_train)

    train_scores = model.decision_function(X_train)
    threshold = float(np.quantile(train_scores, args.contamination))
    flagged_train = float((train_scores < threshold).mean())
    print(f"\ndecision_function on train: min {train_scores.min():.4f} "
          f"median {np.median(train_scores):.4f} max {train_scores.max():.4f}")
    print(f"threshold {threshold:.6f} -> flags {flagged_train:.2%} of training windows")

    artifact = out / "isolation_forest.joblib"
    joblib.dump(model, artifact)
    feature_schema = schema(args.version)
    feature_schema.save(out / "feature_schema.json")

    metadata = {
        "model": MODEL_NAME,
        "version": args.version,
        "trained_utc": now_iso(),
        "dataset": (f"matrix.db behaviour windows ({keys[0]} .. {keys[-1]}, "
                    f"{WINDOW_MINUTES} min)"),
        "train_rows": int(X_train.shape[0]),
        "holdout_rows": int(X_hold.shape[0]),
        "windows_with_activity": int((counts > 0).sum()),
        "params": {"n_estimators": args.n_estimators, "contamination": args.contamination,
                   "scaler": "StandardScaler", "seed": args.seed},
        "threshold": threshold,
        "feature_dim": feature_schema.dim,
        "feature_fingerprint": feature_schema.fingerprint,
        "window_minutes": WINDOW_MINUTES,
        "thin_history": bool(X.shape[0] < MIN_WINDOWS),
        "python": platform.python_version(),
        "metrics": "not evaluated -- run: python -m ml.anomaly.evaluate",
    }
    (out / "metadata.json").write_text(json.dumps(metadata, indent=2), encoding="utf-8")

    Registry(REGISTRY_PATH).register(ModelInfo(
        name=MODEL_NAME, version=args.version, kind=MODEL_KIND,
        artifact=str(artifact.relative_to(REPO_ROOT)).replace("\\", "/"),
        feature_schema=str((out / "feature_schema.json").relative_to(REPO_ROOT)).replace("\\", "/"),
        dataset=metadata["dataset"], trained_utc=metadata["trained_utc"],
        train_samples=metadata["train_rows"],
        metrics={},          # evaluate.py only
        status="disabled",   # evaluate.py activates it
        notes=("THIN HISTORY -- weak model" if metadata["thin_history"]
               else f"contamination={args.contamination}"),
    ))

    print(f"\nsaved   {artifact}")
    print(f"schema  {feature_schema.dim} features, fingerprint {feature_schema.fingerprint}")
    print("\nregistered as DISABLED with no metrics until you run:")
    print("    python -m ml.anomaly.evaluate")
    return 0


if __name__ == "__main__":
    sys.exit(main())
