"""Train the EMBER LightGBM malware classifier.

    python -m ml.ember.train
    python -m ml.ember.train --rows 200000        # quick run on a subset
    python -m ml.ember.train --num-iterations 200 # faster, worse

Reads the vectorised .dat memmaps, drops EMBER's unlabelled rows (y == -1), holds out a
validation split for early stopping, saves the model in LightGBM's native text format, and
registers it.

It registers the model with NO metrics. Metrics come only from `python -m ml.ember.evaluate`
running against the held-out test set. Training deliberately cannot write a metrics field.
"""
from __future__ import annotations

import argparse
import json
import platform
import sys
import time
from pathlib import Path

import numpy as np

from ..common.model_registry import ModelInfo, Registry
from ..common.paths import REGISTRY_PATH, REPO_ROOT, models_dir
from ..common.schemas import now_iso
from .download import find_data_dir
from .features import EXPECTED_DIM, EmberFeatures, schema_without_ember

MODEL_NAME = "EMBER-LightGBM"
MODEL_KIND = "pe_malware"

# EMBER's published baseline configuration. Overridable from the CLI; whatever is actually
# used gets written into metadata.json so a result can always be traced back to its params.
BASE_PARAMS = {
    "boosting": "gbdt",
    "objective": "binary",
    "num_iterations": 1000,
    "learning_rate": 0.05,
    "num_leaves": 2048,
    "max_depth": 15,
    "min_data_in_leaf": 50,
    "feature_fraction": 0.5,
    "verbose": -1,
}


def read_vectorized(root: Path, split: str, dim: int = EXPECTED_DIM):
    """Read EMBER's memmapped X/y for one split, without needing the ember package."""
    y = np.memmap(root / f"y_{split}.dat", dtype=np.float32, mode="r")
    rows = y.shape[0]
    X = np.memmap(root / f"X_{split}.dat", dtype=np.float32, mode="r", shape=(rows, dim))
    return X, y


def labelled_only(X, y):
    """EMBER2018 ships 200k deliberately unlabelled training rows (y == -1).

    They exist for semi-supervised research. A supervised classifier must drop them --
    treating -1 as a class is a silent correctness bug.
    """
    mask = y != -1
    return X[mask], y[mask].astype(np.int8)


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(description=__doc__,
                                 formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--data-dir")
    ap.add_argument("--rows", type=int, help="train on a random subset (for a quick run)")
    ap.add_argument("--val-fraction", type=float, default=0.1)
    ap.add_argument("--num-iterations", type=int)
    ap.add_argument("--learning-rate", type=float)
    ap.add_argument("--num-leaves", type=int)
    ap.add_argument("--early-stopping", type=int, default=50)
    ap.add_argument("--seed", type=int, default=42)
    ap.add_argument("--version", default="1.0")
    args = ap.parse_args(argv)

    try:
        import lightgbm as lgb
    except ImportError as exc:
        raise SystemExit("lightgbm is not installed. Run ml\\setup_venv.bat first.") from exc

    root = Path(args.data_dir) if args.data_dir else find_data_dir()
    if root is None:
        raise SystemExit("EMBER data not found. Run:  python -m ml.ember.download")
    if not (root / "X_train.dat").exists():
        raise SystemExit(f"{root}/X_train.dat missing. Run:  python -m ml.ember.prepare")

    params = dict(BASE_PARAMS)
    for key, value in (("num_iterations", args.num_iterations),
                       ("learning_rate", args.learning_rate),
                       ("num_leaves", args.num_leaves)):
        if value is not None:
            params[key] = value

    print(f"loading {root}")
    X, y = read_vectorized(root, "train")
    X, y = labelled_only(X, y)
    print(f"labelled training rows: {X.shape[0]:,} x {X.shape[1]}  "
          f"(malicious {int(y.sum()):,} / benign {int((y == 0).sum()):,})")

    rng = np.random.default_rng(args.seed)
    index = rng.permutation(X.shape[0])
    if args.rows:
        index = index[:args.rows]
        print(f"subsetting to {len(index):,} rows (--rows)")
    cut = int(len(index) * (1 - args.val_fraction))
    train_idx, val_idx = np.sort(index[:cut]), np.sort(index[cut:])

    # np.asarray materialises the slice: LightGBM cannot consume a memmap fancy-index view.
    train_set = lgb.Dataset(np.asarray(X[train_idx]), label=np.asarray(y[train_idx]))
    val_set = lgb.Dataset(np.asarray(X[val_idx]), label=np.asarray(y[val_idx]),
                          reference=train_set)

    print(f"training on {len(train_idx):,}, validating on {len(val_idx):,}")
    print(f"params: {json.dumps(params)}")
    started = time.time()
    booster = lgb.train(
        params, train_set, valid_sets=[val_set], valid_names=["validation"],
        callbacks=[lgb.early_stopping(args.early_stopping, verbose=True),
                   lgb.log_evaluation(period=50)],
    )
    elapsed = time.time() - started
    print(f"trained in {elapsed/60:.1f} min, best iteration {booster.best_iteration}")

    out = models_dir("ember")
    artifact = out / "ember_lightgbm.txt"
    booster.save_model(str(artifact), num_iteration=booster.best_iteration)

    # The schema is generated by the same object that produces inference vectors.
    try:
        schema = EmberFeatures().schema(args.version)
        schema_source = "ember extractor"
    except Exception as exc:
        schema = schema_without_ember(args.version)
        schema_source = f"FEATURE_GROUPS_V2 fallback ({type(exc).__name__})"
    schema.save(out / "feature_schema.json")

    metadata = {
        "model": MODEL_NAME,
        "version": args.version,
        "trained_utc": now_iso(),
        "dataset": f"EMBER ({root.name})",
        "train_rows": int(len(train_idx)),
        "val_rows": int(len(val_idx)),
        "malicious_fraction": float(np.asarray(y[train_idx]).mean()),
        "params": params,
        "best_iteration": int(booster.best_iteration),
        "train_seconds": round(elapsed, 1),
        "feature_dim": schema.dim,
        "feature_schema_source": schema_source,
        "feature_fingerprint": schema.fingerprint,
        "python": platform.python_version(),
        "lightgbm": lgb.__version__,
        "metrics": "not evaluated -- run: python -m ml.ember.evaluate",
    }
    (out / "metadata.json").write_text(json.dumps(metadata, indent=2), encoding="utf-8")

    Registry(REGISTRY_PATH).register(ModelInfo(
        name=MODEL_NAME, version=args.version, kind=MODEL_KIND,
        artifact=str(artifact.relative_to(REPO_ROOT)).replace("\\", "/"),
        feature_schema=str((out / "feature_schema.json").relative_to(REPO_ROOT)).replace("\\", "/"),
        dataset=metadata["dataset"], trained_utc=metadata["trained_utc"],
        train_samples=metadata["train_rows"],
        metrics={},          # evaluate.py fills this, and nothing else may
        status="disabled",   # evaluate.py flips it to active
        notes=f"best_iteration={booster.best_iteration}, schema={schema_source}",
    ))

    print(f"\nsaved   {artifact}")
    print(f"schema  {out/'feature_schema.json'}  ({schema.dim} features, "
          f"fingerprint {schema.fingerprint})")
    print("\nthe model is registered as DISABLED and shows no metrics until you run:")
    print("    python -m ml.ember.evaluate")
    return 0


if __name__ == "__main__":
    sys.exit(main())
