"""Register a model that was trained somewhere else (Colab, Kaggle, a rented GPU box).

    python -m ml.import_model ember

Training on a laptop is often impractical, so the normal workflow is: train and evaluate
in the cloud, bring back three files, drop them into ml/<module>/models/, and run this.

    ml/ember/models/ember_lightgbm.txt     the artifact
    ml/ember/models/feature_schema.json    what it was trained on
    ml/ember/models/metadata.json          params + the metrics evaluate.py produced

Metrics are read from metadata.json and nothing else. This tool cannot invent them: if the
metadata has no metrics block, the model is registered as trained-but-unevaluated and the
dashboard says so. Run `python -m ml.ember.evaluate` -- locally or in the cloud -- to get
real numbers.
"""
from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

from .common.model_registry import ModelInfo, Registry
from .common.paths import REGISTRY_PATH, REPO_ROOT, models_dir
from .common.schemas import FeatureSchema

MODULES = {
    "ember": {"name": "EMBER-LightGBM", "kind": "pe_malware",
              "artifact": "ember_lightgbm.txt"},
    "anomaly": {"name": "IsolationForest", "kind": "behaviour_anomaly",
                "artifact": "isolation_forest.joblib"},
    "sequence": {"name": "DeepLog", "kind": "sequence",
                 "artifact": "deeplog.pt"},
}


def summarise(metrics) -> dict:
    """Pull the headline numbers out of whatever evaluate.py wrote."""
    if not isinstance(metrics, dict):
        return {}
    flat = dict(metrics)
    operating = metrics.get("at_operating_threshold")
    if isinstance(operating, dict):
        flat.update({k: v for k, v in operating.items()
                     if k in ("accuracy", "precision", "recall", "f1")})
    keep = ("roc_auc", "pr_auc", "accuracy", "precision", "recall", "f1",
            "operating_threshold", "test_rows", "evaluated_utc", "detection_rate",
            "false_positives_per_day")
    return {k: round(v, 5) if isinstance(v, float) else v
            for k, v in flat.items() if k in keep}


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(description=__doc__,
                                 formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("module", choices=sorted(MODULES))
    ap.add_argument("--artifact", help="override the artifact filename")
    ap.add_argument("--status", default="active",
                    choices=("active", "shadow", "disabled"))
    args = ap.parse_args(argv)

    spec = MODULES[args.module]
    out = models_dir(args.module)
    artifact = out / (args.artifact or spec["artifact"])
    schema_path = out / "feature_schema.json"
    meta_path = out / "metadata.json"

    missing = [str(p) for p in (artifact, schema_path) if not p.exists()]
    if missing:
        raise SystemExit("missing required file(s):\n  " + "\n  ".join(missing))

    # Validates the fingerprint as a side effect: a feature list edited after training
    # fails here rather than silently at inference time.
    schema = FeatureSchema.load(schema_path)
    metadata = json.loads(meta_path.read_text(encoding="utf-8")) if meta_path.exists() else {}

    metrics = summarise(metadata.get("metrics"))
    status = args.status
    if not metrics:
        status = "disabled"
        print("NOTE: metadata.json carries no metrics, so this model is registered as\n"
              "      disabled. Run the evaluate step and re-import to activate it.")

    Registry(REGISTRY_PATH).register(ModelInfo(
        name=spec["name"], version=str(metadata.get("version", "1.0")), kind=spec["kind"],
        artifact=str(artifact.relative_to(REPO_ROOT)).replace("\\", "/"),
        feature_schema=str(schema_path.relative_to(REPO_ROOT)).replace("\\", "/"),
        dataset=str(metadata.get("dataset", "")),
        trained_utc=str(metadata.get("trained_utc", "")),
        train_samples=int(metadata.get("train_rows") or metadata.get("train_samples") or 0),
        metrics=metrics, status=status,
        notes=f"imported; trained externally. {metadata.get('feature_schema_source', '')}".strip(),
    ))

    print(f"registered {spec['name']}")
    print(f"  artifact  {artifact}  ({artifact.stat().st_size/1e6:.1f} MB)")
    print(f"  features  {schema.dim}  fingerprint {schema.fingerprint}")
    print(f"  status    {status}")
    print(f"  metrics   {metrics or 'none -- not evaluated'}")
    print("\nIn Matrix: the AI page's Reload picks this up without a restart.")
    return 0


if __name__ == "__main__":
    sys.exit(main())
