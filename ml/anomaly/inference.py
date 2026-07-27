"""Score a behaviour window against the trained IsolationForest.

    python -m ml.anomaly.inference --db path\\to\\matrix.db --last 20

Note the division of labour: **Matrix builds the feature vector itself**, because
ml/anomaly/features.py is stdlib-only. Only the scaling and the forest need the ML venv.
That means the vector fed to the model at inference time is produced by literally the same
function that produced the training matrix -- not a reimplementation of it.
"""
from __future__ import annotations

import argparse
import json
import sys
from datetime import datetime, timezone
from pathlib import Path

from ..common.feature_validation import check
from ..common.paths import matrix_db, models_dir
from ..common.schemas import FeatureSchema
from .features import FEATURE_NAMES, to_vector, window_features

MODEL_NAME = "IsolationForest"


class AnomalyScorer:
    def __init__(self, artifact=None, schema_path=None, metadata_path=None):
        import joblib

        out = models_dir("anomaly")
        self.artifact = Path(artifact or out / "isolation_forest.joblib")
        if not self.artifact.exists():
            raise FileNotFoundError(f"{self.artifact} -- train the model first")
        self.model = joblib.load(self.artifact)

        self.schema = FeatureSchema.load(Path(schema_path or out / "feature_schema.json"))
        check(self.schema, names=list(FEATURE_NAMES))

        meta_path = Path(metadata_path or out / "metadata.json")
        self.metadata = json.loads(meta_path.read_text(encoding="utf-8")) \
            if meta_path.exists() else {}
        self.version = str(self.metadata.get("version", "1.0"))
        self.threshold = float(self.metadata.get("threshold", -0.05))
        self.thin = bool(self.metadata.get("thin_history"))
        self.evaluated = isinstance(self.metadata.get("metrics"), dict)

    def score_vector(self, vector) -> dict:
        """decision_function: lower is more anomalous. Below the threshold = flagged."""
        check(self.schema, dim=len(vector))
        score = float(self.model.decision_function([list(vector)])[0])
        return {
            "model": MODEL_NAME,
            "model_version": self.version,
            "score": round(score, 6),
            "threshold": self.threshold,
            "anomalous": score < self.threshold,
            "classification": "anomalous" if score < self.threshold else "normal",
            "thin_history": self.thin,
            "evaluated": self.evaluated,
        }

    def score_events(self, events: list, when=None) -> dict:
        return self.score_vector(to_vector(window_features(events, when=when)))


def main(argv=None) -> int:
    import sqlite3

    ap = argparse.ArgumentParser(description=__doc__,
                                 formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--db")
    ap.add_argument("--last", type=int, default=10, help="score the last N windows")
    args = ap.parse_args(argv)

    try:
        scorer = AnomalyScorer()
    except Exception as exc:
        print(json.dumps({"error": f"{type(exc).__name__}: {exc}"}, indent=2))
        return 2

    db_path = Path(args.db) if args.db else matrix_db()
    if not db_path.exists():
        raise SystemExit(f"{db_path} not found")
    conn = sqlite3.connect(f"file:{db_path.as_posix()}?mode=ro", uri=True)
    conn.row_factory = sqlite3.Row
    rows = [dict(r) for r in conn.execute(
        "SELECT * FROM events WHERE source != 'system' ORDER BY ts_utc")]
    conn.close()

    from .features import fill_empty_windows, group_windows, parse_ts
    windows = group_windows(rows)
    if rows:
        windows = fill_empty_windows(windows, parse_ts(rows[0]["ts_utc"]),
                                    parse_ts(rows[-1]["ts_utc"]))
    for key in sorted(windows)[-args.last:]:
        when = datetime.strptime(key, "%Y-%m-%dT%H:%M").replace(tzinfo=timezone.utc)
        result = scorer.score_events(windows[key], when=when)
        flag = "ANOMALOUS" if result["anomalous"] else "normal   "
        print(f"{key}  {flag}  score {result['score']:+.5f}  "
              f"{len(windows[key]):4d} events")
    return 0


if __name__ == "__main__":
    sys.exit(main())
