"""Score an event sequence against the trained DeepLog model.

    python -m ml.sequence.inference --db path\\to\\matrix.db --last 40

Two numbers per prediction, both from DeepLog's original formulation:

* **top-k membership** -- was the event that actually happened among the model's k most
  likely next events? This is the anomaly criterion; it is robust to the model being
  merely uncertain.
* **surprisal** -- -log P(actual). This is the score, used for ranking and for the risk
  engine, because "how surprising" is more useful than a yes/no.

Matrix tokenises the sequence itself (ml/sequence/sequences.py is stdlib-only) and sends
token ids here, so the model never sees a differently-built sequence than it trained on.
"""
from __future__ import annotations

import argparse
import json
import math
import sys
from pathlib import Path

from ..common.feature_validation import check
from ..common.paths import matrix_db, models_dir
from ..common.schemas import FeatureSchema
from .sequences import VOCAB, VOCAB_SIZE, WINDOW, decode, pad_left

MODEL_NAME = "DeepLog"
DEFAULT_TOP_K = 5


class SequenceScorer:
    def __init__(self, artifact=None, schema_path=None, metadata_path=None):
        import torch

        from .train import make_model

        out = models_dir("sequence")
        self.artifact = Path(artifact or out / "deeplog.pt")
        if not self.artifact.exists():
            raise FileNotFoundError(f"{self.artifact} -- train the model first")
        blob = torch.load(self.artifact, map_location="cpu", weights_only=True)

        self.schema = FeatureSchema.load(Path(schema_path or out / "feature_schema.json"))
        # The vocabulary IS the schema: a reordered token list silently remaps every event
        # type, so this must be checked by name, not just by size.
        check(self.schema, names=list(VOCAB))
        if int(blob["vocab_size"]) != VOCAB_SIZE:
            raise ValueError(f"model vocab {blob['vocab_size']} != current {VOCAB_SIZE}")

        self.window = int(blob.get("window", WINDOW))
        self.model = make_model(VOCAB_SIZE, blob["embed"], blob["hidden"], blob["layers"])
        self.model.load_state_dict(blob["state_dict"])
        self.model.eval()
        self.torch = torch

        meta_path = Path(metadata_path or out / "metadata.json")
        self.metadata = json.loads(meta_path.read_text(encoding="utf-8")) \
            if meta_path.exists() else {}
        self.version = str(self.metadata.get("version", "1.0"))
        self.thin = bool(self.metadata.get("thin_history"))
        # Before evaluation, train.py writes a *string* here ("not evaluated -- run: ..."),
        # which is truthy. Guard on type, not on truthiness.
        metrics = self.metadata.get("metrics")
        metrics = metrics if isinstance(metrics, dict) else {}
        self.evaluated = bool(metrics)
        self.top_k = int(metrics.get("top_k") or DEFAULT_TOP_K)
        # Set by evaluate.py from the holdout distribution; the fallback is deliberately
        # high so an unevaluated model stays quiet rather than crying wolf.
        threshold = metrics.get("surprisal_threshold")
        self.threshold = float(threshold) if threshold is not None else 8.0

    def score(self, tokens: list, actual: int | None = None) -> dict:
        """tokens = the context; actual = the token that really came next."""
        torch = self.torch
        context = pad_left([int(t) for t in tokens], self.window)
        with torch.no_grad():
            logits = self.model(torch.tensor([context], dtype=torch.long))
            probs = torch.softmax(logits, dim=-1)[0]
        top = torch.topk(probs, min(self.top_k, VOCAB_SIZE))
        top_ids = [int(i) for i in top.indices]

        result = {
            "model": MODEL_NAME, "model_version": self.version,
            "expected": decode(top_ids),
            "expected_p": [round(float(p), 5) for p in top.values],
            "top_k": self.top_k, "threshold": self.threshold,
            "thin_history": self.thin, "evaluated": self.evaluated,
        }
        if actual is None:
            return {**result, "classification": "normal", "anomalous": False}

        actual = int(actual)
        probability = max(float(probs[actual]), 1e-12)
        surprisal = -math.log(probability)
        in_top_k = actual in top_ids
        anomalous = (not in_top_k) and surprisal >= self.threshold
        return {**result,
                "observed": decode([actual])[0],
                "probability": round(probability, 6),
                "surprisal": round(surprisal, 4),
                "in_top_k": in_top_k,
                "anomalous": anomalous,
                "classification": "anomalous" if anomalous else "normal"}


def main(argv=None) -> int:
    import sqlite3

    ap = argparse.ArgumentParser(description=__doc__,
                                 formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--db")
    ap.add_argument("--last", type=int, default=40)
    args = ap.parse_args(argv)

    try:
        scorer = SequenceScorer()
    except Exception as exc:
        print(json.dumps({"error": f"{type(exc).__name__}: {exc}"}, indent=2))
        return 2

    db_path = Path(args.db) if args.db else matrix_db()
    if not db_path.exists():
        raise SystemExit(f"{db_path} not found")
    conn = sqlite3.connect(f"file:{db_path.as_posix()}?mode=ro", uri=True)
    conn.row_factory = sqlite3.Row
    rows = [dict(r) for r in conn.execute(
        "SELECT * FROM events ORDER BY id DESC LIMIT ?", (args.last + scorer.window,))]
    conn.close()
    rows.reverse()

    from .sequences import encode
    tokens = encode(rows)
    if len(tokens) <= scorer.window:
        raise SystemExit(f"need more than {scorer.window} events to form a sequence")

    for i in range(scorer.window, len(tokens)):
        result = scorer.score(tokens[i - scorer.window:i], tokens[i])
        flag = "ANOMALOUS" if result["anomalous"] else "normal   "
        print(f"{flag}  observed {result['observed']:28} "
              f"surprisal {result['surprisal']:7.3f}  "
              f"top-{result['top_k']}: {', '.join(result['expected'][:3])}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
