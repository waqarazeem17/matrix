"""PE malware inference. Static analysis only -- the file is parsed, never executed.

Two ways in:

    python -m ml.ember.inference --path C:\\some\\file.exe     one-shot, prints JSON
    python -m ml.ember.inference --serve                       JSON-lines on stdin/stdout

Matrix uses --serve: it starts this module once inside .venv-ml and talks to it over pipes.
That is what keeps lightgbm, lief and numpy out of the Matrix environment entirely, loads
the model exactly once, and means a lief crash on a malformed PE kills a worker process
rather than the monitor.

Nothing is uploaded anywhere. There is no network client in this file.
"""
from __future__ import annotations

import argparse
import hashlib
import json
import sys
import time
from pathlib import Path

from ..common.feature_validation import check
from ..common.paths import models_dir
from ..common.schemas import FeatureSchema, FeatureSchemaMismatch

MODEL_NAME = "EMBER-LightGBM"
PE_EXTENSIONS = {".exe", ".dll", ".sys", ".scr", ".ocx", ".cpl", ".drv", ".efi", ".mui"}
MAX_BYTES = 256 * 1024 * 1024
DEFAULT_THRESHOLD = 0.5


def sha256_file(path: Path, chunk: int = 1 << 20) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as fh:
        while block := fh.read(chunk):
            digest.update(block)
    return digest.hexdigest()


def looks_like_pe(data: bytes) -> bool:
    """MZ header, then the PE signature at the offset e_lfanew points to.

    Cheap structural check before handing anything to the parser -- most 'not a PE' cases
    are caught here without invoking lief at all.
    """
    if len(data) < 0x40 or data[:2] != b"MZ":
        return False
    offset = int.from_bytes(data[0x3C:0x40], "little")
    return 0 < offset < len(data) - 4 and data[offset:offset + 4] == b"PE\0\0"


class EmberPredictor:
    def __init__(self, artifact=None, schema_path=None, metadata_path=None):
        import lightgbm as lgb

        out = models_dir("ember")
        self.artifact = Path(artifact or out / "ember_lightgbm.txt")
        if not self.artifact.exists():
            raise FileNotFoundError(f"{self.artifact} -- train the model first")
        self.booster = lgb.Booster(model_file=str(self.artifact))

        self.schema = FeatureSchema.load(Path(schema_path or out / "feature_schema.json"))
        # The model itself is the final authority on how many features it expects.
        check(self.schema, dim=self.booster.num_feature())

        meta_path = Path(metadata_path or out / "metadata.json")
        self.metadata = json.loads(meta_path.read_text(encoding="utf-8")) \
            if meta_path.exists() else {}
        self.version = str(self.metadata.get("version", "1.0"))
        # Set by evaluate.py at the target FPR. Falls back to 0.5 only if unevaluated.
        self.threshold = float(self.metadata.get("operating_threshold", DEFAULT_THRESHOLD))
        self.evaluated = bool(self.metadata.get("operating_threshold"))

        from .features import EmberFeatures
        self.features = EmberFeatures()
        if self.features.dim != self.schema.dim:
            raise FeatureSchemaMismatch(
                f"installed ember produces {self.features.dim} features but the model was "
                f"trained on {self.schema.dim} -- retrain or fix the ember version")
        # Names, not just the count. A model trained elsewhere (Kaggle, Colab) can produce
        # 2381 features in a different order; the dimension check would wave that through
        # and every prediction after it would be quietly wrong.
        check(self.schema, names=self.features.names())

    def classify(self, probability: float) -> str:
        if probability >= self.threshold:
            return "likely_malicious"
        if probability >= 0.5:
            return "suspicious"
        return "benign"

    def explain(self, vector, top: int = 6) -> list[dict]:
        """Per-prediction feature contributions from the tree ensemble (TreeSHAP).

        These are the model's actual reasons for this one file, not a generic feature
        importance ranking -- which is what makes the explanation grounded rather than
        decorative.
        """
        import numpy as np

        contributions = self.booster.predict(vector.reshape(1, -1), pred_contrib=True)[0]
        # The final element is the expected value, not a feature.
        contributions = np.asarray(contributions[:-1])
        order = np.argsort(np.abs(contributions))[::-1][:top]
        return [{"feature": self.schema.features[i],
                 "contribution": round(float(contributions[i]), 5),
                 "direction": "towards malicious" if contributions[i] > 0
                              else "towards benign"}
                for i in order]

    def predict_path(self, path, *, explain: bool = True, file_hash=None) -> dict:
        started = time.perf_counter()
        path = Path(path)
        base = {"model": MODEL_NAME, "model_version": self.version, "path": str(path)}
        try:
            if not path.is_file():
                return {**base, "error": "file not found"}
            size = path.stat().st_size
            if size == 0 or size > MAX_BYTES:
                return {**base, "error": f"size {size} out of range"}
            data = path.read_bytes()
        except OSError as exc:
            return {**base, "error": f"unreadable: {exc}"}

        if not looks_like_pe(data):
            return {**base, "error": "not a PE file"}

        try:
            vector = self.features.bytes_to_vector(data)
        except Exception as exc:
            # Malformed PEs are common and are the parser's problem, not a Matrix failure.
            return {**base, "error": f"feature extraction failed: {type(exc).__name__}: {exc}"}

        check(self.schema, dim=int(vector.shape[0]))
        probability = float(self.booster.predict(vector.reshape(1, -1))[0])
        result = {
            **base,
            "sha256": file_hash or hashlib.sha256(data).hexdigest(),
            "size": size,
            "malware_probability": round(probability, 6),
            "classification": self.classify(probability),
            "threshold": self.threshold,
            "evaluated": self.evaluated,
            "latency_ms": round((time.perf_counter() - started) * 1000, 2),
        }
        # TreeSHAP costs ~900 ms per file (measured), and the overwhelming majority of
        # scans come back benign, where nobody will ever read the explanation. Compute it
        # only when the verdict is worth explaining -- that is roughly half the scan time
        # back for the common case, with no loss where it matters.
        wants_reason = result["classification"] != "benign"
        if explain and wants_reason:
            try:
                result["top_features"] = self.explain(vector)
            except Exception as exc:
                result["explain_error"] = f"{type(exc).__name__}: {exc}"
        elif explain:
            result["top_features"] = []
            result["explain_skipped"] = "benign verdict -- explanation not computed"
        return result


def serve(predictor: EmberPredictor) -> int:
    """JSON-lines request/response over stdin/stdout. One request per line."""
    ready = {"ready": True, "model": MODEL_NAME, "model_version": predictor.version,
             "threshold": predictor.threshold, "evaluated": predictor.evaluated,
             "feature_dim": predictor.schema.dim,
             "feature_fingerprint": predictor.schema.fingerprint}
    print(json.dumps(ready), flush=True)

    for line in sys.stdin:
        line = line.strip()
        if not line:
            continue
        try:
            request = json.loads(line)
        except ValueError:
            print(json.dumps({"error": "bad json"}), flush=True)
            continue
        if request.get("cmd") == "quit":
            return 0
        if request.get("cmd") == "ping":
            print(json.dumps({"pong": True}), flush=True)
            continue
        try:
            response = predictor.predict_path(
                request.get("path", ""), file_hash=request.get("sha256"),
                explain=bool(request.get("explain", True)))
        except Exception as exc:
            response = {"error": f"{type(exc).__name__}: {exc}",
                        "path": request.get("path", "")}
        response["id"] = request.get("id")
        print(json.dumps(response), flush=True)
    return 0


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(description=__doc__,
                                 formatter_class=argparse.RawDescriptionHelpFormatter)
    group = ap.add_mutually_exclusive_group(required=True)
    group.add_argument("--path", help="analyse one file and print JSON")
    group.add_argument("--serve", action="store_true", help="JSON-lines server on stdio")
    ap.add_argument("--no-explain", action="store_true")
    args = ap.parse_args(argv)

    try:
        predictor = EmberPredictor()
    except Exception as exc:
        message = {"error": f"{type(exc).__name__}: {exc}", "ready": False}
        print(json.dumps(message), flush=True)
        return 2

    if args.serve:
        return serve(predictor)
    print(json.dumps(predictor.predict_path(args.path, explain=not args.no_explain),
                     indent=2))
    return 0


if __name__ == "__main__":
    sys.exit(main())
