"""Vectorise EMBER's raw features into the memmapped matrices training reads.

    python -m ml.ember.prepare
    python -m ml.ember.prepare --limit 50000     # a quick subset to test the pipeline

Deliberately does NOT call ember's own create_vectorized_features. That routine runs a
multiprocessing pool, and the compatibility patch in ml/ember/features.py would never
reach its worker processes -- the workers import `ember` directly and would crash on
modern scikit-learn. Owning the loop lets each worker apply the patch in its initialiser,
and means this step behaves identically on every machine.

Vectors are produced by the same EmberFeatures object that inference uses. That is the
whole point: one implementation, no train/serve skew.
"""
from __future__ import annotations

import argparse
import json
import multiprocessing as mp
import sys
import time
from pathlib import Path

from .download import VECTORIZED, find_data_dir
from .features import EXPECTED_DIM, FEATURE_VERSION, EmberUnavailable

SPLITS = {
    "train": [f"train_features_{i}.jsonl" for i in range(6)],
    "test": ["test_features.jsonl"],
}

_EXTRACTOR = None


def _init_worker():
    """Runs once per worker process: import ember, apply the patch, build the extractor."""
    global _EXTRACTOR
    from .features import EmberFeatures
    _EXTRACTOR = EmberFeatures(FEATURE_VERSION)
    _EXTRACTOR.extractor          # forces the patch before any work is done


def _vectorize(line: str):
    raw = json.loads(line)
    return float(raw["label"]), _EXTRACTOR.raw_to_vector(raw)


def _lines(root: Path, files):
    for name in files:
        with (root / name).open("r", encoding="utf-8") as fh:
            for line in fh:
                if line.strip():
                    yield line


def vectorize_split(root: Path, split: str, workers: int, limit=None) -> int:
    import numpy as np

    x_path, y_path = root / f"X_{split}.dat", root / f"y_{split}.dat"
    for path in (x_path, y_path):
        path.unlink(missing_ok=True)   # a partial file from a failed run must not persist

    rows = 0
    started = time.time()
    source = _lines(root, SPLITS[split])
    with x_path.open("wb") as xf, y_path.open("wb") as yf, \
            mp.Pool(workers, initializer=_init_worker) as pool:
        # imap (not imap_unordered) so labels stay aligned with their feature rows.
        for label, vector in pool.imap(_vectorize, source, chunksize=256):
            if vector.shape[0] != EXPECTED_DIM:
                raise SystemExit(f"got {vector.shape[0]} features, expected {EXPECTED_DIM}")
            xf.write(vector.astype(np.float32).tobytes())
            yf.write(np.float32(label).tobytes())
            rows += 1
            if rows % 5000 == 0:
                rate = rows / (time.time() - started)
                print(f"\r  {split}: {rows:,} rows  ({rate:,.0f}/s)", end="", flush=True)
            if limit and rows >= limit:
                break
    print(f"\r  {split}: {rows:,} rows in {(time.time()-started)/60:.1f} min"
          f"  -> {x_path.name} ({x_path.stat().st_size/1e9:.2f} GB)")
    return rows


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(description=__doc__,
                                 formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--data-dir")
    ap.add_argument("--limit", type=int, help="stop after N rows per split (smoke test)")
    ap.add_argument("--workers", type=int, default=max(1, (mp.cpu_count() or 2) - 1))
    ap.add_argument("--splits", default="train,test")
    ap.add_argument("--force", action="store_true")
    args = ap.parse_args(argv)

    root = Path(args.data_dir) if args.data_dir else find_data_dir()
    if root is None:
        raise SystemExit("EMBER data not found. Run:  python -m ml.ember.download")

    if all((root / f).exists() for f in VECTORIZED) and not args.force and not args.limit:
        print(f"already vectorised in {root}; pass --force to redo")
        return 0

    print(f"vectorising {root}  (feature_version={FEATURE_VERSION}, "
          f"{args.workers} workers)")
    for split in args.splits.split(","):
        vectorize_split(root, split.strip(), args.workers, args.limit)
    print("\ndone. next:  python -m ml.ember.train")
    return 0


if __name__ == "__main__":
    try:
        sys.exit(main())
    except EmberUnavailable as exc:
        raise SystemExit(str(exc))
