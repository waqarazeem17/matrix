"""Vectorise EMBER's raw features into the memmapped matrices training reads.

    python -m ml.ember.prepare

Uses ember's own create_vectorized_features so the vectors are produced by the same code
path as ml/ember/features.py. If the .dat files already ship with your copy of the dataset
(some mirrors include them), this is a no-op.

This step is CPU-heavy and single-run: ~1M samples x 2381 features. Expect tens of minutes.
"""
from __future__ import annotations

import argparse
import sys
from pathlib import Path

from .download import VECTORIZED, find_data_dir
from .features import FEATURE_VERSION, EmberUnavailable


def already_vectorized(root: Path) -> bool:
    return all((root / f).exists() for f in VECTORIZED)


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(description=__doc__,
                                 formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--data-dir", help="override the EMBER directory")
    ap.add_argument("--force", action="store_true", help="re-vectorise even if .dat exist")
    args = ap.parse_args(argv)

    root = Path(args.data_dir) if args.data_dir else find_data_dir()
    if root is None:
        raise SystemExit("EMBER data not found. Run:  python -m ml.ember.download")

    if already_vectorized(root) and not args.force:
        print(f"already vectorised in {root}:")
        for f in VECTORIZED:
            print(f"  {f}  {(root / f).stat().st_size / 1e6:.0f} MB")
        print("next:  python -m ml.ember.train")
        return 0

    try:
        import ember
    except Exception as exc:
        raise SystemExit(
            f"cannot import ember ({type(exc).__name__}: {exc}).\n"
            "Either install it (see ml/README.md) or obtain a copy of the dataset that\n"
            "already includes X_train.dat / y_train.dat -- ml/ember/train.py can read those\n"
            "directly with only numpy."
        ) from exc

    print(f"vectorising {root} (feature_version={FEATURE_VERSION}) ... this takes a while")
    ember.create_vectorized_features(str(root), feature_version=FEATURE_VERSION)
    ember.create_metadata(str(root))
    print("done. next:  python -m ml.ember.train")
    return 0


if __name__ == "__main__":
    try:
        sys.exit(main())
    except EmberUnavailable as exc:
        raise SystemExit(str(exc))
