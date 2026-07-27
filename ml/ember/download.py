"""Fetch the EMBER dataset.

    python -m ml.ember.download                 # download + extract into ml/data
    python -m ml.ember.download --from-local D:\\downloads\\ember_dataset_2018_2.tar.bz2
    python -m ml.ember.download --check         # just report what is already present

EMBER ships *pre-extracted features*, not executables. Nothing malicious is downloaded and
nothing is ever run -- see ml/README.md.

The archive is large (~10 GB extracted). If the download URL has moved, get the current
link from https://github.com/elastic/ember and pass the file with --from-local.
"""
from __future__ import annotations

import argparse
import shutil
import sys
import tarfile
import urllib.error
import urllib.request
from pathlib import Path

from ..common.paths import DATA_DIR

# Documented location as of the EMBER repo README. Verified at runtime, not trusted blindly:
# if this 404s the script says so and tells you to use --from-local rather than guessing.
EMBER2018_URL = "https://ember.elastic.co/ember_dataset_2018_2.tar.bz2"
EMBER_DIR = DATA_DIR / "ember2018"

# What a complete extraction looks like.
RAW_FILES = [f"train_features_{i}.jsonl" for i in range(6)] + ["test_features.jsonl"]
VECTORIZED = ["X_train.dat", "y_train.dat", "X_test.dat", "y_test.dat"]


def find_data_dir() -> Path | None:
    """EMBER archives extract into a nested directory; find whichever holds the JSONL."""
    for candidate in [EMBER_DIR, *sorted(EMBER_DIR.glob("*")), DATA_DIR]:
        if candidate.is_dir() and (candidate / "test_features.jsonl").exists():
            return candidate
    return None


def status() -> dict:
    root = find_data_dir()
    if root is None:
        return {"present": False, "dir": None, "raw": [], "vectorized": []}
    return {
        "present": True,
        "dir": str(root),
        "raw": [f for f in RAW_FILES if (root / f).exists()],
        "missing_raw": [f for f in RAW_FILES if not (root / f).exists()],
        "vectorized": [f for f in VECTORIZED if (root / f).exists()],
    }


def _download(url: str, dest: Path) -> Path:
    dest.parent.mkdir(parents=True, exist_ok=True)
    if dest.exists():
        print(f"already downloaded: {dest} ({dest.stat().st_size / 1e9:.1f} GB)")
        return dest
    tmp = dest.with_suffix(dest.suffix + ".part")
    print(f"downloading {url}\n        -> {dest}\nthis is several GB and will take a while")
    try:
        with urllib.request.urlopen(url) as response, tmp.open("wb") as fh:
            total = int(response.headers.get("Content-Length") or 0)
            done = 0
            while chunk := response.read(1 << 20):
                fh.write(chunk)
                done += len(chunk)
                if total:
                    pct = 100 * done / total
                    print(f"\r  {done/1e9:6.2f} / {total/1e9:.2f} GB  ({pct:5.1f}%)",
                          end="", flush=True)
        print()
    except urllib.error.URLError as exc:
        tmp.unlink(missing_ok=True)
        raise SystemExit(
            f"\ndownload failed: {exc}\n\n"
            "The URL may have moved. Get the current link from\n"
            "  https://github.com/elastic/ember\n"
            "then re-run with:  python -m ml.ember.download --from-local <path to .tar.bz2>"
        ) from exc
    tmp.replace(dest)
    return dest


def _extract(archive: Path) -> Path:
    print(f"extracting {archive} -> {DATA_DIR}")
    DATA_DIR.mkdir(parents=True, exist_ok=True)
    with tarfile.open(archive, "r:*") as tar:
        # Python 3.12+ has a safe extraction filter; on 3.11 pass through explicitly.
        try:
            tar.extractall(DATA_DIR, filter="data")
        except TypeError:
            tar.extractall(DATA_DIR)
    found = find_data_dir()
    if found is None:
        raise SystemExit(f"extracted, but no test_features.jsonl found under {DATA_DIR}")
    return found


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(description=__doc__,
                                 formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--from-local", metavar="ARCHIVE",
                    help="use an already-downloaded .tar.bz2 instead of fetching")
    ap.add_argument("--url", default=EMBER2018_URL)
    ap.add_argument("--check", action="store_true", help="report presence and exit")
    ap.add_argument("--keep-archive", action="store_true",
                    help="do not delete the .tar.bz2 after extracting")
    args = ap.parse_args(argv)

    if args.check:
        info = status()
        print(f"ember data: {'found' if info['present'] else 'NOT found'}")
        for key, value in info.items():
            print(f"  {key}: {value}")
        return 0 if info["present"] else 1

    existing = find_data_dir()
    if existing:
        print(f"EMBER data already present at {existing}")
        return 0

    if args.from_local:
        archive = Path(args.from_local)
        if not archive.exists():
            raise SystemExit(f"no such file: {archive}")
    else:
        archive = _download(args.url, DATA_DIR / "ember_dataset_2018_2.tar.bz2")

    root = _extract(archive)
    if not args.keep_archive and not args.from_local:
        archive.unlink(missing_ok=True)
    print(f"\nready: {root}")
    print("next:  python -m ml.ember.prepare")
    return 0


if __name__ == "__main__":
    sys.exit(main())
