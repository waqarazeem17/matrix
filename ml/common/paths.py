"""Where things live. Stdlib only."""
from __future__ import annotations

import os
import sys
from pathlib import Path

# Frozen-aware, and deliberately duplicated from matrix/appdir.py rather than imported:
# ml/ must stay usable on its own for training, where matrix/ may not be importable.
_FROZEN = bool(getattr(sys, "frozen", False))
REPO_ROOT = (Path(sys.executable).resolve().parent if _FROZEN
             else Path(__file__).resolve().parent.parent.parent)
# Artifacts and the registry live beside the executable so retraining does not require a
# rebuild -- never inside PyInstaller's temporary extraction directory.
ML_ROOT = REPO_ROOT / "ml" if _FROZEN else Path(__file__).resolve().parent.parent

REGISTRY_PATH = ML_ROOT / "registry.json"
DATA_DIR = ML_ROOT / "data"        # downloaded datasets -- gitignored, can be many GB
REPORTS_DIR = ML_ROOT / "reports"  # evaluation output: metrics json, curves, confusion


def models_dir(module: str) -> Path:
    """ml/<module>/models -- artifacts live next to the code that trains them."""
    d = ML_ROOT / module / "models"
    d.mkdir(parents=True, exist_ok=True)
    return d


def matrix_home() -> Path:
    """Matrix's data directory. Mirrors matrix/config.py without importing it, so the
    training venv works even if the Matrix package is mid-edit."""
    return Path(os.environ.get("MATRIX_HOME")
                or Path(os.environ["LOCALAPPDATA"]) / "Matrix")


def matrix_db() -> Path:
    return matrix_home() / "matrix.db"


def ensure_dirs() -> None:
    for d in (DATA_DIR, REPORTS_DIR):
        d.mkdir(parents=True, exist_ok=True)
