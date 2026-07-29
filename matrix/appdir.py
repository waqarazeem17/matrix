"""Where the application lives, whether running from source or from matrix.exe.

PyInstaller unpacks a onefile build into a temporary directory and points `__file__` at
it. That directory is deleted on exit, so anything Matrix must *find* on disk -- the model
registry, trained artifacts, the .venv-ml used for inference -- has to be resolved relative
to the executable instead, not relative to the code.

Two different roots, and conflating them is the bug this module exists to prevent:

    APP_DIR      next to matrix.exe (or the repo root from source) -- writable, persistent,
                 where ml/registry.json and ml/*/models/ live
    BUNDLE_DIR   the unpacked temp directory (or the repo root from source) -- read-only,
                 transient, where bundled assets like matrix/web live
"""
from __future__ import annotations

import sys
from pathlib import Path

FROZEN = bool(getattr(sys, "frozen", False))

# Persistent: the folder holding matrix.exe. Model artifacts and the registry are looked up
# here, so they can be updated (retrained, re-imported) without rebuilding the executable.
APP_DIR = (Path(sys.executable).resolve().parent if FROZEN
           else Path(__file__).resolve().parent.parent)

# Transient: PyInstaller's extraction directory. Only for assets baked into the build.
BUNDLE_DIR = Path(getattr(sys, "_MEIPASS", APP_DIR))


def app_path(*parts) -> Path:
    """A path beside the executable -- for things that must persist and may change."""
    return APP_DIR.joinpath(*parts)


def bundled(*parts) -> Path:
    """A path inside the build -- for assets shipped with the executable."""
    return BUNDLE_DIR.joinpath(*parts)


def launch_command() -> str:
    """How Windows should start Matrix, for the autostart registry entry.

    Frozen: the executable itself. From source: pythonw plus the repo launcher, so no
    console window appears.
    """
    if FROZEN:
        return f'"{Path(sys.executable).resolve()}"'
    launcher = APP_DIR / "run.pyw"
    pythonw = Path(sys.executable).with_name("pythonw.exe")
    exe = pythonw if pythonw.exists() else Path(sys.executable)
    return f'"{exe}" "{launcher}"'
