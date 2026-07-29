"""Matrix's view of the ML layer.

This module is the single place where the monitor touches anything ML, and it is built to
fail quietly: no registry, no artifacts, no .venv-ml, no numpy -- Matrix keeps collecting
and the dashboard reports why the AI layer is idle. Nothing here may raise into a
collector thread.

Model loading is lazy and per-model. Phase 1 wires up discovery and status only; the
predict_* methods land with their respective phases and return None until then.
"""
from __future__ import annotations

import threading
from pathlib import Path

from .appdir import APP_DIR

# Beside the executable, so a retrained model can be dropped in without
# rebuilding matrix.exe.
REPO_ROOT = APP_DIR

# ml.common is stdlib-only by contract, so this import works in the Matrix venv. If the ml
# package is missing entirely (someone copied only matrix/), the bridge still constructs.
try:
    from ml.common import Registry
    from ml.common.paths import REGISTRY_PATH
    _IMPORT_ERROR = ""
except Exception as exc:  # pragma: no cover - only hit in a broken install
    Registry = None
    REGISTRY_PATH = REPO_ROOT / "ml" / "registry.json"
    _IMPORT_ERROR = f"{type(exc).__name__}: {exc}"

# Model names the registry is expected to hold, and the phase that fills each one in.
EXPECTED = {
    "EMBER-LightGBM": "pe_malware",
    "IsolationForest": "behaviour_anomaly",
    "DeepLog": "sequence",
}


class MLBridge:
    def __init__(self, cfg, store):
        self.cfg = cfg
        self.store = store
        self._lock = threading.RLock()
        self._loaded: dict[str, object] = {}      # name -> loaded predictor
        self._load_errors: dict[str, str] = {}    # name -> why it could not be loaded
        self.registry = None
        self.registry_error = _IMPORT_ERROR
        self.reload()

    # ---- discovery ----

    @property
    def enabled(self) -> bool:
        return bool(self.cfg.get("ml_enabled", True))

    @property
    def shadow(self) -> bool:
        """Shadow mode: predictions are recorded and shown, but never alter severity."""
        return bool(self.cfg.get("ml_shadow_mode", True))

    def reload(self) -> None:
        """Re-read registry.json. Called at startup and after a training run."""
        with self._lock:
            self._loaded.clear()
            self._load_errors.clear()
            if Registry is None:
                return
            try:
                self.registry = Registry(REGISTRY_PATH)
                self.registry_error = ""
            except Exception as exc:
                self.registry = None
                self.registry_error = f"{type(exc).__name__}: {exc}"

    def model_state(self, name: str) -> tuple[bool, str]:
        """(usable, reason) for one model, without loading it."""
        if not self.enabled:
            return False, "AI disabled in settings"
        if self.registry is None:
            return False, self.registry_error or "no model registry"
        info = self.registry.get(name)
        if info is None:
            return False, "not trained"
        if name in self._load_errors:
            return False, self._load_errors[name]
        return info.available(REPO_ROOT)

    def status(self) -> dict:
        """Everything the dashboard's AI/model page needs. Never raises."""
        models = []
        summaries = {m["name"]: m for m in (self.registry.summary() if self.registry else [])}
        for name, kind in EXPECTED.items():
            row = summaries.pop(name, None)
            usable, reason = self.model_state(name)
            if row is None:
                row = {"name": name, "kind": kind, "version": "", "status": "disabled",
                       "dataset": "", "trained_utc": "", "train_samples": 0, "metrics": {},
                       "evaluated": False}
            models.append({**row, "available": usable, "reason": reason,
                           "loaded": name in self._loaded})
        # anything registered that we did not expect still gets shown
        for row in summaries.values():
            models.append({**row, "loaded": row["name"] in self._loaded})

        scanner = getattr(self, "_scanner", None)
        worker = getattr(self, "_worker", None)
        return {
            "worker": worker.status() if worker else {"available": False},
            "enabled": self.enabled,
            "shadow_mode": self.shadow,
            "registry_path": str(REGISTRY_PATH),
            "registry_error": self.registry_error,
            "models": models,
            "any_available": any(m["available"] for m in models),
            "counts": self.store.ml_counts(),
            "pescan": scanner.status() if scanner else {"enabled": False},
            "incidents": (self.store.incident_stats()
                          if hasattr(self.store, "incident_stats") else {}),
        }

    # ---- loading ----

    def _load(self, name: str, loader):
        """Load a predictor once, remembering failures so we don't retry per event.

        `loader` is a zero-arg callable that imports the heavy dependencies. Keeping the
        import inside it is what allows Matrix to run without sklearn/lightgbm/torch.
        """
        with self._lock:
            if name in self._loaded:
                return self._loaded[name]
            if name in self._load_errors:
                return None
            usable, reason = self.model_state(name)
            if not usable:
                self._load_errors[name] = reason
                return None
            try:
                self._loaded[name] = loader(self.registry.get(name))
            except Exception as exc:
                self._load_errors[name] = f"{type(exc).__name__}: {exc}"
                self.store.add_event(
                    "system", "error", severity="low",
                    detail=f"ML model {name} failed to load: {exc}")
                return None
            return self._loaded[name]

    # ---- prediction (filled in by later phases) ----

    def attach_scanner(self, scanner) -> None:
        """PEScanner owns the queue; the bridge just routes to it."""
        self._scanner = scanner

    def attach_worker(self, worker) -> None:
        """The shared MLWorker, so status() can report the child process's health."""
        self._worker = worker

    def predict_file(self, path: str, file_hash: str | None = None):
        """Queue a PE for static analysis. Returns True if accepted, never blocks.

        Deliberately fire-and-forget: collectors call this from their own threads and the
        verdict lands in ml_predictions plus, if positive, an `ml/pe_*` event.
        """
        scanner = getattr(self, "_scanner", None)
        if scanner is None or not self.enabled:
            return None
        try:
            return scanner.submit(path)
        except Exception:
            return None   # a scan that cannot be queued must never disturb a collector

    def score_window(self, window: dict):
        """Behavioural anomaly inference. Phase 3."""
        return None

    def score_sequence(self, events):
        """Sequence surprisal. Phase 4."""
        return None
