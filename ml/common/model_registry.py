"""Model registry: what is trained, where the artifact is, and what it actually scored.

A JSON file rather than a table in matrix.db, deliberately. Training runs in a separate
interpreter (.venv-ml) while the Matrix tray app holds matrix.db open; having the trainer
write to that live database invites lock contention for no benefit. Training writes JSON,
Matrix reads it.

`metrics` is only ever written by an evaluate.py run. If a model has not been evaluated,
the field stays empty and the dashboard shows "not evaluated" -- there is no code path
that can put a number here that no evaluation produced.
"""
from __future__ import annotations

import json
from dataclasses import asdict, dataclass, field
from pathlib import Path

from .schemas import now_iso

# Set by ml.common.paths at import; kept here so this module stays dependency-free.
DEFAULT_REGISTRY = Path(__file__).resolve().parent.parent / "registry.json"

STATUSES = ("active", "shadow", "disabled", "failed")


@dataclass
class ModelInfo:
    name: str                      # "EMBER-LightGBM"
    version: str                   # "1.0"
    kind: str                      # "pe_malware" | "behaviour_anomaly" | "sequence"
    artifact: str = ""             # path, relative to repo root
    feature_schema: str = ""       # path to feature_schema.json
    dataset: str = ""              # "EMBER-2018" | "matrix.db 2026-07-01..2026-07-27"
    trained_utc: str = ""
    train_samples: int = 0
    metrics: dict = field(default_factory=dict)   # ONLY written by evaluate.py
    status: str = "disabled"
    notes: str = ""

    def resolved_artifact(self, root: Path) -> Path:
        p = Path(self.artifact)
        return p if p.is_absolute() else root / p

    def available(self, root: Path) -> tuple[bool, str]:
        """(usable, reason). Checked by Matrix before every attempt to load a model."""
        if self.status in ("disabled", "failed"):
            return False, f"status={self.status}"
        if not self.artifact:
            return False, "not trained"
        if not self.resolved_artifact(root).exists():
            return False, f"artifact missing: {self.artifact}"
        return True, "ok"


class Registry:
    def __init__(self, path=None):
        self.path = Path(path or DEFAULT_REGISTRY)
        self.root = self.path.resolve().parent.parent   # repo root
        self.models: dict[str, ModelInfo] = {}
        self.load()

    def load(self) -> "Registry":
        self.models = {}
        if not self.path.exists():
            return self
        try:
            raw = json.loads(self.path.read_text(encoding="utf-8"))
        except (ValueError, OSError):
            return self  # a corrupt registry means "no models", never a crash
        for entry in raw.get("models", []):
            known = {k: v for k, v in entry.items() if k in ModelInfo.__annotations__}
            try:
                info = ModelInfo(**known)
            except TypeError:
                continue
            self.models[info.name] = info
        return self

    def save(self) -> Path:
        self.path.parent.mkdir(parents=True, exist_ok=True)
        body = {"updated_utc": now_iso(),
                "models": [asdict(m) for m in self.models.values()]}
        self.path.write_text(json.dumps(body, indent=2), encoding="utf-8")
        return self.path

    def register(self, info: ModelInfo) -> ModelInfo:
        """Insert or replace by name. Training scripts call this; Matrix never does."""
        self.models[info.name] = info
        self.save()
        return info

    def update_metrics(self, name: str, metrics: dict) -> ModelInfo:
        """The only way metrics enter the registry -- called from evaluate.py with real
        numbers from a real run."""
        info = self.models[name]
        info.metrics = metrics
        info.status = "active" if info.status == "disabled" else info.status
        self.save()
        return info

    def set_status(self, name: str, status: str) -> ModelInfo:
        if status not in STATUSES:
            raise ValueError(f"status must be one of {STATUSES}")
        info = self.models[name]
        info.status = status
        self.save()
        return info

    def get(self, name: str) -> ModelInfo | None:
        return self.models.get(name)

    def by_kind(self, kind: str) -> list[ModelInfo]:
        return [m for m in self.models.values() if m.kind == kind]

    def summary(self) -> list[dict]:
        """What the dashboard shows. Availability is computed, never stored."""
        out = []
        for info in sorted(self.models.values(), key=lambda m: m.name):
            usable, reason = info.available(self.root)
            out.append({**asdict(info), "available": usable, "reason": reason,
                        "evaluated": bool(info.metrics)})
        return out
