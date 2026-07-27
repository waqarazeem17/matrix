"""Feature schemas -- the contract that stops train/serve skew.

Stdlib only, on purpose. matrix/ imports this module at runtime to inspect models without
needing sklearn, lightgbm or torch installed. Anything requiring those belongs in the
per-model inference modules, which are imported lazily.
"""
from __future__ import annotations

import hashlib
import json
from dataclasses import dataclass, field
from datetime import datetime, timezone
from pathlib import Path


def now_iso() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="seconds")


class FeatureSchemaMismatch(Exception):
    """Raised when a feature vector does not match what the model was trained on."""


@dataclass
class FeatureSchema:
    """The exact feature names, in the exact order, a model was trained on.

    Saved next to the artifact and re-validated at inference time. The fingerprint makes
    the check O(1) once both sides are loaded.
    """

    name: str
    version: str
    features: list[str]
    created_utc: str = field(default_factory=now_iso)
    notes: str = ""

    @property
    def dim(self) -> int:
        return len(self.features)

    @property
    def fingerprint(self) -> str:
        """sha256 over the ordered feature names. Order matters -- a permutation is a
        different schema, and silently permuted columns is exactly the bug this prevents."""
        joined = "\n".join(self.features).encode("utf-8")
        return hashlib.sha256(joined).hexdigest()[:16]

    def to_dict(self) -> dict:
        return {
            "name": self.name,
            "version": self.version,
            "dim": self.dim,
            "fingerprint": self.fingerprint,
            "created_utc": self.created_utc,
            "notes": self.notes,
            "features": self.features,
        }

    def save(self, path) -> Path:
        path = Path(path)
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(json.dumps(self.to_dict(), indent=2), encoding="utf-8")
        return path

    @classmethod
    def load(cls, path) -> "FeatureSchema":
        raw = json.loads(Path(path).read_text(encoding="utf-8"))
        schema = cls(name=raw["name"], version=raw["version"], features=raw["features"],
                     created_utc=raw.get("created_utc", ""), notes=raw.get("notes", ""))
        stored = raw.get("fingerprint")
        if stored and stored != schema.fingerprint:
            raise FeatureSchemaMismatch(
                f"{path}: stored fingerprint {stored} != recomputed {schema.fingerprint}; "
                "the feature list was edited after the model was trained")
        return schema
