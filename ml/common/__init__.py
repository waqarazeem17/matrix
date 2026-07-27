"""Shared ML plumbing. STDLIB ONLY -- matrix/ imports this at runtime.

Nothing in this package may import numpy, sklearn, lightgbm or torch. That rule is what
makes "Matrix keeps working when the ML dependencies are absent" true rather than
aspirational: the tray app can read the registry, report model status and degrade cleanly
without .venv-ml existing at all.
"""
from .feature_validation import align, check
from .model_registry import ModelInfo, Registry
from .schemas import FeatureSchema, FeatureSchemaMismatch, now_iso

__all__ = ["FeatureSchema", "FeatureSchemaMismatch", "ModelInfo", "Registry",
           "align", "check", "now_iso"]
