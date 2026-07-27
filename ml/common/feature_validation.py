"""Validate a feature vector against the schema its model was trained on.

Every inference path calls check() before predicting. A model that silently accepts a
wrongly-ordered or wrongly-sized vector will produce confident nonsense, which in a
security tool is worse than producing nothing.
"""
from __future__ import annotations

from .schemas import FeatureSchema, FeatureSchemaMismatch


def check(schema: FeatureSchema, *, names=None, dim: int | None = None,
          fingerprint: str | None = None) -> None:
    """Raise FeatureSchemaMismatch unless the supplied vector description matches."""
    if fingerprint is not None and fingerprint != schema.fingerprint:
        raise FeatureSchemaMismatch(
            f"{schema.name}: fingerprint {fingerprint} != expected {schema.fingerprint}")
    if dim is not None and dim != schema.dim:
        raise FeatureSchemaMismatch(
            f"{schema.name}: got {dim} features, model expects {schema.dim}")
    if names is not None:
        names = list(names)
        if len(names) != schema.dim:
            raise FeatureSchemaMismatch(
                f"{schema.name}: got {len(names)} features, model expects {schema.dim}")
        if names != schema.features:
            first = next((i for i, (a, b) in enumerate(zip(names, schema.features))
                          if a != b), None)
            raise FeatureSchemaMismatch(
                f"{schema.name}: feature order differs at index {first} "
                f"({names[first]!r} != {schema.features[first]!r})")


def align(mapping: dict, schema: FeatureSchema, *, fill=None) -> list:
    """Turn a {name: value} dict into a correctly ordered vector.

    Callers that build features as a dict use this instead of relying on dict order.
    With fill=None a missing feature is an error; pass fill=0.0 to accept sparse input.
    """
    missing = [f for f in schema.features if f not in mapping]
    if missing and fill is None:
        raise FeatureSchemaMismatch(
            f"{schema.name}: missing {len(missing)} features, first few: {missing[:5]}")
    extra = [k for k in mapping if k not in set(schema.features)]
    if extra:
        raise FeatureSchemaMismatch(
            f"{schema.name}: {len(extra)} unknown features, first few: {extra[:5]}")
    return [mapping.get(f, fill) for f in schema.features]
