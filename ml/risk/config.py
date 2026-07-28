"""Risk scoring configuration: what each signal is worth, and where the bands fall.

Stdlib only -- Matrix imports this at runtime.

The weights sum to more than 100 on purpose. Risk is accumulated evidence, not an average:

* Averaging would mean a missing signal *lowers* the score. An untrained sequence model
  would then make a confirmed-malicious executable look safer, which is backwards.
* Over-subscribing the weights (125 total, capped at 100) means several corroborating
  signals reach CRITICAL while no single signal can get there alone. A model at 100%
  confidence is still only one opinion.
"""
from __future__ import annotations

# name -> (max points, human label)
WEIGHTS: dict[str, tuple[int, str]] = {
    "malware":   (40, "PE malware model"),
    "rules":     (25, "deterministic rules"),
    "behaviour": (20, "behaviour anomaly"),
    "process":   (15, "process behaviour"),
    "sequence":  (15, "sequence anomaly"),
    "network":   (10, "network anomaly"),
}

TOTAL_WEIGHT = sum(w for w, _ in WEIGHTS.values())   # 125

# Bands, per the project spec.
BANDS = ((75, "CRITICAL"), (50, "HIGH"), (25, "MEDIUM"), (0, "LOW"))

CRITICAL_FLOOR = min(floor for floor, name in BANDS if name == "CRITICAL")

# No single signal may reach CRITICAL on its own -- one model is one opinion, and CRITICAL
# should require corroboration. This is already guaranteed by the weights above (the
# largest is 40, well under the CRITICAL floor of 75) rather than by a runtime cap, so the
# invariant is asserted here: raising a weight past this point would silently break the
# property, and this turns that into an immediate, obvious failure.
MAX_SINGLE_WEIGHT = max(w for w, _ in WEIGHTS.values())
assert MAX_SINGLE_WEIGHT < CRITICAL_FLOOR, (
    f"weight {MAX_SINGLE_WEIGHT} would let one signal alone reach CRITICAL "
    f"({CRITICAL_FLOOR}); either lower it or decide that is genuinely intended")

# Deterministic rule severities -> confidence. A rule firing is a fact, not a probability,
# so these are fixed rather than learned.
RULE_CONFIDENCE = {"high": 1.0, "medium": 0.5, "low": 0.1}

# Signals from models that have never been evaluated, or were trained on a thin history,
# are discounted rather than trusted at face value.
UNEVALUATED_DISCOUNT = 0.4


def band(score: float) -> str:
    for floor, name in BANDS:
        if score >= floor:
            return name
    return "LOW"
