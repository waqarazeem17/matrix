"""Fuse every signal into one 0-100 risk score, with each contribution kept visible.

Stdlib only -- Matrix imports and runs this in-process.

Design rules this follows:

* **Evidence accumulation, not averaging.** A missing signal contributes zero; it never
  drags the score down. An untrained sequence model must not make a confirmed-malicious
  binary look safer.
* **Every component's contribution is returned**, so the dashboard can show why 91 is 91
  and the explainer has something factual to render.
* **Unevaluated or thin-history models are discounted**, not trusted at face value.
* **Nothing is invented.** A component with no evidence is reported as absent, with the
  reason it is absent.
"""
from __future__ import annotations

from dataclasses import dataclass, field

from .config import RULE_CONFIDENCE, UNEVALUATED_DISCOUNT, WEIGHTS, band


@dataclass
class Component:
    name: str
    label: str
    weight: int
    confidence: float = 0.0        # 0..1
    points: float = 0.0
    present: bool = False
    detail: str = ""
    evidence: dict = field(default_factory=dict)

    def as_dict(self) -> dict:
        return {"name": self.name, "label": self.label, "weight": self.weight,
                "confidence": round(self.confidence, 4), "points": round(self.points, 2),
                "present": self.present, "detail": self.detail,
                "evidence": self.evidence}


@dataclass
class RiskScore:
    score: int
    band: str
    components: list
    capped: bool = False       # True when only one signal fired -- reported, not clamped

    def as_dict(self) -> dict:
        return {"score": self.score, "band": self.band, "capped": self.capped,
                "components": [c.as_dict() for c in self.components],
                "present_components": [c.name for c in self.components if c.present]}


def _clamp(value: float, low=0.0, high=1.0) -> float:
    return max(low, min(high, float(value)))


def _malware(evidence: dict) -> tuple[float, str, dict]:
    """EMBER probability, rescaled so the model's own threshold is the halfway point.

    A raw probability is the wrong input: 0.83 means "just over the line" for a model whose
    operating threshold is 0.827, and "wildly confident" for one at 0.5. Rescaling around
    the stored threshold makes the number comparable across retrains.
    """
    data = evidence.get("malware")
    if not data or data.get("probability") is None:
        return 0.0, "no PE analysed in this incident", {}
    probability = float(data["probability"])
    threshold = float(data.get("threshold") or 0.5)
    if probability >= threshold:
        span = max(1.0 - threshold, 1e-6)
        confidence = 0.5 + 0.5 * _clamp((probability - threshold) / span)
    else:
        confidence = 0.5 * _clamp(probability / max(threshold, 1e-6))
    if not data.get("evaluated", True):
        confidence *= UNEVALUATED_DISCOUNT
    return confidence, (f"{data.get('classification', 'scored')} "
                        f"p={probability:.4f} (threshold {threshold:.3f})"), {
        "probability": probability, "threshold": threshold,
        "classification": data.get("classification"),
        "top_features": (data.get("top_features") or [])[:5],
        "path": data.get("path"), "sha256": data.get("sha256"),
    }


def _behaviour(evidence: dict) -> tuple[float, str, dict]:
    """IsolationForest decision_function: lower is more anomalous."""
    data = evidence.get("behaviour")
    if not data or data.get("score") is None:
        return 0.0, "no behaviour window scored", {}
    score = float(data["score"])
    threshold = float(data.get("threshold") or 0.0)
    if score >= threshold:
        return 0.0, f"window scored normal ({score:+.4f})", {"score": score,
                                                            "threshold": threshold}
    # How far below the threshold, normalised by a plausible span. decision_function is
    # unbounded below, so this saturates rather than growing without limit.
    confidence = _clamp((threshold - score) / 0.15)
    if data.get("thin_history") or not data.get("evaluated", True):
        confidence *= UNEVALUATED_DISCOUNT
    reason = f"window {score:+.4f} below threshold {threshold:+.4f}"
    if data.get("thin_history"):
        reason += " (model trained on a thin history -- discounted)"
    return confidence, reason, {"score": score, "threshold": threshold,
                                "window": data.get("window"),
                                "thin_history": bool(data.get("thin_history"))}


def _sequence(evidence: dict) -> tuple[float, str, dict]:
    data = evidence.get("sequence")
    if not data or data.get("surprisal") is None:
        return 0.0, "sequence model not available", {}
    surprisal = float(data["surprisal"])
    threshold = float(data.get("threshold") or 0.0)
    if surprisal <= threshold:
        return 0.0, f"sequence expected (surprisal {surprisal:.3f})", {}
    confidence = _clamp((surprisal - threshold) / max(threshold or 1.0, 1e-6))
    if not data.get("evaluated", True):
        confidence *= UNEVALUATED_DISCOUNT
    return confidence, f"unexpected event sequence (surprisal {surprisal:.3f})", dict(data)


def _rules(evidence: dict) -> tuple[float, str, dict]:
    """The deterministic layer. Each rule that fired is a fact, so this saturates fast."""
    data = evidence.get("rules") or {}
    counts = {level: int(data.get(level, 0)) for level in ("high", "medium", "low")}
    if not any(counts.values()):
        return 0.0, "no rule signals", {}
    # Highest severity sets the floor; additional hits add a little, saturating at 1.
    confidence = max(RULE_CONFIDENCE[level] for level, n in counts.items() if n)
    extra = sum(counts.values()) - 1
    confidence = _clamp(confidence + 0.08 * extra)
    parts = [f"{n} {level}" for level, n in counts.items() if n]
    return confidence, "rule signals: " + ", ".join(parts), {
        **counts, "kinds": (data.get("kinds") or [])[:12]}


def _process(evidence: dict) -> tuple[float, str, dict]:
    data = evidence.get("process") or {}
    reasons = data.get("reasons") or []
    if not reasons:
        return 0.0, "no process-behaviour flags", {}
    confidence = _clamp(0.45 + 0.25 * (len(reasons) - 1))
    return confidence, "; ".join(str(r) for r in reasons[:4]), {
        "process": data.get("process"), "reasons": reasons[:6],
        "signature": data.get("signature")}


def _network(evidence: dict) -> tuple[float, str, dict]:
    data = evidence.get("network") or {}
    novel = list(data.get("novel_dests") or [])
    uncommon = list(data.get("uncommon_ports") or [])
    uploads = int(data.get("possible_uploads") or 0)
    if not (novel or uncommon or uploads):
        return 0.0, "nothing unusual about the network activity", {}
    confidence = _clamp(0.3 * bool(novel) + 0.25 * bool(uncommon) + 0.45 * bool(uploads)
                        + 0.05 * (len(novel) - 1 if novel else 0))
    parts = []
    if novel:
        parts.append(f"{len(novel)} first-contact destination(s): " + ", ".join(novel[:3]))
    if uncommon:
        parts.append(f"unusual port(s): " + ", ".join(str(p) for p in uncommon[:4]))
    if uploads:
        parts.append(f"{uploads} possible upload(s)")
    return confidence, "; ".join(parts), {"novel_dests": novel[:8],
                                          "uncommon_ports": uncommon[:8],
                                          "possible_uploads": uploads}


_SCORERS = {
    "malware": _malware,
    "rules": _rules,
    "behaviour": _behaviour,
    "process": _process,
    "sequence": _sequence,
    "network": _network,
}


def fuse(evidence: dict) -> RiskScore:
    """Combine whatever evidence exists into a 0-100 score.

    `evidence` may contain any subset of the component keys; anything absent contributes
    nothing and is reported as absent with a reason.
    """
    components = []
    for name, (weight, label) in WEIGHTS.items():
        confidence, detail, extra = _SCORERS[name](evidence)
        component = Component(name=name, label=label, weight=weight,
                              confidence=confidence, points=weight * confidence,
                              present=confidence > 0, detail=detail, evidence=extra)
        components.append(component)

    total = sum(c.points for c in components)
    score = int(round(min(total, 100.0)))
    # `solo` is reported so the explainer can say "only one signal fired". No arithmetic
    # cap is applied or needed: the weights are chosen so the largest single component (40)
    # sits well below the CRITICAL floor (75) -- see the invariant in config.py.
    # Exactly one, not "at most one": with zero signals there is nothing to qualify, and
    # saying "only one signal fired" about an empty score would be nonsense.
    solo = sum(1 for c in components if c.present) == 1
    components.sort(key=lambda c: (-c.points, c.name))
    return RiskScore(score=score, band=band(score), components=components, capped=solo)
