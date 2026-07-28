"""Turn a fused risk score into plain-English reasons. Stdlib only.

Hard rule: **every line must trace to a value in the evidence.** No template that fires
without data behind it, no "this looks suspicious" filler, no invented motives. If a
component contributed nothing, it is either omitted or listed under what was *not* found --
saying "no PE was analysed" is honest and useful; implying one was analysed and came back
clean is not.

There is no language model here and there does not need to be one. The explanation is a
rendering of the evidence, which is what makes it trustworthy.
"""
from __future__ import annotations

from ..risk.scorer import RiskScore

BAND_SUMMARY = {
    "CRITICAL": "Several independent signals agree that this is dangerous.",
    "HIGH": "Multiple signals point the same way; worth investigating now.",
    "MEDIUM": "Something unusual happened. Probably benign, but not routine.",
    "LOW": "Nothing here departs much from normal for this machine.",
}


def _malware_lines(evidence: dict) -> list[str]:
    lines = []
    probability = evidence.get("probability")
    if probability is None:
        return lines
    classification = evidence.get("classification") or "scored"
    lines.append(f"The PE malware model rates this executable {probability:.1%} malicious "
                 f"({classification}), against its operating threshold of "
                 f"{float(evidence.get('threshold', 0.5)):.3f}.")
    features = evidence.get("top_features") or []
    if features:
        towards = [f for f in features
                   if str(f.get("direction", "")).endswith("malicious")][:3]
        if towards:
            names = ", ".join(f["feature"] for f in towards)
            lines.append(f"The features pushing that verdict hardest were {names} "
                         f"(from the model's own per-file contributions, not a generic "
                         f"importance ranking).")
    if evidence.get("sha256"):
        lines.append(f"SHA256 {evidence['sha256'][:32]}... -- analysed statically on this "
                     f"machine; the file was never executed and never uploaded anywhere.")
    return lines


def _behaviour_lines(evidence: dict) -> list[str]:
    score, threshold = evidence.get("score"), evidence.get("threshold")
    if score is None:
        return []
    lines = [f"This 5-minute window scored {score:+.4f} where anything below "
             f"{float(threshold):+.4f} is unusual for this machine."]
    if evidence.get("thin_history"):
        lines.append("That model was trained on very little history, so its opinion is "
                     "heavily discounted here and it cannot raise severity on its own.")
    return lines


def _rules_lines(evidence: dict) -> list[str]:
    parts = [f"{evidence[level]} {level}-severity" for level in ("high", "medium", "low")
             if evidence.get(level)]
    if not parts:
        return []
    lines = [f"Matrix's deterministic rules fired {', '.join(parts)} - these are recorded "
             f"facts, not model output."]
    kinds = evidence.get("kinds") or []
    if kinds:
        lines.append("Specifically: " + ", ".join(kinds[:8]) + ".")
    return lines


def _process_lines(evidence: dict) -> list[str]:
    reasons = evidence.get("reasons") or []
    if not reasons:
        return []
    name = evidence.get("process") or "the process"
    lines = [f"{name} was flagged because " + "; ".join(str(r) for r in reasons[:4]) + "."]
    if evidence.get("signature") in ("unsigned", "untrusted"):
        lines.append(f"Its Authenticode signature is {evidence['signature']}.")
    return lines


def _network_lines(evidence: dict) -> list[str]:
    lines = []
    novel = evidence.get("novel_dests") or []
    if novel:
        lines.append("Contacted destination(s) never seen from this machine before: "
                     + ", ".join(novel[:4]) + ".")
    ports = evidence.get("uncommon_ports") or []
    if ports:
        lines.append("Used port(s) a desktop rarely talks to: "
                     + ", ".join(str(p) for p in ports[:5]) + ".")
    if evidence.get("possible_uploads"):
        lines.append(f"{evidence['possible_uploads']} possible upload(s) were correlated by "
                     f"timing. That correlation is inferred, not observed - Windows does "
                     f"not expose which file went to which host.")
    return lines


def _sequence_lines(evidence: dict) -> list[str]:
    surprisal = evidence.get("surprisal")
    if surprisal is None:
        return []
    return [f"The sequence model found this order of events unexpected "
            f"(surprisal {float(surprisal):.3f})."]


_RENDERERS = {
    "malware": _malware_lines,
    "behaviour": _behaviour_lines,
    "rules": _rules_lines,
    "process": _process_lines,
    "network": _network_lines,
    "sequence": _sequence_lines,
}


def explain(risk: RiskScore, *, context: dict | None = None) -> dict:
    """Grounded explanation of a risk score.

    Returns a summary line, the reasons (each tied to real evidence), the per-component
    breakdown, and an explicit list of what was NOT available -- so a low score is never
    mistaken for "everything was checked and came back clean".
    """
    reasons, absent = [], []
    for component in risk.components:
        if component.present:
            reasons.extend(_RENDERERS[component.name](component.evidence))
        else:
            absent.append({"component": component.name, "label": component.label,
                           "reason": component.detail})

    summary = f"{risk.band} - {risk.score}/100. {BAND_SUMMARY.get(risk.band, '')}".strip()
    if risk.capped:
        reasons.append("Only one signal fired. The weights are set so that a single "
                       "model's confidence, however high, cannot on its own reach "
                       "CRITICAL - that needs corroboration.")

    breakdown = [{"label": c.label, "points": round(c.points, 1), "of": c.weight,
                  "confidence": round(c.confidence, 3), "detail": c.detail}
                 for c in risk.components if c.present]

    return {
        "summary": summary,
        "score": risk.score,
        "band": risk.band,
        "reasons": reasons or ["Nothing in this incident departed from normal."],
        "breakdown": breakdown,
        "not_available": absent,
        "context": context or {},
    }


def render_text(explanation: dict) -> str:
    """Plain-text form, for the CLI and for copy-pasting into a report."""
    lines = [explanation["summary"], ""]
    lines += [f"  - {r}" for r in explanation["reasons"]]
    if explanation["breakdown"]:
        lines += ["", "Contributions:"]
        lines += [f"  {b['label']:24} {b['points']:5.1f} / {b['of']:<3}  {b['detail']}"
                  for b in explanation["breakdown"]]
    if explanation["not_available"]:
        lines += ["", "Not available:"]
        lines += [f"  {a['label']:24} {a['reason']}" for a in explanation["not_available"]]
    return "\n".join(lines)
