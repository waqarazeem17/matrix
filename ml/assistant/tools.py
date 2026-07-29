"""The assistant's tool catalog and its router. Stdlib only.

Each tool is: a name, patterns that route a question to it, a retrieval function, and a
renderer that turns retrieved facts into an answer.

The renderer is deliberately not a language model. Every question in the spec
("what happened in the last hour", "which processes behaved unusually", "why is the risk
score high") has a factual answer that can be composed from a query result, and composing
it directly means the answer cannot drift from the data. A model, when configured, gets
these same facts and may rewrite the prose -- it never gets to choose the facts.

Routing is keyword scoring, not classification. It is transparent, debuggable, and when it
is unsure it says so and lists what it can answer, which is far better than confidently
running the wrong query.
"""
from __future__ import annotations

import json
import re

from . import retrieval


def _plural(n, one, many=None) -> str:
    return f"{n} {one if n == 1 else (many or one + 's')}"


def _time_words(hours: float) -> str:
    if hours <= 1:
        return "the last hour"
    if hours < 24:
        return f"the last {int(hours)} hours"
    if hours <= 24:
        return "the last day"
    return f"the last {int(hours / 24)} days"


# ---------- renderers ----------

def render_recent(f, data) -> list[str]:
    if not f["total_events"]:
        return [f"Nothing was recorded in {_time_words(f['hours'])}."]
    lines = [f"{_plural(f['total_events'], 'event')} in {_time_words(f['hours'])}: "
             + ", ".join(f"{v} {k}" for k, v in f["by_source"].items()) + "."]
    if f["high"] or f["medium"]:
        lines.append(f"Of those, {f['high']} high severity and {f['medium']} medium.")
    else:
        lines.append("Nothing above low severity.")
    if f["processes"]:
        lines.append("Busiest processes: " + ", ".join(f["processes"][:5]) + ".")
    return lines


def render_high_risk(f, data) -> list[str]:
    if not f["high_events"] and not f["high_incidents"]:
        return [f"No high-severity events and no high-risk incidents in "
                f"{_time_words(f['hours'])}."]
    lines = [f"{_plural(f['high_events'], 'high-severity event')} in "
             f"{_time_words(f['hours'])}."]
    if f["kinds"]:
        lines.append("Types: " + ", ".join(f["kinds"]) + ".")
    if f["high_incidents"]:
        lines.append(f"{_plural(f['high_incidents'], 'incident')} scored HIGH or CRITICAL.")
        for incident in data.get("incidents", [])[:3]:
            lines.append(f"  #{incident['id']} {incident['title']} - "
                         f"{incident['risk_score']}/100 {incident['risk_band']}, "
                         f"{incident['event_count']} events.")
    return lines


def render_unusual(f, data) -> list[str]:
    lines = []
    if f["suspicious_processes"]:
        lines.append("Processes flagged by the deterministic rules: "
                     + ", ".join(f["suspicious_processes"]) + ".")
    if f.get("profile_deviations"):
        lines.append("Programs doing something they have never done on this machine: "
                     + "; ".join(f["profile_deviations"][:4]) + ".")
    if f.get("first_contact"):
        lines.append("Contacted for the first time ever: "
                     + "; ".join(f["first_contact"][:6]) + ".")
    elif f["first_contact_processes"]:
        lines.append("Processes that contacted a destination for the first time: "
                     + ", ".join(f["first_contact_processes"]) + ".")
    if f.get("flagged_by_pe_model"):
        lines.append("Executables the PE malware model flagged: "
                     + ", ".join(p.rsplit("\\", 1)[-1] for p in f["flagged_by_pe_model"][:5])
                     + ".")
    if f.get("behaviour_anomalies"):
        n = f["behaviour_anomalies"]
        lines.append(f"The behaviour models scored {n} window{'' if n == 1 else 's'} or "
                     f"sequence{'' if n == 1 else 's'} as anomalous. Both are trained on very "
                     f"little history and run in shadow mode, so treat that count as noise "
                     f"until they have days of data behind them.")
    if not lines:
        lines.append(f"Nothing behaved unusually in {_time_words(f['hours'])} - no "
                     "suspicious processes, no first-contact destinations, no flagged "
                     "executables.")
    if f["busiest"]:
        lines.append("Most active processes: "
                     + ", ".join(f"{k} ({v})" for k, v in list(f["busiest"].items())[:5]) + ".")
    return lines


def render_incident(f, data) -> list[str]:
    if f.get("error"):
        return [f["error"]]
    if not f.get("id"):
        return ["No incidents have been recorded yet."]
    incident = data.get("incident") or {}
    lines = [f"Incident #{f['id']}: {f['title'] if 'title' in f else incident.get('title','')} "
             f"- {f['risk_score']}/100 {f['risk_band']}, "
             f"{_plural(f['event_count'] if 'event_count' in f else incident.get('event_count', 0), 'event')}."]
    if f.get("chain"):
        lines.append("Chain: " + " -> ".join(f["chain"][:10]) + ".")
    # The explanation was produced by ml/explain at incident time, from the same evidence.
    try:
        explanation = json.loads(incident.get("explanation") or "{}")
    except ValueError:
        explanation = {}
    for reason in (explanation.get("reasons") or [])[:6]:
        lines.append(f"  - {reason}")
    absent = explanation.get("not_available") or []
    if absent:
        lines.append("Not checked: " + ", ".join(a["label"] for a in absent)
                     + " - so this score is not a clean bill of health.")
    return lines


def render_event(f, data) -> list[str]:
    if f.get("error"):
        return [f["error"]]
    lines = [f"Event #{f['id']} is a {f['type']} recorded at {f['when']}, "
             f"severity {f['severity']}, confidence {f['confidence']}."]
    if f.get("process"):
        lines.append(f"Process: {f['process']}.")
    if f.get("path"):
        lines.append(f"Path: {f['path']}.")
    if f.get("destination"):
        lines.append(f"Destination: {f['destination']}.")
    if f.get("detail"):
        lines.append(f"Recorded detail: {str(f['detail'])[:300]}")
    if f.get("model_predictions"):
        lines.append(f"{_plural(f['model_predictions'], 'model prediction')} attached.")
    if f.get("incident_id"):
        lines.append(f"It belongs to incident #{f['incident_id']}, which carries the full "
                     f"risk breakdown.")
    else:
        lines.append("It is not part of any incident.")
    return lines


def render_compare(f, data) -> list[str]:
    today, yday = f["today"], f["yesterday_same_hours"]
    delta = today["total"] - yday["total"]
    direction = "more" if delta > 0 else ("fewer" if delta < 0 else "the same number of")
    lines = [f"So far today ({f['elapsed_hours']}h in): {today['total']} events, "
             f"versus {yday['total']} over the same hours yesterday - "
             f"{abs(delta)} {direction}."]
    lines.append(f"High severity: {today.get('high', 0)} today vs {yday.get('high', 0)} "
                 f"yesterday.")
    moved = [f"{k} {v:+d}" for k, v in f["change_by_source"].items() if v]
    if moved:
        lines.append("Biggest changes by source: " + ", ".join(moved[:6]) + ".")
    return lines


def render_downloads(f, data) -> list[str]:
    if not f["count"]:
        return [f"No downloads recorded in {_time_words(f['hours'])}."]
    lines = [f"{_plural(f['count'], 'download')} in {_time_words(f['hours'])}."]
    if f["hosts"]:
        lines.append("From: " + ", ".join(f["hosts"][:8]) + ".")
    return lines


def render_destinations(f, data) -> list[str]:
    lines = []
    if f["top"]:
        lines.append("Most contacted hosts in " + _time_words(f["hours"]) + ": "
                     + ", ".join(f"{k} ({v})" for k, v in list(f["top"].items())[:6]) + ".")
    else:
        lines.append(f"No named destinations recorded in {_time_words(f['hours'])}.")
    if f["first_contact"]:
        lines.append("Contacted for the first time ever: "
                     + ", ".join(f["first_contact"][:6]) + ".")
    return lines


def render_models(f, data) -> list[str]:
    if not f.get("models"):
        return ["The AI layer is not reporting any models."]
    lines = [f"AI is {'enabled' if f['enabled'] else 'disabled'}"
             + (", in shadow mode (predictions recorded but severity unchanged)."
                if f.get("shadow_mode") else ".")]
    for model in f["models"]:
        if model["available"]:
            metrics = model.get("metrics") or {}
            headline = ", ".join(f"{k} {v}" for k, v in list(metrics.items())[:3]) \
                if metrics else "not evaluated"
            lines.append(f"  {model['name']}: {model['status']} - {headline}")
        else:
            lines.append(f"  {model['name']}: unavailable - {model.get('reason')}")
    counts = f.get("counts") or {}
    if counts:
        lines.append(f"{counts.get('files_analyzed', 0)} files analysed, "
                     f"{counts.get('malicious', 0)} flagged malicious.")
    return lines


def render_search(f, data) -> list[str]:
    if not f["matches"]:
        return [f"Nothing matching {f['query']!r} in {_time_words(f['hours'])}."]
    return [f"{_plural(f['matches'], 'event')} matching {f['query']!r} in "
            f"{_time_words(f['hours'])}. The matching rows are listed below."]


# ---------- catalog ----------

TOOLS = {
    "recent_activity": {
        "description": "What happened on this PC recently",
        "patterns": ["what happened", "last hour", "recent", "activity", "going on",
                     "past hour", "summary", "summarise", "summarize", "today"],
        "fetch": lambda store, ctx, p: retrieval.recent_activity(store, p.get("hours", 1.0)),
        "render": render_recent,
    },
    "high_risk": {
        "description": "High-risk events and incidents",
        "patterns": ["high risk", "high-risk", "risky", "dangerous", "critical",
                     "severe", "high severity", "alerts", "threats"],
        "fetch": lambda store, ctx, p: retrieval.high_risk(store, p.get("hours", 24.0)),
        "render": render_high_risk,
    },
    "unusual_processes": {
        "description": "Processes that behaved unusually",
        "patterns": ["unusual", "weird", "strange", "suspicious", "abnormal", "odd",
                     "behaved", "behaviour", "behavior", "anomal"],
        "fetch": lambda store, ctx, p: retrieval.unusual_processes(store, p.get("hours", 24.0)),
        "render": render_unusual,
    },
    "latest_incident": {
        "description": "Summary of the most recent incident",
        "patterns": ["latest incident", "last incident", "recent incident",
                     "summarise the", "summarize the", "incident"],
        "fetch": lambda store, ctx, p: (retrieval.explain_incident(store, p["incident_id"])
                                        if p.get("incident_id")
                                        else retrieval.latest_incident(store)),
        "render": render_incident,
    },
    "explain_event": {
        "description": "Why a specific event was flagged",
        "patterns": ["why was", "why did", "why is", "explain", "reason", "flagged",
                     "risk score high"],
        "fetch": lambda store, ctx, p: (retrieval.explain_event(store, p["event_id"])
                                        if p.get("event_id")
                                        else retrieval.latest_incident(store)),
        "render": lambda f, d: (render_event(f, d) if "type" in f else render_incident(f, d)),
    },
    "compare_days": {
        "description": "Today compared with yesterday",
        "patterns": ["compare", "yesterday", "changed", "difference", "versus", "vs",
                     "more than", "trend"],
        "fetch": lambda store, ctx, p: retrieval.compare_days(store),
        "render": render_compare,
    },
    "downloads": {
        "description": "Recent downloads",
        "patterns": ["download", "downloaded", "got from the internet"],
        "fetch": lambda store, ctx, p: retrieval.downloads(store, p.get("hours", 24.0)),
        "render": render_downloads,
    },
    "destinations": {
        "description": "Where this machine has been connecting",
        "patterns": ["destination", "connect", "network", "host", "server", "ip",
                     "where", "outbound", "upload", "sent"],
        "fetch": lambda store, ctx, p: retrieval.destinations(store, p.get("hours", 24.0)),
        "render": render_destinations,
    },
    "model_status": {
        "description": "Which AI models are active and how they scored",
        "patterns": ["model", "ai status", "accuracy", "trained", "ember", "isolation",
                     "deeplog", "machine learning"],
        "fetch": lambda store, ctx, p: retrieval.model_status(store, ctx.get("ml")),
        "render": render_models,
    },
}

# Time expressions -> hours. Longest match wins, so "last 2 days" beats "day".
_TIME = [
    (re.compile(r"last\s+(\d+)\s*hour"), lambda m: float(m.group(1))),
    (re.compile(r"last\s+(\d+)\s*day"), lambda m: float(m.group(1)) * 24),
    (re.compile(r"last\s+(\d+)\s*week"), lambda m: float(m.group(1)) * 168),
    (re.compile(r"\bpast\s+hour\b|\blast\s+hour\b"), lambda m: 1.0),
    (re.compile(r"\btoday\b|\blast\s+day\b|\b24\s*h"), lambda m: 24.0),
    (re.compile(r"\bthis\s+week\b|\blast\s+week\b"), lambda m: 168.0),
]


def extract_params(question: str) -> dict:
    q = question.lower()
    params: dict = {}
    for pattern, convert in _TIME:
        match = pattern.search(q)
        if match:
            params["hours"] = convert(match)
            break
    incident = re.search(r"incident\s*#?(\d+)", q)
    if incident:
        params["incident_id"] = int(incident.group(1))
    event = re.search(r"event\s*#?(\d+)", q)
    if event:
        params["event_id"] = int(event.group(1))
    return params


def route(question: str) -> tuple[str | None, float, dict]:
    """(tool name, confidence 0..1, params). None when nothing matches well enough."""
    q = (question or "").lower().strip()
    if not q:
        return None, 0.0, {}
    params = extract_params(q)

    scores: dict[str, float] = {}
    for name, tool in TOOLS.items():
        hits = [p for p in tool["patterns"] if p in q]
        if hits:
            # Longer matched phrases are stronger evidence than a single common word.
            scores[name] = sum(len(h) for h in hits) / max(len(q), 1) + 0.1 * len(hits)

    # An explicit id is a much stronger signal than any keyword.
    if params.get("incident_id"):
        scores["latest_incident"] = scores.get("latest_incident", 0) + 1.0
    if params.get("event_id"):
        scores["explain_event"] = scores.get("explain_event", 0) + 1.0

    if not scores:
        return None, 0.0, params
    best = max(scores, key=scores.get)
    return best, min(1.0, scores[best]), params
