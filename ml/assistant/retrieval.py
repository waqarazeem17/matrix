"""Deterministic retrieval over Matrix's own data. Stdlib only, no model involved.

This is the layer that makes the assistant trustworthy. Every answer is built from rows
returned by these functions -- real events, real incidents, real model output. A language
model, when one is configured at all, only rewords what comes out of here; it is never
given the ability to query, invent, or extrapolate.

Each function returns {"facts": ..., "rows": [...]} so the dashboard can show the evidence
next to the answer and you can check it yourself.
"""
from __future__ import annotations

from datetime import datetime, timedelta, timezone


def _detail(row: dict) -> dict:
    import json
    raw = row.get("detail")
    if not raw or not isinstance(raw, str) or not raw.startswith("{"):
        return {}
    try:
        return json.loads(raw)
    except ValueError:
        return {}


def _since(hours: float) -> str:
    return (datetime.now(timezone.utc) - timedelta(hours=hours)).isoformat(timespec="seconds")


def _window(days_ago: int) -> tuple[str, str]:
    """UTC day boundaries, days_ago=0 meaning today."""
    now = datetime.now(timezone.utc)
    start = (now - timedelta(days=days_ago)).replace(hour=0, minute=0, second=0, microsecond=0)
    return start.isoformat(timespec="seconds"), (start + timedelta(days=1)).isoformat(timespec="seconds")


def recent_activity(store, hours: float = 1.0) -> dict:
    since = _since(hours)
    rows = store.query(since=since, limit=500)
    by_source = store.count_by("source", since)
    by_severity = {r["value"]: r["c"] for r in store.count_by("severity", since)}
    notable = [r for r in rows if r["severity"] in ("medium", "high")][:15]
    return {
        "facts": {
            "hours": hours, "total_events": len(rows),
            "by_source": {r["value"]: r["c"] for r in by_source},
            "high": by_severity.get("high", 0), "medium": by_severity.get("medium", 0),
            "low": by_severity.get("low", 0),
            "processes": [r["value"] for r in store.count_by("process_name", since, 8)],
        },
        "rows": notable,
    }


def high_risk(store, hours: float = 24.0) -> dict:
    since = _since(hours)
    events = store.query(severity="high", since=since, limit=100)
    incidents = [i for i in store.incidents(limit=50)
                 if (i.get("risk_band") in ("HIGH", "CRITICAL"))]
    return {
        "facts": {"hours": hours, "high_events": len(events),
                  "high_incidents": len(incidents),
                  "kinds": sorted({f"{e['source']}/{e['kind']}" for e in events})},
        "rows": events[:20],
        "incidents": incidents[:10],
    }


def unusual_processes(store, hours: float = 24.0) -> dict:
    since = _since(hours)
    suspicious = store.query(source="procs", kind="suspicious", since=since, limit=50)
    novel = store.query(source="analysis", kind="novel_destination", since=since, limit=50)
    # Only the PE model's own verdicts. `source="ml"` also carries anomalous_window and
    # anomalous_sequence rows, whose `path` is whatever triggered them -- attributing those
    # to the malware model would tell you a PDF was scanned as an executable.
    malware = [e for e in store.query(source="ml", since=since, limit=100)
               if e["kind"] in ("pe_malware", "pe_suspicious")]
    anomalies = [e for e in store.query(source="ml", since=since, limit=100)
                 if e["kind"] in ("anomalous_window", "anomalous_sequence")]
    deviations = store.query(source="profile", kind="deviation", since=since, limit=50)
    by_process = store.count_by("process_name", since, 10)
    # Name the destination, not just the process. "updater.exe contacted mega.nz for the
    # first time" is actionable; "updater.exe contacted something new" is not.
    first_contact = sorted({
        f"{e['process_name']} -> {e.get('dest_host') or e.get('dest_ip')}"
        for e in novel if e.get("process_name") and (e.get("dest_host") or e.get("dest_ip"))
    })
    return {
        "facts": {
            "hours": hours,
            "suspicious_processes": sorted({e["process_name"] for e in suspicious
                                            if e.get("process_name")}),
            "first_contact": first_contact,
            "first_contact_processes": sorted({e["process_name"] for e in novel
                                               if e.get("process_name")}),
            "flagged_by_pe_model": sorted({e.get("path") or "" for e in malware
                                           if e.get("path")}),
            "behaviour_anomalies": len(anomalies),
            "profile_deviations": sorted({
                f"{e.get('process_name')}: " + ", ".join(
                    d.get("why", "") for d in (_detail(e).get("deviations") or [])[:2])
                for e in deviations if e.get("process_name")})[:6],
            "busiest": {r["value"]: r["c"] for r in by_process},
        },
        "rows": (suspicious + novel + malware + deviations + anomalies)[:20],
    }


def latest_incident(store) -> dict:
    incidents = store.incidents(limit=1)
    if not incidents:
        return {"facts": {"incidents": 0}, "rows": []}
    incident = incidents[0]
    events = store.incident_events(incident["id"])
    return {
        "facts": {
            "id": incident["id"], "title": incident["title"],
            "risk_score": incident["risk_score"], "risk_band": incident["risk_band"],
            "event_count": incident["event_count"],
            "opened": incident["opened_utc"], "updated": incident["updated_utc"],
            "chain": [f"{e['source']}/{e['kind']}" for e in events],
        },
        "rows": events,
        "incident": incident,
    }


def explain_incident(store, incident_id: int) -> dict:
    incident = store.incident(incident_id)
    if incident is None:
        return {"facts": {"error": f"no incident #{incident_id}"}, "rows": []}
    events = store.incident_events(incident_id)
    return {
        "facts": {"id": incident_id, "risk_score": incident["risk_score"],
                  "risk_band": incident["risk_band"],
                  "chain": [f"{e['source']}/{e['kind']}" for e in events]},
        "rows": events,
        "incident": incident,
    }


def explain_event(store, event_id: int) -> dict:
    """Why one event was flagged: its own fields, its model prediction, its incident."""
    event = store.event(event_id)
    if event is None:
        return {"facts": {"error": f"no event #{event_id}"}, "rows": []}
    predictions = [p for p in store.ml_recent(limit=200) if p.get("event_id") == event_id]
    incident = store.incident_for_event(event_id)
    return {
        "facts": {
            "id": event_id, "type": f"{event['source']}/{event['kind']}",
            "severity": event["severity"], "confidence": event["confidence"],
            "when": event["ts_utc"], "process": event.get("process_name"),
            "path": event.get("path"), "destination": event.get("dest_host") or event.get("dest_ip"),
            "detail": event.get("detail"),
            "model_predictions": len(predictions),
            "incident_id": incident["id"] if incident else None,
        },
        "rows": [event] + predictions,
        "incident": incident,
    }


def compare_days(store) -> dict:
    """Today versus the same elapsed portion of yesterday."""
    today_start, _ = _window(0)
    yday_start, yday_end = _window(1)
    now = datetime.now(timezone.utc)
    elapsed = now - datetime.fromisoformat(today_start)
    # Compare like with like: 3pm today against midnight-to-3pm yesterday, not a full day.
    yday_cut = (datetime.fromisoformat(yday_start) + elapsed).isoformat(timespec="seconds")

    today = store.query(since=today_start, limit=5000)
    yesterday = [e for e in store.query(since=yday_start, limit=5000)
                 if e["ts_utc"] < yday_cut]
    def summarise(rows):
        out = {"total": len(rows), "high": 0, "medium": 0, "sources": {}}
        for row in rows:
            out[row["severity"]] = out.get(row["severity"], 0) + 1
            out["sources"][row["source"]] = out["sources"].get(row["source"], 0) + 1
        return out

    a, b = summarise(today), summarise(yesterday)
    changed = {s: a["sources"].get(s, 0) - b["sources"].get(s, 0)
               for s in set(a["sources"]) | set(b["sources"])}
    return {
        "facts": {"today": a, "yesterday_same_hours": b,
                  "elapsed_hours": round(elapsed.total_seconds() / 3600, 1),
                  "change_by_source": dict(sorted(changed.items(),
                                                  key=lambda kv: -abs(kv[1]))[:8])},
        "rows": [e for e in today if e["severity"] == "high"][:15],
    }


def downloads(store, hours: float = 24.0) -> dict:
    rows = store.query(source="downloads", since=_since(hours), limit=100)
    return {"facts": {"hours": hours, "count": len(rows),
                      "hosts": sorted({r["dest_host"] for r in rows if r.get("dest_host")})},
            "rows": rows[:20]}


def destinations(store, hours: float = 24.0) -> dict:
    since = _since(hours)
    top = store.count_by("dest_host", since, 15)
    novel = store.query(source="analysis", kind="novel_destination", since=since, limit=30)
    return {"facts": {"hours": hours,
                      "top": {r["value"]: r["c"] for r in top},
                      "first_contact": sorted({n.get("dest_host") or n.get("dest_ip")
                                               for n in novel if n.get("dest_host")
                                               or n.get("dest_ip")})},
            "rows": novel[:15]}


def model_status(store, ml=None) -> dict:
    status = {}
    if ml is not None:
        try:
            status = ml.status()
        except Exception:
            status = {}
    return {
        "facts": {
            "enabled": status.get("enabled"),
            "shadow_mode": status.get("shadow_mode"),
            "models": [{"name": m["name"], "status": m.get("status"),
                        "available": m.get("available"), "reason": m.get("reason"),
                        "evaluated": m.get("evaluated"), "metrics": m.get("metrics")}
                       for m in status.get("models", [])],
            "counts": status.get("counts", {}),
        },
        "rows": [],
    }


def search(store, text: str, hours: float = 168.0) -> dict:
    rows = store.query(q=text, since=_since(hours), limit=100)
    return {"facts": {"query": text, "hours": hours, "matches": len(rows)},
            "rows": rows[:25]}
