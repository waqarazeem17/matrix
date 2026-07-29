"""Group related events into incidents, score them, and explain them.

Five separate alerts about one PowerShell chain is five chances to shrug it off. One
incident with five events is one decision. That is the whole point of this module.

    powershell.exe starts
      -> writes updater.exe to %TEMP%
      -> the PE model flags it
      -> updater.exe connects to a host never seen before
      -> a Run key appears
    = INCIDENT, risk CRITICAL, 5 related events

Raw events are never hidden or altered: an incident points at them, and the dashboard can
expand it. Scoring and explanation come from ml/risk and ml/explain, both stdlib-only, so
this runs in-process with no ML dependencies.
"""
from __future__ import annotations

import json
import os
import threading
from datetime import datetime, timedelta, timezone

# Events notable enough to open an incident on their own.
SEEDS = {
    ("ml", "pe_malware"), ("ml", "pe_suspicious"), ("ml", "anomalous_window"),
    ("profile", "deviation"),
    ("procs", "suspicious"), ("persistence", "added"),
    ("correlate", "possible_upload"), ("analysis", "novel_destination"),
    ("analysis", "volume_spike"), ("files", "mass_delete"),
    ("files", "removable_write"), ("network", "listen_added"), ("devices", "usb_added"),
}

# An incident stops absorbing new events after this much quiet, and is closed.
IDLE_MINUTES = 15
# Cap on members, so one noisy afternoon cannot grow an unbounded incident.
MAX_EVENTS = 200


def link_keys(row: dict) -> set[str]:
    """Identifiers that could tie this event to others.

    Process name and pid are the strong links. The file path is included because the
    classic chain is "process A writes file B, then file B runs" -- without the path link
    those are two unrelated incidents.
    """
    keys = set()
    name = (row.get("process_name") or "").lower()
    if name:
        keys.add(f"proc:{name}")
    if row.get("pid"):
        keys.add(f"pid:{row['pid']}")
    for field in ("path", "process_path"):
        value = row.get(field)
        if value and not str(value).startswith("HK"):   # registry keys are not files
            keys.add(f"file:{os.path.basename(str(value)).lower()}")
    return keys


def title_for(row: dict) -> str:
    who = row.get("process_name") or os.path.basename(str(row.get("path") or "")) or "activity"
    return f"{who}: {row['source']}/{row['kind']}"


class IncidentEngine:
    """Subscribed to the store. Cheap enough to run on the insert path."""

    def __init__(self, store, cfg):
        self.store = store
        self.cfg = cfg
        self._lock = threading.RLock()
        # incident_id -> {"keys": set, "last": datetime}
        self._open: dict[int, dict] = {}
        self.stats = {"opened": 0, "attached": 0, "rescored": 0}

    @property
    def enabled(self) -> bool:
        return bool(self.cfg.get("incidents", True))

    def on_event(self, row: dict) -> None:
        if not self.enabled or not row.get("id"):
            return
        try:
            self._handle(row)
        except Exception:
            pass   # incident grouping must never break the event pipeline

    def _handle(self, row: dict) -> None:
        keys = link_keys(row)
        is_seed = (row["source"], row["kind"]) in SEEDS or row["severity"] == "high"

        with self._lock:
            self._expire()
            incident_id = self._match(keys)
            if incident_id is None:
                if not is_seed:
                    return    # ordinary activity with nothing to attach to: ignore
                incident_id = self.store.create_incident(title=title_for(row),
                                                         link_key=sorted(keys)[0] if keys else "")
                self._open[incident_id] = {"keys": set(keys), "last": self._now()}
                self.stats["opened"] += 1
            else:
                self._open[incident_id]["keys"] |= keys
                self._open[incident_id]["last"] = self._now()

            state = self._open[incident_id]
            if state.get("count", 0) >= MAX_EVENTS:
                return

        added = self.store.add_incident_event(incident_id, row["id"])
        if not added:
            return
        with self._lock:
            self._open[incident_id]["count"] = self._open[incident_id].get("count", 0) + 1
            self.stats["attached"] += 1
        self.rescore(incident_id)

    def _match(self, keys: set[str]) -> int | None:
        """An open incident sharing any link key. Most recent wins."""
        best, best_time = None, None
        for incident_id, state in self._open.items():
            if keys & state["keys"] and (best_time is None or state["last"] > best_time):
                best, best_time = incident_id, state["last"]
        return best

    def _expire(self) -> None:
        cutoff = self._now() - timedelta(minutes=IDLE_MINUTES)
        stale = [i for i, s in self._open.items() if s["last"] < cutoff]
        for incident_id in stale:
            self._open.pop(incident_id, None)
        if stale:
            self.store.close_incidents(cutoff.isoformat(timespec="seconds"))

    @staticmethod
    def _now() -> datetime:
        return datetime.now(timezone.utc)

    # ---------- scoring ----------

    def build_evidence(self, events: list[dict]) -> dict:
        """Collect what is actually known about these events. Nothing is inferred here."""
        evidence: dict = {}
        rules = {"high": 0, "medium": 0, "low": 0, "kinds": []}
        novel_dests, uncommon_ports, uploads = [], [], 0
        process_reasons, process_name, signature = [], None, None

        for event in events:
            rules[event["severity"]] = rules.get(event["severity"], 0) + 1
            kind = f"{event['source']}/{event['kind']}"
            if kind not in rules["kinds"]:
                rules["kinds"].append(kind)
            detail = self._detail(event)

            if event["source"] == "analysis" and event["kind"] == "novel_destination":
                host = event.get("dest_host") or event.get("dest_ip")
                if host and host not in novel_dests:
                    novel_dests.append(host)
            if event["source"] == "correlate" and event["kind"] == "possible_upload":
                uploads += 1
            if event.get("dest_port") and int(event["dest_port"]) not in (80, 443, 53, 123):
                if int(event["dest_port"]) not in uncommon_ports:
                    uncommon_ports.append(int(event["dest_port"]))
            if event["source"] == "profile" and event["kind"] == "deviation":
                process_name = process_name or detail.get("process")
                for deviation in detail.get("deviations") or []:
                    why = deviation.get("why")
                    if why and why not in process_reasons:
                        process_reasons.append(why)

            if event["source"] == "procs" and event["kind"] == "suspicious":
                process_name = event.get("process_name")
                signature = detail.get("signature")
                for reason in detail.get("reasons") or []:
                    if reason not in process_reasons:
                        process_reasons.append(reason)

            # The PE model's verdict, looked up from ml_predictions by hash.
            if event["source"] == "ml" and detail.get("sha256"):
                cached = self.store.ml_cached(detail["sha256"], "EMBER-LightGBM",
                                              str(detail.get("model", "1.0")).split("v")[-1])
                reasons = {}
                if cached and cached.get("reasons"):
                    try:
                        reasons = json.loads(cached["reasons"])
                    except ValueError:
                        reasons = {}
                current = evidence.get("malware") or {}
                probability = detail.get("malware_probability")
                if probability is not None and probability >= (current.get("probability") or -1):
                    evidence["malware"] = {
                        "probability": probability,
                        "threshold": detail.get("threshold"),
                        "classification": event["kind"].replace("pe_", "likely_")
                        if event["kind"] == "pe_malware" else "suspicious",
                        "evaluated": detail.get("evaluated", True),
                        "sha256": detail.get("sha256"),
                        "path": event.get("path"),
                        "top_features": reasons.get("top_features") or [],
                    }

            if event["source"] == "ml" and event["kind"] == "anomalous_sequence":
                evidence["sequence"] = {
                    "surprisal": detail.get("surprisal"),
                    "threshold": detail.get("threshold"),
                    "observed": detail.get("observed"),
                    "expected": detail.get("expected"),
                    "evaluated": not detail.get("shadow_mode", True),
                }

            if event["source"] == "ml" and event["kind"] == "anomalous_window":
                evidence["behaviour"] = {
                    "score": detail.get("score"), "threshold": detail.get("threshold"),
                    "window": detail.get("window"),
                    "thin_history": detail.get("shadow_mode") or detail.get("thin_history"),
                    "evaluated": True,
                }

        evidence["rules"] = rules
        if novel_dests or uncommon_ports or uploads:
            evidence["network"] = {"novel_dests": novel_dests,
                                   "uncommon_ports": uncommon_ports,
                                   "possible_uploads": uploads}
        if process_reasons:
            evidence["process"] = {"process": process_name, "reasons": process_reasons,
                                   "signature": signature}
        return evidence

    def rescore(self, incident_id: int) -> dict | None:
        """Re-fuse the whole incident. Called whenever a member is added."""
        try:
            from ml.explain.explainer import explain
            from ml.risk.scorer import fuse
        except Exception:
            return None

        events = self.store.incident_events(incident_id)
        if not events:
            return None
        evidence = self.build_evidence(events)
        risk = fuse(evidence)
        explanation = explain(risk, context={
            "incident_id": incident_id, "events": len(events),
            "first": events[0]["ts_utc"], "last": events[-1]["ts_utc"],
            "chain": [f"{e['source']}/{e['kind']}" for e in events][:12],
        })
        self.store.update_incident_risk(
            incident_id, score=risk.score, band=risk.band,
            risk_json=json.dumps(risk.as_dict(), default=str),
            explanation=json.dumps(explanation, default=str))
        self.stats["rescored"] += 1
        return {"risk": risk.as_dict(), "explanation": explanation}

    @staticmethod
    def _detail(row: dict) -> dict:
        raw = row.get("detail")
        if not raw or not isinstance(raw, str) or not raw.startswith("{"):
            return {}
        try:
            parsed = json.loads(raw)
            return parsed if isinstance(parsed, dict) else {}
        except ValueError:
            return {}

    def status(self) -> dict:
        with self._lock:
            return {"enabled": self.enabled, "open": len(self._open),
                    "stats": dict(self.stats), **self.store.incident_stats()}
