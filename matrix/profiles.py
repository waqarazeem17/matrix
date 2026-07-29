"""Per-process behaviour profiles: what is normal for THIS program on THIS machine.

    powershell.exe normally: launched by explorer, runs from System32, talks to nothing,
                             active 09:00-18:00
    powershell.exe now:      launched by winword.exe, running from %TEMP%, port 4444, 03:00

Learned, not configured. Every dimension is a set of things a process has been observed
doing, plus a count of how often it has been observed at all. A deviation is a member that
has never appeared before -- once the profile is mature enough for "never" to mean anything.

Deliberately does NOT profile destinations: analyze.py already owns per-process destination
novelty and writes `analysis/novel_destination`. This adds the dimensions that were missing
-- parent, execution location, port, and time of day -- rather than computing novelty twice
under two names.

No model, no training step, no dependencies. Set membership over the event stream.
"""
from __future__ import annotations

import json
import os
import threading
from datetime import datetime, timezone

# Dimensions learned per process. Each maps to a set of observed values.
DIMENSIONS = ("parent", "location", "port", "hour", "day")

# Ports so common they say nothing about a process's habits.
BORING_PORTS = frozenset({80, 443, 53, 123, 22, 587, 993, 995, 465, 8080, 8443, 3478, 0})

# Processes where a deviation is worth more attention: script hosts and shells are the
# usual vehicle for "living off the land", so their habits are the most informative.
HIGH_VALUE = frozenset({
    "powershell.exe", "pwsh.exe", "cmd.exe", "wscript.exe", "cscript.exe", "mshta.exe",
    "rundll32.exe", "regsvr32.exe", "certutil.exe", "bitsadmin.exe", "curl.exe",
    "wget.exe", "explorer.exe", "python.exe", "node.exe", "java.exe",
})


def _hour_of(ts: str) -> str:
    try:
        return datetime.fromisoformat(str(ts).replace("Z", "+00:00")).strftime("%H")
    except ValueError:
        return datetime.now(timezone.utc).strftime("%H")


def _day_of(ts: str) -> str:
    try:
        return datetime.fromisoformat(str(ts).replace("Z", "+00:00")).strftime("%Y-%m-%d")
    except ValueError:
        return datetime.now(timezone.utc).strftime("%Y-%m-%d")


def _detail(row: dict) -> dict:
    raw = row.get("detail")
    if not raw or not isinstance(raw, str) or not raw.startswith("{"):
        return {}
    try:
        parsed = json.loads(raw)
        return parsed if isinstance(parsed, dict) else {}
    except ValueError:
        return {}


class ProcessProfiler:
    """Subscribed to the store. Set lookups in memory, one DB write per genuinely new fact."""

    def __init__(self, store, cfg):
        self.store = store
        self.cfg = cfg
        self._lock = threading.RLock()
        self._cache: dict[str, dict] = {}     # process -> {dimension: set, "count": int}
        self.stats = {"observed": 0, "deviations": 0, "profiles": 0}

    @property
    def enabled(self) -> bool:
        return bool(self.cfg.get("profiles", True))

    @property
    def min_observations(self) -> int:
        """Below this, "never seen before" only means "not seen yet"."""
        return int(self.cfg.get("profile_min_observations", 50))

    @property
    def min_hours(self) -> int:
        """A profile that has only seen one time of day cannot judge an odd hour."""
        return int(self.cfg.get("profile_min_hours", 6))

    @property
    def min_days(self) -> int:
        """Hour deviations need a daily rhythm to deviate FROM.

        Without this, a profile crosses the maturity line mid-morning and then reports
        every remaining hour of its first day as unprecedented -- which is true and
        useless. Several days of coverage is what makes "never at 03:00" mean something.
        """
        return int(self.cfg.get("profile_min_days", 3))

    # ---- profile storage ----

    def _profile(self, name: str) -> dict:
        """Load once from snapshots, then operate in memory."""
        if name not in self._cache:
            profile = {d: set() for d in DIMENSIONS}
            for dimension in DIMENSIONS:
                profile[dimension] = set(
                    self.store.state_keys(f"seen:prof:{dimension}:{name}"))
            try:
                profile["count"] = int(self.store.get_state("profile_count", name, 0) or 0)
            except (TypeError, ValueError):
                profile["count"] = 0
            self._cache[name] = profile
            self.stats["profiles"] = len(self._cache)
        return self._cache[name]

    def _record(self, name: str, dimension: str, value: str) -> bool:
        """True when this value is genuinely new for this process."""
        profile = self._profile(name)
        if value in profile[dimension]:
            return False
        profile[dimension].add(value)
        # remember() is the authority; the in-memory set is just a read cache in front.
        return self.store.remember(f"prof:{dimension}:{name}", value)

    def mature(self, name: str) -> bool:
        profile = self._profile(name)
        return (profile["count"] >= self.min_observations
                and len(profile["hour"]) >= self.min_hours)

    # ---- observation ----

    def on_event(self, row: dict) -> None:
        if not self.enabled:
            return
        try:
            self._observe(row)
        except Exception:
            pass   # profiling must never break the event pipeline

    def _observe(self, row: dict) -> None:
        name = (row.get("process_name") or "").lower()
        if not name or row.get("source") in ("system", "ml", "profile"):
            return

        with self._lock:
            profile = self._profile(name)
            mature = self.mature(name)
            profile["count"] += 1
            self.stats["observed"] += 1
            # The count decides maturity, so losing it on restart resets a profile's
            # judgement to zero. Persisted every 10 observations rather than every 25, and
            # flush() writes the remainder at shutdown -- the sets themselves are already
            # durable because remember() writes them as they are learned.
            if profile["count"] % 10 == 0:
                self.store.set_state("profile_count", name, profile["count"])

            deviations = []
            detail = _detail(row)

            day = _day_of(row.get("ts_utc"))
            self._record(name, "day", day)

            hour = _hour_of(row.get("ts_utc"))
            new_hour = self._record(name, "hour", hour)
            # Judged against days already observed, not counting today: on the first day
            # every hour is new by definition.
            knows_rhythm = len(profile["day"]) > self.min_days
            if new_hour and mature and knows_rhythm:
                deviations.append(("hour", hour,
                                   f"first time {name} has been active at {hour}:00 UTC"))

            parent = str(detail.get("parent") or "").lower()
            if parent:
                parent = os.path.basename(parent)
                if self._record(name, "parent", parent) and mature:
                    deviations.append(("parent", parent,
                                       f"{name} has never been launched by {parent} before"))

            exe = row.get("process_path")
            if exe:
                location = os.path.dirname(str(exe)).lower()
                if self._record(name, "location", location) and mature:
                    deviations.append(("location", location,
                                       f"{name} has never run from {location} before"))

            port = row.get("dest_port")
            if port and int(port) not in BORING_PORTS:
                if self._record(name, "port", str(port)) and mature:
                    deviations.append(("port", str(port),
                                       f"{name} has never used port {port} before"))

        if deviations:
            self._report(name, row, deviations)

    def flush(self) -> None:
        """Persist observation counts. Called at shutdown so nothing is lost mid-interval."""
        with self._lock:
            for name, profile in self._cache.items():
                try:
                    self.store.set_state("profile_count", name, profile["count"])
                except Exception:
                    pass

    def _report(self, name: str, row: dict, deviations: list) -> None:
        self.stats["deviations"] += 1
        profile = self._profile(name)
        # A deviation is the moment the count matters most, so persist it here too.
        self.store.set_state("profile_count", name, profile["count"])
        # Several dimensions deviating at once is the interesting case -- one alone is
        # usually a program doing something ordinary for the first time.
        high_value = name in HIGH_VALUE
        severity = "high" if (len(deviations) >= 2 and high_value) else \
                   ("medium" if len(deviations) >= 2 or high_value else "low")
        self.store.add_event(
            "profile", "deviation", severity=severity, confidence="exact",
            pid=row.get("pid"), process_name=row.get("process_name"),
            process_path=row.get("process_path"), path=row.get("path"),
            dest_host=row.get("dest_host"), dest_ip=row.get("dest_ip"),
            dest_port=row.get("dest_port"),
            detail={
                "process": name,
                "high_value": high_value,
                "deviations": [{"dimension": d, "value": v, "why": why}
                               for d, v, why in deviations],
                "observations": profile["count"],
                "known": {d: sorted(profile[d])[:12] for d in DIMENSIONS if d != "day"},
                "days_observed": len(profile["day"]),
                "triggered_by": f"{row['source']}/{row['kind']}",
            })

    # ---- reporting ----

    def profile_of(self, name: str) -> dict:
        name = name.lower()
        with self._lock:
            profile = self._profile(name)
            return {
                "process": name,
                "observations": profile["count"],
                "mature": self.mature(name),
                "high_value": name in HIGH_VALUE,
                "days_observed": len(profile["day"]),
                "knows_daily_rhythm": len(profile["day"]) > self.min_days,
                **{d: sorted(profile[d]) for d in DIMENSIONS if d != "day"},
            }

    def summary(self, limit: int = 40) -> dict:
        with self._lock:
            rows = [self.profile_of(n) for n in self._cache]
        rows.sort(key=lambda r: -r["observations"])
        return {
            "enabled": self.enabled,
            "min_observations": self.min_observations,
            "min_hours": self.min_hours,
            "stats": dict(self.stats),
            "mature": sum(1 for r in rows if r["mature"]),
            "profiles": rows[:limit],
        }
