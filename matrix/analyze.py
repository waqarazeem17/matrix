"""Behavioural analysis over the events Matrix has already recorded.

Two signals, both plain statistics over the existing SQLite history -- no dependencies, no
model, no training step:

  1. Destination novelty -- the first time a given process contacts a given destination.
  2. Volume baselining   -- an hour-of-day EWMA per source, so "400 file writes at 03:00"
                            is measured against what 03:00 normally looks like on this PC.

Both are deliberately slow to start. Novelty needs a profile before it can call anything
novel, and an hour-of-day baseline needs several days before it means much; alerting from
an empty baseline would just mean alerting on everything for the first week. The warm-up
gates below are the honest version of that, not timidity.
"""
from __future__ import annotations

import json
from datetime import datetime, timedelta, timezone
from math import sqrt

from . import rules
from .collectors import Poller

HOUR_FMT = "%Y-%m-%dT%H"
EWMA_ALPHA = 0.3
# A source that is normally dead must not get a zero-width threshold, or a single event
# in a quiet hour reads as an infinite-sigma anomaly.
STD_FLOOR = 3.0
MAX_CATCHUP_HOURS = 48    # after downtime, don't grind through months of history
MAX_WINDOW_CATCHUP = 60     # 5-minute windows per poll: 5 hours of catch-up
MAX_SEQUENCE_CATCHUP = 500  # events scored per poll, so a backlog cannot stall us

# Sources whose volume is either self-referential or not behavioural.
SKIP_SOURCES = {"analysis", "system"}


def _hour_key(dt: datetime) -> str:
    return dt.strftime(HOUR_FMT)


def _shift_hour(hour_key: str, hours: int) -> str:
    dt = datetime.strptime(hour_key, HOUR_FMT).replace(tzinfo=timezone.utc)
    return _hour_key(dt + timedelta(hours=hours))


class Analyzer(Poller):
    """Subscribed to the store for novelty, and polled for hourly volume checks."""

    interval = 300.0

    def __init__(self, store, cfg, worker=None):
        super().__init__(store, cfg)
        self._known_dests: dict[str, int] = {}
        self._warm = False
        self.worker = worker            # shared MLWorker, or None when the AI layer is off
        self._window_error = ""
        self._sequence_error = ""
        self.windows_scored = 0
        self.sequences_scored = 0

    @property
    def enabled(self) -> bool:
        return bool(self.cfg.get("analysis", True))

    def warm(self) -> bool:
        """True once Matrix has been collecting long enough to have a notion of 'usual'."""
        if self._warm:
            return True
        first = self.store.first_event_ts()
        if not first:
            return False
        age = datetime.now(timezone.utc) - datetime.fromisoformat(first)
        self._warm = age >= timedelta(hours=self.cfg.get("analysis_warmup_hours", 24))
        return self._warm

    # ---------- 1. destination novelty ----------

    def on_event(self, row: dict) -> None:
        if self.enabled and (row["source"], row["kind"]) in rules.Correlator.CONN_KINDS:
            self._check_destination(row)

    def _check_destination(self, row: dict) -> None:
        name = row.get("process_name")
        if not name or name.lower() in rules.NOISY_DEST_PROCS:
            return
        dest = rules.dest_key(row.get("dest_host"), row.get("dest_ip"))
        if not dest:
            return

        namespace = f"dest:{name.lower()}"
        known = self._known_dests.get(namespace)
        if known is None:
            known = self.store.state_count(f"seen:{namespace}")
        first_time = self.store.remember(namespace, dest)
        self._known_dests[namespace] = known + (1 if first_time else 0)

        # `known` is the count *before* this destination, i.e. how well we knew this
        # process's habits at the moment it did something new.
        if not first_time or not self.warm():
            return
        if known < self.cfg.get("novelty_min_dests", 5):
            return  # too new to have habits worth deviating from
        self.store.add_event(
            "analysis", "novel_destination",
            pid=row.get("pid"), process_name=name, process_path=row.get("process_path"),
            dest_host=row.get("dest_host"), dest_ip=row.get("dest_ip"),
            dest_port=row.get("dest_port"),
            detail=(f"{name} contacted {dest} for the first time; "
                    f"{known} other destinations known for it"),
        )

    # ---------- 2. hour-of-day volume baselining ----------

    def poll(self) -> None:
        if not self.enabled:
            return
        self.windows_scored += self.score_windows()
        self.sequences_scored += self.score_sequence()
        current = _hour_key(datetime.now(timezone.utc))
        last = self.store.get_meta("analysis_hour")
        if not last:
            # Start from the previous hour: the current one is still filling up, and
            # history before now was recorded under who-knows-what settings.
            self.store.set_meta("analysis_hour", _shift_hour(current, -1))
            return
        hour = _shift_hour(last, 1)
        for _ in range(MAX_CATCHUP_HOURS):
            if hour >= current:  # lexical compare is chronological for this format
                break
            self._check_hour(hour)
            self.store.set_meta("analysis_hour", hour)
            hour = _shift_hour(hour, 1)

    def _check_hour(self, hour_key: str) -> None:
        counts = self.store.counts_by_hour(hour_key)
        hour_of_day = hour_key[-2:]
        sigma = float(self.cfg.get("spike_sigma", 4.0))
        floor = int(self.cfg.get("spike_min_events", 30))
        min_hours = int(self.cfg.get("spike_min_hours", 5))

        # Iterate every known source, not just the ones with events: an hour with zero
        # file activity is information, and dropping it biases the mean upward.
        for source in sorted(set(rules.catalog()) - SKIP_SOURCES):
            observed = counts.get(source, 0)
            key = f"{source}|{hour_of_day}"
            state = self._baseline(key)
            n, mean, var = state["n"], state["mean"], state["var"]

            if n >= min_hours and observed >= floor:
                std = max(sqrt(max(var, 0.0)), STD_FLOOR)
                threshold = mean + sigma * std
                if observed > threshold:
                    self.store.add_event(
                        "analysis", "volume_spike",
                        detail=(f"{source}: {observed} events in the {hour_of_day}:00 UTC "
                                f"hour, versus a usual {mean:.1f} (+/-{std:.1f}) "
                                f"over {n} days"),
                    )

            # EWMA after the check, so an anomaly is judged against the old normal.
            if n == 0:
                new_mean, new_var = float(observed), 0.0
            else:
                new_mean = mean + EWMA_ALPHA * (observed - mean)
                new_var = (1 - EWMA_ALPHA) * var + EWMA_ALPHA * (observed - new_mean) ** 2
            self.store.set_state("baseline", key, json.dumps(
                {"n": n + 1, "mean": new_mean, "var": new_var}))

    # ---------- 3. behavioural window scoring (IsolationForest) ----------

    def score_windows(self) -> int:
        """Score every 5-minute window that has closed since the last pass.

        Feature vectors are built HERE, by ml.anomaly.features -- the same module the
        training matrix was built with. Only the scaling and the forest live in the ML
        worker, so there is no second implementation of the featuriser to drift.
        """
        if not self.enabled or self.worker is None:
            return 0
        try:
            from ml.anomaly.features import (WINDOW_MINUTES, to_vector, window_features,
                                             window_key)
        except Exception as exc:
            self._window_error = f"{type(exc).__name__}: {exc}"
            return 0

        now = datetime.now(timezone.utc)
        # Never score the window still in progress: it would look artificially quiet.
        closed = now - timedelta(minutes=WINDOW_MINUTES)
        last = self.store.get_meta("anomaly_window")
        if not last:
            self.store.set_meta("anomaly_window", window_key(closed))
            return 0

        scored = 0
        cursor = datetime.strptime(last, "%Y-%m-%dT%H:%M").replace(tzinfo=timezone.utc)
        for _ in range(MAX_WINDOW_CATCHUP):
            cursor += timedelta(minutes=WINDOW_MINUTES)
            if cursor > closed:
                break
            key = window_key(cursor)
            events = self.store.events_in_window(
                cursor.isoformat(timespec="seconds"),
                (cursor + timedelta(minutes=WINDOW_MINUTES)).isoformat(timespec="seconds"))
            try:
                vector = to_vector(window_features(events, when=cursor))
            except Exception as exc:
                self._window_error = f"featurise {key}: {exc}"
                break
            result = self.worker.request({"task": "window", "vector": vector, "key": key},
                                         timeout=60.0)
            self.store.set_meta("anomaly_window", key)
            if result is None or result.get("error"):
                self._window_error = (result or {}).get("error", self.worker.error)
                break
            scored += 1
            self._record_window(key, result, events)
        return scored

    def _record_window(self, key: str, result: dict, events: list) -> None:
        self.store.ml_save(
            target="window", target_key=key, model_name="IsolationForest",
            model_version=str(result.get("model_version", "1.0")),
            score=result.get("score"), classification=result.get("classification"),
            latency_ms=result.get("latency_ms"),
            reasons={"threshold": result.get("threshold"), "events": len(events),
                     "thin_history": result.get("thin_history"),
                     "evaluated": result.get("evaluated"),
                     "top_sources": sorted({e["source"] for e in events})})
        if not result.get("anomalous"):
            return
        if result.get("thin_history"):
            return   # same reasoning as the sequence model: kept in ml_predictions only
        # Shadow mode is the default and it means exactly this: record and display, but do
        # not let an unvalidated model raise severity.
        shadow = bool(self.cfg.get("ml_shadow_mode", True))
        self.store.add_event(
            "ml", "anomalous_window",
            severity="low" if shadow else "medium",
            confidence="inferred",
            detail={"window": key, "score": result.get("score"),
                    "threshold": result.get("threshold"), "events": len(events),
                    "shadow_mode": shadow,
                    "note": ("recorded only -- shadow mode" if shadow
                             else "unusual for this machine"),
                    "sources": sorted({e["source"] for e in events})})

    # ---------- 4. sequence surprisal (DeepLog) ----------

    def score_sequence(self) -> int:
        """Score the most recent events as a next-event prediction problem.

        Matrix tokenises here with ml.sequence.sequences (stdlib-only) and sends token ids
        to the worker, so the sequence the model scores is built by the same code that
        built its training set.
        """
        if not self.enabled or self.worker is None:
            return 0
        try:
            from ml.sequence.sequences import WINDOW, encode
        except Exception as exc:
            self._sequence_error = f"{type(exc).__name__}: {exc}"
            return 0

        last_id = int(self.store.get_meta("sequence_event_id", 0) or 0)
        events = self.store.events_after(last_id, limit=MAX_SEQUENCE_CATCHUP)
        if not events:
            return 0
        # Context comes from before the new events, so the first new event is scored
        # against real history rather than against padding.
        context_rows = self.store.events_before(events[0]["id"], limit=WINDOW)
        tokens = encode(context_rows + events)
        if len(tokens) <= WINDOW:
            self.store.set_meta("sequence_event_id", events[-1]["id"])
            return 0

        scored = 0
        offset = len(encode(context_rows))
        for i in range(max(offset, WINDOW), len(tokens)):
            result = self.worker.request(
                {"task": "sequence", "tokens": tokens[i - WINDOW:i], "actual": tokens[i]},
                timeout=60.0)
            if result is None or result.get("error"):
                self._sequence_error = (result or {}).get("error", self.worker.error)
                break
            scored += 1
            if result.get("anomalous"):
                self._record_sequence(result, events, i - offset)
        self.store.set_meta("sequence_event_id", events[-1]["id"])
        return scored

    def _record_sequence(self, result: dict, events: list, index: int) -> None:
        event = events[index] if 0 <= index < len(events) else events[-1]
        key = f"seq:{event['id']}"
        self.store.ml_save(
            target="sequence", target_key=key, model_name="DeepLog",
            model_version=str(result.get("model_version", "1.0")),
            score=result.get("surprisal"), classification=result.get("classification"),
            event_id=event["id"], latency_ms=result.get("latency_ms"),
            reasons={"observed": result.get("observed"),
                     "expected": result.get("expected"),
                     "threshold": result.get("threshold"),
                     "in_top_k": result.get("in_top_k"),
                     "thin_history": result.get("thin_history")})
        shadow = bool(self.cfg.get("ml_shadow_mode", True)) or result.get("thin_history")
        # A model trained on a thin history flags a large fraction of everything. Measured:
        # ml/anomalous_sequence was 48% of ALL events in the database, for a signal the
        # dashboard already tells you to ignore. The prediction is kept in ml_predictions
        # so the AI page still shows it; it just stops flooding the event stream and the
        # CSV archive until the model is trained on enough data to be worth reading.
        if result.get("thin_history"):
            return
        self.store.add_event(
            "ml", "anomalous_sequence",
            severity="low" if shadow else "medium", confidence="inferred",
            pid=event.get("pid"), process_name=event.get("process_name"),
            path=event.get("path"),
            detail={"observed": result.get("observed"),
                    "expected": result.get("expected"),
                    "surprisal": result.get("surprisal"),
                    "threshold": result.get("threshold"),
                    "shadow_mode": shadow,
                    "note": ("recorded only -- shadow mode" if shadow
                             else "unexpected ordering of events")})

    def _baseline(self, key: str) -> dict:
        raw = self.store.get_state("baseline", key)
        if not raw:
            return {"n": 0, "mean": 0.0, "var": 0.0}
        try:
            return json.loads(raw)
        except ValueError:
            return {"n": 0, "mean": 0.0, "var": 0.0}
