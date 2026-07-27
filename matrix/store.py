"""SQLite event store + append-only CSV history + snapshot diffing.

One wide `events` table on purpose: every collector writes the same shape, so the
dashboard, the filters and the CSV export are all one code path.
"""
from __future__ import annotations

import csv
import json
import sqlite3
import threading
from datetime import datetime, timedelta, timezone
from pathlib import Path

from . import config, rules

FIELDS = (
    "ts_utc", "source", "kind", "severity", "confidence",
    "pid", "process_name", "process_path",
    "path", "dest_host", "dest_ip", "dest_port", "bytes", "url", "detail",
)

SCHEMA = """
CREATE TABLE IF NOT EXISTS events (
  id           INTEGER PRIMARY KEY,
  ts_utc       TEXT NOT NULL,
  source       TEXT NOT NULL,
  kind         TEXT NOT NULL,
  severity     TEXT NOT NULL,
  confidence   TEXT NOT NULL DEFAULT 'exact',
  pid          INTEGER,
  process_name TEXT,
  process_path TEXT,
  path         TEXT,
  dest_host    TEXT,
  dest_ip      TEXT,
  dest_port    INTEGER,
  bytes        INTEGER,
  url          TEXT,
  detail       TEXT
);
CREATE INDEX IF NOT EXISTS ix_events_ts       ON events(ts_utc DESC);
CREATE INDEX IF NOT EXISTS ix_events_source   ON events(source);
CREATE INDEX IF NOT EXISTS ix_events_severity ON events(severity);

CREATE TABLE IF NOT EXISTS snapshots (
  kind       TEXT NOT NULL,
  key        TEXT NOT NULL,
  value      TEXT,
  first_seen TEXT,
  last_seen  TEXT,
  PRIMARY KEY (kind, key)
);

-- Model output. One table for every model rather than ml_predictions + ml_anomalies:
-- the columns are identical and `target` distinguishes them, which keeps the dashboard,
-- the cache and the risk engine on one code path.
-- The unique index IS the prediction cache: (target_key, model, version).
CREATE TABLE IF NOT EXISTS ml_predictions (
  id             INTEGER PRIMARY KEY,
  ts_utc         TEXT NOT NULL,
  event_id       INTEGER,          -- events.id when a prediction is about one event
  target         TEXT NOT NULL,    -- 'file' | 'window' | 'sequence'
  target_key     TEXT NOT NULL,    -- sha256 for files, window/sequence key otherwise
  model_name     TEXT NOT NULL,
  model_version  TEXT NOT NULL,
  score          REAL,             -- probability or anomaly score, model-defined
  classification TEXT,             -- 'benign' | 'likely_malicious' | 'anomalous' | ...
  reasons        TEXT,             -- JSON: the evidence the explainer renders
  latency_ms     REAL
);
CREATE UNIQUE INDEX IF NOT EXISTS ux_ml_pred
  ON ml_predictions(target_key, model_name, model_version);
CREATE INDEX IF NOT EXISTS ix_ml_pred_ts    ON ml_predictions(ts_utc DESC);
CREATE INDEX IF NOT EXISTS ix_ml_pred_model ON ml_predictions(model_name);
"""


def now_iso() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="seconds")


class Store:
    def __init__(self, db_path=None, history_dir=None):
        self.db_path = str(db_path or config.DB_PATH)
        self.history_dir = history_dir or config.HISTORY_DIR
        self.history_dir.mkdir(parents=True, exist_ok=True)
        Path(self.db_path).parent.mkdir(parents=True, exist_ok=True)
        # ponytail: one lock for all DB access. Event rate is tens/sec at worst; swap for
        # per-thread connections + WAL readers only if the dashboard ever feels blocked.
        self._lock = threading.RLock()
        self._db = sqlite3.connect(self.db_path, check_same_thread=False)
        self._db.row_factory = sqlite3.Row
        self._db.execute("PRAGMA journal_mode=WAL")
        self._db.executescript(SCHEMA)
        self._db.commit()
        self._csv_month = None
        self._csv_fh = None
        self._csv_writer = None
        self._listeners: list = []
        self.paused = False

    # ---------- writing ----------

    def subscribe(self, fn) -> None:
        """fn(row_dict) is called after every insert. Used by the notifier."""
        self._listeners.append(fn)

    def add_event(self, source: str, kind: str, *, severity=None, confidence="exact",
                  detail=None, notify=True, **kw) -> dict | None:
        """Insert one event, mirror it to CSV, fan out to listeners. None if paused.

        notify=False still records the event but skips listeners -- used when importing
        pre-existing history, which must not produce a burst of toasts about the past.
        """
        if self.paused:
            return None
        row = {f: None for f in FIELDS}
        row.update(
            ts_utc=kw.pop("ts_utc", None) or now_iso(),
            source=source,
            kind=kind,
            severity=severity or rules.severity_for(source, kind),
            confidence=confidence,
            detail=json.dumps(detail, default=str) if isinstance(detail, (dict, list)) else detail,
        )
        for k, v in kw.items():
            if k in row:
                row[k] = v
        with self._lock:
            cur = self._db.execute(
                f"INSERT INTO events ({','.join(FIELDS)}) VALUES ({','.join('?' * len(FIELDS))})",
                [row[f] for f in FIELDS],
            )
            self._db.commit()
            row["id"] = cur.lastrowid
            self._write_csv(row)
        if notify:
            for fn in self._listeners:
                try:
                    fn(row)
                except Exception:
                    pass  # a broken listener must never lose the event
        return row

    # ---------- persistent key/value state ----------

    def get_state(self, kind: str, key: str, default=None):
        with self._lock:
            row = self._db.execute(
                "SELECT value FROM snapshots WHERE kind=? AND key=?", (kind, key)).fetchone()
        return row["value"] if row else default

    def set_state(self, kind: str, key: str, value) -> None:
        ts = now_iso()
        with self._lock:
            self._db.execute(
                "INSERT INTO snapshots (kind,key,value,first_seen,last_seen) "
                "VALUES (?,?,?,?,?) ON CONFLICT(kind,key) DO UPDATE "
                "SET value=excluded.value, last_seen=excluded.last_seen",
                (kind, key, str(value), ts, ts))
            self._db.commit()

    def get_meta(self, key: str, default=None):
        return self.get_state("meta", key, default)

    def set_meta(self, key: str, value) -> None:
        self.set_state("meta", key, value)

    def remember(self, namespace: str, key: str) -> bool:
        """Record (namespace, key) as seen. True only the first time it is ever seen.

        This is how "has this process ever contacted this host before" is answered without
        scanning history on every connection.
        """
        ts = now_iso()
        with self._lock:
            cur = self._db.execute(
                "INSERT OR IGNORE INTO snapshots (kind,key,value,first_seen,last_seen) "
                "VALUES (?,?,'',?,?)", (f"seen:{namespace}", key, ts, ts))
            self._db.commit()
            return cur.rowcount == 1

    def _write_csv(self, row: dict) -> None:
        """Append to history/matrix-YYYY-MM.csv, flushed per row.

        Flushing every row costs a syscall and buys an audit trail that survives an
        uncleanly killed process -- which is exactly the scenario this tool exists for.
        """
        month = row["ts_utc"][:7]
        if month != self._csv_month:
            if self._csv_fh:
                self._csv_fh.close()
            path = self.history_dir / f"matrix-{month}.csv"
            new = not path.exists()
            self._csv_fh = path.open("a", newline="", encoding="utf-8")
            self._csv_writer = csv.writer(self._csv_fh)
            if new:
                self._csv_writer.writerow(("id",) + FIELDS)
            self._csv_month = month
        self._csv_writer.writerow([row.get("id")] + [row[f] for f in FIELDS])
        self._csv_fh.flush()

    # ---------- snapshot diffing (persistence / devices / processes) ----------

    def snapshot_diff(self, kind: str, current: dict[str, str]) -> tuple[list, list]:
        """Compare `current` against the last stored snapshot for `kind`.

        Returns (added, removed) as lists of (key, value). The very first call for a
        kind records a baseline and returns nothing -- otherwise every existing startup
        entry on your machine would alert once on first launch.
        """
        ts = now_iso()
        with self._lock:
            prior = {
                r["key"]: r["value"]
                for r in self._db.execute("SELECT key, value FROM snapshots WHERE kind=?", (kind,))
            }
            self._db.execute("DELETE FROM snapshots WHERE kind=?", (kind,))
            self._db.executemany(
                "INSERT INTO snapshots (kind,key,value,first_seen,last_seen) VALUES (?,?,?,?,?)",
                [(kind, k, v, ts, ts) for k, v in current.items()],
            )
            self._db.commit()
        if not prior:
            return [], []
        added = [(k, v) for k, v in current.items() if k not in prior]
        removed = [(k, v) for k, v in prior.items() if k not in current]
        changed = [(k, f"{prior[k]} -> {v}") for k, v in current.items()
                   if k in prior and prior[k] != v]
        return added + changed, removed

    # ---------- reading ----------

    def query(self, *, source=None, severity=None, kind=None, q=None, since=None,
              limit=200, offset=0) -> list[dict]:
        sql = "SELECT * FROM events WHERE 1=1"
        args: list = []
        for col, val in (("source", source), ("severity", severity), ("kind", kind)):
            if not val:
                continue
            parts = [p for p in str(val).split(",") if p]  # "persistence,devices,procs"
            if not parts:
                continue  # e.g. source="," -- would render an invalid empty IN ()
            sql += f" AND {col} IN ({','.join('?' * len(parts))})"
            args += parts
        if since:
            sql += " AND ts_utc >= ?"
            args.append(since)
        if q:
            sql += (" AND (path LIKE ? OR url LIKE ? OR dest_host LIKE ?"
                    " OR process_name LIKE ? OR detail LIKE ?)")
            args += [f"%{q}%"] * 5
        sql += " ORDER BY id DESC LIMIT ? OFFSET ?"
        args += [min(int(limit), 5000), int(offset)]
        with self._lock:
            return [dict(r) for r in self._db.execute(sql, args)]

    def stats(self) -> dict:
        day_ago = (datetime.now(timezone.utc) - timedelta(days=1)).isoformat(timespec="seconds")
        with self._lock:
            def rows(sql, *a):
                return [dict(r) for r in self._db.execute(sql, a)]

            return {
                "total": rows("SELECT COUNT(*) c FROM events")[0]["c"],
                "by_source": rows(
                    "SELECT source, COUNT(*) c FROM events WHERE ts_utc>=? "
                    "GROUP BY source ORDER BY c DESC", day_ago),
                "by_severity": rows(
                    "SELECT severity, COUNT(*) c FROM events WHERE ts_utc>=? "
                    "GROUP BY severity", day_ago),
                "hourly": rows(
                    "SELECT substr(ts_utc,1,13) h, COUNT(*) c FROM events WHERE ts_utc>=? "
                    "GROUP BY h ORDER BY h", day_ago),
                "top_dests": rows(
                    "SELECT COALESCE(dest_host, dest_ip) host, COUNT(*) c, "
                    "MAX(ts_utc) last FROM events WHERE dest_ip IS NOT NULL AND ts_utc>=? "
                    "GROUP BY host ORDER BY c DESC LIMIT 10", day_ago),
                "alerts": rows(
                    "SELECT * FROM events WHERE severity='high' ORDER BY id DESC LIMIT 10"),
            }

    def state_count(self, kind: str) -> int:
        with self._lock:
            return self._db.execute(
                "SELECT COUNT(*) c FROM snapshots WHERE kind=?", (kind,)).fetchone()["c"]

    def count(self, **eq) -> int:
        """COUNT(*) with equality filters on known columns. Unknown keys are ignored."""
        cols = [k for k in eq if k in FIELDS]
        sql = "SELECT COUNT(*) c FROM events"
        if cols:
            sql += " WHERE " + " AND ".join(f"{c}=?" for c in cols)
        with self._lock:
            return self._db.execute(sql, [eq[c] for c in cols]).fetchone()["c"]

    def counts_by_hour(self, hour_key: str) -> dict[str, int]:
        """Event counts per source for one UTC hour, e.g. hour_key='2026-07-26T14'."""
        with self._lock:
            return {r["source"]: r["c"] for r in self._db.execute(
                "SELECT source, COUNT(*) c FROM events WHERE substr(ts_utc,1,13)=? "
                "GROUP BY source", (hour_key,))}

    def events_in_window(self, start_iso: str, end_iso: str) -> list[dict]:
        """Events in [start, end). Excludes 'system' so the monitor's own bookkeeping
        never becomes a feature of the behaviour being modelled."""
        with self._lock:
            return [dict(r) for r in self._db.execute(
                "SELECT * FROM events WHERE ts_utc >= ? AND ts_utc < ? "
                "AND source != 'system' ORDER BY ts_utc", (start_iso, end_iso))]

    def first_event_ts(self) -> str | None:
        with self._lock:
            return self._db.execute("SELECT MIN(ts_utc) t FROM events").fetchone()["t"]

    # ---------- ML predictions ----------

    def ml_cached(self, target_key: str, model_name: str, model_version: str) -> dict | None:
        """The prediction cache. Re-analysing the same executable with the same model
        version is pure waste; a new model version is a cache miss by construction."""
        with self._lock:
            row = self._db.execute(
                "SELECT * FROM ml_predictions WHERE target_key=? AND model_name=? "
                "AND model_version=?", (target_key, model_name, model_version)).fetchone()
        return dict(row) if row else None

    def ml_save(self, *, target: str, target_key: str, model_name: str, model_version: str,
                score=None, classification=None, reasons=None, event_id=None,
                latency_ms=None) -> dict:
        row = dict(ts_utc=now_iso(), event_id=event_id, target=target, target_key=target_key,
                   model_name=model_name, model_version=model_version, score=score,
                   classification=classification, latency_ms=latency_ms,
                   reasons=json.dumps(reasons, default=str)
                   if isinstance(reasons, (dict, list)) else reasons)
        with self._lock:
            cur = self._db.execute(
                "INSERT INTO ml_predictions "
                "(ts_utc,event_id,target,target_key,model_name,model_version,score,"
                " classification,reasons,latency_ms) VALUES (?,?,?,?,?,?,?,?,?,?) "
                "ON CONFLICT(target_key,model_name,model_version) DO UPDATE SET "
                " ts_utc=excluded.ts_utc, score=excluded.score, "
                " classification=excluded.classification, reasons=excluded.reasons, "
                " latency_ms=excluded.latency_ms",
                [row[k] for k in ("ts_utc", "event_id", "target", "target_key", "model_name",
                                  "model_version", "score", "classification", "reasons",
                                  "latency_ms")])
            self._db.commit()
            row["id"] = cur.lastrowid
        return row

    def ml_recent(self, limit: int = 100, model_name: str | None = None) -> list[dict]:
        sql = "SELECT * FROM ml_predictions"
        args: list = []
        if model_name:
            sql += " WHERE model_name=?"
            args.append(model_name)
        sql += " ORDER BY id DESC LIMIT ?"
        args.append(min(int(limit), 2000))
        with self._lock:
            return [dict(r) for r in self._db.execute(sql, args)]

    def ml_counts(self) -> dict:
        """Headline numbers for the AI overview cards. All derived, none stored."""
        with self._lock:
            def scalar(sql, *a):
                return self._db.execute(sql, a).fetchone()[0]

            return {
                "predictions": scalar("SELECT COUNT(*) FROM ml_predictions"),
                "files_analyzed": scalar(
                    "SELECT COUNT(DISTINCT target_key) FROM ml_predictions WHERE target='file'"),
                "malicious": scalar(
                    "SELECT COUNT(*) FROM ml_predictions WHERE target='file' "
                    "AND classification IN ('likely_malicious','malicious')"),
                "anomalies": scalar(
                    "SELECT COUNT(*) FROM ml_predictions WHERE target IN ('window','sequence') "
                    "AND classification='anomalous'"),
                "by_model": {r["model_name"]: r["c"] for r in self._db.execute(
                    "SELECT model_name, COUNT(*) c FROM ml_predictions GROUP BY model_name")},
            }

    def prune(self, days: int) -> int:
        cutoff = (datetime.now(timezone.utc) - timedelta(days=days)).isoformat(timespec="seconds")
        with self._lock:
            n = self._db.execute("DELETE FROM events WHERE ts_utc < ?", (cutoff,)).rowcount
            self._db.commit()
        return n

    def close(self) -> None:
        with self._lock:
            if self._csv_fh:
                self._csv_fh.close()
            self._db.close()
