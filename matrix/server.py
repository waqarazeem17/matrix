"""Loopback-only dashboard server.

ponytail: stdlib ThreadingHTTPServer with the page polling every 2s. Five read endpoints
and a CSV download do not justify FastAPI+uvicorn+starlette+pydantic. If live push ever
actually matters, that's the upgrade -- not before.
"""
from __future__ import annotations

import csv
import io
import json
import mimetypes
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs, urlparse

import psutil

from . import config, rules, startup, store as store_mod

START_TIME = time.time()


class Handler(BaseHTTPRequestHandler):
    server_version = "Matrix"
    ctx: dict = {}

    def log_message(self, *args):
        pass  # the dashboard polls constantly; stdout spam is not information

    # ---- helpers ----

    def _json(self, obj, code=200):
        body = json.dumps(obj, default=str).encode()
        self.send_response(code)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def _guard(self) -> bool:
        """Loopback bind plus a Host check, so a hostile page can't DNS-rebind onto us."""
        host = (self.headers.get("Host") or "").split(":")[0].lower()
        if host in ("127.0.0.1", "localhost", "[::1]", "::1", ""):
            return True
        self.send_error(403, "loopback only")
        return False

    def _filters(self, qs: dict) -> dict:
        """Query params come from the URL bar, so nothing here may raise on junk input."""
        def one(key):
            return (qs.get(key) or [None])[0]

        def num(key, default):
            try:
                return max(0, int(one(key)))
            except (TypeError, ValueError):
                return default

        return dict(source=one("source"), severity=one("severity"), kind=one("kind"),
                    q=one("q"), since=one("since"),
                    limit=num("limit", 200), offset=num("offset", 0))

    # ---- routing ----

    def do_GET(self):
        if not self._guard():
            return
        url = urlparse(self.path)
        qs = parse_qs(url.query)
        store = self.ctx["store"]

        if url.path in ("/", "/index.html"):
            return self._static("index.html")
        if url.path.startswith("/static/"):
            return self._static(url.path[len("/static/"):])
        if url.path == "/api/events":
            return self._json(store.query(**self._filters(qs)))
        if url.path == "/api/stats":
            return self._json(store.stats())
        if url.path == "/api/state":
            return self._json(self._state())
        if url.path == "/api/export.csv":
            return self._export(store.query(**{**self._filters(qs), "limit": 50000}))
        if url.path == "/api/settings":
            return self._json(self._settings())
        if url.path == "/api/ml/status":
            return self._json(self._ml_status())
        if url.path == "/api/assistant":
            assistant = self.ctx.get("assistant")
            return self._json(assistant.status() if assistant
                              else {"enabled": False, "tools": [], "suggestions": []})
        if url.path == "/api/ml/predictions":
            return self._json(store.ml_recent(
                limit=self._filters(qs)["limit"],
                model_name=(qs.get("model") or [None])[0]))
        if url.path == "/api/profiles":
            profiler = self.ctx.get("profiler")
            name = (qs.get("process") or [None])[0]
            if profiler is None:
                return self._json({"enabled": False, "profiles": []})
            return self._json(profiler.profile_of(name) if name else profiler.summary())
        if url.path == "/api/incidents":
            filters = self._filters(qs)
            rows = store.incidents(limit=filters["limit"] or 50,
                                   min_score=self._int(qs, "min_score", 0))
            return self._json({"incidents": [self._incident_row(r) for r in rows],
                               "stats": store.incident_stats()})
        if url.path.startswith("/api/incident/"):
            try:
                incident_id = int(url.path.rsplit("/", 1)[-1])
            except ValueError:
                return self.send_error(404)
            incident = store.incident(incident_id)
            if incident is None:
                return self.send_error(404)
            return self._json({**self._incident_row(incident),
                               "events": store.incident_events(incident_id)})
        self.send_error(404)

    @staticmethod
    def _int(qs, key, default):
        try:
            return int((qs.get(key) or [default])[0])
        except (TypeError, ValueError):
            return default

    @staticmethod
    def _incident_row(row: dict) -> dict:
        """Expand the stored JSON so the dashboard does not have to double-parse."""
        out = dict(row)
        for field in ("risk_json", "explanation"):
            raw = out.pop(field, None)
            key = "risk" if field == "risk_json" else "explanation"
            try:
                out[key] = json.loads(raw) if raw else None
            except ValueError:
                out[key] = None
        return out

    def do_POST(self):
        if not self._guard():
            return
        url = urlparse(self.path)
        store = self.ctx["store"]
        if url.path == "/api/pause":
            store.paused = not store.paused
            return self._json({"paused": store.paused})
        if url.path == "/api/settings":
            return self._save_settings(self._body())
        if url.path == "/api/assistant":
            assistant = self.ctx.get("assistant")
            if assistant is None:
                return self._json({"answer": "assistant not initialised", "rows": []})
            question = str(self._body().get("question", ""))[:500]
            try:
                return self._json(assistant.ask(question))
            except Exception as exc:   # the assistant must never take the dashboard down
                return self._json({"answer": f"assistant error: {type(exc).__name__}: {exc}",
                                   "rows": [], "tool": None})
        if url.path == "/api/ml/reload":
            # Called after a training run so Matrix picks up new artifacts without restart.
            ml = self.ctx.get("ml")
            if ml:
                ml.reload()
                worker = getattr(ml, "_worker", None)
                if worker:
                    worker.reset()   # restart the child so it loads newly trained artifacts
            return self._json(self._ml_status())
        self.send_error(404)

    def _ml_status(self) -> dict:
        ml = self.ctx.get("ml")
        if ml is None:
            return {"enabled": False, "models": [], "any_available": False,
                    "registry_error": "ML bridge not initialised", "counts": {}}
        try:
            return ml.status()
        except Exception as exc:  # the AI layer must never take the dashboard down
            return {"enabled": False, "models": [], "any_available": False,
                    "registry_error": f"{type(exc).__name__}: {exc}", "counts": {}}

    def _body(self) -> dict:
        try:
            length = min(int(self.headers.get("Content-Length") or 0), 1 << 20)
            return json.loads(self.rfile.read(length) or b"{}")
        except (ValueError, TypeError):
            return {}

    # ---- settings ----

    def _settings(self) -> dict:
        cfg = self.ctx["cfg"]
        sup = self.ctx.get("supervisor")
        analyzer = self.ctx.get("analyzer")
        return {
            "values": {k: sorted(cfg[k]) if isinstance(cfg[k], (set, list)) else cfg[k]
                       for k in config.EDITABLE if k in cfg},
            "collectors_available": config.COLLECTORS,
            "catalog": rules.catalog(),
            "running": sorted(sup.running) if sup else [],
            "analysis_warm": bool(analyzer and analyzer.warm()),
            "analysis_warmup_hours": cfg.get("analysis_warmup_hours", 24),
            "startup_enabled": startup.status() is not None,
            "startup_command": startup.command(),
            "config_path": str(config.CONFIG_PATH),
            "restart_required": [],
        }

    def _save_settings(self, payload: dict):
        cfg = self.ctx["cfg"]
        sup = self.ctx.get("supervisor")
        changes = config.coerce_editable(payload)

        # Mutating cfg in place matters: the notifier and every collector hold this same
        # dict, so severity/mute/procs_log_all take effect on the very next event.
        cfg.update(changes)
        if changes:
            config.save(changes)
        if "collectors" in changes and sup:
            sup.apply(changes["collectors"])

        # Applied BEFORE the response is built, or the returned values describe the state
        # from a moment ago and the settings tab redraws itself with a stale checkbox.
        startup_error = None
        if "startup" in payload:
            wanted = bool(payload["startup"])
            try:
                startup.set_enabled(wanted)
                # Persist the preference too, or first-run registration would silently put
                # the entry back on the next launch.
                cfg["autostart"] = wanted
                config.save({"autostart": wanted})
            except OSError as exc:
                startup_error = f"could not update startup entry: {exc}"

        result = self._settings()
        if startup_error:
            result["error"] = startup_error
        # port only binds at launch; everything else above is live
        if "port" in payload:
            result["restart_required"] = ["port"]
        self.ctx["store"].add_event(
            "system", "settings", severity="low",
            detail={"changed": sorted(changes), "startup": payload.get("startup")})
        return self._json(result)

    def _static(self, name: str):
        path = (config.WEB_DIR / name).resolve()
        if not path.is_file() or config.WEB_DIR.resolve() not in path.parents:
            return self.send_error(404)
        body = path.read_bytes()
        self.send_response(200)
        self.send_header("Content-Type", mimetypes.guess_type(name)[0] or "text/plain")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def _export(self, rows):
        buf = io.StringIO()
        writer = csv.writer(buf)
        writer.writerow(("id",) + store_mod.FIELDS)
        for r in rows:
            writer.writerow([r.get("id")] + [r.get(f) for f in store_mod.FIELDS])
        body = buf.getvalue().encode("utf-8")
        self.send_response(200)
        self.send_header("Content-Type", "text/csv")
        self.send_header("Content-Disposition", 'attachment; filename="matrix-export.csv"')
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    # psutil.net_io_counters() enumerates every adapter and costs ~9 ms (measured), which
    # the dashboard was paying every 2 seconds for a number that does not need sub-second
    # freshness. Cached across requests.
    _net_cache: tuple = (0.0, None)

    @classmethod
    def _net_io(cls):
        when, value = cls._net_cache
        if value is None or time.time() - when > 2.0:
            value = psutil.net_io_counters()
            cls._net_cache = (time.time(), value)
        return value

    def _state(self):
        io_counters = self._net_io()
        sup = self.ctx.get("supervisor")
        return {
            "paused": self.ctx["store"].paused,
            "sysmon": sup.sysmon_state if sup else {"enabled": False, "reason": "no supervisor"},
            "watch_dirs": self.ctx["cfg"]["watch_dirs"],
            "collectors": sorted(sup.running) if sup else [],
            "uptime_sec": int(time.time() - START_TIME),
            "history_dir": str(config.HISTORY_DIR),
            "net": {"sent": io_counters.bytes_sent, "recv": io_counters.bytes_recv},
        }


def serve(store, cfg, ctx_extra=None) -> ThreadingHTTPServer:
    Handler.ctx = {"store": store, "cfg": cfg, **(ctx_extra or {})}
    httpd = ThreadingHTTPServer(("127.0.0.1", cfg["port"]), Handler)
    httpd.daemon_threads = True
    threading.Thread(target=httpd.serve_forever, daemon=True, name="web").start()
    return httpd
