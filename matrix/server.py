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

from . import config, store as store_mod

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
        self.send_error(404)

    def do_POST(self):
        if not self._guard():
            return
        url = urlparse(self.path)
        store = self.ctx["store"]
        if url.path == "/api/pause":
            store.paused = not store.paused
            return self._json({"paused": store.paused})
        self.send_error(404)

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

    def _state(self):
        io_counters = psutil.net_io_counters()
        return {
            "paused": self.ctx["store"].paused,
            "sysmon": self.ctx.get("sysmon", {"enabled": False, "reason": "not started"}),
            "watch_dirs": self.ctx["cfg"]["watch_dirs"],
            "collectors": self.ctx.get("collectors", []),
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
