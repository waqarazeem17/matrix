"""Outbound connections and listening ports, via psutil polling.

Honest limits: polling every few seconds means a connection that opens and closes between
polls is missed, and Windows exposes no per-process byte counters here -- so this answers
"who talked to whom", never "how much was sent". Machine-wide throughput comes from
psutil.net_io_counters() (see server.py /api/state).
"""
from __future__ import annotations

import ipaddress
import os
import queue
import socket
import threading

import psutil

from . import Poller

SKIP_PORTS = {137, 138, 5353, 1900, 5355}  # NetBIOS/mDNS/SSDP/LLMNR chatter
LOW_PORT_MAX = 10000   # below this, a new listener is genuinely notable


def _classify(ip: str) -> str | None:
    """None means 'not worth recording'."""
    try:
        addr = ipaddress.ip_address(ip)
    except ValueError:
        return None
    if addr.is_loopback or addr.is_link_local or addr.is_multicast or addr.is_unspecified:
        return None
    return "private" if addr.is_private else "public"


class NetworkWatcher(Poller):
    interval = 3.0

    def __init__(self, store, cfg):
        super().__init__(store, cfg)
        self._seen: set = set()
        self._proc_cache: dict[int, tuple[str, str]] = {}
        self._host_cache: dict[str, str | None] = {}
        self._self_pid = os.getpid()
        # Resolve DNS off the poll thread, but before the event is written, so the DB and
        # the CSV archive both carry the hostname instead of a bare IP.
        self._pending: queue.Queue = queue.Queue(maxsize=2000)
        self._resolver = threading.Thread(target=self._resolve_loop, daemon=True,
                                          name="dns-resolver")
        self._resolver.start()

    def _proc(self, pid: int | None) -> tuple[str | None, str | None]:
        if not pid:
            return None, None
        if pid not in self._proc_cache:
            try:
                p = psutil.Process(pid)
                self._proc_cache[pid] = (p.name(), p.exe())
            except (psutil.Error, OSError):
                self._proc_cache[pid] = (None, None)
            if len(self._proc_cache) > 2000:
                self._proc_cache.clear()
        return self._proc_cache[pid]

    def _hostname(self, ip: str) -> str | None:
        if ip not in self._host_cache:
            try:
                self._host_cache[ip] = socket.gethostbyaddr(ip)[0]
            except (OSError, socket.herror):
                self._host_cache[ip] = None
        return self._host_cache[ip]

    def _resolve_loop(self) -> None:
        while True:
            info = self._pending.get()
            if info is None:
                return
            info["dest_host"] = self._hostname(info["dest_ip"])
            self.store.add_event("network", "connect", **info)

    def poll(self) -> None:
        try:
            conns = psutil.net_connections(kind="inet")
        except (psutil.AccessDenied, PermissionError):
            # Without elevation psutil can only see our own process's sockets.
            conns = []
        live, listening = set(), {}
        for c in conns:
            if c.pid == self._self_pid:
                continue
            if c.status == psutil.CONN_LISTEN and c.laddr:
                name, path = self._proc(c.pid)
                # A process on a LOW port is news -- that is where services live, and a new
                # one is worth telling you about. A process cycling HIGH ports is ordinary
                # developer tooling (java.exe alone was measured opening 8 in an hour), so
                # those key on the process instead: you hear about it once, not per port.
                key = (f"{c.laddr.port}/{name or c.pid}" if c.laddr.port < LOW_PORT_MAX
                       else f"high-port/{name or c.pid}")
                # The key deduplicates; the value still carries the ACTUAL port, because
                # "python.exe started listening" without saying where is not much use.
                listening[key] = f"{c.laddr.port}|{path or ''}"
                continue
            if not c.raddr or c.status != psutil.CONN_ESTABLISHED:
                continue
            if c.raddr.port in SKIP_PORTS:
                continue
            scope = _classify(c.raddr.ip)
            if scope is None:
                continue
            key = (c.pid, c.raddr.ip, c.raddr.port)
            live.add(key)
            if key in self._seen:
                continue
            name, path = self._proc(c.pid)
            info = dict(pid=c.pid, process_name=name, process_path=path,
                        dest_ip=c.raddr.ip, dest_port=c.raddr.port,
                        detail={"scope": scope, "local_port": c.laddr.port if c.laddr else None})
            try:
                self._pending.put_nowait(info)
            except queue.Full:
                pass
        self._seen = live

        # snapshot_diff rewrites stored state, so it must be called exactly once per poll.
        added, removed = self.store.snapshot_diff("listen", listening)
        for kind, items in (("listen_added", added), ("listen_removed", removed)):
            for key, value in items:
                prefix, _, who = key.partition("/")
                actual_port, _, path = str(value or "").partition("|")
                port = actual_port if actual_port.isdigit() else prefix
                self.store.add_event(
                    "network", kind, process_name=who, process_path=path or None,
                    dest_port=int(port) if port.isdigit() else None,
                    detail=("a process started accepting inbound connections"
                            if kind == "listen_added" else "stopped listening")
                    + (f" on port {port}" if port.isdigit() else ""),
                )

    def stop(self) -> None:
        super().stop()
        self._pending.put(None)
