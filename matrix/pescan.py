"""Background PE scanning: hash, cache, and ask the ML worker for a verdict.

Collector threads call submit(), which is a non-blocking queue put. Hashing and inference
happen on this thread so nothing in the collection path ever waits on a model.

The same executable is never analysed twice for a given model version -- the unique index
on ml_predictions is the cache.
"""
from __future__ import annotations

import hashlib
import os
import queue
import threading
import time
from pathlib import Path

PE_EXTENSIONS = {".exe", ".dll", ".sys", ".scr", ".ocx", ".cpl", ".drv", ".efi"}
MODEL_NAME = "EMBER-LightGBM"
QUEUE_SIZE = 500


def is_pe_candidate(path: str | None) -> bool:
    return bool(path) and os.path.splitext(path)[1].lower() in PE_EXTENSIONS


def sha256_file(path: Path, chunk: int = 1 << 20) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as fh:
        while block := fh.read(chunk):
            digest.update(block)
    return digest.hexdigest()


class PEScanner(threading.Thread):
    def __init__(self, store, cfg, worker):
        super().__init__(daemon=True, name="pescan")
        self.store = store
        self.cfg = cfg
        self.worker = worker            # shared MLWorker
        self.queue: queue.Queue = queue.Queue(maxsize=QUEUE_SIZE)
        self._stop = threading.Event()
        self._inflight: set[str] = set()
        self.stats = {"submitted": 0, "dropped": 0, "cached": 0, "scanned": 0, "errors": 0}

    @property
    def enabled(self) -> bool:
        return bool(self.cfg.get("ml_enabled", True) and self.cfg.get("ml_scan_pe", True))

    def submit(self, path: str, event_id=None) -> bool:
        """Non-blocking. False when skipped -- never raises into a collector thread."""
        if not self.enabled or not is_pe_candidate(path):
            return False
        try:
            if path in self._inflight:
                return False
            self._inflight.add(path)
            self.queue.put_nowait((path, event_id))
            self.stats["submitted"] += 1
            return True
        except queue.Full:
            self._inflight.discard(path)
            self.stats["dropped"] += 1   # a backlog is not worth unbounded memory
            return False

    def run(self) -> None:
        while not self._stop.is_set():
            try:
                path, event_id = self.queue.get(timeout=1.0)
            except queue.Empty:
                continue
            try:
                self._scan(path, event_id)
            except Exception as exc:
                self.stats["errors"] += 1
                self.store.add_event("system", "error", severity="low",
                                     detail=f"pescan {path}: {type(exc).__name__}: {exc}")
            finally:
                self._inflight.discard(path)

    def _scan(self, path: str, event_id) -> None:
        target = Path(path)
        if not target.is_file():
            return
        limit_mb = int(self.cfg.get("ml_max_file_mb", 64))
        try:
            if target.stat().st_size > limit_mb * 1024 * 1024:
                return
            file_hash = sha256_file(target)
        except OSError:
            return   # deleted or locked between the event and now; nothing to report

        version = str((self.worker.info.get("models") or {})
                      .get("pe", {}).get("version") or "")
        if version and self.store.ml_cached(file_hash, MODEL_NAME, version):
            self.stats["cached"] += 1
            return

        started = time.perf_counter()
        result = self.worker.request({"task": "pe", "path": str(target), "sha256": file_hash})
        if result is None:
            self.stats["errors"] += 1
            return
        if result.get("error"):
            # "not a PE file" is an ordinary outcome, not a fault worth recording.
            if result["error"] != "not a PE file":
                self.stats["errors"] += 1
            return

        self.stats["scanned"] += 1
        version = str(result.get("model_version", "1.0"))
        # Second cache probe: the first could not run until the worker reported a version,
        # so the very first scan of a session may reach here for an already-known file.
        if self.store.ml_cached(file_hash, MODEL_NAME, version):
            return

        self.store.ml_save(
            target="file", target_key=file_hash, model_name=MODEL_NAME,
            model_version=version, score=result.get("malware_probability"),
            classification=result.get("classification"), event_id=event_id,
            reasons={"top_features": result.get("top_features", []),
                     "threshold": result.get("threshold"),
                     "evaluated": result.get("evaluated"),
                     "size": result.get("size")},
            latency_ms=result.get("latency_ms", (time.perf_counter() - started) * 1000))

        classification = result.get("classification")
        if classification in ("likely_malicious", "suspicious"):
            self.store.add_event(
                "ml", "pe_malware" if classification == "likely_malicious" else "pe_suspicious",
                path=str(target), process_path=str(target), process_name=target.name,
                bytes=result.get("size"),
                confidence="exact" if result.get("evaluated") else "inferred",
                detail={"malware_probability": result.get("malware_probability"),
                        "threshold": result.get("threshold"),
                        "model": f"{MODEL_NAME} v{version}", "sha256": file_hash,
                        "top_features": [f["feature"] for f in result.get("top_features", [])],
                        "evaluated": result.get("evaluated")})

    def status(self) -> dict:
        return {"enabled": self.enabled, "queued": self.queue.qsize(),
                "stats": dict(self.stats), **self.worker.status()}

    def stop(self) -> None:
        self._stop.set()
