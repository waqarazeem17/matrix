"""Background PE scanning: hash, cache, and ask the ML worker for a verdict.

Design constraints this satisfies:

* The monitor never imports lightgbm/lief/numpy. Inference runs inside .venv-ml as a
  long-lived child process spoken to over pipes, so the model loads once and a parser
  crash on a malformed PE takes down a restartable child, not Matrix.
* Collector threads never block. They call submit() which is a non-blocking queue put;
  hashing and inference happen here.
* The same executable is never analysed twice for a given model version -- the unique
  index on ml_predictions is the cache.
"""
from __future__ import annotations

import json
import os
import queue
import subprocess
import threading
import time
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parent.parent
VENV_PYTHON = REPO_ROOT / ".venv-ml" / "Scripts" / "python.exe"

PE_EXTENSIONS = {".exe", ".dll", ".sys", ".scr", ".ocx", ".cpl", ".drv", ".efi"}
MODEL_NAME = "EMBER-LightGBM"

QUEUE_SIZE = 500
STARTUP_TIMEOUT = 60.0     # first line arrives only after lightgbm loads the model
REQUEST_TIMEOUT = 120.0
MAX_RESTARTS = 3           # then give up until the next explicit reload


def is_pe_candidate(path: str | None) -> bool:
    return bool(path) and os.path.splitext(path)[1].lower() in PE_EXTENSIONS


def sha256_file(path: Path, chunk: int = 1 << 20) -> str:
    import hashlib
    digest = hashlib.sha256()
    with path.open("rb") as fh:
        while block := fh.read(chunk):
            digest.update(block)
    return digest.hexdigest()


class _Worker:
    """Owns the .venv-ml child process running `ml.ember.inference --serve`."""

    def __init__(self):
        self.proc: subprocess.Popen | None = None
        self.info: dict = {}
        self.error = ""
        self.restarts = 0
        self._lock = threading.Lock()

    @property
    def available(self) -> bool:
        return self.proc is not None and self.proc.poll() is None

    def start(self) -> bool:
        with self._lock:
            if self.available:
                return True
            if self.restarts >= MAX_RESTARTS:
                self.error = f"worker failed {self.restarts} times; not retrying"
                return False
            if not VENV_PYTHON.exists():
                self.error = (f"{VENV_PYTHON} not found -- run ml\\setup_venv.bat to create "
                              "the ML environment")
                return False
            self.restarts += 1
            try:
                self.proc = subprocess.Popen(
                    [str(VENV_PYTHON), "-m", "ml.ember.inference", "--serve"],
                    cwd=str(REPO_ROOT), stdin=subprocess.PIPE, stdout=subprocess.PIPE,
                    stderr=subprocess.PIPE, text=True, encoding="utf-8", bufsize=1,
                    creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0),
                )
            except OSError as exc:
                self.error = f"could not start ML worker: {exc}"
                self.proc = None
                return False

            hello = self._readline(STARTUP_TIMEOUT)
            if not hello or not hello.get("ready"):
                self.error = (hello or {}).get("error", "ML worker did not start")
                self.stop()
                return False
            self.info = hello
            self.error = ""
            return True

    def _readline(self, timeout: float) -> dict | None:
        """Read one JSON line, giving up after `timeout`.

        The child writes exactly one line per request, so a reader thread would be overkill;
        a deadline plus polling the process is enough and keeps the shutdown path simple.
        """
        result: list = []

        def read():
            # Skip anything that is not a JSON object. Libraries in the child process can
            # print to stdout (ember's lief-version warning does exactly this), and one
            # stray line must not desynchronise the protocol for the rest of the session.
            try:
                while True:
                    line = self.proc.stdout.readline()
                    if not line or line.lstrip().startswith("{"):
                        result.append(line)
                        return
            except (OSError, ValueError):
                result.append("")

        thread = threading.Thread(target=read, daemon=True)
        thread.start()
        thread.join(timeout)
        if not result or not result[0]:
            stderr = ""
            if self.proc and self.proc.poll() is not None:
                try:
                    stderr = (self.proc.stderr.read() or "")[-500:]
                except (OSError, ValueError):
                    pass
            self.error = f"ML worker did not respond{': ' + stderr if stderr else ''}"
            return None
        try:
            return json.loads(result[0])
        except ValueError:
            self.error = "ML worker sent malformed JSON"
            return None

    def predict(self, path: str, file_hash: str) -> dict | None:
        if not self.start():
            return None
        with self._lock:
            try:
                self.proc.stdin.write(json.dumps({"path": path, "sha256": file_hash}) + "\n")
                self.proc.stdin.flush()
            except (OSError, ValueError) as exc:
                self.error = f"ML worker pipe closed: {exc}"
                self.stop()
                return None
            response = self._readline(REQUEST_TIMEOUT)
        if response is None:
            self.stop()   # restart on the next request
        return response

    def stop(self) -> None:
        proc, self.proc = self.proc, None
        if proc is None:
            return
        try:
            if proc.poll() is None:
                proc.stdin.write('{"cmd":"quit"}\n')
                proc.stdin.flush()
                proc.wait(timeout=5)
        except Exception:
            pass
        finally:
            if proc.poll() is None:
                proc.kill()

    def reset(self) -> None:
        """Clear the failure budget -- called after a training run or an explicit reload."""
        self.stop()
        self.restarts = 0
        self.error = ""
        self.info = {}


class PEScanner(threading.Thread):
    """Consumes submitted paths, one at a time, off the collectors' threads."""

    def __init__(self, store, cfg):
        super().__init__(daemon=True, name="pescan")
        self.store = store
        self.cfg = cfg
        self.worker = _Worker()
        self.queue: queue.Queue = queue.Queue(maxsize=QUEUE_SIZE)
        self._stop = threading.Event()
        self._inflight: set[str] = set()
        self.stats = {"submitted": 0, "dropped": 0, "cached": 0, "scanned": 0, "errors": 0}

    @property
    def enabled(self) -> bool:
        return bool(self.cfg.get("ml_enabled", True) and self.cfg.get("ml_scan_pe", True))

    def submit(self, path: str, event_id=None) -> bool:
        """Non-blocking. Returns False when skipped -- never raises into a collector."""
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
                item = self.queue.get(timeout=1.0)
            except queue.Empty:
                continue
            path, event_id = item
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

        version = str(self.worker.info.get("model_version") or "")
        if version:
            cached = self.store.ml_cached(file_hash, MODEL_NAME, version)
            if cached:
                self.stats["cached"] += 1
                return

        started = time.perf_counter()
        result = self.worker.predict(str(target), file_hash)
        if result is None:
            self.stats["errors"] += 1
            return
        if result.get("error"):
            # "not a PE file" is an ordinary outcome, not a fault worth an event.
            if result["error"] != "not a PE file":
                self.stats["errors"] += 1
            return

        self.stats["scanned"] += 1
        version = str(result.get("model_version", "1.0"))
        # A second cache probe: the first one could not run until the worker reported its
        # version, so the very first scan of a session may reach here for a known file.
        if self.store.ml_cached(file_hash, MODEL_NAME, version):
            return

        reasons = {"top_features": result.get("top_features", []),
                   "threshold": result.get("threshold"),
                   "evaluated": result.get("evaluated"),
                   "size": result.get("size")}
        self.store.ml_save(
            target="file", target_key=file_hash, model_name=MODEL_NAME,
            model_version=version, score=result.get("malware_probability"),
            classification=result.get("classification"), reasons=reasons,
            event_id=event_id,
            latency_ms=result.get("latency_ms", (time.perf_counter() - started) * 1000))

        classification = result.get("classification")
        if classification in ("likely_malicious", "suspicious"):
            self.store.add_event(
                "ml", "pe_malware" if classification == "likely_malicious" else "pe_suspicious",
                path=str(target), process_path=str(target),
                process_name=target.name, bytes=result.get("size"),
                confidence="exact" if result.get("evaluated") else "inferred",
                detail={
                    "malware_probability": result.get("malware_probability"),
                    "threshold": result.get("threshold"),
                    "model": f"{MODEL_NAME} v{version}",
                    "sha256": file_hash,
                    "top_features": [f["feature"] for f in result.get("top_features", [])],
                    "evaluated": result.get("evaluated"),
                })

    def status(self) -> dict:
        return {
            "enabled": self.enabled,
            "available": self.worker.available,
            "worker_error": self.worker.error,
            "worker": self.worker.info,
            "venv_python": str(VENV_PYTHON),
            "venv_present": VENV_PYTHON.exists(),
            "queued": self.queue.qsize(),
            "stats": dict(self.stats),
        }

    def stop(self) -> None:
        self._stop.set()
        self.worker.stop()
