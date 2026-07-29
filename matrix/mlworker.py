"""Manages the single .venv-ml child process that runs every model.

Why a subprocess rather than importing the models here:

* Matrix's own environment stays free of numpy/lightgbm/sklearn/torch. "The monitor works
  without the ML dependencies" is then structurally true, not a promise.
* Models load once for the life of the process instead of once per request.
* Native-code crashes (lief on a malformed PE is a real example) kill a restartable child,
  not the security monitor.

One shared instance, because one child serving every model beats one child per model.
"""
from __future__ import annotations

import json
import subprocess
import threading
from pathlib import Path

from .appdir import APP_DIR

# Beside the executable, so a retrained model can be dropped in without
# rebuilding matrix.exe.
REPO_ROOT = APP_DIR
VENV_PYTHON = REPO_ROOT / ".venv-ml" / "Scripts" / "python.exe"

STARTUP_TIMEOUT = 60.0     # the ready line is printed before models load, so this is generous
REQUEST_TIMEOUT = 180.0    # first PE request includes loading a 39 MB booster
MAX_RESTARTS = 3           # then stop trying until an explicit reset()


class MLWorker:
    def __init__(self):
        self.proc: subprocess.Popen | None = None
        self.info: dict = {}
        self.error = ""
        self.restarts = 0
        self._lock = threading.Lock()
        self._next_id = 0

    @property
    def available(self) -> bool:
        return self.proc is not None and self.proc.poll() is None

    @property
    def venv_present(self) -> bool:
        return VENV_PYTHON.exists()

    def start(self) -> bool:
        with self._lock:
            return self._start_locked()

    def _start_locked(self) -> bool:
        if self.available:
            return True
        if self.restarts >= MAX_RESTARTS:
            self.error = f"worker failed {self.restarts} times; not retrying until reset"
            return False
        if not VENV_PYTHON.exists():
            self.error = (f"{VENV_PYTHON} not found -- run ml\\setup_venv.bat to create the "
                          "ML environment")
            return False
        self.restarts += 1
        try:
            self.proc = subprocess.Popen(
                [str(VENV_PYTHON), "-m", "ml.serve"], cwd=str(REPO_ROOT),
                stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                text=True, encoding="utf-8", bufsize=1,
                creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0),
            )
        except OSError as exc:
            self.error = f"could not start ML worker: {exc}"
            self.proc = None
            return False

        hello = self._read_locked(STARTUP_TIMEOUT)
        if not hello or not hello.get("ready"):
            self.error = (hello or {}).get("error", "ML worker did not report ready")
            self._stop_locked()
            return False
        self.info = hello
        self.error = ""
        return True

    def _read_locked(self, timeout: float) -> dict | None:
        """Read one JSON line, giving up after `timeout`.

        Skips any line that is not a JSON object: libraries in the child can print to
        stdout (ember's lief warning did exactly that), and one stray line must not
        desynchronise the protocol for the rest of the session.
        """
        result: list = []

        def read():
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
            detail = ""
            if self.proc and self.proc.poll() is not None:
                try:
                    detail = (self.proc.stderr.read() or "")[-400:]
                except (OSError, ValueError):
                    pass
            self.error = f"ML worker did not respond{': ' + detail if detail else ''}"
            return None
        try:
            return json.loads(result[0])
        except ValueError:
            self.error = "ML worker sent malformed JSON"
            return None

    def request(self, payload: dict, timeout: float = REQUEST_TIMEOUT) -> dict | None:
        """Send one request, wait for its reply. None on any failure -- never raises."""
        with self._lock:
            if not self._start_locked():
                return None
            self._next_id += 1
            payload = {**payload, "id": self._next_id}
            try:
                self.proc.stdin.write(json.dumps(payload) + "\n")
                self.proc.stdin.flush()
            except (OSError, ValueError) as exc:
                self.error = f"ML worker pipe closed: {exc}"
                self._stop_locked()
                return None
            response = self._read_locked(timeout)
            if response is None:
                self._stop_locked()   # a fresh child starts on the next request
            return response

    def stop(self) -> None:
        with self._lock:
            self._stop_locked()

    def _stop_locked(self) -> None:
        proc, self.proc = self.proc, None
        if proc is None:
            return
        try:
            if proc.poll() is None:
                proc.stdin.write('{"task":"quit"}\n')
                proc.stdin.flush()
                proc.wait(timeout=5)
        except Exception:
            pass
        finally:
            if proc.poll() is None:
                proc.kill()

    def reset(self) -> None:
        """Clear the failure budget. Called after training, or from the AI page's Reload."""
        with self._lock:
            self._stop_locked()
            self.restarts = 0
            self.error = ""
            self.info = {}

    def status(self) -> dict:
        return {"available": self.available, "venv_present": self.venv_present,
                "venv_python": str(VENV_PYTHON), "error": self.error,
                "restarts": self.restarts, "info": self.info}
