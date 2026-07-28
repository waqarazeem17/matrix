"""One inference process for every Matrix model. JSON-lines on stdin/stdout.

    .venv-ml\\Scripts\\python.exe -m ml.serve

Matrix starts exactly one of these (see matrix/mlworker.py) and routes every model request
through it. One process instead of one per model means each model loads once, the heavy
dependencies stay out of the Matrix environment entirely, and a native-code crash in a
parser takes down a restartable child rather than your security monitor.

Models load lazily on first use, and a model that fails to load is remembered as failed so
one broken artifact does not retry on every request.

Requests (one JSON object per line):
    {"id": 1, "task": "pe",     "path": "C:\\\\x.exe", "sha256": "..."}
    {"id": 2, "task": "window", "vector": [...], "key": "2026-07-27T14:05"}
    {"task": "status"} | {"task": "ping"} | {"task": "quit"}
"""
from __future__ import annotations

import json
import sys
import time
import traceback

_LOADED: dict = {}
_FAILED: dict = {}


def _get(name: str):
    """Load a model once. Returns None (and remembers why) if it cannot be loaded."""
    if name in _LOADED:
        return _LOADED[name]
    if name in _FAILED:
        return None
    try:
        if name == "pe":
            from .ember.inference import EmberPredictor
            _LOADED[name] = EmberPredictor()
        elif name == "window":
            from .anomaly.inference import AnomalyScorer
            _LOADED[name] = AnomalyScorer()
        elif name == "sequence":
            from .sequence.inference import SequenceScorer
            _LOADED[name] = SequenceScorer()
        else:
            _FAILED[name] = f"unknown task {name!r}"
            return None
    except Exception as exc:
        _FAILED[name] = f"{type(exc).__name__}: {exc}"
        print(f"[ml.serve] {name} unavailable: {_FAILED[name]}", file=sys.stderr, flush=True)
        return None
    return _LOADED[name]


def status() -> dict:
    return {
        "ready": True,
        "loaded": sorted(_LOADED),
        "failed": dict(_FAILED),
        "models": {
            name: {"version": getattr(model, "version", "?"),
                   "threshold": getattr(model, "threshold", None),
                   "evaluated": getattr(model, "evaluated", None)}
            for name, model in _LOADED.items()
        },
    }


def handle(request: dict) -> dict:
    task = request.get("task")
    if task == "ping":
        return {"pong": True}
    if task == "status":
        return status()

    model = _get(task)
    if model is None:
        return {"error": _FAILED.get(task, f"task {task!r} unavailable"), "task": task}

    started = time.perf_counter()
    if task == "pe":
        result = model.predict_path(request.get("path", ""),
                                   file_hash=request.get("sha256"),
                                   explain=bool(request.get("explain", True)))
    elif task == "window":
        result = model.score_vector(request.get("vector") or [])
        result["key"] = request.get("key")
    elif task == "sequence":
        result = model.score(request.get("tokens") or [], request.get("actual"))
        result["key"] = request.get("key")
    else:
        return {"error": f"unknown task {task!r}"}
    result.setdefault("latency_ms", round((time.perf_counter() - started) * 1000, 2))
    return result


def main() -> int:
    # Announce readiness before loading anything: Matrix waits for this line, and it must
    # not be delayed by a multi-second model load or blocked by a model that is missing.
    print(json.dumps({"ready": True, "server": "ml.serve",
                      "tasks": ["pe", "window", "sequence"]}), flush=True)

    for line in sys.stdin:
        line = line.strip()
        if not line:
            continue
        try:
            request = json.loads(line)
        except ValueError:
            print(json.dumps({"error": "bad json"}), flush=True)
            continue
        if request.get("task") == "quit":
            return 0
        try:
            response = handle(request)
        except Exception as exc:
            traceback.print_exc(file=sys.stderr)
            response = {"error": f"{type(exc).__name__}: {exc}", "task": request.get("task")}
        response["id"] = request.get("id")
        print(json.dumps(response, default=str), flush=True)
    return 0


if __name__ == "__main__":
    sys.exit(main())
