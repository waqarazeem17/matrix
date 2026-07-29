"""Measure what Matrix actually costs to run. Stdlib + psutil only.

    python -m ml.bench.measure
    python -m ml.bench.measure --quick

Every claim this project makes about being lightweight has, until now, been an assertion.
This measures it: startup time, resident memory, CPU at idle and under load, model
inference latency, API response times, event ingest throughput, and database growth per
event.

Uses a scratch MATRIX_HOME so it never touches your real database, except where noted --
inference latencies are read from the real `ml_predictions` table, because those are
timings of actual scans rather than synthetic ones.

Medians are reported alongside min/max. A single sample of a startup time is not a
measurement.
"""
from __future__ import annotations

import argparse
import json
import os
import shutil
import statistics
import subprocess
import sys
import tempfile
import time
import urllib.request
from datetime import datetime, timezone
from pathlib import Path

from ..common.paths import REPO_ROOT, REPORTS_DIR, matrix_db

PORT = 8899


def _stats(values, unit="") -> dict:
    if not values:
        return {}
    return {"median": round(statistics.median(values), 2),
            "min": round(min(values), 2), "max": round(max(values), 2),
            "n": len(values), "unit": unit}


def _wait_for_api(port: int, timeout: float = 120) -> float | None:
    """Seconds until the dashboard answers, or None if it never did."""
    started = time.perf_counter()
    deadline = started + timeout
    while time.perf_counter() < deadline:
        try:
            with urllib.request.urlopen(f"http://127.0.0.1:{port}/api/state", timeout=2):
                return time.perf_counter() - started
        except Exception:
            time.sleep(0.15)
    return None


def _launch(home: Path, port: int) -> subprocess.Popen:
    env = {**os.environ, "MATRIX_HOME": str(home)}
    return subprocess.Popen(
        [sys.executable, "-m", "matrix", "--no-tray", "--port", str(port)],
        cwd=str(REPO_ROOT), env=env, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
        creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0))


def _kill(proc) -> None:
    import psutil
    try:
        parent = psutil.Process(proc.pid)
        for child in parent.children(recursive=True):
            try:
                child.kill()
            except psutil.Error:
                pass
        parent.kill()
        parent.wait(timeout=10)
    except Exception:
        try:
            proc.kill()
        except Exception:
            pass


def measure_startup(home: Path, runs: int) -> dict:
    """Cold start (empty database) then warm restarts against an existing one."""
    times, labels = [], []
    for i in range(runs):
        proc = _launch(home, PORT)
        elapsed = _wait_for_api(PORT)
        _kill(proc)
        if elapsed is not None:
            times.append(elapsed)
            labels.append("cold (empty db)" if i == 0 else "restart")
        time.sleep(2)
    return {"seconds": _stats(times, "s"), "runs": labels,
            "first_run_seconds": round(times[0], 2) if times else None,
            "restart_seconds": _stats(times[1:], "s") if len(times) > 1 else {}}


def measure_runtime(home: Path, duration: float) -> dict:
    """Resident memory and CPU of Matrix and every child it spawns."""
    import psutil

    proc = _launch(home, PORT)
    ready = _wait_for_api(PORT)
    if ready is None:
        _kill(proc)
        return {"error": "Matrix did not start"}

    parent = psutil.Process(proc.pid)
    parent.cpu_percent(None)          # first call primes the counter
    time.sleep(1)

    rss, cpu, children_rss, child_names = [], [], [], set()
    deadline = time.time() + duration
    while time.time() < deadline:
        try:
            kids = parent.children(recursive=True)
            total = parent.memory_info().rss
            kid_total = 0
            for kid in kids:
                try:
                    kid_total += kid.memory_info().rss
                    child_names.add(kid.name())
                except psutil.Error:
                    pass
            used = parent.cpu_percent(None) + sum(
                k.cpu_percent(None) for k in kids if k.is_running())
            rss.append(total / 1e6)
            children_rss.append(kid_total / 1e6)
            cpu.append(used)
        except psutil.Error:
            break
        time.sleep(2)

    # Ask the running instance what it managed to do while we watched.
    try:
        with urllib.request.urlopen(f"http://127.0.0.1:{PORT}/api/stats", timeout=10) as r:
            events = json.loads(r.read()).get("total", 0)
    except Exception:
        events = None
    _kill(proc)

    # cpu_percent is summed across cores; normalise to a share of one machine.
    cores = psutil.cpu_count() or 1
    return {
        "sampled_seconds": duration,
        "rss_mb": _stats(rss, "MB"),
        "child_rss_mb": _stats(children_rss, "MB"),
        "children": sorted(child_names),
        "cpu_percent_of_all_cores": _stats([c / cores for c in cpu], "%"),
        "cpu_percent_one_core": _stats(cpu, "%"),
        "events_recorded": events,
        "cores": cores,
    }


def measure_api(home: Path, iterations: int) -> dict:
    proc = _launch(home, PORT)
    if _wait_for_api(PORT) is None:
        _kill(proc)
        return {"error": "Matrix did not start"}
    time.sleep(3)

    endpoints = ["/api/state", "/api/stats", "/api/events?limit=51",
                 "/api/ml/status", "/api/incidents", "/api/settings", "/"]
    results = {}
    for path in endpoints:
        timings = []
        for _ in range(iterations):
            start = time.perf_counter()
            try:
                with urllib.request.urlopen(f"http://127.0.0.1:{PORT}{path}", timeout=30) as r:
                    r.read()
                timings.append((time.perf_counter() - start) * 1000)
            except Exception:
                pass
        results[path] = _stats(timings, "ms")
    _kill(proc)
    return results


def measure_ingest(rows: int) -> dict:
    """How fast the store can absorb events, including the per-row CSV flush."""
    from matrix.store import Store

    with tempfile.TemporaryDirectory(ignore_cleanup_errors=True) as tmp:
        tmp = Path(tmp)
        store = Store(db_path=tmp / "b.db", history_dir=tmp / "history")
        start = time.perf_counter()
        for i in range(rows):
            store.add_event("files", "created", path=rf"C:\bench\file{i:06d}.txt",
                            bytes=i, notify=False)
        elapsed = time.perf_counter() - start
        db_bytes = (tmp / "b.db").stat().st_size
        csv_bytes = sum(p.stat().st_size for p in (tmp / "history").glob("*.csv"))
        store.close()

    return {
        "rows": rows,
        "seconds": round(elapsed, 2),
        "events_per_second": round(rows / elapsed),
        "microseconds_per_event": round(elapsed / rows * 1e6, 1),
        "db_bytes_per_event": round(db_bytes / rows, 1),
        "csv_bytes_per_event": round(csv_bytes / rows, 1),
        "note": "includes the per-row CSV flush, which is a syscall per event by design",
    }


def measure_inference() -> dict:
    """Real latencies, read from predictions the models actually produced."""
    import sqlite3

    db = matrix_db()
    if not db.exists():
        return {"note": "no matrix.db yet -- run Matrix to collect real inference timings"}
    conn = sqlite3.connect(f"file:{db.as_posix()}?mode=ro", uri=True)
    conn.row_factory = sqlite3.Row
    try:
        out = {}
        for target in ("file", "window", "sequence"):
            values = [r["latency_ms"] for r in conn.execute(
                "SELECT latency_ms FROM ml_predictions WHERE target=? AND latency_ms IS NOT NULL",
                (target,))]
            if values:
                out[target] = _stats(values, "ms")
        counts = conn.execute("SELECT COUNT(*) c FROM ml_predictions").fetchone()["c"]
        out["total_predictions"] = counts
        return out
    finally:
        conn.close()


def measure_worker_roundtrip(samples: int = 5) -> dict:
    """Cost of one request to the .venv-ml child, including the first (model-loading) one."""
    venv = REPO_ROOT / ".venv-ml" / "Scripts" / "python.exe"
    if not venv.exists():
        return {"note": ".venv-ml not present -- inference runs in-process only"}
    proc = subprocess.Popen([str(venv), "-m", "ml.serve"], cwd=str(REPO_ROOT),
                            stdin=subprocess.PIPE, stdout=subprocess.PIPE,
                            stderr=subprocess.DEVNULL, text=True, bufsize=1,
                            creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0))
    try:
        start = time.perf_counter()
        proc.stdout.readline()                      # the ready line
        ready_ms = (time.perf_counter() - start) * 1000

        target = Path(os.environ.get("SystemRoot", r"C:\Windows")) / "System32" / "notepad.exe"
        timings = []
        for i in range(samples):
            start = time.perf_counter()
            proc.stdin.write(json.dumps({"task": "pe", "path": str(target),
                                         "explain": True}) + "\n")
            proc.stdin.flush()
            while True:
                line = proc.stdout.readline()
                if not line or line.lstrip().startswith("{"):
                    break
            timings.append((time.perf_counter() - start) * 1000)
        return {
            "worker_ready_ms": round(ready_ms, 1),
            "first_pe_request_ms": round(timings[0], 1) if timings else None,
            "subsequent_pe_requests_ms": _stats(timings[1:], "ms"),
            "note": ("the first request includes loading a 39 MB booster and lief; "
                     "later ones do not"),
        }
    except Exception as exc:
        return {"error": f"{type(exc).__name__}: {exc}"}
    finally:
        try:
            proc.stdin.write('{"task":"quit"}\n')
            proc.stdin.flush()
            proc.wait(timeout=10)
        except Exception:
            proc.kill()


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(description=__doc__,
                                 formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--quick", action="store_true", help="shorter sampling windows")
    ap.add_argument("--startup-runs", type=int)
    ap.add_argument("--runtime-seconds", type=float)
    ap.add_argument("--ingest-rows", type=int)
    args = ap.parse_args(argv)

    try:
        import psutil
    except ImportError:
        raise SystemExit("psutil is required. pip install -r requirements.txt")

    startup_runs = args.startup_runs or (2 if args.quick else 3)
    runtime_seconds = args.runtime_seconds or (30 if args.quick else 90)
    ingest_rows = args.ingest_rows or (2000 if args.quick else 10000)

    scratch = Path(tempfile.mkdtemp(prefix="matrix-bench-"))
    print(f"scratch MATRIX_HOME: {scratch}")
    print(f"host: {psutil.cpu_count(logical=False)} physical cores / "
          f"{psutil.cpu_count()} logical, {psutil.virtual_memory().total/1e9:.1f} GB RAM")
    print()

    try:
        print(f"1/6 startup      ({startup_runs} runs) ...", flush=True)
        startup = measure_startup(scratch, startup_runs)

        print(f"2/6 runtime      (sampling {runtime_seconds:.0f}s) ...", flush=True)
        runtime = measure_runtime(scratch, runtime_seconds)

        print("3/6 api latency  ...", flush=True)
        api = measure_api(scratch, 10 if args.quick else 25)

        print(f"4/6 ingest       ({ingest_rows} events) ...", flush=True)
        ingest = measure_ingest(ingest_rows)

        print("5/6 inference    (from recorded predictions) ...", flush=True)
        inference = measure_inference()

        print("6/6 ml worker    ...", flush=True)
        worker = measure_worker_roundtrip()
    finally:
        shutil.rmtree(scratch, ignore_errors=True)

    result = {
        "measured_utc": datetime.now(timezone.utc).isoformat(timespec="seconds"),
        "host": {"physical_cores": psutil.cpu_count(logical=False),
                 "logical_cores": psutil.cpu_count(),
                 "ram_gb": round(psutil.virtual_memory().total / 1e9, 1),
                 "python": sys.version.split()[0]},
        "startup": startup, "runtime": runtime, "api_latency_ms": api,
        "ingest": ingest, "inference_latency": inference, "ml_worker": worker,
    }

    print("\n" + "=" * 66)
    print("MATRIX PERFORMANCE")
    print("=" * 66)
    s = startup.get("seconds", {})
    print(f"startup           {s.get('median','?')}s median "
          f"({s.get('min','?')}-{s.get('max','?')}s), first run "
          f"{startup.get('first_run_seconds','?')}s")
    r = runtime.get("rss_mb", {})
    c = runtime.get("cpu_percent_of_all_cores", {})
    print(f"memory            {r.get('median','?')} MB median "
          f"({r.get('min','?')}-{r.get('max','?')} MB)")
    kid = runtime.get("child_rss_mb", {})
    if kid.get("max"):
        print(f"  child processes {kid.get('median')} MB median "
              f"({', '.join(runtime.get('children', [])) or 'none'})")
    print(f"cpu               {c.get('median','?')}% of the machine "
          f"(peak {c.get('max','?')}%), {runtime.get('cores')} cores")
    print(f"events recorded   {runtime.get('events_recorded')} in "
          f"{runtime.get('sampled_seconds')}s")
    print()
    print(f"ingest            {ingest['events_per_second']:,} events/s "
          f"({ingest['microseconds_per_event']} us each, CSV flush included)")
    print(f"storage           {ingest['db_bytes_per_event']} B/event in sqlite, "
          f"{ingest['csv_bytes_per_event']} B/event in csv")
    print()
    print("api latency (median ms)")
    for path, stat in api.items():
        if stat:
            print(f"  {path:26} {stat['median']:>7} ms   (max {stat['max']} ms)")
    print()
    if worker.get("worker_ready_ms"):
        print(f"ml worker ready   {worker['worker_ready_ms']} ms")
        print(f"first PE request  {worker['first_pe_request_ms']} ms  (loads the model)")
        sub = worker.get("subsequent_pe_requests_ms", {})
        if sub:
            print(f"later PE requests {sub['median']} ms median "
                  f"({sub['min']}-{sub['max']} ms)")
    for target, stat in inference.items():
        if isinstance(stat, dict) and stat:
            print(f"recorded {target:9} {stat['median']} ms median over {stat['n']} "
                  f"real predictions")

    REPORTS_DIR.mkdir(parents=True, exist_ok=True)
    out = REPORTS_DIR / "performance.json"
    out.write_text(json.dumps(result, indent=2), encoding="utf-8")
    print(f"\nreport  {out}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
