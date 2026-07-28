"""Run the benign emulations and record ground truth. Stdlib only.

    python -m ml.emulate.runner                 # DRY RUN: prints what it would do
    python -m ml.emulate.runner --run           # actually execute
    python -m ml.emulate.runner --run --only T1547.001

Dry run is the default and `--run` is required, because this writes files, touches one
registry value and starts one process on your machine. Everything it does is listed before
it does it, and every technique's cleanup runs in a `finally` -- including on Ctrl+C.

The output is ground_truth.json: for each technique, the exact UTC window in which its
behaviour occurred. `ml.emulate.evaluate` joins that against matrix.db to produce real
detection rates and latencies, which is the whole point -- until now every detection number
in this project came from synthetic probes rather than from behaviour Matrix actually saw.

Matrix must be running, or there is nothing to measure.
"""
from __future__ import annotations

import argparse
import json
import sys
import time
import urllib.request
from datetime import datetime, timezone
from pathlib import Path

from ..common.paths import REPORTS_DIR
from . import techniques
from .techniques import ALL, BY_ID, MARKER

# Collector poll intervals differ (network 3s, procs 5s, persistence 60s), so a technique
# is not "missed" until well past the slowest of them.
SETTLE_SECONDS = 20


def now() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="seconds")


def matrix_running(port: int) -> tuple[bool, dict]:
    try:
        with urllib.request.urlopen(f"http://127.0.0.1:{port}/api/state", timeout=5) as r:
            return True, json.loads(r.read())
    except Exception:
        return False, {}


def choose_workdir(state: dict) -> Path:
    """Put file artifacts somewhere Matrix is actually watching, or nothing will be seen."""
    for directory in state.get("watch_dirs", []):
        candidate = Path(directory)
        if candidate.is_dir():
            return candidate / MARKER
    return Path.home() / "Documents" / MARKER


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(description=__doc__,
                                 formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--run", action="store_true",
                    help="actually execute (without this it is a dry run)")
    ap.add_argument("--port", type=int, default=8787)
    ap.add_argument("--only", action="append", help="technique id, repeatable")
    ap.add_argument("--workdir", help="override where file artifacts go")
    ap.add_argument("--out")
    args = ap.parse_args(argv)

    selected = [BY_ID[i] for i in args.only if i in BY_ID] if args.only else ALL
    if args.only and not selected:
        raise SystemExit(f"unknown technique id(s). Known: {', '.join(sorted(BY_ID))}")

    alive, state = matrix_running(args.port)
    workdir = Path(args.workdir) if args.workdir else choose_workdir(state)

    print("Benign attack-behaviour emulation")
    print("=" * 70)
    print("No malware is involved. Every action below is an ordinary Windows operation")
    print("chosen to produce the SHAPE of an adversary technique, and every one is undone.")
    print()
    print(f"Matrix on port {args.port}: {'running' if alive else 'NOT RUNNING'}")
    print(f"File artifacts go to: {workdir}")
    print()
    for cls in selected:
        described = cls(workdir).describe()
        print(f"  {described['id']:12} {described['name']}")
        print(f"               {described['description']}")
        for touch in described["touches"]:
            print(f"               touches: {touch}")
        print(f"               expects: {', '.join(described['expects'])}")
        print()

    if not args.run:
        print("DRY RUN -- nothing was executed. Re-run with --run to proceed.")
        return 0
    if not alive:
        raise SystemExit("Matrix is not running, so nothing would be recorded. Start it "
                         "first:  python -m matrix")

    started = now()
    results = []
    print("=" * 70)
    for cls in selected:
        technique = cls(workdir)
        print(f"running {technique.id} {technique.name} ...", flush=True)
        begin = now()
        error = None
        try:
            technique.run()
        except KeyboardInterrupt:
            technique.cleanup()
            raise
        except Exception as exc:
            error = f"{type(exc).__name__}: {exc}"
            print(f"  failed: {error}")
        finally:
            # Cleanup always runs. A test harness that leaves debris behind on failure is
            # worse than no test harness.
            try:
                technique.cleanup()
            except Exception as exc:
                print(f"  cleanup warning: {exc}")
        end = now()
        results.append({"id": technique.id, "name": technique.name,
                        "start_utc": begin, "end_utc": end, "error": error,
                        "expects": [f"{s}/{k}" for s, k in technique.expects],
                        "attribution": list(technique.attribution),
                        "workdir": str(workdir)})
        print(f"  window {begin} .. {end}")

    print(f"\nsettling {SETTLE_SECONDS}s so the slower collectors can catch up ...")
    time.sleep(SETTLE_SECONDS)

    # Remove the emulation directory itself, not just its contents.
    try:
        if workdir.exists() and workdir.name == MARKER:
            import shutil
            shutil.rmtree(workdir, ignore_errors=True)
    except Exception:
        pass

    ground_truth = {
        "run_started_utc": started, "run_finished_utc": now(),
        "settle_seconds": SETTLE_SECONDS, "workdir": str(workdir),
        "matrix_port": args.port, "techniques": results,
    }
    REPORTS_DIR.mkdir(parents=True, exist_ok=True)
    out = Path(args.out) if args.out else REPORTS_DIR / "ground_truth.json"
    out.write_text(json.dumps(ground_truth, indent=2), encoding="utf-8")

    print(f"\nground truth -> {out}")
    print("now measure what Matrix actually caught:")
    print("    python -m ml.emulate.evaluate")
    return 0


if __name__ == "__main__":
    try:
        sys.exit(main())
    except KeyboardInterrupt:
        print("\ninterrupted -- cleanup ran for the technique in progress")
        sys.exit(130)
