"""Matrix entry point: python -m matrix

Collectors run in daemon threads under the supervisor, the web server in its own thread,
and the tray icon owns the main thread (pystray blocks there).
"""
from __future__ import annotations

import argparse
import sys
import threading
import time
import webbrowser

from . import (analyze, config, incidents, ml_bridge, mlworker, notify, pescan,
               profiles, rules, server, startup, supervisor, store as store_mod)


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(prog="matrix", description="local PC activity monitor")
    ap.add_argument("--no-tray", action="store_true", help="run headless (Ctrl+C to stop)")
    ap.add_argument("--open", action="store_true", help="open the dashboard on start")
    ap.add_argument("--port", type=int, help="override the dashboard port")
    args = ap.parse_args(argv)

    cfg = config.load()
    if args.port:
        cfg["port"] = args.port
    config.write_default_config()

    store = store_mod.Store()
    store.subscribe(notify.Notifier(cfg).on_event)
    store.subscribe(rules.Correlator(store, cfg).on_event)

    # One child process serves every model. Nothing is spawned until the first request,
    # and if .venv-ml is absent it reports why and everything else carries on.
    worker = mlworker.MLWorker()

    # Subscribed rather than supervised: it reads cfg["analysis"] live, so the settings
    # checkbox turns it off without any thread juggling.
    analyzer = analyze.Analyzer(store, cfg, worker=worker)
    store.subscribe(analyzer.on_event)
    analyzer.start()

    # Discovery only -- no model is loaded until something actually needs a prediction,
    # and a missing ml/ directory or missing artifacts are both non-events.
    ml = ml_bridge.MLBridge(cfg, store)
    scanner = pescan.PEScanner(store, cfg, worker)
    scanner.start()
    ml.attach_scanner(scanner)
    ml.attach_worker(worker)

    # Grouping runs on the insert path: it is a set lookup plus, when an incident
    # changes, one re-fusion. Cheap, and it means the dashboard is never stale.
    # Profiles run before incidents so a deviation can join the incident it belongs to.
    profiler = profiles.ProcessProfiler(store, cfg)
    store.subscribe(profiler.on_event)

    incident_engine = incidents.IncidentEngine(store, cfg)
    store.subscribe(incident_engine.on_event)

    # Stdlib-only and read-only: it queries the same store the dashboard does. No model is
    # required -- the default provider is a template renderer over retrieved facts.
    try:
        from ml.assistant import Assistant
        assistant = Assistant(store, cfg, ml=ml)
    except Exception as exc:
        assistant = None
        print(f"  assistant unavailable: {exc}")

    sup = supervisor.Supervisor(store, cfg, scanner=scanner)
    running = sup.apply(cfg["collectors"])

    threading.Thread(target=_retention_loop, args=(store, cfg), daemon=True,
                     name="retention").start()

    httpd = server.serve(store, cfg, {"supervisor": sup, "analyzer": analyzer, "ml": ml,
                                       "incidents": incident_engine,
                                       "assistant": assistant,
                                       "profiler": profiler})
    url = f"http://127.0.0.1:{cfg['port']}/"
    store.add_event("system", "start", detail={
        "url": url, "watch_dirs": cfg["watch_dirs"],
        "sysmon": sup.sysmon_state, "collectors": running,
    })
    registered, why = startup.ensure_registered(cfg)
    print(f"Matrix running -> {url}")
    print(f"  autostart:  {'on' if registered else 'off'} ({why})")
    print(f"  collectors: {' '.join(running)}")
    ml_models = [m["name"] for m in ml.status()["models"] if m["available"]]
    print(f"  ai models:  {' '.join(ml_models) if ml_models else 'none trained yet'}")
    if not sup.sysmon_state["enabled"] and "sysmon" in cfg["collectors"]:
        print(f"  sysmon mode off: {sup.sysmon_state['reason']}")
    if args.open:
        webbrowser.open(url)

    try:
        if args.no_tray:
            while True:
                time.sleep(1)
        else:
            from . import tray
            tray.run(store, cfg)
    except KeyboardInterrupt:
        pass
    finally:
        profiler.flush()   # persist observation counts before exit
        analyzer.stop()
        scanner.stop()
        worker.stop()
        sup.stop_all()
        httpd.shutdown()
        store.close()
    return 0


def _retention_loop(store, cfg) -> None:
    while True:
        time.sleep(6 * 3600)
        store.prune(cfg["retention_days"])  # CSV archive is deliberately never pruned


if __name__ == "__main__":
    sys.exit(main())
