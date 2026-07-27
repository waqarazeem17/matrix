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

from . import (analyze, config, ml_bridge, notify, pescan, rules, server, supervisor,
               store as store_mod)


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

    # Subscribed rather than supervised: it reads cfg["analysis"] live, so the settings
    # checkbox turns it off without any thread juggling.
    analyzer = analyze.Analyzer(store, cfg)
    store.subscribe(analyzer.on_event)
    analyzer.start()

    # Discovery only -- no model is loaded until something actually needs a prediction,
    # and a missing ml/ directory or missing artifacts are both non-events.
    ml = ml_bridge.MLBridge(cfg, store)
    # The scanner thread starts regardless; it only spawns the .venv-ml inference process
    # the first time something is actually submitted, and reports why if it cannot.
    scanner = pescan.PEScanner(store, cfg)
    scanner.start()
    ml.attach_scanner(scanner)

    sup = supervisor.Supervisor(store, cfg, scanner=scanner)
    running = sup.apply(cfg["collectors"])

    threading.Thread(target=_retention_loop, args=(store, cfg), daemon=True,
                     name="retention").start()

    httpd = server.serve(store, cfg, {"supervisor": sup, "analyzer": analyzer, "ml": ml})
    url = f"http://127.0.0.1:{cfg['port']}/"
    store.add_event("system", "start", detail={
        "url": url, "watch_dirs": cfg["watch_dirs"],
        "sysmon": sup.sysmon_state, "collectors": running,
    })
    print(f"Matrix running -> {url}")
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
        analyzer.stop()
        scanner.stop()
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
