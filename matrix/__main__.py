"""Matrix entry point: python -m matrix

Collectors run in daemon threads, the web server in its own thread, and the tray icon
owns the main thread (pystray blocks there).
"""
from __future__ import annotations

import argparse
import sys
import threading
import time
import webbrowser

from . import config, notify, rules, server, store as store_mod
from .collectors import devices, downloads, files, network, persistence, procs, sysmon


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

    enabled = set(cfg["collectors"])
    file_watcher = None
    pollers = []

    if "files" in enabled:
        file_watcher = files.FileWatcher(store, cfg)
        file_watcher.start()
    if "network" in enabled:
        pollers.append(network.NetworkWatcher(store, cfg))
    if "downloads" in enabled:
        pollers.append(downloads.DownloadWatcher(store, cfg))
    if "persistence" in enabled:
        pollers.append(persistence.PersistenceWatcher(store, cfg))
    if "devices" in enabled:
        pollers.append(devices.DeviceWatcher(
            store, cfg,
            on_added=file_watcher.add_dir if file_watcher else None,
            on_removed=file_watcher.remove_dir if file_watcher else None))
    if "procs" in enabled:
        pollers.append(procs.ProcessWatcher(store, cfg))

    sysmon_state = {"enabled": False, "reason": "disabled in config"}
    if "sysmon" in enabled:
        watcher = sysmon.SysmonWatcher(store, cfg)
        sysmon_state = {"enabled": watcher.enabled, "reason": watcher.reason}
        if watcher.enabled:
            pollers.append(watcher)

    for p in pollers:
        p.start()

    threading.Thread(target=_retention_loop, args=(store, cfg), daemon=True,
                     name="retention").start()

    httpd = server.serve(store, cfg, {
        "sysmon": sysmon_state,
        "collectors": sorted(enabled & {"files", "network", "downloads", "persistence",
                                        "devices", "procs"}
                             | ({"sysmon"} if sysmon_state["enabled"] else set())),
    })
    url = f"http://127.0.0.1:{cfg['port']}/"
    store.add_event("system", "start", detail={
        "url": url, "watch_dirs": cfg["watch_dirs"],
        "sysmon": sysmon_state, "collectors": sorted(enabled),
    })
    print(f"Matrix running -> {url}")
    if not sysmon_state["enabled"] and "sysmon" in enabled:
        print(f"  sysmon mode off: {sysmon_state['reason']}")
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
        for p in pollers:
            p.stop()
        if file_watcher:
            file_watcher.stop()
        httpd.shutdown()
        store.close()
    return 0


def _retention_loop(store, cfg) -> None:
    while True:
        time.sleep(6 * 3600)
        store.prune(cfg["retention_days"])  # CSV archive is deliberately never pruned


if __name__ == "__main__":
    sys.exit(main())
