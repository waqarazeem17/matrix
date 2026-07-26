"""Self-check: python test_matrix.py

Plain asserts, no framework. Covers the logic that would silently rot: the store's CSV
mirror, snapshot diffing (baseline vs. real change), the upload correlation window, and
the notification gate.
"""
from __future__ import annotations

import csv
import tempfile
import time
from pathlib import Path

from matrix import config, notify, rules
from matrix.collectors.downloads import _webkit_to_dt
from matrix.store import FIELDS, Store


def new_store(tmp: Path) -> Store:
    return Store(db_path=tmp / "t.db", history_dir=tmp / "history")


def test_store_and_csv(tmp: Path) -> None:
    store = new_store(tmp)
    row = store.add_event("files", "created", path=r"C:\x\a.txt", bytes=12)
    assert row["severity"] == "low" and row["confidence"] == "exact"

    store.add_event("persistence", "added", path="HKCU\\Run\\evil")
    assert len(store.query()) == 2
    assert len(store.query(source="files")) == 1
    assert len(store.query(source="files,persistence")) == 2, "comma sources must OR"
    assert len(store.query(q="evil")) == 1, "search must hit path"
    assert store.query(severity="high") == []

    csvs = list((tmp / "history").glob("matrix-*.csv"))
    assert len(csvs) == 1, csvs
    with csvs[0].open(newline="", encoding="utf-8") as fh:
        rows = list(csv.reader(fh))
    assert rows[0] == ["id", *FIELDS]
    assert len(rows) == 3, "header + one row per event"
    assert r"C:\x\a.txt" in rows[1], "CSV must carry the real path"

    # paused must record nothing at all
    store.paused = True
    assert store.add_event("files", "created", path="nope") is None
    assert len(store.query()) == 2
    store.paused = False

    # notify=False still records, just silently
    seen = []
    store.subscribe(seen.append)
    store.add_event("files", "created", path="quiet", notify=False)
    store.add_event("files", "created", path="loud")
    assert [r["path"] for r in seen] == ["loud"]
    assert len(store.query()) == 4
    store.close()
    print("ok  store + csv mirror")


def test_snapshot_diff(tmp: Path) -> None:
    store = new_store(tmp)
    base = {"a": "1", "b": "2"}
    assert store.snapshot_diff("k", base) == ([], []), "first call is a baseline, not 2 alerts"

    added, removed = store.snapshot_diff("k", {"a": "1", "c": "3"})
    assert added == [("c", "3")], added
    assert removed == [("b", "2")], removed

    added, removed = store.snapshot_diff("k", {"a": "9", "c": "3"})
    assert added == [("a", "1 -> 9")], "a changed value must surface"
    assert removed == []

    assert store.snapshot_diff("k", {"a": "9", "c": "3"}) == ([], []), "no churn when stable"
    store.close()
    print("ok  snapshot diff")


def test_correlator(tmp: Path) -> None:
    cfg = {"correlate_window_sec": 60, "upload_procs": {"chrome.exe"}}
    store = new_store(tmp)
    corr = rules.Correlator(store, cfg)
    store.subscribe(corr.on_event)

    # a connection with no preceding file activity is not an upload
    store.add_event("network", "connect", pid=10, process_name="chrome.exe",
                    dest_ip="1.2.3.4", dest_port=443)
    assert store.query(source="correlate") == []

    store.add_event("files", "created", path=r"C:\u\secret.pdf")
    store.add_event("network", "connect", pid=11, process_name="chrome.exe",
                    dest_ip="5.6.7.8", dest_port=443)
    hits = store.query(source="correlate")
    assert len(hits) == 1, hits
    assert hits[0]["path"].endswith("secret.pdf")
    assert hits[0]["confidence"] == "inferred", "timing-only match must not claim certainty"

    # a non-upload process is ignored entirely
    store.add_event("files", "created", path=r"C:\u\other.pdf")
    store.add_event("network", "connect", pid=12, process_name="notepad.exe",
                    dest_ip="9.9.9.9", dest_port=443)
    assert len(store.query(source="correlate")) == 1

    # stale file activity falls out of the window
    corr.recent_files.clear()
    corr.recent_files.append((time.time() - 3600, r"C:\u\old.pdf", None))
    store.add_event("network", "connect", pid=13, process_name="chrome.exe",
                    dest_ip="8.8.4.4", dest_port=443)
    assert len(store.query(source="correlate")) == 1, "expired candidates must not match"

    # a pid match (Sysmon mode) is promoted to exact
    corr.recent_files.clear()
    store.add_event("sysmon", "file_create", pid=77, path=r"C:\u\report.docx")
    store.add_event("sysmon", "network_connect", pid=77, process_name="chrome.exe",
                    dest_ip="4.4.4.4", dest_port=443)
    exact = [r for r in store.query(source="correlate") if r["confidence"] == "exact"]
    assert len(exact) == 1 and exact[0]["path"].endswith("report.docx"), exact
    store.close()
    print("ok  upload correlation")


def test_notifier_gate() -> None:
    cfg = {"toast_min_severity": "medium", "toast_max_per_min": 2, "mute": []}
    n = notify.Notifier(cfg)
    shown = []
    n.show = lambda title, body: shown.append((title, body))

    n.on_event({"source": "files", "kind": "created", "severity": "low", "path": "a"})
    assert shown == [], "low severity must not toast at min=medium"

    for i in range(5):
        n.on_event({"source": "files", "kind": "deleted", "severity": "medium",
                    "path": f"f{i}"})
    assert len(shown) == 2, f"rate limit is 2/min, got {len(shown)}"

    n._sent.clear()  # simulate the window rolling over
    n.on_event({"source": "files", "kind": "deleted", "severity": "high", "path": "z"})
    assert len(shown) == 3
    assert "suppressed" in shown[-1][1], "coalesced count must be reported, not dropped"

    # mutes are read from the live cfg dict, so the settings tab needs no restart
    shown.clear()
    n._sent.clear()
    cfg["mute"] = ["downloads/download"]
    n.on_event({"source": "downloads", "kind": "download", "severity": "medium",
                "path": "x.exe", "url": "http://h/x.exe", "dest_host": "h"})
    assert shown == [], "a muted type must not toast"
    n.on_event({"source": "files", "kind": "deleted", "severity": "medium", "path": "y"})
    assert len(shown) == 1, "muting one type must not silence the others"

    cfg["mute"] = ["files"]  # whole-source mute
    shown.clear()
    n._sent.clear()
    n.on_event({"source": "files", "kind": "deleted", "severity": "high", "path": "y"})
    assert shown == [], "a whole-source mute covers its kinds"

    cfg["toast_min_severity"] = "high"
    cfg["mute"] = []
    n._sent.clear()
    n.on_event({"source": "devices", "kind": "usb_added", "severity": "medium", "path": "E:"})
    assert shown == [], "raising the threshold applies live too"
    print("ok  notification gate + mutes")


def test_settings_validation() -> None:
    good = config.coerce_editable({
        "collectors": ["files", "procs", "bogus"],
        "mute": ["downloads/download"],
        "toast_min_severity": "high",
        "toast_max_per_min": 999,
        "retention_days": 0,
        "procs_log_all": False,
        "unknown_key": "ignored",
    })
    assert good["collectors"] == ["files", "procs"], "unknown collectors are dropped"
    assert good["toast_max_per_min"] == 60, "out-of-range values clamp, not crash"
    assert good["retention_days"] == 1
    assert good["procs_log_all"] is False
    assert "unknown_key" not in good, "only whitelisted keys may be written"

    # junk must never silently disable everything
    assert config.coerce_editable({"collectors": "files"}) == {}
    assert config.coerce_editable({"toast_max_per_min": "abc"}) == {}
    assert config.coerce_editable({"toast_min_severity": "banana"}) == \
        {"toast_min_severity": "medium"}

    assert set(rules.catalog()) == {src for src, _ in rules._SEVERITY}, \
        "catalog must cover every emitted source"
    assert rules.is_muted("downloads", "download", ["downloads/download"])
    assert rules.is_muted("downloads", "download", ["downloads"])
    assert not rules.is_muted("files", "created", ["downloads"])
    print("ok  settings validation")


def test_config_save(tmp: Path) -> None:
    tmp.mkdir(parents=True, exist_ok=True)
    original_home, original_path = config.HOME, config.CONFIG_PATH
    config.HOME, config.CONFIG_PATH = tmp, tmp / "config.toml"
    try:
        config.CONFIG_PATH.write_text(
            'port = 9999\nwatch_dirs = ["Z:\\\\gone"]\n', encoding="utf-8")
        config.save({"toast_max_per_min": 7, "mute": ["files/created"],
                     "procs_log_all": False})
        text = config.CONFIG_PATH.read_text(encoding="utf-8")

        import tomllib
        raw = tomllib.loads(text)
        assert raw["toast_max_per_min"] == 7
        assert raw["mute"] == ["files/created"]
        assert raw["procs_log_all"] is False, "bools must not round-trip as strings"
        assert raw["port"] == 9999, "hand-written keys must survive a save"
        assert raw["watch_dirs"] == ["Z:\\gone"], \
            "a watch dir on an unplugged drive must not be pruned by saving"
    finally:
        config.HOME, config.CONFIG_PATH = original_home, original_path
    print("ok  config save round-trip")


def test_pure_helpers() -> None:
    assert rules.is_executable("a.EXE") and rules.is_executable(r"c:\x\y.ps1")
    assert not rules.is_executable("a.txt") and not rules.is_executable(None)
    globs = ["*.tmp", "*\\appdata\\*"]
    assert rules.should_ignore(r"C:\x\Y.TMP", globs), "matching must be case-insensitive"
    assert rules.should_ignore("C:/u/AppData/Local/x", globs), "forward slashes normalise"
    assert not rules.should_ignore(r"C:\u\Documents\cv.pdf", globs)

    title, body = rules.describe({"source": "correlate", "kind": "possible_upload",
                                 "path": r"C:\u\cv.pdf", "dest_host": "drive.google.com",
                                 "process_name": "chrome.exe"})
    assert "inferred" in body and "cv.pdf" in body, body

    # 13300000000000000 us since 1601 == 2022-03-03T09:46:40Z
    assert _webkit_to_dt(13_300_000_000_000_000).year == 2022
    assert _webkit_to_dt(0).year >= 2024, "unset timestamps fall back to now"
    print("ok  helpers")


if __name__ == "__main__":
    with tempfile.TemporaryDirectory() as d:
        tmp = Path(d)
        test_store_and_csv(tmp / "a")
        test_snapshot_diff(tmp / "b")
        test_correlator(tmp / "c")
        test_config_save(tmp / "d")
    test_notifier_gate()
    test_settings_validation()
    test_pure_helpers()
    print("\nall checks passed")
