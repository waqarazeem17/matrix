"""Self-check: python test_matrix.py

Plain asserts, no framework. Covers the logic that would silently rot: the store's CSV
mirror, snapshot diffing (baseline vs. real change), the upload correlation window, and
the notification gate.
"""
from __future__ import annotations

import csv
import json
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


def test_sensitivity() -> None:
    assert rules.is_sensitive(r"C:\u\Documents\passport_scan.pdf")
    assert rules.is_sensitive(r"C:\u\bank statement 2024.pdf")
    assert rules.is_sensitive(r"C:\u\.ssh\id_rsa")
    assert rules.is_sensitive(r"C:\u\vault.kdbx")
    assert rules.is_sensitive("C:/u/project/.env"), "forward slashes must normalise"
    assert rules.is_sensitive(r"C:\u\TaxReturn.docx"), "matching is case-insensitive"

    assert not rules.is_sensitive(r"C:\u\Pictures\holiday.jpg")
    assert not rules.is_sensitive(r"C:\u\notes.txt")
    assert not rules.is_sensitive(None)
    # a weak hint alone must not clear the bar, or every game save becomes an incident
    assert not rules.is_sensitive(r"C:\games\save01.dat")
    assert rules.sensitivity(r"C:\wallet.dat")[0] >= 2, "weak ext + strong word does clear it"

    score, why = rules.sensitivity(r"C:\u\passport.pem")
    assert score >= 4 and len(why) == 2, (score, why)
    print("ok  sensitive-file scoring")


def test_dest_key() -> None:
    # CDN hostnames rotate per request; without collapsing them everything looks novel
    assert rules.dest_key("r3---sn-8pxuuxa.googlevideo.com", None) == "googlevideo.com"
    assert rules.dest_key("drive.google.com", None) == "google.com"
    assert rules.dest_key("localhost", None) == "localhost"
    assert rules.dest_key(None, "142.250.190.78") == "142.250.190.0/24"
    assert rules.dest_key(None, "2404:6800:4009:820::200e").endswith("::/64")
    assert rules.dest_key(None, None) is None
    print("ok  destination keys")


def test_novelty(tmp: Path) -> None:
    from matrix.analyze import Analyzer

    cfg = {"analysis": True, "novelty_min_dests": 3, "analysis_warmup_hours": 24}
    store = new_store(tmp)
    an = Analyzer(store, cfg)
    store.subscribe(an.on_event)

    def connect(proc, ip):
        store.add_event("network", "connect", process_name=proc, dest_ip=ip, dest_port=443)

    an._warm = False
    connect("sync.exe", "10.0.0.1")
    assert store.query(source="analysis") == [], "nothing is novel during warm-up"

    an._warm = True  # pretend Matrix has been running a day
    for i in range(2):  # 3 destinations known in total, counting the warm-up one
        connect("sync.exe", f"203.0.{i}.5")
    assert store.query(source="analysis") == [], \
        "a process needs a profile before a deviation from it means anything"

    connect("sync.exe", "198.51.100.7")
    hits = store.query(source="analysis")
    assert len(hits) == 1 and hits[0]["kind"] == "novel_destination", hits

    connect("sync.exe", "198.51.100.7")
    assert len(store.query(source="analysis")) == 1, "a known destination is not novel twice"

    # different host, same /24 -> same key, still not novel
    connect("sync.exe", "198.51.100.99")
    assert len(store.query(source="analysis")) == 1, "novelty is per /24, not per address"

    for i in range(20):
        connect("chrome.exe", f"192.0.{i}.1")
    assert len(store.query(source="analysis")) == 1, "browsers are exempt by design"

    cfg["analysis"] = False
    connect("sync.exe", "1.1.1.1")
    assert len(store.query(source="analysis")) == 1, "the settings toggle applies live"
    store.close()
    print("ok  destination novelty")


def test_volume_spike(tmp: Path) -> None:
    from matrix import analyze

    cfg = {"analysis": True, "spike_sigma": 4.0, "spike_min_events": 30,
           "spike_min_hours": 5, "analysis_warmup_hours": 0}
    store = new_store(tmp)
    an = analyze.Analyzer(store, cfg)

    key = "files|03"
    for _ in range(5):  # five quiet days at 03:00, no events in that hour
        an._check_hour("2026-07-01T03")
    base = an._baseline(key)
    assert base["n"] == 5 and base["mean"] < 1, base

    # now a burst in that hour
    for i in range(60):
        store.add_event("files", "created", path=f"f{i}", ts_utc="2026-07-06T03:30:00+00:00")
    an._check_hour("2026-07-06T03")
    spikes = store.query(source="analysis", kind="volume_spike")
    assert len(spikes) == 1, spikes
    assert "files" in spikes[0]["detail"] and "60 events" in spikes[0]["detail"]
    assert spikes[0]["severity"] == "high"

    # the same burst is now part of normal, and a small hour never trips the floor
    for i in range(10):
        store.add_event("files", "created", path=f"g{i}", ts_utc="2026-07-07T03:30:00+00:00")
    an._check_hour("2026-07-07T03")
    assert len(store.query(source="analysis", kind="volume_spike")) == 1, \
        "10 events must not spike regardless of baseline -- below the absolute floor"

    assert analyze._shift_hour("2026-07-06T23", 1) == "2026-07-07T00", "hour rollover"
    assert analyze._shift_hour("2026-01-01T00", -1) == "2025-12-31T23"
    store.close()
    print("ok  volume baselining")


def test_ml_prediction_cache(tmp: Path) -> None:
    store = new_store(tmp)
    assert store.ml_cached("abc123", "EMBER-LightGBM", "1.0") is None

    store.ml_save(target="file", target_key="abc123", model_name="EMBER-LightGBM",
                  model_version="1.0", score=0.93, classification="likely_malicious",
                  reasons={"top_features": ["imports", "entropy"]}, latency_ms=12.5)
    hit = store.ml_cached("abc123", "EMBER-LightGBM", "1.0")
    assert hit and hit["score"] == 0.93 and hit["classification"] == "likely_malicious"
    assert "entropy" in hit["reasons"], "reasons must survive as JSON"

    # re-analysing the same file with the same model must update, not duplicate
    store.ml_save(target="file", target_key="abc123", model_name="EMBER-LightGBM",
                  model_version="1.0", score=0.95, classification="likely_malicious")
    assert len(store.ml_recent()) == 1
    assert store.ml_cached("abc123", "EMBER-LightGBM", "1.0")["score"] == 0.95

    # a new model version is a cache miss by construction
    assert store.ml_cached("abc123", "EMBER-LightGBM", "2.0") is None
    store.ml_save(target="file", target_key="abc123", model_name="EMBER-LightGBM",
                  model_version="2.0", score=0.11, classification="benign")
    assert len(store.ml_recent()) == 2

    store.ml_save(target="window", target_key="2026-07-27T14:05", model_name="IsolationForest",
                  model_version="1.0", score=0.94, classification="anomalous")
    counts = store.ml_counts()
    assert counts["files_analyzed"] == 1, "distinct files, not distinct predictions"
    assert counts["malicious"] == 1
    assert counts["anomalies"] == 1
    assert counts["by_model"]["IsolationForest"] == 1
    assert len(store.ml_recent(model_name="IsolationForest")) == 1
    store.close()
    print("ok  ml prediction cache")


def test_feature_schema(tmp: Path) -> None:
    from ml.common import FeatureSchema, FeatureSchemaMismatch, align, check

    schema = FeatureSchema(name="test", version="1.0",
                           features=["hour_sin", "hour_cos", "path_depth"])
    assert schema.dim == 3
    path = schema.save(tmp / "feature_schema.json")
    loaded = FeatureSchema.load(path)
    assert loaded.features == schema.features
    assert loaded.fingerprint == schema.fingerprint

    # order is part of the identity -- a permutation is a different schema
    permuted = FeatureSchema(name="test", version="1.0",
                             features=["hour_cos", "hour_sin", "path_depth"])
    assert permuted.fingerprint != schema.fingerprint

    check(schema, dim=3, fingerprint=schema.fingerprint)  # must not raise
    for bad in (dict(dim=4), dict(fingerprint="deadbeef"),
                dict(names=["hour_cos", "hour_sin", "path_depth"]),
                dict(names=["hour_sin", "hour_cos"])):
        try:
            check(schema, **bad)
        except FeatureSchemaMismatch:
            pass
        else:
            raise AssertionError(f"check() should have rejected {bad}")

    assert align({"path_depth": 3, "hour_sin": 0.5, "hour_cos": 0.1}, schema) == [0.5, 0.1, 3], \
        "align must order by schema, not by dict insertion order"
    try:
        align({"hour_sin": 0.5}, schema)
    except FeatureSchemaMismatch:
        pass
    else:
        raise AssertionError("missing features must be rejected by default")
    assert align({"hour_sin": 0.5}, schema, fill=0.0) == [0.5, 0.0, 0.0]

    # a hand-edited feature list must not load silently
    raw = json.loads(path.read_text(encoding="utf-8"))
    raw["features"].append("sneaky_extra")
    path.write_text(json.dumps(raw), encoding="utf-8")
    try:
        FeatureSchema.load(path)
    except FeatureSchemaMismatch:
        pass
    else:
        raise AssertionError("edited feature list must fail the fingerprint check")
    print("ok  feature schema + validation")


def test_model_registry(tmp: Path) -> None:
    from ml.common import ModelInfo, Registry

    tmp.mkdir(parents=True, exist_ok=True)
    reg = Registry(tmp / "registry.json")
    assert reg.summary() == []

    reg.register(ModelInfo(name="EMBER-LightGBM", version="1.0", kind="pe_malware",
                           artifact="ml/ember/models/does_not_exist.txt",
                           dataset="EMBER-2018", trained_utc="2026-07-27T10:00:00+00:00",
                           train_samples=800000, status="active"))
    info = Registry(tmp / "registry.json").get("EMBER-LightGBM")
    assert info and info.train_samples == 800000, "registry must round-trip through disk"

    usable, reason = info.available(tmp)
    assert not usable and "missing" in reason, "a registered but absent artifact is not usable"

    artifact = tmp / "ml" / "ember" / "models" / "does_not_exist.txt"
    artifact.parent.mkdir(parents=True, exist_ok=True)
    artifact.write_text("model", encoding="utf-8")
    assert info.available(tmp)[0]

    # metrics only arrive through update_metrics, and start empty
    assert reg.summary()[0]["evaluated"] is False
    reg.update_metrics("EMBER-LightGBM", {"roc_auc": 0.9931, "f1": 0.9712})
    row = Registry(tmp / "registry.json").summary()[0]
    assert row["evaluated"] is True and row["metrics"]["roc_auc"] == 0.9931

    reg.set_status("EMBER-LightGBM", "disabled")
    assert not Registry(tmp / "registry.json").get("EMBER-LightGBM").available(tmp)[0]
    try:
        reg.set_status("EMBER-LightGBM", "banana")
    except ValueError:
        pass
    else:
        raise AssertionError("unknown status must be rejected")

    # a corrupt registry means "no models", never a crash
    (tmp / "registry.json").write_text("{not json", encoding="utf-8")
    assert Registry(tmp / "registry.json").summary() == []
    print("ok  model registry")


def test_ml_bridge_degrades(tmp: Path) -> None:
    from matrix.ml_bridge import MLBridge

    store = new_store(tmp)
    bridge = MLBridge({"ml_enabled": True, "ml_shadow_mode": True}, store)
    status = bridge.status()
    assert {m["name"] for m in status["models"]} >= {"EMBER-LightGBM", "IsolationForest",
                                                     "DeepLog"}
    assert all(not m["available"] for m in status["models"]), \
        "nothing is trained yet, so nothing may report as available"
    assert all(m["metrics"] == {} for m in status["models"]), "no metrics may be invented"
    assert status["any_available"] is False
    assert status["counts"]["predictions"] == 0

    off = MLBridge({"ml_enabled": False}, store)
    assert off.status()["enabled"] is False
    assert off.model_state("EMBER-LightGBM") == (False, "AI disabled in settings")
    assert off.predict_file("x.exe") is None, "prediction must be a no-op, not an error"
    store.close()
    print("ok  ml bridge degrades gracefully")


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
        test_novelty(tmp / "e")
        test_volume_spike(tmp / "f")
        test_ml_prediction_cache(tmp / "g")
        test_feature_schema(tmp / "h")
        test_model_registry(tmp / "i")
        test_ml_bridge_degrades(tmp / "j")
    test_notifier_gate()
    test_settings_validation()
    test_sensitivity()
    test_dest_key()
    test_pure_helpers()
    print("\nall checks passed")
