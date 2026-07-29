"""Config + paths. Everything lives under %LOCALAPPDATA%\\Matrix unless MATRIX_HOME is set."""
from __future__ import annotations

import os
import tomllib
from pathlib import Path

from .appdir import bundled

APP_NAME = "Matrix"

HOME = Path(os.environ.get("MATRIX_HOME") or Path(os.environ["LOCALAPPDATA"]) / "Matrix")
DB_PATH = HOME / "matrix.db"
HISTORY_DIR = HOME / "history"
CONFIG_PATH = HOME / "config.toml"
WEB_DIR = bundled("matrix", "web")   # baked into the exe; see appdir.py

_USER = Path(os.environ["USERPROFILE"])

DEFAULTS: dict = {
    # Folders watched for file activity. Whole-profile watching is possible but drowns
    # you in AppData churn, so we default to the places your actual files live.
    "watch_dirs": [
        str(_USER / "Desktop"),
        str(_USER / "Documents"),
        str(_USER / "Downloads"),
        str(_USER / "Pictures"),
        str(_USER / "Videos"),
    ],
    # Editor/browser/office scratch files. These are noise, not activity.
    "ignore_globs": [
        "*.tmp", "*.temp", "*.crdownload", "*.part", "*.partial", "*.download",
        "~$*", ".~*", "*.swp", "*~", "*.lnk",
        "*\\.git\\*", "*\\node_modules\\*", "*\\__pycache__\\*",
        "*\\AppData\\*", "*\\$RECYCLE.BIN\\*",
    ],
    # Matrix registers itself to start with Windows on first run. Unticking it in the
    # settings tab sets this to false, and it is then never re-registered -- software that
    # reinstates its own autostart after you removed it is the behaviour this tool exists
    # to catch.
    "autostart": True,
    "port": 8787,
    "toast_min_severity": "medium",   # low | medium | high
    "toast_max_per_min": 3,
    # Silence toasts for specific event types: "downloads" or "downloads/download".
    # Events are still recorded -- this only stops the popup.
    "mute": [],
    "retention_days": 90,             # DB only; CSV history is never pruned
    "watch_removable": True,          # auto-watch USB drives on arrival
    "procs_log_all": True,            # False = only record processes that look suspicious
    "collectors": ["files", "network", "downloads", "persistence", "devices", "procs", "sysmon"],
    # Processes plausible as upload vectors, for the file<->connection correlation.
    "upload_procs": [
        "chrome.exe", "msedge.exe", "firefox.exe", "brave.exe", "opera.exe",
        "iexplore.exe", "curl.exe", "wget.exe", "powershell.exe", "pwsh.exe",
        "python.exe", "ftp.exe", "winscp.exe", "filezilla.exe", "rclone.exe",
        "dropbox.exe", "onedrive.exe", "googledrivefs.exe", "megasync.exe",
        "telegram.exe", "discord.exe", "slack.exe", "whatsapp.exe", "teams.exe",
    ],
    "correlate_window_sec": 60,

    # --- behavioural analysis (matrix/analyze.py) ---
    "analysis": True,
    # Nothing is called anomalous until Matrix has watched for this long: on a fresh
    # install every destination is novel and every hour is a record.
    "analysis_warmup_hours": 24,
    "novelty_min_dests": 5,     # distinct destinations a process needs before novelty counts
    "spike_sigma": 4.0,         # deviations above the hour-of-day mean to flag
    "spike_min_events": 30,     # absolute floor, so 3-vs-0 is not "a spike"
    "spike_min_hours": 5,       # days of that hour observed before flagging it

    # --- AI layer (matrix/ml_bridge.py, models trained under ml/) ---
    # Every one of these degrades to "off" if the artifacts or dependencies are absent;
    # Matrix never requires the ML venv to run.
    "ml_enabled": True,
    # Shadow mode: models record and display predictions but do not change event severity.
    # Leave this on until you have compared the model against the deterministic rules.
    "ml_shadow_mode": True,
    "ml_scan_pe": True,         # statically analyse new PE files (never executed)
    "ml_max_file_mb": 64,       # skip PE files larger than this
    "incidents": True,          # group related events and score them
    # Per-process behaviour profiles (matrix/profiles.py). Learns each program's normal
    # parent, execution location, ports and active hours; flags first-time deviations.
    "profiles": True,
    "profile_min_observations": 50,   # before "never seen before" means anything
    "profile_min_hours": 6,           # distinct hours seen before odd-hour detection
    "profile_min_days": 3,            # days of coverage before judging time-of-day

    # --- assistant (ml/assistant/) ---
    # Answers questions about your own data. Retrieval is deterministic; a language model
    # is OPTIONAL and only rewords facts already retrieved. Default needs no model at all.
    "assistant": True,
    "assistant_provider": "none",   # none | ollama | openai
    "assistant_model": "",
    "assistant_base_url": "",
}


def load() -> dict:
    """Defaults overlaid with config.toml. Creates the data dirs as a side effect."""
    HISTORY_DIR.mkdir(parents=True, exist_ok=True)
    cfg = dict(DEFAULTS)
    if CONFIG_PATH.exists():
        try:
            with CONFIG_PATH.open("rb") as fh:
                cfg.update(tomllib.load(fh))
        except (tomllib.TOMLDecodeError, OSError) as exc:
            # A hand-edited config with a typo must not stop the monitor from starting.
            # Defaults are always a safe fallback; the broken file is left alone so the
            # user can fix it rather than having their settings silently destroyed.
            print(f"WARNING: {CONFIG_PATH} could not be read ({exc}); using defaults")
    cfg["watch_dirs"] = [
        str(Path(os.path.expandvars(d)).resolve())
        for d in cfg["watch_dirs"]
        if Path(os.path.expandvars(d)).is_dir()
    ]
    cfg["upload_procs"] = {p.lower() for p in cfg["upload_procs"]}
    return cfg


# What each collector does, for the settings tab. Keys match the "collectors" list.
COLLECTORS = {
    "files": "File created / modified / deleted / renamed in the watched folders",
    "network": "Outbound connections and new listening ports",
    "downloads": "Downloads read from your browsers' own history (exact URL + filename)",
    "persistence": "Things adding themselves to startup: Run keys, services, tasks",
    "devices": "USB / removable drive arrival and removal",
    "procs": "New processes, unsigned binaries, programs run from Temp",
    "sysmon": "Process-attributed events, if Sysmon is installed and readable",
}

# Keys the dashboard is allowed to write, with a coercer per key. Anything not listed here
# is hand-edit-only -- the settings tab is a trust boundary like any other input.
def _as_list(v) -> list:
    """A JSON string where a list belongs would otherwise iterate character by character
    and quietly produce nonsense (e.g. "files" -> no valid collectors -> all off)."""
    if not isinstance(v, (list, tuple)):
        raise TypeError("expected a list")
    return list(v)


EDITABLE = {
    "collectors": lambda v: [s for s in _as_list(v) if s in COLLECTORS],
    "mute": lambda v: [str(s)[:64] for s in _as_list(v)][:200],
    "toast_min_severity": lambda v: v if v in ("low", "medium", "high") else "medium",
    "toast_max_per_min": lambda v: max(1, min(60, int(v))),
    "retention_days": lambda v: max(1, min(3650, int(v))),
    "procs_log_all": lambda v: bool(v),
    "watch_removable": lambda v: bool(v),
    "analysis": lambda v: bool(v),
    "spike_sigma": lambda v: max(1.0, min(10.0, float(v))),
    "novelty_min_dests": lambda v: max(0, min(1000, int(v))),
    "autostart": lambda v: bool(v),
    "ml_enabled": lambda v: bool(v),
    "ml_shadow_mode": lambda v: bool(v),
    "ml_scan_pe": lambda v: bool(v),
    "ml_max_file_mb": lambda v: max(1, min(512, int(v))),
    "incidents": lambda v: bool(v),
    "profiles": lambda v: bool(v),
    "profile_min_observations": lambda v: max(5, min(10000, int(v))),
    "profile_min_hours": lambda v: max(1, min(24, int(v))),
    "profile_min_days": lambda v: max(0, min(90, int(v))),
    "assistant": lambda v: bool(v),
    "assistant_provider": lambda v: v if v in ("none", "ollama", "openai") else "none",
    "assistant_model": lambda v: str(v)[:80],
    "assistant_base_url": lambda v: str(v)[:200] if str(v).startswith(("http://", "https://")) or not v else "",
}


def coerce_editable(payload: dict) -> dict:
    """Whitelist + type-coerce a settings payload. Unknown keys are dropped, not trusted."""
    out = {}
    for key, coerce in EDITABLE.items():
        if key in payload:
            try:
                out[key] = coerce(payload[key])
            except (TypeError, ValueError):
                pass  # keep the current value rather than accept junk
    return out


def _toml_value(v) -> str:
    if isinstance(v, bool):
        return "true" if v else "false"
    if isinstance(v, (int, float)):
        return str(v)
    if isinstance(v, (list, tuple, set)):
        return "[" + ", ".join(_toml_value(x) for x in sorted(v, key=str)) + "]"
    return '"' + str(v).replace("\\", "\\\\").replace('"', '\\"') + '"'


def save(changes: dict) -> Path:
    """Merge `changes` into config.toml and rewrite it.

    Merges over the file's *raw* contents rather than the loaded config, so hand-written
    keys survive and watch_dirs pointing at a currently-unplugged drive is not silently
    pruned (load() filters those out for the running process only).

    ponytail: hand-rolled emitter -- stdlib reads TOML but cannot write it, and the value
    types here are bool/int/str/list-of-str. Reach for tomli-w if that stops being true.
    """
    HOME.mkdir(parents=True, exist_ok=True)
    raw: dict = {}
    if CONFIG_PATH.exists():
        try:
            with CONFIG_PATH.open("rb") as fh:
                raw = tomllib.load(fh)
        except (tomllib.TOMLDecodeError, OSError):
            raw = {}  # unparseable: rewrite from defaults rather than refuse to save
    raw.update(changes)
    body = ["# Matrix config. Edited by hand or from the dashboard's settings tab.\n"]
    body += [f"{k} = {_toml_value(v)}\n" for k, v in raw.items()
             if not isinstance(v, dict)]
    CONFIG_PATH.write_text("".join(body), encoding="utf-8")
    return CONFIG_PATH


def write_default_config() -> Path:
    """Drop a commented config.toml so the knobs are discoverable. Never overwrites."""
    if CONFIG_PATH.exists():
        return CONFIG_PATH
    HOME.mkdir(parents=True, exist_ok=True)
    # Every value goes through _toml_value. Windows paths are the reason: in a TOML basic
    # string "C:\Users\..." makes \U a unicode escape, so a hand-built line produces a file
    # that cannot be parsed back -- which stopped Matrix starting a second time.
    def line(key, comment=""):
        return f"{key} = {_toml_value(DEFAULTS[key])}" + (f"  # {comment}" if comment else "") + "\n"

    lines = [
        "# Matrix config. Delete any line to fall back to its default.\n",
        line("port", "restart required"),
        line("toast_min_severity", "low | medium | high"),
        line("toast_max_per_min"),
        line("retention_days", "database only; the CSV archive is never pruned"),
        line("watch_removable"),
        line("correlate_window_sec"),
        "\n# --- behaviour analysis ---\n",
        line("analysis"),
        line("analysis_warmup_hours"),
        line("spike_sigma"),
        "\n# --- AI layer (models live under ml/) ---\n",
        line("ml_enabled"),
        line("ml_shadow_mode", "record predictions without changing severity"),
        line("ml_scan_pe"),
        "\n",
        line("watch_dirs"),
    ]
    CONFIG_PATH.write_text("".join(lines), encoding="utf-8")
    return CONFIG_PATH
