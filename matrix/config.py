"""Config + paths. Everything lives under %LOCALAPPDATA%\\Matrix unless MATRIX_HOME is set."""
from __future__ import annotations

import os
import tomllib
from pathlib import Path

APP_NAME = "Matrix"

HOME = Path(os.environ.get("MATRIX_HOME") or Path(os.environ["LOCALAPPDATA"]) / "Matrix")
DB_PATH = HOME / "matrix.db"
HISTORY_DIR = HOME / "history"
CONFIG_PATH = HOME / "config.toml"
WEB_DIR = Path(__file__).parent / "web"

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
    "port": 8787,
    "toast_min_severity": "medium",   # low | medium | high
    "toast_max_per_min": 3,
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
}


def load() -> dict:
    """Defaults overlaid with config.toml. Creates the data dirs as a side effect."""
    HISTORY_DIR.mkdir(parents=True, exist_ok=True)
    cfg = dict(DEFAULTS)
    if CONFIG_PATH.exists():
        with CONFIG_PATH.open("rb") as fh:
            cfg.update(tomllib.load(fh))
    cfg["watch_dirs"] = [
        str(Path(os.path.expandvars(d)).resolve())
        for d in cfg["watch_dirs"]
        if Path(os.path.expandvars(d)).is_dir()
    ]
    cfg["upload_procs"] = {p.lower() for p in cfg["upload_procs"]}
    return cfg


def write_default_config() -> Path:
    """Drop a commented config.toml so the knobs are discoverable. Never overwrites."""
    if CONFIG_PATH.exists():
        return CONFIG_PATH
    HOME.mkdir(parents=True, exist_ok=True)
    lines = [
        "# Matrix config. Delete any line to fall back to its default.\n",
        f"port = {DEFAULTS['port']}\n",
        f'toast_min_severity = "{DEFAULTS["toast_min_severity"]}"  # low | medium | high\n',
        f"toast_max_per_min = {DEFAULTS['toast_max_per_min']}\n",
        f"retention_days = {DEFAULTS['retention_days']}\n",
        f"watch_removable = {str(DEFAULTS['watch_removable']).lower()}\n",
        f"correlate_window_sec = {DEFAULTS['correlate_window_sec']}\n",
        "\nwatch_dirs = [\n",
        *[f'  "{d}",\n' for d in DEFAULTS["watch_dirs"]],
        "]\n",
    ]
    CONFIG_PATH.write_text("".join(lines), encoding="utf-8")
    return CONFIG_PATH
