# Matrix

A local-only activity monitor for your own Windows PC. It sits in the tray, records what
files move, what leaves the machine, what installs itself into startup, and what plugs in
— then shows it on a dashboard and toasts you when something notable happens.

Everything stays on your machine: a SQLite database plus a CSV archive under
`%LOCALAPPDATA%\Matrix`. Metadata only — no file contents, no keystrokes, nothing uploaded
anywhere. There is no network client in this project at all.

## What it can and cannot tell you

Being straight about this up front, because most "file exfiltration monitor" projects are
not: **Windows exposes no "file X was uploaded to host Y" event.** Uploads leave over TLS
and the filename is not on the wire. So Matrix labels every row with its confidence:

| What you get | Confidence | How |
|---|---|---|
| Downloads — filename, source URL, save path, bytes, time | **exact** | read from the browser's own history DB, which recorded both halves itself |
| File created / modified / deleted / renamed, with path and time | **exact** | `ReadDirectoryChangesW` (watchdog) |
| Outbound connection — process, remote IP, port, hostname | **exact** | `psutil` polling; a connection opening and closing between polls can be missed |
| Startup/persistence changes, USB drives, listening ports, new processes | **exact** | snapshot diffing of the registry, services, tasks, partitions, process list |
| "This file was uploaded to that host" | **inferred** | a watched file changed *and* an upload-capable process opened a socket within 60s |
| Bytes uploaded per process | *not available* | needs ETW; machine-wide throughput is shown instead |

Rows marked `inferred` render differently in the dashboard on purpose. A correlation is
not a fact, and this tool will not dress one up as one.

### Sysmon mode (optional, recommended)

Sysmon is a free Microsoft tool that logs process→file and process→network events with
real process attribution — the one thing userland polling cannot get. Matrix runs fine
without it and lights up automatically when it's present, which turns the upload
correlation from timing-only into a PID match (`confidence: exact`).

```bash
Sysmon64.exe -accepteula -i sysmon-config.xml
```

The bundled [sysmon-config.xml](sysmon-config.xml) enables only the five events Matrix
reads and silences the rest, so the event log doesn't balloon.

Reading the Sysmon channel needs privilege: either run Matrix elevated, or add your
account to the local **Event Log Readers** group. If neither is true, the dashboard shows
`sysmon OFF` with the reason on hover, and everything else keeps working.

## Install

```bash
pip install -r requirements.txt
```

Run it:

```bash
python -m matrix --open
```

Start with Windows (per-user, no admin):

```bash
python scripts\startup.py --install
```

`--uninstall` removes it, `--status` shows what's registered. Matrix skips its own entry
when watching for startup changes, so it doesn't alert on itself.

## Using it

The tray icon lives in the hidden-icons flyout. Click it for the dashboard, or right-click
for pause / CSV folder / config.

Dashboard tabs: **Files**, **Downloads**, **Network**, **Uploads** (the inferred ones),
**Security** (persistence, devices, processes), **Sysmon**. Search and severity filters
apply to the table, and *Export CSV* exports exactly what you're filtered to.

### Settings tab

Everything below is editable from the dashboard's **Settings** tab, which writes
`config.toml` and applies the change immediately — no restart:

- **Start with Windows** — ticks/unticks the `HKCU\...\Run` entry, same code as the CLI.
- **Trackers** — per-collector on/off. Turning one off stops its thread there and then;
  turning it back on starts a fresh one that re-baselines, so re-enabling `procs` does not
  report every already-running process as new.
- **Notifications** — the severity threshold, the per-minute cap, and a tick per event type.
  Unticking `downloads/download` stops the popup; the download is still recorded and still
  shows on the dashboard. Types that can never reach the current threshold say so inline.
- **Other** — log every process start or only suspicious ones, auto-watch USB drives,
  and the database retention window.

Only `port` needs a restart, and the tab tells you so. Hand-written keys in `config.toml`
survive a save — the file is merged, not regenerated.

### What triggers a toast

Only `medium` and above by default, capped at 3/minute with the overflow coalesced into
`(+N more suppressed)`. Unzipping an archive into Downloads should not produce 400
notifications. Raise or lower the gate in `config.toml`:

```toml
toast_min_severity = "high"   # low | medium | high
toast_max_per_min = 3
```

High severity, i.e. what actually wakes you up: something added itself to startup, a mass
file deletion (25+ in a minute), a process running from Temp or unsigned, a double
extension like `invoice.pdf.exe`.

## Data

| Path | What |
|---|---|
| `%LOCALAPPDATA%\Matrix\matrix.db` | queryable store, pruned after `retention_days` (90) |
| `%LOCALAPPDATA%\Matrix\history\matrix-YYYY-MM.csv` | append-only archive, one row per event, flushed per write, **never pruned** |
| `%LOCALAPPDATA%\Matrix\config.toml` | written on first run with the knobs in it |

The CSV is flushed on every single event rather than buffered — that costs a syscall and
buys an audit trail that survives the process being killed, which is the exact scenario
this tool exists for.

## Configuration

`config.toml`, all optional:

```toml
port = 8787                 # the only key that needs a restart
watch_dirs = ["C:\\Users\\you\\Documents", "C:\\Users\\you\\Downloads"]
watch_removable = true      # auto-watch USB drives when they appear
procs_log_all = true        # false = only record processes that look suspicious
retention_days = 90
collectors = ["files", "network", "downloads", "persistence", "devices", "procs", "sysmon"]
mute = ["downloads/download", "procs"]   # silence toasts; still recorded
```

Whole-profile watching is possible but drowns in `AppData` churn, hence the defaults.

## Tests

```bash
python test_matrix.py
```

Runs without the dependencies installed — it only exercises the store, the diffing, the
correlation window and the notification gate.

## Not included

Stated rather than quietly missing:

- **Per-process upload byte counts** — needs ETW (`Microsoft-Windows-Kernel-Network`).
- **Non-storage USB** (HID, network adapters) — only removable volumes are watched, so a
  malicious keyboard-emulating device won't show up.
- **Geo/ASN lookup** on destination IPs — reverse DNS only; no external API calls, by design.
- **Webcam/mic access, clipboard capture, file-content hashing.**
- This is a *monitor*, not an antivirus and not a firewall. It records and tells you.
  It does not block anything.

## Security note

Matrix is for watching **your own machine**. The dashboard binds to `127.0.0.1` only and
rejects requests whose `Host` header isn't loopback, so a webpage can't DNS-rebind onto
it. There is no authentication because there is no remote surface — don't add a
`0.0.0.0` bind without adding auth first.
