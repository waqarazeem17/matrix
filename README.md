# Matrix

A local-only, AI-assisted endpoint monitor for your own Windows PC.

It sits in the tray, records what files move, what leaves the machine, what installs itself
into startup and what plugs in — then scores it with trained models, shows it on a dark
dashboard, and toasts you when something matters.

**Everything stays on your machine.** A SQLite database plus a CSV archive under
`%LOCALAPPDATA%\Matrix`. Metadata only: no file contents, no keystrokes, nothing uploaded
anywhere. There is no network client in this project, and no Docker.

---

## Contents

- [What it can and cannot tell you](#what-it-can-and-cannot-tell-you)
- [Quick start](#quick-start)
- [Architecture](#architecture)
- [The AI layer](#the-ai-layer)
- [Model results](#model-results)
- [Training the models](#training-the-models)
- [The dashboard](#the-dashboard)
- [Settings](#settings)
- [Where data lives](#where-data-lives)
- [Tests](#tests)
- [Limitations](#limitations)

---

## What it can and cannot tell you

Being blunt about this up front, because most "file exfiltration monitor" projects are not:
**Windows exposes no "file X was uploaded to host Y" event.** Uploads leave over TLS and the
filename is not on the wire. So every row carries a confidence level:

| What you get | Confidence | How |
|---|---|---|
| Downloads — filename, source URL, save path, bytes, time | **exact** | read from the browser's own history DB, which recorded both halves itself |
| File created / modified / deleted / renamed, with path and time | **exact** | `ReadDirectoryChangesW` (watchdog) |
| Outbound connection — process, remote IP, port, hostname | **exact** | `psutil` polling; a connection opening and closing between polls can be missed |
| Startup/persistence changes, USB drives, listening ports, new processes | **exact** | snapshot diffing of registry, services, tasks, partitions, process list |
| Is this executable malware? | **model output** | EMBER LightGBM, static analysis only |
| Is this 5 minutes unusual for this PC? | **model output** | IsolationForest over behaviour windows |
| "This file was uploaded to that host" | **inferred** | a watched file changed *and* an upload-capable process opened a socket within 60s |
| Bytes uploaded per process | *not available* | needs ETW; machine-wide throughput is shown instead |

Rows marked `inferred` render differently in the dashboard on purpose. A correlation is not
a fact, and this tool will not dress one up as one.

---

## Quick start

```bash
pip install -r requirements.txt
```
```bash
python -m matrix --open
```

Start with Windows (per-user, no admin):

```bash
python scripts\startup.py --install
```

The tray icon lives in the hidden-icons flyout. Click for the dashboard, right-click for
pause / CSV folder / config.

**Matrix runs fully without the AI layer.** If the models are not trained, the dashboard
says so and every collector keeps working.

### Optional: Sysmon

Sysmon (free, Microsoft) adds real process attribution — the one thing userland polling
cannot get. Matrix lights it up automatically when present:

```bash
Sysmon64.exe -accepteula -i sysmon-config.xml
```

Reading the channel needs privilege: run Matrix elevated, or add your account to the local
**Event Log Readers** group. Absent either, the dashboard shows `sysmon OFF` with the reason
and everything else works.

---

## Architecture

```
                            MATRIX  (tray app, no admin)
                                      |
  +--------+--------+--------+--------+--------+--------+--------+
  files  network  downloads persistence devices  procs   sysmon        collectors
  +--------+--------+--------+--------+--------+--------+--------+
                                      |
                              Store  (SQLite + CSV)
                                      |
        +-----------------------------+-----------------------------+
        |                             |                             |
   rules.py                      analyze.py                    ml_bridge
   severity table                novelty + hour-of-day          registry, status
   sensitivity scoring           EWMA baselining                     |
   upload correlation            window scoring                      |
        |                             |                              |
        +-----------------------------+------------------------------+
                                      |
                            mlworker (subprocess)
                                      |
                            .venv-ml : ml/serve.py
                                      |
                  +-------------------+-------------------+
              EMBER-LightGBM     IsolationForest        DeepLog
              PE malware         behaviour windows      sequences
                                                        (phase 4)
                                      |
                              Dashboard (127.0.0.1)
```

**Two Python environments, on purpose:**

| | Environment | Contents |
|---|---|---|
| The monitor | your normal Python | `requirements.txt` — watchdog, psutil, pystray, Pillow, windows-toasts, pywin32 |
| Training + inference | `.venv-ml` | `ml/requirements-ml.txt` — numpy, sklearn, lightgbm, lief, torch |

Matrix never imports numpy, lightgbm or sklearn. Inference runs in a **single long-lived
child process** (`ml/serve.py`) that Matrix talks to over pipes. That buys three things:
models load once instead of per request, the heavy dependencies stay out of the monitor, and
a native-code crash — `lief` on a malformed PE is a real example — kills a restartable child
rather than your security monitor.

`ml/common/` and `ml/anomaly/features.py` are **stdlib-only by contract**, which is what
makes "works without the ML environment" structurally true rather than aspirational.

---

## The AI layer

Three models, each modular and each degrading to "unavailable, here's why".

### 1. EMBER-LightGBM — PE malware detection

Supervised, trained on the [EMBER](https://github.com/elastic/ember) dataset (pre-extracted
static features from 1M Windows executables; **no malware is downloaded or executed, ever**).

When a new process starts or a PE lands in a watched folder, Matrix hashes it, checks the
cache, and statically analyses it. `.exe .dll .sys .scr .ocx .cpl .drv .efi`.

- **Cache key is `sha256 + model_version`** — the same binary is never analysed twice, and
  a retrained model invalidates the cache by construction.
- **Explanations are per-file**, from `pred_contrib=True` (TreeSHAP) — the model's actual
  reasons for *this* executable, not a global importance ranking.
- **The operating threshold is learned, not hardcoded.** `evaluate.py` picks the threshold at
  a 1% false-positive rate from the ROC and stores it with the model. 0.5 is the wrong
  operating point for a desktop scanner.

### 2. IsolationForest — personalised behaviour anomaly

Unsupervised, trained on **your own machine's history**. No labels, and none needed: the
model learns the shape of your ordinary 5-minute windows and scores departures.

47 features per window, all a **pure function of that window's own events** — time-of-day as
sin/cos, log-scaled volume per source, severity mix, file churn, path depth, filename
entropy, destination and port spread, and counts of the signals the deterministic layer
already produced.

Deliberately *not* included: cross-window novelty. `analyze.py` already owns novelty and
writes it into the event stream, so the featuriser counts those rows instead of
re-implementing the idea and drifting.

**Shadow mode is on by default.** The model records and displays but does not change event
severity until you have compared it against the deterministic rules.

### 3. DeepLog — sequence anomaly

Not yet implemented (phase 4). LSTM next-event prediction; surprisal as the anomaly score.

---

## Model results

Every number below came out of a real evaluation run on this machine. **Nothing here is
illustrative or placeholder.** `metrics` can only enter the registry through an
`evaluate.py` run, and the dashboard renders "not evaluated" when the field is empty —
that is enforced in code, not by convention.

### Summary

| Model | Kind | Status | Trained on | Headline |
|---|---|---|---|---|
| **EMBER-LightGBM** | supervised, PE static | ✅ active | 270,000 EMBER rows | **ROC-AUC 0.99503** |
| **IsolationForest** | unsupervised, behaviour | ⚠ shadow | 2 windows | **not usable yet — needs history** |
| **DeepLog** | sequence | ✖ not built | — | phase 4 |

### EMBER-LightGBM v1.0 — full results

Trained on 300k sampled rows (270k train / 30k validation), early-stopped at iteration 316,
**10.7 minutes on 4 CPU cores**. Evaluated on EMBER's full held-out test split.

| Metric | Value |
|---|---|
| Test set | 200,000 rows (100k benign / 100k malicious) |
| **ROC-AUC** | **0.99503** |
| **PR-AUC** | **0.99565** |
| Accuracy @ operating threshold | 0.96799 |
| Precision | 0.98957 |
| Recall | 0.94595 |
| F1 | 0.96727 |
| Operating threshold (1% FPR) | 0.8272 |
| False positives | 997 of 100,000 benign |
| Missed malware | 5,405 of 100,000 malicious |
| Artifact | 39.2 MB, LightGBM text format |
| Features | 2,381 (EMBER v2), fingerprint `06f711b1da232aed` |

**The threshold matters more than the AUC.** At the default 0.5 the same model scores
accuracy 0.9699 / recall 0.9683 — better-looking numbers. At the 1% FPR operating point
recall drops to 0.946 but precision rises to 0.990. Same model, same ROC curve, different
operating point; for something scanning your own PC all day, the false-positive budget is
what decides whether the tool is usable.

For scale, a 20k-row / 30-iteration run scored ROC-AUC 0.971 but only **0.659 recall at 1%
FPR**. AUC barely moved while usable recall improved 44 points — which is why recall at a
fixed low FPR is the metric to watch, not AUC.

Verified on real signed Windows binaries:

```
notepad.exe    p=0.000714 -> benign
kernel32.dll   p=0.000024 -> benign
explorer.exe   p=0.000234 -> benign
cmd.exe        p=0.001916 -> benign
```

### IsolationForest v1.0 — honest status

**This model is not usable yet, and the reason is instructive.**

| | |
|---|---|
| Features | 47, over 5-minute windows |
| Events in database | 746 |
| Event span | 109 days |
| **Windows Matrix actually observed** | **2** |
| Status | `shadow` — records and displays, never changes severity |
| Probe detection | 0 / 6 |

The 109-day span is misleading and `build_dataset.py` now says so. The downloads collector
backfills months of browser history using the **original** download timestamps, so the event
table spans 109 days while the monitor has only run for ~6 minutes. Filling that span with
empty windows produced 31,673 windows of which 31,318 were empty — and training on that
would teach the model that "normal" means "nothing happened", so it would flag every
ordinary minute of real activity.

`build_dataset.py` therefore reconstructs Matrix's own uptime from its `system/start` and
`system/stop` events and keeps only windows it was actually watching. That honestly reports
**2 windows**, and `train.py` refuses to train below 500 unless you pass `--force`.

Forced through to prove the pipeline, the result is exactly what one sample gives you: a
degenerate decision function scoring every input `+0.00000`, and 0/6 probe detection. The
features are fine — the synthetic `port_sweep` probe shows `n_uncommon_ports` at z=+300 and
`usb_dump` shows `n_sensitive` at z=+200 — the model simply has nothing to learn from.

**Fix: let Matrix run for a few days**, then:

```bash
python -m ml.anomaly.build_dataset && python -m ml.anomaly.train && python -m ml.anomaly.evaluate
```

500 windows is about 2 days of uptime. A week is better.

#### How an unlabelled model gets evaluated

There are no labels, so **precision and recall are not computable** and `evaluate.py` will
not print them. What it measures instead:

1. **Alert budget** — flag rate on a chronologically held-out stretch, converted to
   alerts/day. For a monitor this is the number that decides usability.
2. **Stability** — holdout flag rate vs training flag rate. A much higher holdout rate means
   either your behaviour changed or the model is fitting noise.
3. **Synthetic probes** — six hand-built windows shaped like behaviour worth catching: mass
   deletion, a sensitive-file exfil pattern, a USB dump, a persistence burst, randomly named
   droppers, a port sweep. No malware. Detection over them is a real number, but it measures
   "does the model react to designed extremes", **not** "does it catch real attacks".

Real precision/recall needs labelled attack behaviour on your own machine — that is the
phase 8 injection harness, not this file.

---

## Training the models

Set up the ML environment once (**no Docker** — a plain virtualenv):

```bash
ml\setup_venv.bat
```
```bash
.venv-ml\Scripts\activate
```

### EMBER (PE malware)

```bash
python -m ml.ember.download
```
```bash
python -m ml.ember.prepare
```
```bash
python -m ml.ember.train --rows 300000
```
```bash
python -m ml.ember.evaluate
```

`download` fetches ~1.7 GB compressed / ~10 GB extracted of pre-extracted features.
`prepare` vectorises (~13 min on 4 cores). `train` at defaults is 1000 iterations over all
600k labelled rows; `--rows 300000` was used here because the full matrix needs 5.7 GB
against 10.4 GB free — **RAM is the binding constraint, not CPU**.

Test one file by hand:

```bash
python -m ml.ember.inference --path C:\Windows\System32\notepad.exe
```

### Anomaly (your own behaviour)

```bash
python -m ml.anomaly.build_dataset
```
```bash
python -m ml.anomaly.train
```
```bash
python -m ml.anomaly.evaluate
```

No download, no dataset, seconds to train. It just needs Matrix to have been running.

### Training elsewhere (Kaggle / Colab)

`ml/notebooks/kaggle_ember_train.ipynb` is self-contained — upload it, set **Accelerator:
None (CPU)** and **Internet: On**, Run All, download the zip.

Choose CPU, not GPU: LightGBM gains nothing from a GPU on 2,381 dense features, and CPU
sessions give **more RAM**, which is the actual limit. The win is all 600k rows instead of
300k.

Then locally, with the three files dropped into `ml\ember\models\`:

```bash
python -m ml.import_model ember
```

`import_model` validates the feature fingerprint and reads metrics only from
`metadata.json`. A model whose feature layout does not match your install is **refused**,
not registered.

`ml/notebooks/ember_training.ipynb` is the local version with learning curves, ROC/PR plots,
confusion matrix and feature-importance breakdown. It imports from `ml.ember.*` rather than
reimplementing anything, so the notebook cannot drift from what ships.

### The model registry

`ml/registry.json` records what is trained, where the artifact is, what it was trained on
and what it actually scored. It is a file rather than a table in `matrix.db` because training
runs in a different interpreter while the tray app holds that database open.

```bash
python -c "import json;from ml.common import Registry;print(json.dumps(Registry().summary(),indent=2))"
```

---

## The dashboard

`http://127.0.0.1:8787` — loopback only, and it rejects requests whose `Host` header is not
loopback so a web page cannot DNS-rebind onto it.

Tabs: **ALL · FILES · DOWNLOADS · NETWORK · UPLOADS · ANALYSIS · SECURITY · SYSMON ·
SETTINGS**

- Header pills: uptime, Sysmon state, machine-wide throughput, pause toggle
- Cards: total events, last 24h, medium and high counts
- 24-hour activity histogram (CSS only, no chart library)
- High-severity alerts and top destinations
- Event table, **50 rows per page** with PREV/NEXT. Live polling freezes past page 1 —
  new events shift every offset, so the table would reshuffle while you read it
- Search, severity filter, and **Export CSV** covering the whole filtered set, not just the
  visible page
- Inferred rows render italic with an `inferred` badge

---

## Settings

Everything is editable from the **Settings** tab, which writes `config.toml` and applies the
change immediately — only `port` needs a restart, and the tab says so.

- **Start with Windows** — ticks the `HKCU\...\Run` entry
- **Trackers** — per-collector on/off, live. Re-enabling one re-baselines, so turning `procs`
  back on does not report every running process as new
- **Notifications** — severity threshold, per-minute cap, and a tick per event type. Muting
  stops the popup only; the event is still recorded
- **Behaviour analysis** — novel destinations, volume spikes, sigma, warm-up state
- **AI** — enable, shadow mode, PE scanning, max file size

Hand-written keys survive a save; the file is merged, not regenerated.

```toml
port = 8787
watch_dirs = ["C:\\Users\\you\\Documents", "C:\\Users\\you\\Downloads"]
toast_min_severity = "medium"
toast_max_per_min = 3
mute = ["downloads/download"]
retention_days = 90
analysis = true
ml_enabled = true
ml_shadow_mode = true
```

---

## Where data lives

| Path | What |
|---|---|
| `%LOCALAPPDATA%\Matrix\matrix.db` | events, snapshots, `ml_predictions`; pruned after `retention_days` |
| `%LOCALAPPDATA%\Matrix\history\matrix-YYYY-MM.csv` | append-only archive, flushed per row, **never pruned** |
| `%LOCALAPPDATA%\Matrix\config.toml` | written on first run |
| `ml/registry.json` | what is trained and what it scored |
| `ml/<module>/models/` | artifacts, feature schemas, metadata (gitignored) |
| `ml/reports/` | evaluation output (gitignored) |

The CSV is flushed on every event rather than buffered — one syscall for an audit trail that
survives the process being killed, which is the exact scenario this tool exists for.

---

## Tests

```bash
python test_matrix.py
```

Runs with **no dependencies installed** — 22 checks over the store and CSV mirror, snapshot
diffing, upload correlation, config round-trip, destination novelty, volume baselining, the
ML prediction cache, feature schemas, the model registry, graceful degradation, PE header
parsing, EMBER's feature layout, window features and bucketing, notification gating, settings
validation and sensitive-file scoring.

---

## Limitations

Stated rather than quietly missing.

- **The behaviour model needs days of uptime.** Right now it has 2 observed windows and is
  correctly reported as unusable.
- **Per-process upload byte counts** — needs ETW (`Microsoft-Windows-Kernel-Network`).
- **Parser-version skew**: EMBER's features were computed with lief 0.9.0; local scans use
  lief 0.12.3 (pinned, because 0.13+ removed `lief.bad_format` which ember catches). Test
  metrics are unaffected, but real-world accuracy on your disk may be slightly lower and
  this is not quantified.
- **997 false positives per 100k benign files** is the honest cost of 94.6% recall. On a
  machine with tens of thousands of executables that is a lot of noise, which is why this
  feeds a risk engine (phase 5) rather than alerting directly.
- **Non-storage USB** (HID, network adapters) is not watched — only removable volumes.
- **No geo/ASN lookup** — reverse DNS only, no external API calls, by design.
- Webcam/mic access, clipboard capture and file-content hashing are not implemented.
- **This is a monitor, not an antivirus and not a firewall.** It records and tells you. It
  does not block anything.

### Roadmap

| Phase | Status |
|---|---|
| 1–2 · collectors, dashboard, settings, CSV archive | done |
| 3 · behaviour analytics (novelty, EWMA baselining) | done |
| 4 · ML foundation, registry, graceful degradation | done |
| 5 · EMBER PE malware detection | done |
| 6 · behaviour anomaly model | pipeline done, needs data |
| 7 · DeepLog sequence model | next |
| 8 · risk engine, explainability, incident grouping | planned |
| 9 · AI assistant over your own data | planned |
| 10 · attack-emulation evaluation harness | planned |

---

## Security note

Matrix is for watching **your own machine**. Static analysis only — files are parsed, never
executed. Nothing is uploaded anywhere; there is no network client in this project. The
dashboard binds to `127.0.0.1` and has no authentication because it has no remote surface —
do not add a `0.0.0.0` bind without adding auth first.

No malware is downloaded, created or run at any point. EMBER distributes numeric features,
not binaries. Evaluation uses hand-built synthetic event windows, not real attacks.

---

Made by **Waqar Azeem** · GitHub: [waqarazeem17](https://github.com/waqarazeem17)
