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
              PE malware         behaviour windows      event sequences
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

An LSTM predicting the next event type from the previous 10 (Du et al., CCS 2017, applied
to Matrix's own stream rather than HDFS logs). Two outputs per prediction:

- **top-k membership** — was what actually happened among the model's k most likely next
  events? This is the anomaly criterion, robust to the model merely being uncertain.
- **surprisal** — `-log P(actual)`. This is the score, used for ranking and by the risk
  engine, because "how surprising" beats a yes/no.

Sequences never straddle a period when Matrix was not running: a gap longer than 15 minutes
splits the session. Otherwise the model learns that "shutdown then boot" is a normal
transition and every restart looks ordinary.

Vocabulary is derived from `rules.catalog()` and **sorted**, so token 7 means the same event
type on every machine. `ml/sequence/sequences.py` is stdlib-only — Matrix tokenises locally
and sends token ids to the worker, so the model never scores a differently-built sequence
than it trained on.

### 4. Risk engine — fusing the signals

Six signals become one 0–100 score with bands **LOW / MEDIUM / HIGH / CRITICAL**.

| Signal | Max points | Source |
|---|---|---|
| PE malware model | 40 | EMBER probability, rescaled around the model's own threshold |
| Deterministic rules | 25 | severity of the rules that fired |
| Behaviour anomaly | 20 | IsolationForest distance below its threshold |
| Process behaviour | 15 | unsigned, run-from-Temp, script-host-from-Office |
| Sequence anomaly | 15 | DeepLog surprisal (absent for now) |
| Network anomaly | 10 | first-contact destinations, unusual ports, correlated uploads |

Three design decisions that matter more than the weights:

**It accumulates evidence rather than averaging.** Averaging would mean a *missing* signal
lowers the score — an untrained sequence model would make a confirmed-malicious executable
look safer. Absent signals contribute zero and are reported as absent.

**The weights sum to 125, capped at 100.** So corroborating signals reach CRITICAL while no
single signal can. The largest single weight (40) sits below the CRITICAL floor (75), and
`ml/risk/config.py` asserts that invariant at import — raising a weight past it fails loudly
instead of silently letting one model declare a crisis.

**Probabilities are rescaled around each model's own threshold.** A raw 0.83 means "just
over the line" for a model operating at 0.827 and "very confident" for one at 0.5. Rescaling
keeps scores comparable across retrains.

Unevaluated or thin-history models are discounted to 40% rather than trusted at face value.

### 5. Explainable findings

Every incident carries a written explanation, and **every line traces to a value in the
evidence**. No language model is involved and none is needed — the explanation is a
rendering of the evidence, which is exactly what makes it trustworthy.

It also reports what was **not** available, so a low score is never mistaken for
"everything was checked and came back clean":

```
LOW - 15/100. Nothing here departs much from normal for this machine.

  - Matrix's deterministic rules fired 1 medium-severity - these are recorded facts,
    not model output.
  - Specifically: network/listen_added.
  - Used port(s) a desktop rarely talks to: 14449.

Contributions:
  deterministic rules       12.5 / 25   rule signals: 1 medium
  network anomaly            2.5 / 10   unusual port(s): 14449

Not available:
  behaviour anomaly        no behaviour window scored
  PE malware model         no PE analysed in this incident
  process behaviour        no process-behaviour flags
  sequence anomaly         sequence model not available
```

### 6. AI Security Assistant

Ask questions about **your own data**, in the ASSISTANT tab or via `POST /api/assistant`.

```
question -> route()    keyword scoring picks a tool (transparent, no model)
         -> fetch()    deterministic query against YOUR database
         -> render()   facts become an answer, by template
         -> provider   OPTIONAL: a model rewords the draft, given only those facts
```

**Retrieval always runs first, and a language model can never change what was found -- only
how it reads.** That ordering is what makes "the assistant must not invent security events"
structural rather than a prompt instruction. Nine tools cover recent activity, high-risk
events, unusual processes, incident summaries, per-event explanations, day-over-day
comparison, downloads, destinations and model status.

Every answer ships with the **evidence rows it was built from**, so you can check it.

If the router cannot match a question confidently it says so and lists what it *can*
retrieve. Guessing at a security answer is worse than admitting the question was not
understood.

**No language model is required, and none is used by default.** The `none` provider composes
answers from templates over retrieved facts and is always available. Optional providers:

| Provider | Needs | Notes |
|---|---|---|
| `none` (default) | nothing | templates over retrieved facts; nothing leaves the machine |
| `ollama` | a local Ollama server | localhost only, no key, no internet |
| `openai` | `MATRIX_LLM_API_KEY` in the **environment** | any OpenAI-compatible endpoint |

API keys are read from the environment only and never written to `config.toml` -- a
plaintext file in `%LOCALAPPDATA%` is the wrong home for a credential. The dashboard states
whether an answer was reworded by a model or composed directly from your data.

```toml
assistant = true
assistant_provider = "none"   # none | ollama | openai
assistant_model = ""
assistant_base_url = ""
```

### 7. Incident grouping

Five alerts about one PowerShell chain is five chances to shrug it off. One incident with
five events is one decision.

```
powershell.exe starts
  -> writes updater.exe to %TEMP%
  -> the PE model flags it
  -> updater.exe contacts a host never seen before
  -> a Run key appears
= INCIDENT, CRITICAL, 5 related events
```

Events are linked by process name, PID, or filename — the last one matters because
"process A writes file B, then file B runs" would otherwise be two unrelated incidents.
Notable events open an incident; ordinary ones join an existing one when they share a link
key, which is how the chain gets captured. An incident closes after 15 idle minutes.

**Raw events are never hidden or moved.** An incident only points at them, and the API can
expand it: `GET /api/incidents`, `GET /api/incident/<id>`.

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
| **DeepLog** | LSTM, next-event | ⚠ shadow | 440 sequence pairs | **+0.22 lift over baseline, but thin** |
| **Risk engine** | rule-based fusion | ✅ active | n/a — not learned | 6 signals -> 0-100 |
| **Explainer** | evidence rendering | ✅ active | n/a — not learned | grounded, no LLM |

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

### DeepLog v1.0 — honest status

An LSTM (2 layers, 64 hidden, 32-dim embeddings, 249 KB) predicting the next event type
from the previous 10. Trained on 440 pairs from 0.6 hours of observation — **also far below
what it needs**, and also confined to `shadow`.

| | Value |
|---|---|
| Training loss | 3.27 → 0.67 over 30 epochs |
| Validation loss | 3.03 → 0.66, bottoming at epoch 20 then rising |
| **Top-1 accuracy (holdout)** | **0.8378** |
| **Majority-class baseline** | **0.6216** (always predict `procs/started`) |
| **Lift over baseline** | **+0.2162** |
| Top-5 accuracy | 0.9910 |
| Distinct next-events in holdout | **4** |
| Surprisal threshold (1% budget) | 7.5715 |
| Injected-sequence detection | 4 / 5 |

**Read those numbers together, not separately.** Three caveats that matter more than the
headline:

1. **Top-1 of 0.84 sounds good until you see the 0.62 baseline.** The +0.22 lift is real
   learning, but the raw accuracy is inflated by a stream where 62% of next-events are the
   same token. `evaluate.py` prints the baseline alongside the accuracy for exactly this
   reason, and warns when the lift falls below 0.02.
2. **Only 4 distinct next-events appeared in the holdout**, so top-5 accuracy of 0.991 is
   nearly meaningless — five guesses cover the entire observed space.
3. **The 4/5 injected detection is a knife-edge, not discrimination.** The five surprisals
   were 8.23, 8.00, 7.62, 7.61, 7.54 against a threshold of 7.57. They are all clustered in
   a 0.7-wide band; the one "miss" is 0.036 below the line. Change the alert budget from 1%
   to 2% and the result flips. The model is not separating these sequences — it is assigning
   them all roughly the same low probability, and the threshold happens to bisect the
   cluster.

Same fix as the behaviour model: let Matrix run for days, then rebuild and retrain.

```bash
python -m ml.sequence.build_sequences && python -m ml.sequence.train && python -m ml.sequence.evaluate
```

### Measured detection — benign attack emulation

`ml/emulate/` performs safe, reversible emulations of adversary *behaviour* on your own
machine, records exactly when each happened, and joins that against `matrix.db`. This
replaces synthetic probes with real recall and latency. **No malware is involved** — each
technique reproduces the shape of an action using ordinary Windows operations, and undoes
itself.

```bash
python -m ml.emulate.runner            # DRY RUN, prints exactly what it would touch
python -m ml.emulate.runner --run
python -m ml.emulate.evaluate --quiet-hours 1
```

Measured run, 6 MITRE-mapped techniques:

| Technique | | Caught | Latency |
|---|---|---|---|
| T1074.001 | Local data staging | yes | 0.0s |
| T1485 | Data destruction (mass delete) | yes | 0.0s |
| T1571 | Non-standard listening port | yes | 2.0s |
| T1071.001 | New outbound destination | yes | 2.0s |
| T1036.005 | Execution from a temp path | **no** | — |
| T1547.001 | Registry Run key persistence | yes | 25.0s |

```
detection rate    5/6 = 83%
mean latency      5.8s
layer coverage    rules x5
false positives   0 medium+ in a quiet hour  (208 startup-burst events excluded)
```

**Three findings worth more than the headline:**

1. **Every detection came from the deterministic rules. The three trained models
   contributed nothing.** EMBER never saw the file (it lives under `%TEMP%`, which is in
   `ignore_globs`); the behaviour and sequence models are in shadow mode on thin history.
   The ML layer currently adds explanation and risk fusion, not detection.
2. **T1036.005 is a genuine gap.** `cmd.exe /c exit` finishes in ~50 ms and the process
   collector polls every 5 s, so a short-lived process is never characterised. Sysmon mode
   would close this; polling cannot.
3. **Restarting Matrix produces ~200 medium+ events.** Snapshot collectors diff against the
   last session, so listening ports and per-user services that changed while the monitor was
   down all report as new. Real changes, wrong severity — the evaluator excludes them from
   the false-positive rate and says how many it excluded.

Two noise bugs the harness surfaced and that are now fixed: per-user service instances
(`cbdhsvc_a19c9`) were re-reported as new services every logon at HIGH severity, and
processes cycling high listening ports (java.exe opened 8 in an hour) generated one alert
each. Before those fixes the measured rate was ~480 false positives per day.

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
INCIDENTS · ASSISTANT · AI · SETTINGS**

### AI tab

- Cards: AI status (ACTIVE / SHADOW / OFF), files analyzed, malicious, anomalous windows,
  high-risk incidents
- **Model status** — one card per model: version, dataset, training date, sample count, and
  its metrics. A model that has never been evaluated shows *"Not evaluated — no metrics
  exist"* rather than a blank or a zero, because a blank cell reads like a bad score and a
  zero reads like a measurement
- 24-hour activity histogram and an incident risk-level distribution
- **Inference worker health** — whether the `.venv-ml` child process is running, whether
  the venv exists at all, PE scans completed/cached/errored, queue depth
- **Recent AI findings** — time, target, model, score, verdict, and the top contributing
  features for that specific file

### Incidents tab

Incident list on the left with a risk bar per incident; click one for:

- The fused score, band, and one-line summary
- **Why Matrix flagged this** — the grounded reasons
- **Not available** — components with no evidence, so a low score is never mistaken for
  "everything was checked and came back clean"
- **Risk breakdown** — a bar per component showing points scored out of its maximum
- **Event chain** — every member event in order, with the arrows between them

The AI and Incidents tabs refresh on entry and on demand rather than every 2 seconds:
re-rendering an explanation while you are reading it moves the text under your cursor.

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

Runs with **no dependencies installed** — 28 checks over the store and CSV mirror, snapshot
diffing, upload correlation, config round-trip, destination novelty, volume baselining, the
ML prediction cache, feature schemas, the model registry, graceful degradation, PE header
parsing, EMBER's feature layout, window features and bucketing, sequence tokenising, assistant routing and grounding, risk fusion, explanation grounding, incident grouping,
notification gating, settings validation and sensitive-file scoring.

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
| 7 · risk engine, explainability, incident grouping | done |
| 8 · dashboard AI pages (model status, risk breakdown, incident view) | done |
| 9 · DeepLog sequence model | pipeline done, needs data |
| 10 · AI assistant over your own data | done |
| 11 · attack-emulation evaluation harness | done |
| 12 · performance measurement, PyInstaller packaging | next |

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
