# Matrix ML

Training pipelines for Matrix's AI layer. **No Docker anywhere** — everything runs in a
plain virtualenv on the host.

The monitor and the trainer are deliberately separate environments:

| | Environment | Needs |
|---|---|---|
| Matrix monitor | your normal Python / `.venv` | `requirements.txt` — watchdog, psutil, pystray, Pillow, windows-toasts, pywin32 |
| Training + evaluation | `.venv-ml` | `ml/requirements-ml.txt` — numpy, sklearn, lightgbm, torch, lief |

**Matrix runs with the ML environment absent.** `ml/common/` is stdlib-only by contract, so
the monitor can read the registry, report model status and degrade cleanly without any of
the above installed. If a model artifact is missing, the dashboard says so; nothing crashes
and no collector stops.

## Setup

```bash
ml\setup_venv.bat
```

or

```bash
powershell -ExecutionPolicy Bypass -File ml\setup_venv.ps1
```

Then activate it when training:

```bash
.venv-ml\Scripts\activate
```

## Layout

```
ml/
├── common/          stdlib only -- imported by matrix/ at runtime
│   ├── schemas.py             FeatureSchema: names, order, fingerprint
│   ├── feature_validation.py  the anti-train/serve-skew check
│   ├── model_registry.py      registry.json read/write
│   └── paths.py
├── ember/           PE malware classification      (phase 2)
├── anomaly/         behavioural anomaly detection  (phase 3)
├── sequence/        DeepLog-style sequence model   (phase 4)
├── risk/            score fusion                   (phase 5)
├── explain/         evidence -> human explanation  (phase 5)
├── assistant/       optional retrieval assistant   (phase 7)
├── data/            downloaded datasets (gitignored, can be many GB)
├── reports/         evaluation output (gitignored)
└── registry.json    what is trained, and what it actually scored
```

## The registry

`registry.json` is the single source of truth for what Matrix will load. It is a file
rather than a table in `matrix.db` because training runs in a different interpreter while
the tray app holds that database open — the trainer writing to it would invite lock
contention for no benefit.

**`metrics` is only ever written by an `evaluate.py` run.** There is no code path that can
put a number there that no evaluation produced, and the dashboard renders "not evaluated"
when the field is empty. That is deliberate: a security tool that displays an invented
accuracy figure is worse than one that displays none.

## Known install snag: EMBER

`ember` is not on PyPI and its feature extractor is sensitive to the `lief` version. The
setup scripts install it separately so a failure there doesn't abort the rest — the anomaly
and sequence models don't need it.

If `pip install git+https://github.com/elastic/ember.git` fails:

- **Training still works.** EMBER publishes pre-vectorised `X_train.dat` / `y_train.dat`
  memmaps; `ml/ember/train.py` reads those directly and needs only numpy + lightgbm.
- **Local PE inference will not**, because extracting the same 2381 features from an
  executable on your disk requires `lief`. Matrix reports the model as unavailable with
  that reason rather than guessing.

Do not work around this by reimplementing EMBER's feature extractor — a near-miss
reimplementation is precisely the train/serve skew the schema check exists to catch.

## Commands

Run these with `.venv-ml` activated, from the repository root.

### EMBER — PE malware classification

```bash
python -m ml.ember.download
```
```bash
python -m ml.ember.prepare
```
```bash
python -m ml.ember.train
```
```bash
python -m ml.ember.evaluate
```

`download` fetches ~3 GB compressed (~10 GB extracted) of **pre-extracted features** — no
executables, nothing malicious, nothing is ever run. If the URL has moved, grab the archive
from the EMBER repo and pass `--from-local <path>`.

`prepare` vectorises the raw JSONL into memmapped matrices. Expect tens of minutes.

`train` takes a long time at default settings (1000 boosting rounds, 2048 leaves, ~600k
labelled rows). For a first pass:

```bash
python -m ml.ember.train --rows 200000 --num-iterations 200
```

It registers the model as **disabled with no metrics**. Only `evaluate` flips it to active,
and only `evaluate` can write a metrics field.

`evaluate` scores the held-out test split and also picks the **operating threshold** at a
target false-positive rate (default 1%) rather than defaulting to 0.5. On a personal machine
0.5 is the wrong operating point — one false positive a day makes the tool unusable. Matrix
reads the stored threshold; it is not hardcoded anywhere.

Test one file by hand:

```bash
python -m ml.ember.inference --path C:\Windows\System32\notepad.exe
```

### Inspect the registry

```bash
python -c "import json;from ml.common import Registry;print(json.dumps(Registry().summary(),indent=2))"
```

## How Matrix runs inference without ML dependencies

Matrix's own environment has no numpy, lightgbm or lief. `matrix/pescan.py` starts

```
.venv-ml\Scripts\python.exe -m ml.ember.inference --serve
```

as a long-lived child process and talks JSON-lines over pipes. That buys three things: the
model loads once instead of per file, the heavy dependencies stay out of the monitor, and a
`lief` crash on a malformed PE kills a restartable child rather than your security monitor.

If `.venv-ml` does not exist, the dashboard reports the model as unavailable with that
reason and every collector keeps working.
