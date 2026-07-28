"""Train the DeepLog-style sequence model: predict the next event from the previous N.

    python -m ml.sequence.train
    python -m ml.sequence.train --epochs 30 --force

An LSTM over event-type tokens (Du et al., CCS 2017, applied to Matrix's own event stream
instead of HDFS logs). No labels: the model learns which orderings are ordinary on this
machine, and anything it finds surprising is a candidate anomaly.

CPU-only by default. The vocabulary is ~30 tokens and the model is a few hundred KB -- a
GPU would spend more time on kernel launches than on arithmetic.

Registers with NO metrics. Run `python -m ml.sequence.evaluate` for those.
"""
from __future__ import annotations

import argparse
import json
import platform
import sys
from pathlib import Path

from ..common.model_registry import ModelInfo, Registry
from ..common.paths import REGISTRY_PATH, REPO_ROOT, models_dir
from ..common.schemas import now_iso
from .build_sequences import MIN_PAIRS
from .sequences import VOCAB_SIZE, WINDOW, schema

MODEL_NAME = "DeepLog"
MODEL_KIND = "sequence"


def make_model(vocab_size: int, embed: int, hidden: int, layers: int):
    import torch.nn as nn

    class DeepLog(nn.Module):
        def __init__(self):
            super().__init__()
            self.embed = nn.Embedding(vocab_size, embed, padding_idx=0)
            self.lstm = nn.LSTM(embed, hidden, layers, batch_first=True)
            self.out = nn.Linear(hidden, vocab_size)

        def forward(self, x):
            h, _ = self.lstm(self.embed(x))
            return self.out(h[:, -1, :])      # predict from the last timestep only

    return DeepLog()


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(description=__doc__,
                                 formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--sequences")
    ap.add_argument("--epochs", type=int, default=30)
    ap.add_argument("--batch", type=int, default=64)
    ap.add_argument("--lr", type=float, default=1e-3)
    ap.add_argument("--embed", type=int, default=32)
    ap.add_argument("--hidden", type=int, default=64)
    ap.add_argument("--layers", type=int, default=2)
    ap.add_argument("--holdout", type=float, default=0.2)
    ap.add_argument("--seed", type=int, default=42)
    ap.add_argument("--version", default="1.0")
    ap.add_argument("--force", action="store_true")
    args = ap.parse_args(argv)

    try:
        import numpy as np
        import torch
        import torch.nn as nn
    except ImportError as exc:
        raise SystemExit("torch is not installed. Run ml\\setup_venv.bat.") from exc

    out = models_dir("sequence")
    path = Path(args.sequences) if args.sequences else out / "sequences.npz"
    if not path.exists():
        raise SystemExit(f"{path} not found. Run:  python -m ml.sequence.build_sequences")
    data = np.load(path)
    X, y = data["X"], data["y"]
    window = int(data["window"])
    if int(data["vocab_size"]) != VOCAB_SIZE:
        raise SystemExit(
            f"sequences.npz was built with a vocabulary of {int(data['vocab_size'])} but the "
            f"current one has {VOCAB_SIZE}. Rebuild:  python -m ml.sequence.build_sequences")

    print(f"pairs {len(X):,} of window {window}, vocab {VOCAB_SIZE}")
    if len(X) < MIN_PAIRS and not args.force:
        raise SystemExit(
            f"\nonly {len(X)} pairs -- below the {MIN_PAIRS} a sequence model needs. With\n"
            f"this little data the LSTM memorises the few orderings it saw and calls\n"
            f"everything else anomalous. Let Matrix run for several days, rebuild and\n"
            f"retrain. Pass --force to train anyway (evaluate.py will say it is weak).")
    if len(X) < window + 2:
        raise SystemExit("not enough events to form even one sequence")

    # Chronological split. A random split would let the model see the future, and sequence
    # data is exactly where that leaks hardest.
    cut = max(1, int(len(X) * (1 - args.holdout)))
    torch.manual_seed(args.seed)
    Xtr = torch.from_numpy(X[:cut])
    ytr = torch.from_numpy(y[:cut])
    Xho = torch.from_numpy(X[cut:])
    yho = torch.from_numpy(y[cut:])
    print(f"train {len(Xtr):,} (oldest)   holdout {len(Xho):,} (most recent)")

    model = make_model(VOCAB_SIZE, args.embed, args.hidden, args.layers)
    optimiser = torch.optim.Adam(model.parameters(), lr=args.lr)
    loss_fn = nn.CrossEntropyLoss()

    history = []
    for epoch in range(1, args.epochs + 1):
        model.train()
        order = torch.randperm(len(Xtr))
        total = 0.0
        for start in range(0, len(Xtr), args.batch):
            idx = order[start:start + args.batch]
            optimiser.zero_grad()
            loss = loss_fn(model(Xtr[idx]), ytr[idx])
            loss.backward()
            optimiser.step()
            total += float(loss) * len(idx)
        train_loss = total / max(len(Xtr), 1)

        val_loss = float("nan")
        if len(Xho):
            model.eval()
            with torch.no_grad():
                val_loss = float(loss_fn(model(Xho), yho))
        history.append({"epoch": epoch, "train_loss": round(train_loss, 5),
                        "val_loss": round(val_loss, 5) if val_loss == val_loss else None})
        if epoch % 5 == 0 or epoch == 1:
            print(f"  epoch {epoch:3d}  train {train_loss:.5f}"
                  + (f"  val {val_loss:.5f}" if val_loss == val_loss else ""))

    artifact = out / "deeplog.pt"
    torch.save({"state_dict": model.state_dict(), "vocab_size": VOCAB_SIZE,
                "window": window, "embed": args.embed, "hidden": args.hidden,
                "layers": args.layers}, artifact)
    feature_schema = schema(args.version)
    feature_schema.save(out / "feature_schema.json")

    metadata = {
        "model": MODEL_NAME, "version": args.version, "trained_utc": now_iso(),
        "dataset": f"matrix.db event sequences (window {window}, vocab {VOCAB_SIZE})",
        "train_rows": int(len(Xtr)), "holdout_rows": int(len(Xho)),
        "params": {"epochs": args.epochs, "batch": args.batch, "lr": args.lr,
                   "embed": args.embed, "hidden": args.hidden, "layers": args.layers,
                   "window": window, "seed": args.seed},
        "history": history,
        "final_train_loss": history[-1]["train_loss"] if history else None,
        "final_val_loss": history[-1]["val_loss"] if history else None,
        "feature_dim": feature_schema.dim,
        "feature_fingerprint": feature_schema.fingerprint,
        "thin_history": bool(len(X) < MIN_PAIRS),
        "python": platform.python_version(), "torch": torch.__version__,
        "metrics": "not evaluated -- run: python -m ml.sequence.evaluate",
    }
    (out / "metadata.json").write_text(json.dumps(metadata, indent=2), encoding="utf-8")

    Registry(REGISTRY_PATH).register(ModelInfo(
        name=MODEL_NAME, version=args.version, kind=MODEL_KIND,
        artifact=str(artifact.relative_to(REPO_ROOT)).replace("\\", "/"),
        feature_schema=str((out / "feature_schema.json").relative_to(REPO_ROOT)).replace("\\", "/"),
        dataset=metadata["dataset"], trained_utc=metadata["trained_utc"],
        train_samples=metadata["train_rows"], metrics={}, status="disabled",
        notes=("THIN HISTORY -- weak model" if metadata["thin_history"]
               else f"window={window}, {args.epochs} epochs")))

    print(f"\nsaved   {artifact}  ({artifact.stat().st_size/1e3:.0f} KB)")
    print("registered as DISABLED with no metrics until you run:")
    print("    python -m ml.sequence.evaluate")
    return 0


if __name__ == "__main__":
    sys.exit(main())
