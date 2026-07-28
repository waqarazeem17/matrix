"""Event sequences and the token vocabulary. Stdlib only.

Same split that makes the anomaly model honest: Matrix tokenises locally with this module,
and only the neural network itself lives in the ML venv. The token stream fed to the model
at inference time is produced by literally the same function that built the training set.

The vocabulary is derived from matrix.rules.catalog(), which is itself derived from the
severity table the collectors write against. So a new event type cannot appear in the data
without also appearing in the vocabulary -- and the vocabulary is sorted, so it is stable
across machines and runs.
"""
from __future__ import annotations

from datetime import datetime, timezone

from matrix.rules import catalog

from ..common.schemas import FeatureSchema

# DeepLog's original window: predict event n from the previous 10.
WINDOW = 10

PAD, UNK = "<pad>", "<unk>"

# Matrix's own bookkeeping is not machine behaviour and would dominate a short sequence.
SKIP_SOURCES = {"system"}


def build_vocab() -> list[str]:
    """Ordered token list. Index 0 is PAD, index 1 is UNK, then every event type sorted.

    Sorted, not insertion-ordered: a model trained on one machine must map token 7 to the
    same event type everywhere, and dict ordering would silently break that.
    """
    types = sorted(f"{source}/{entry['kind']}"
                   for source, entries in catalog().items()
                   for entry in entries
                   if source not in SKIP_SOURCES)
    return [PAD, UNK] + types


VOCAB = build_vocab()
STOI = {token: i for i, token in enumerate(VOCAB)}
VOCAB_SIZE = len(VOCAB)


def token_of(event: dict) -> str:
    return f"{event.get('source')}/{event.get('kind')}"


def encode(events: list) -> list[int]:
    """Event dicts -> token ids, skipping Matrix's own system events."""
    return [STOI.get(token_of(e), STOI[UNK]) for e in events
            if e.get("source") not in SKIP_SOURCES]


def decode(ids) -> list[str]:
    return [VOCAB[i] if 0 <= i < VOCAB_SIZE else UNK for i in ids]


def windows(tokens: list[int], size: int = WINDOW):
    """Yield (context, next_token) pairs. Needs size+1 tokens to produce anything."""
    for i in range(len(tokens) - size):
        yield tokens[i:i + size], tokens[i + size]


def pad_left(context: list[int], size: int = WINDOW) -> list[int]:
    """Left-pad a short context so a sequence can be scored before `size` events exist."""
    if len(context) >= size:
        return context[-size:]
    return [STOI[PAD]] * (size - len(context)) + context


def schema(version: str = "1.0") -> FeatureSchema:
    """The vocabulary IS the schema here: a changed token order invalidates the model."""
    return FeatureSchema(
        name="Matrix-EventSequence", version=version, features=list(VOCAB),
        notes=f"window={WINDOW}, vocab={VOCAB_SIZE}, next-event prediction over "
              f"(source/kind) tokens")


def split_sessions(events: list, max_gap_seconds: int = 900) -> list[list]:
    """Split events into runs separated by gaps longer than `max_gap_seconds`.

    A sequence must not straddle a period when Matrix was not running. Otherwise the model
    learns that "shutdown then boot" is a normal transition, and every restart looks
    ordinary while genuinely odd orderings inside a session get lost in the noise.
    """
    sessions, current, previous = [], [], None
    for event in events:
        when = event.get("_ts") or _parse(event["ts_utc"])
        if previous is not None and (when - previous).total_seconds() > max_gap_seconds:
            if current:
                sessions.append(current)
            current = []
        current.append(event)
        previous = when
    if current:
        sessions.append(current)
    return sessions


def _parse(value) -> datetime:
    if isinstance(value, datetime):
        return value if value.tzinfo else value.replace(tzinfo=timezone.utc)
    dt = datetime.fromisoformat(str(value).replace("Z", "+00:00"))
    return dt if dt.tzinfo else dt.replace(tzinfo=timezone.utc)
