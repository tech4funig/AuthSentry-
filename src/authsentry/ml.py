"""Isolation Forest trained on normal traffic only, with signed model files.

joblib files can run code when loaded. A model is loaded only if its HMAC
signature matches the key created on this machine.
"""

import hashlib
import hmac
import io
import os
import secrets
from pathlib import Path

import joblib
import numpy as np
from sklearn.ensemble import IsolationForest

from .features import NAMES, WINDOWS, Window, windows
from .models import Alert, LogEvent

QUANTILE = 0.995  # default; `authsentry eval` shows the value chosen on validation data
MIN_WINDOWS = 20


def _matrix(rows: list[Window]) -> np.ndarray:
    x = np.array([w.values for w in rows], dtype=float)
    for name in ("failure_count", "distinct_users", "mean_gap", "distinct_ips"):
        x[:, NAMES.index(name)] = np.log1p(x[:, NAMES.index(name)])
    return x


def train(events: list[LogEvent], quantile: float = QUANTILE, seed: int = 0) -> dict:
    if not 0 < quantile <= 1:
        raise ValueError("quantile must be in (0, 1]")
    rows = windows(events)
    models = {}
    for scope in ("ip", "all"):
        for size in WINDOWS:
            group = [w for w in rows if w.scope == scope and w.seconds == size]
            if len(group) < MIN_WINDOWS:
                raise ValueError("not enough normal traffic to train: use a longer log")
            x = _matrix(group)
            forest = IsolationForest(n_estimators=100, random_state=seed).fit(x)
            threshold = float(np.quantile(-forest.score_samples(x), quantile))
            models[scope, size] = (forest, threshold)
    return {"version": 1, "models": models}


def detect(events: list[LogEvent], bundle: dict) -> list[Alert]:
    rows = windows(events)
    alerts = []
    for (scope, size), (forest, threshold) in bundle["models"].items():
        group = [w for w in rows if w.scope == scope and w.seconds == size]
        if not group:
            continue
        for w, score in zip(group, -forest.score_samples(_matrix(group)), strict=True):
            if score > threshold:
                facts = dict(zip(NAMES, w.values, strict=True))
                facts |= {"score": round(float(score), 4), "threshold": round(threshold, 4),
                          "window_s": size}
                facts = {f"anomaly_{scope}_{size}s.{k}": v for k, v in facts.items()}
                alerts.append(Alert("ml", f"anomaly_{scope}", w.start, w.end,
                                    w.sources, facts, w.users))
    return sorted(alerts, key=lambda a: a.start)


def _key() -> bytes:
    base = Path(os.environ.get("XDG_CONFIG_HOME") or Path.home() / ".config")
    path = base / "authsentry" / "model.key"
    path.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
    try:
        handle = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    except FileExistsError:
        return path.read_bytes()
    key = secrets.token_bytes(32)
    with os.fdopen(handle, "wb") as stream:
        stream.write(key)
    return key


def save(bundle: dict, path: str | Path) -> None:
    buffer = io.BytesIO()
    joblib.dump(bundle, buffer)
    data = buffer.getvalue()
    Path(path).write_bytes(data)
    Path(f"{path}.sig").write_text(hmac.new(_key(), data, hashlib.sha256).hexdigest())


def load(path: str | Path) -> dict:
    data = Path(path).read_bytes()
    signature = Path(f"{path}.sig")
    expected = hmac.new(_key(), data, hashlib.sha256).hexdigest().encode()
    if not signature.is_file() or not hmac.compare_digest(signature.read_bytes().strip(), expected):
        raise ValueError("model signature is missing or wrong: retrain it on this machine")
    # Load exactly the bytes we verified, not the file again.
    return joblib.load(io.BytesIO(data))
