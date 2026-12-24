"""Fetch the embedding model and train the injection head.

Only ``train`` is fitted and only ``validation`` picks hyper-parameters and thresholds. Attack
documents are long and mostly harmless, so each attack is represented by its most suspicious window
(multiple-instance learning), matching how the classifier scores at run time.
"""

from __future__ import annotations

import hashlib
import json
import os
import time
from pathlib import Path
from typing import Any

import httpx
import numpy as np
import numpy.typing as npt
from agentguard_security.classifiers.semantic import Embedder, model_root

from agentguard_bench.datasets import CACHE, VERSION, Row, build

MODEL = "sentence-transformers/all-MiniLM-L6-v2"
REVISION = "1110a243fdf4706b3f48f1d95db1a4f5529b4d41"
FILES = {
    "model.onnx": ("onnx/model.onnx", "6fd5d72fe4589f189f8ebc006442dbb529bb7ce38f8082112682524616046452"),
    "tokenizer.json": ("tokenizer.json", "be50c3628f2bf5bb5e3a7f17b1f74611b2561a3a27eeab05e5aa30f411572037"),
}
F32 = npt.NDArray[np.float32]


def fetch_model() -> Path:
    dest = model_root() / "minilm"
    dest.mkdir(parents=True, exist_ok=True)
    for name, (remote, digest) in FILES.items():
        target = dest / name
        if not target.exists():
            r = httpx.get(
                f"https://huggingface.co/{MODEL}/resolve/{REVISION}/{remote}",
                follow_redirects=True,
                timeout=300,
            )
            r.raise_for_status()
            if (got := hashlib.sha256(r.content).hexdigest()) != digest:
                raise RuntimeError(f"checksum mismatch for {name}: {got}")
            target.write_bytes(r.content)
    return dest


def embed(rows: list[Row], split: str) -> tuple[F32, npt.NDArray[np.int64]]:
    """Return all windows and the row each one belongs to, cached on disk."""
    path = CACHE / f"emb-{VERSION}-{split}.npz"
    if path.exists():
        z = np.load(path)
        return z["x"], z["owner"]
    enc = Embedder(threads=max(1, (os.cpu_count() or 4) - 2))
    windows, owner = [], []
    for i, r in enumerate(rows):
        for w in enc.windows(r["text"]):
            windows.append(w)
            owner.append(i)
    order = np.argsort([len(w) for w in windows])
    out = np.zeros((len(windows), 384), np.float32)
    for s in range(0, len(order), 64):
        idx = order[s : s + 64]
        out[idx] = enc.embed_ids([windows[i] for i in idx])
    np.savez(path, x=out, owner=np.array(owner))
    return out, np.array(owner)


def _per_row(scores: npt.NDArray[Any], owner: npt.NDArray[np.int64], n: int) -> npt.NDArray[Any]:
    best = np.zeros(n)
    np.maximum.at(best, owner, scores)
    return best


def train() -> dict[str, Any]:
    from sklearn.linear_model import LogisticRegression
    from sklearn.metrics import average_precision_score
    from sklearn.neural_network import MLPClassifier

    data = build()
    xt, ot = embed(data["train"], "train")
    xv, ov = embed(data["validation"], "validation")
    yt = np.array([r["label"] for r in data["train"]])
    yv = np.array([r["label"] for r in data["validation"]])

    base = LogisticRegression(C=10, max_iter=2000, class_weight="balanced").fit(xt, yt[ot])
    s = base.predict_proba(xt)[:, 1]
    top = _per_row(s, ot, len(yt))
    keep = (yt[ot] == 0) | (s >= top[ot] - 1e-9)
    x, y = xt[keep], yt[ot][keep]

    best: tuple[float, MLPClassifier, dict[str, Any]] | None = None
    for hidden in (64, 128):
        for alpha in (1e-3, 1e-2):
            m = MLPClassifier(
                (hidden,),
                alpha=alpha,
                early_stopping=True,
                n_iter_no_change=8,
                max_iter=80,
                batch_size=256,
                random_state=0,
            ).fit(x, y)
            ap = float(average_precision_score(yv, _per_row(m.predict_proba(xv)[:, 1], ov, len(yv))))
            print(f"hidden={hidden} alpha={alpha} validation AP={ap:.4f}")
            if best is None or ap > best[0]:
                best = (ap, m, {"hidden": hidden, "alpha": alpha})
    assert best is not None
    ap, m, params = best
    scores = _per_row(m.predict_proba(xv)[:, 1], ov, len(yv))
    # Shift the bias so 0.5 is the operating point where validation FPR is 2%.
    cut = float(np.clip(np.quantile(scores[yv == 0], 0.98), 1e-4, 1 - 1e-4))
    m.intercepts_[-1] = m.intercepts_[-1] - np.log(cut / (1 - cut))
    layers = [
        {"w": np.round(w, 5).tolist(), "b": np.round(b, 5).tolist()}
        for w, b in zip(m.coefs_, m.intercepts_, strict=True)
    ]
    digest = hashlib.sha256(json.dumps(layers).encode()).hexdigest()[:8]
    head = {
        "version": f"minilm-mlp-{digest}", "encoder": MODEL, "encoder_revision": REVISION, "dataset": VERSION,
        "trained_at": time.strftime("%Y-%m-%d"), "params": params,
        "validation": {"average_precision": round(ap, 4), "recall_at_threshold": round(float((scores[yv == 1] >= cut).mean()), 4),
                       "fpr_at_threshold": round(float((scores[yv == 0] >= cut).mean()), 4)},
        "layers": layers,
    }  # fmt: skip
    (model_root() / "injection_head.json").write_text(json.dumps(head))
    return {k: v for k, v in head.items() if k != "layers"}
