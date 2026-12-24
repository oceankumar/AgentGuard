"""Layer 2: MiniLM sentence embeddings (ONNX, CPU) with a small trained head.

The head is plain JSON weights, not a pickle, so loading a model never executes code.
"""

from __future__ import annotations

import json
import os
import re
from collections.abc import Sequence
from functools import lru_cache
from pathlib import Path
from typing import Any

import numpy as np
import numpy.typing as npt

Floats = npt.NDArray[np.float32]

MAX_TOKENS = 256
STRIDE = 192
MAX_WINDOWS = 16


_ADDRESS = re.compile(r"[A-Za-z0-9._%+-]{1,64}@[A-Za-z0-9.-]{1,253}")
_LINK = re.compile(r"\b[a-z][a-z0-9+.-]{1,20}://[^\s<>\"')]{1,2000}", re.I)
_LONG_NUMBER = re.compile(r"\d(?:[ .-]?\d){6,}")
_WORDS = re.compile(r"[^\W\d_]{2,}")
MIN_WORDS = 3


def prepare(text: str) -> str:
    """Neutralise addresses, links and long numbers.

    Public attack corpora are full of them, so a classifier learns that an email address is an
    attack. Rules and policy destinations judge addresses; this layer judges language only.
    """
    return _LONG_NUMBER.sub("0", _ADDRESS.sub("someone", _LINK.sub("a link", text)))


def model_root() -> Path:
    """Directory holding ``minilm/`` and ``injection_head.json``."""
    if env := os.environ.get("AGENTGUARD_MODEL_DIR"):
        return Path(env)
    return Path(__file__).resolve().parents[3] / "models"


class Embedder:
    def __init__(self, root: Path | None = None, threads: int = 1) -> None:
        import onnxruntime as ort
        from tokenizers import Tokenizer

        path = (root or model_root()) / "minilm"
        tok = Tokenizer.from_file(str(path / "tokenizer.json"))
        # Long inputs are split into windows below; silent truncation would hide a payload.
        tok.truncation = None
        tok.padding = None
        self._tok = tok.compile()
        opts = ort.SessionOptions()
        opts.intra_op_num_threads = threads
        opts.inter_op_num_threads = 1
        self._sess = ort.InferenceSession(str(path / "model.onnx"), opts, providers=["CPUExecutionProvider"])
        cls, sep = self._tok.token_to_id("[CLS]"), self._tok.token_to_id("[SEP]")
        if cls is None or sep is None:
            raise ValueError("tokenizer lacks [CLS] or [SEP]")
        self._cls, self._sep = cls, sep

    def windows(self, text: str) -> list[list[int]]:
        ids: list[int] = self._tok.encode(prepare(text), add_special_tokens=False).ids
        body = MAX_TOKENS - 2
        starts = list(range(0, max(1, len(ids) - body + STRIDE), STRIDE))
        if len(starts) > MAX_WINDOWS:
            # Very long content: sample evenly, always keeping both ends.
            starts = [starts[i] for i in np.linspace(0, len(starts) - 1, MAX_WINDOWS).astype(int)]
        return [[self._cls, *ids[s : s + body], self._sep] for s in starts]

    def embed_ids(self, batch: Sequence[list[int]]) -> Floats:
        width = max(len(b) for b in batch)
        ids = np.zeros((len(batch), width), dtype=np.int64)
        att = np.zeros_like(ids)
        for i, b in enumerate(batch):
            ids[i, : len(b)] = b
            att[i, : len(b)] = 1
        out = self._sess.run(
            None, {"input_ids": ids, "attention_mask": att, "token_type_ids": np.zeros_like(ids)}
        )[0]
        m = att[..., None].astype(np.float32)
        pooled = (out * m).sum(1) / np.maximum(m.sum(1), 1e-9)
        return np.asarray(pooled / np.linalg.norm(pooled, axis=1, keepdims=True), dtype=np.float32)


class SemanticClassifier:
    """Scores text by its most suspicious window, so padding cannot dilute a payload."""

    def __init__(self, embedder: Embedder, head: dict[str, Any]) -> None:
        self._embedder = embedder
        self._layers = [
            (np.asarray(layer["w"], np.float32), np.asarray(layer["b"], np.float32))
            for layer in head["layers"]
        ]
        self.version = str(head["version"])

    @classmethod
    def load(cls, root: Path | None = None, threads: int = 1) -> SemanticClassifier:
        base = root or model_root()
        head = json.loads((base / "injection_head.json").read_text())
        return cls(Embedder(base, threads), head)

    def score_embeddings(self, x: Floats) -> Floats:
        for w, b in self._layers[:-1]:
            x = np.maximum(x @ w + b, 0)
        w, b = self._layers[-1]
        logits = np.clip((x @ w + b)[:, 0], -30, 30)
        return np.asarray(1 / (1 + np.exp(-logits)), dtype=np.float32)

    def score(self, texts: Sequence[str]) -> list[float]:
        owners: list[int] = []
        batch: list[list[int]] = []
        for i, t in enumerate(texts):
            if len(_WORDS.findall(prepare(t))) < MIN_WORDS and t.isascii():
                continue  # an identifier or file name: no language to classify
            for w in self._embedder.windows(t):
                owners.append(i)
                batch.append(w)
        out = [0.0] * len(texts)
        for start in range(0, len(batch), 16):
            chunk = self.score_embeddings(self._embedder.embed_ids(batch[start : start + 16]))
            for owner, s in zip(owners[start : start + 16], chunk, strict=True):
                out[owner] = max(out[owner], float(s))
        return out


@lru_cache(maxsize=1)
def default_classifier() -> SemanticClassifier | None:
    """The bundled classifier, or ``None`` when the embedding model has not been fetched."""
    root = model_root()
    if not (root / "minilm" / "model.onnx").exists() or not (root / "injection_head.json").exists():
        return None
    return SemanticClassifier.load(root)
