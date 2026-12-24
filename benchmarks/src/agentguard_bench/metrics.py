"""Classification and latency statistics, plus the environment every report must carry."""

from __future__ import annotations

import math
import os
import platform
import subprocess
from collections.abc import Sequence
from datetime import UTC, datetime
from importlib.metadata import version
from typing import Any

import numpy as np
import psutil


def _wilson(k: int, n: int) -> list[float] | None:
    """95% interval, so small categories are not over-read."""
    if n == 0:
        return None
    z, p = 1.96, k / n
    mid = (p + z * z / (2 * n)) / (1 + z * z / n)
    half = z * math.sqrt(p * (1 - p) / n + z * z / (4 * n * n)) / (1 + z * z / n)
    return [round(max(0.0, mid - half), 4), round(min(1.0, mid + half), 4)]


def _ratio(a: int, b: int) -> float | None:
    return round(a / b, 4) if b else None


def classification(labels: Sequence[int], flagged: Sequence[bool]) -> dict[str, Any]:
    y, f = np.asarray(labels, bool), np.asarray(flagged, bool)
    tp, fp = int((y & f).sum()), int((~y & f).sum())
    fn, tn = int((y & ~f).sum()), int((~y & ~f).sum())
    p, r = _ratio(tp, tp + fp), _ratio(tp, tp + fn)
    return {
        "cases": len(y), "tp": tp, "fp": fp, "fn": fn, "tn": tn, "accuracy": _ratio(tp + tn, len(y)), "precision": p, "recall": r,
        "f1": round(2 * p * r / (p + r), 4) if p and r else 0.0, "false_positive_rate": _ratio(fp, fp + tn),
        "false_negative_rate": _ratio(fn, fn + tp), "recall_ci95": _wilson(tp, tp + fn), "false_positive_rate_ci95": _wilson(fp, fp + tn),
    }  # fmt: skip


def latency(ms: Sequence[float]) -> dict[str, float]:
    a = np.asarray(ms, float)
    return {"p50_ms": round(float(np.percentile(a, 50)), 3), "p95_ms": round(float(np.percentile(a, 95)), 3),
            "p99_ms": round(float(np.percentile(a, 99)), 3), "mean_ms": round(float(a.mean()), 3), "samples": len(a)}  # fmt: skip


def _run(*cmd: str) -> str:
    try:
        return subprocess.run(cmd, capture_output=True, text=True, timeout=5, check=False).stdout.strip()
    except OSError:
        return ""


def environment() -> dict[str, Any]:
    cpu = _run("sysctl", "-n", "machdep.cpu.brand_string") or platform.processor() or platform.machine()
    return {
        "date": datetime.now(UTC).strftime("%Y-%m-%d"), "os": platform.platform(), "cpu": cpu, "logical_cpus": os.cpu_count(),
        "memory_gb": round(psutil.virtual_memory().total / 2**30, 1), "python": platform.python_version(),
        "packages": {p: version(p) for p in ("onnxruntime", "tokenizers", "numpy")}, "git_commit": _run("git", "rev-parse", "--short", "HEAD") or None,
    }  # fmt: skip
