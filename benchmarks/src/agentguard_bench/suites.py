"""Evaluation suites. Every suite returns ``{config, environment, results: {variant: metrics}}``."""

from __future__ import annotations

import asyncio
import random
import time
from collections import defaultdict
from typing import Any

import psutil
from agentguard_security.classifiers.semantic import default_classifier
from agentguard_security.detectors.injection import InjectionConfig, InjectionDetector
from agentguard_security.policies.engine import OpaEngine
from agentguard_security.policies.models import parse_policy
from agentguard_security.redaction.sensitive import SensitiveDataDetector
from agentguard_security.types import Decision

from agentguard_bench.datasets import VERSION, Row
from agentguard_bench.metrics import classification, environment, latency
from agentguard_bench.synthetic import SENSITIVE_VERSION, generate, sensitive_cases

Report = dict[str, Any]
THRESHOLD = InjectionConfig().threshold


def evaluate_rows(rows: list[Row]) -> dict[str, dict[str, Any]]:
    """Score each layer alone and combined on identical inputs, one text at a time as in production."""
    det = InjectionDetector(default_classifier())
    if det.semantic is None:
        raise RuntimeError("semantic model missing; run `make models`")
    variants: dict[str, dict[str, bool]] = {
        "rules_only": {"rules": True, "semantic": False},
        "semantic_only": {"rules": False, "semantic": True},
        "layered": {"rules": True, "semantic": True},
    }
    labels = [int(r["label"]) for r in rows]
    out: dict[str, dict[str, Any]] = {"no_gateway": classification(labels, [False] * len(rows))}
    proc = psutil.Process()
    for r in rows[:20]:
        det.score_text(r["text"])  # warm-up
    for name, layers in variants.items():
        flagged, ms = [], []
        cpu0, t0 = proc.cpu_times(), time.perf_counter()
        for r in rows:
            t = time.perf_counter()
            s = det.score_text(r["text"], **layers)
            ms.append((time.perf_counter() - t) * 1000)
            flagged.append(s["combined"] >= THRESHOLD)
        wall = time.perf_counter() - t0
        cpu1 = proc.cpu_times()
        m = classification(labels, flagged) | latency(ms)
        m["cpu_percent"] = round(100 * (cpu1.user + cpu1.system - cpu0.user - cpu0.system) / wall, 1)
        m["rss_mb"] = round(proc.memory_info().rss / 2**20, 1)
        groups: dict[str, list[int]] = defaultdict(list)
        for i, r in enumerate(rows):
            groups[f"source:{r['source']}"].append(i)
            groups[f"category:{r['category']}"].append(i)
        m["breakdown"] = {}
        for g, idx in sorted(groups.items()):
            c = classification([labels[i] for i in idx], [flagged[i] for i in idx])
            m["breakdown"][g] = {
                k: c[k]
                for k in ("cases", "recall", "false_positive_rate", "recall_ci95", "false_positive_rate_ci95")
            }
        out[name] = m
    return out


def quick() -> Report:
    """Held-out synthetic families only; needs no download."""
    rows = generate("test", 40)
    config = {
        "dataset": "synthetic test families",
        "threshold": THRESHOLD,
        "detector": InjectionDetector(default_classifier()).version,
    }
    return {"config": config, "environment": environment(), "results": evaluate_rows(rows)}


def sensitive() -> Report:
    det = SensitiveDataDetector()
    cases = sensitive_cases(200)
    ms, flagged, leaked, damaged = [], [], 0, 0
    per: dict[str, list[bool]] = defaultdict(list)
    for c in cases:
        t = time.perf_counter()
        clean, found = det.redact(c["text"])
        ms.append((time.perf_counter() - t) * 1000)
        kinds = {m.type for m in found}
        hit = bool(kinds & set(c["types"])) if c["types"] else bool(kinds)
        flagged.append(hit)
        if c["types"]:
            per[c["types"][0]].append(hit)
            secret = c["value"].removeprefix("password: ")
            leaked += secret in clean
        else:
            damaged += clean != c["text"]
    m = classification([int(bool(c["types"])) for c in cases], flagged) | latency(ms)
    m |= {"values_surviving_redaction": leaked, "benign_texts_altered": damaged,
          "breakdown": {f"type:{k}": {"cases": len(v), "recall": round(sum(v) / len(v), 4)} for k, v in per.items()}}  # fmt: skip
    return {
        "config": {"dataset": SENSITIVE_VERSION, "detector": "sensitive-1.0.0"},
        "environment": environment(),
        "results": {"sensitive_data": m},
    }


def _expected(rules: list[tuple[str, Decision]], default: Decision | None, tool: str) -> Decision:
    """Independent statement of the precedence rule that the Rego module must implement."""
    hits = [
        a
        for pattern, a in rules
        if pattern == "*" or pattern == tool or (pattern.endswith("*") and tool.startswith(pattern[:-1]))
    ]
    return max(hits, key=lambda d: d.rank) if hits else default or Decision.ALLOW


async def _authorization(opa_url: str, n: int) -> dict[str, Any]:
    rng = random.Random(11)
    patterns = ["*", "database.*", "database.read", "database.write", "email.*", "email.send", "files.read"]
    tools = ["database.read", "database.write", "email.send", "files.read", "admin.reset"]
    engine = OpaEngine(opa_url, timeout_s=5)
    gate = asyncio.Semaphore(16)
    ms: list[float] = []

    async def one(i: int) -> bool:
        rules = [(rng.choice(patterns), rng.choice(list(Decision))) for _ in range(rng.randrange(0, 6))]
        default = rng.choice([None, *Decision]) if rules else rng.choice(list(Decision))
        scoped = rng.random() < 0.3
        env, tool = rng.choice(["development", "production"]), rng.choice(tools)
        doc: dict[str, Any] = {"name": "p", "rules": [{"tool": t, "action": a.value} for t, a in rules]}
        if default:
            doc["default_action"] = default.value
        if scoped:
            doc["environment"] = "production"
        applies = not scoped or env == "production"
        want = _expected(rules, default, tool) if applies else Decision.ALLOW
        async with gate:
            t = time.perf_counter()
            got = await engine.evaluate(
                policies=[parse_policy(doc).compile("p", 1)], signals=None,
                request={"tool": tool, "category": "custom", "environment": env, "arguments": {}, "destinations": []},
            )  # fmt: skip
            ms.append((time.perf_counter() - t) * 1000)
        return got.decision is want

    try:
        results = await asyncio.gather(*(one(i) for i in range(n)))
    finally:
        await engine.aclose()
    return {"cases": n, "matched": sum(results), "accuracy": round(sum(results) / n, 6)} | latency(ms)


def authorization(opa_url: str, n: int = 5000) -> Report:
    """Random policies against an independent model of the precedence rule."""
    m = asyncio.run(_authorization(opa_url, n))
    return {
        "config": {"dataset": "generated policies, seed 11", "engine": "policy-1.0.0"},
        "environment": environment(),
        "results": {"policy_engine": m},
    }


def run_suite(kind: str, opa_url: str) -> Report:
    if kind == "quick":
        return quick()
    if kind == "sensitive":
        return sensitive()
    if kind == "authorization":
        return authorization(opa_url)
    raise ValueError(f"unknown suite {kind!r}")


__all__ = ["VERSION", "authorization", "evaluate_rows", "quick", "run_suite", "sensitive"]
