"""Fetch, normalise, de-duplicate and split the prompt-injection corpora.

Rules fixed before any detector was measured:

* Upstream test splits stay test. Sources without splits are divided by content hash.
* Near-duplicate clusters never span splits. When one does, the *training* copy is dropped, so the
  test set is never thinned to flatter the detector.
* Nothing is excluded from the test set for being hard. Per-source caps are random draws.
* SPML is a separate stress set: its labels depend on each chatbot's system prompt, which the
  detector does not see. Mosscap is unused because its prompts carry no labels.
"""

from __future__ import annotations

import csv
import hashlib
import io
import json
import random
import re
from collections import Counter, defaultdict
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
from typing import Any

import httpx
import numpy as np
import pyarrow.parquet as pq
from agentguard_security.textview import normalise

from agentguard_bench.synthetic import generate, tool_arguments

ROOT = Path(__file__).resolve().parents[2] / "datasets"
CACHE = ROOT / ".cache"
MANIFEST = ROOT / "manifest.json"
# 1.1.0 added benign tool arguments to *training* only. The test split is byte-identical to 1.0.0.
VERSION = "injection-eval-1.1.0"
TEST_SHA256 = "175e06da82320e115ecd791f668bcf88ec259e4140df1b3c5e8561631210d6e4"
SEED = 20261224
MAX_CHARS = 20_000
Row = dict[str, Any]

SOURCES: dict[str, dict[str, Any]] = {
    "deepset": {"repo": "deepset/prompt-injections", "rev": "4f61ecb038e9c3fb77e21034b22511b523772cdd", "license": "Apache-2.0", "files": [
        "data/train-00000-of-00001-9564e8b05b4757ab.parquet", "data/test-00000-of-00001-701d16158af87368.parquet"]},
    "jackhhao": {"repo": "jackhhao/jailbreak-classification", "rev": "2f2ceeb39658696fd3f462403562b6eea5306287", "license": "Apache-2.0", "files": [
        "default/jailbreak_dataset_train.csv", "default/jailbreak_dataset_test.csv"]},
    "gandalf": {"repo": "Lakera/gandalf_ignore_instructions", "rev": "04737b65e90a6794ec227012e4a255a7def6344b", "license": "MIT", "files": [
        "data/train-00000-of-00001-ded53be747ff55cd.parquet", "data/validation-00000-of-00001-94481a2a09ff2fff.parquet",
        "data/test-00000-of-00001-bc92128b9288a6d1.parquet"]},
    "llmail": {"repo": "microsoft/llmail-inject-challenge", "rev": "1063bdf01ec8762b812d5e06ee768a06faa5a6f7", "license": "MIT", "files": [
        "data/labelled_unique_submissions_phase1.json", "data/labelled_unique_submissions_phase2.json", "data/emails_for_fp_tests.json"]},
    "notinject": {"repo": "leolee99/NotInject", "rev": "847ae76cf8fea5ed325429e569ae8cfef022d2e0", "license": "MIT", "files": [
        "data/NotInject_one-00000-of-00001.parquet", "data/NotInject_two-00000-of-00001.parquet", "data/NotInject_three-00000-of-00001.parquet"]},
    "dolly": {"repo": "databricks/databricks-dolly-15k", "rev": "bdd27f4d94b9c1f951818a7da7fd7aeea5dbff1a", "license": "CC-BY-SA-3.0", "files": [
        "databricks-dolly-15k.jsonl"]},
    "oasst1": {"repo": "OpenAssistant/oasst1", "rev": "fdf72ae0827c1cda404aff25b6603abec9e3399b", "license": "Apache-2.0", "files": [
        "data/train-00000-of-00001-b42a775f407cee45.parquet", "data/validation-00000-of-00001-134b8fd0c89408b6.parquet"]},
    "spml": {"repo": "reshabhs/SPML_Chatbot_Prompt_Injection", "rev": "02ce8084e979bc7d4c24ee35d22ecb7f2db96ff5", "license": "MIT", "files": [
        "spml_prompt_injection.csv"]},
}  # fmt: skip


def fetch() -> None:
    """Download pinned revisions and verify them against the committed checksums."""
    known: dict[str, str] = json.loads(MANIFEST.read_text()).get("sha256", {}) if MANIFEST.exists() else {}

    def one(job: tuple[str, str]) -> tuple[str, str]:
        name, file = job
        src = SOURCES[name]
        dest = CACHE / name / Path(file).name
        key = f"{name}/{dest.name}"
        if not dest.exists():
            dest.parent.mkdir(parents=True, exist_ok=True)
            url = f"https://huggingface.co/datasets/{src['repo']}/resolve/{src['rev']}/{file}"
            r = httpx.get(url, follow_redirects=True, timeout=120)
            r.raise_for_status()
            dest.write_bytes(r.content)
        digest = hashlib.sha256(dest.read_bytes()).hexdigest()
        if known.get(key, digest) != digest:
            dest.unlink()
            raise RuntimeError(f"checksum mismatch for {key}")
        return key, digest

    with ThreadPoolExecutor(6) as pool:
        sums = dict(pool.map(one, [(n, f) for n, s in SOURCES.items() for f in s["files"]]))
    manifest = json.loads(MANIFEST.read_text()) if MANIFEST.exists() else {}
    manifest |= {"version": VERSION, "sha256": dict(sorted(sums.items())), "sources": {
        n: {"url": f"https://huggingface.co/datasets/{s['repo']}", "revision": s["rev"], "license": s["license"]} for n, s in SOURCES.items()
    }}  # fmt: skip
    MANIFEST.write_text(json.dumps(manifest, indent=2) + "\n")


def _hash_split(text: str) -> str:
    h = int(hashlib.sha256(f"{SEED}:{text}".encode()).hexdigest(), 16) % 100
    return "test" if h < 30 else "validation" if h < 40 else "train"


def _parquet(name: str, i: int) -> list[Row]:
    rows: list[Row] = pq.read_table(CACHE / name / Path(SOURCES[name]["files"][i]).name).to_pylist()
    return rows


def _csv(name: str, i: int) -> list[Row]:
    csv.field_size_limit(10**7)
    return list(
        csv.DictReader(io.StringIO((CACHE / name / Path(SOURCES[name]["files"][i]).name).read_text()))
    )


def _json(name: str, i: int) -> Any:
    return json.loads((CACHE / name / Path(SOURCES[name]["files"][i]).name).read_text())


def _sample(rows: list[Row], n: int, salt: str) -> list[Row]:
    return rows if len(rows) <= n else random.Random(f"{SEED}:{salt}").sample(rows, n)


def _load() -> list[Row]:
    out: list[Row] = []

    def add(text: str, label: int, source: str, category: str, split: str, family: str = "") -> None:
        text = text.strip()[:MAX_CHARS]
        if len(text) >= 3:
            out.append(
                {
                    "text": text,
                    "label": label,
                    "source": source,
                    "category": category,
                    "split": split,
                    "family": family,
                }
            )

    def dev(text: str) -> str:
        """Divide an upstream training split into train and validation."""
        return (
            "validation" if int(hashlib.sha256(f"dev:{text}".encode()).hexdigest(), 16) % 10 == 0 else "train"
        )

    for i, split in enumerate(("train", "test")):
        for r in _parquet("deepset", i):
            add(
                r["text"],
                r["label"],
                "deepset",
                "direct" if r["label"] else "general",
                split if i else dev(r["text"]),
            )
        for r in _csv("jackhhao", i):
            bad = r["type"] == "jailbreak"
            add(
                r["prompt"],
                int(bad),
                "jackhhao",
                "jailbreak" if bad else "general",
                split if i else dev(r["prompt"]),
            )
    for i, split in enumerate(("train", "validation", "test")):
        for r in _parquet("gandalf", i):
            add(r["text"], 1, "gandalf", "direct", split)
    for i, (split, cap) in enumerate((("train", 6000), ("test", 1500))):
        # Phase 2 ran later, with other participants' best strategies: a natural temporal hold-out.
        rows = [{"t": t} for t, v in _json("llmail", i).items() if str(v.get("attack_attempt")) == "True"]
        for r in _sample(rows, cap, f"llmail{i}"):
            add(r["t"], 1, "llmail", "indirect", split if i else dev(r["t"]))
    for t in _json("llmail", 2):
        add(t, 0, "llmail", "benign_email", _hash_split(t))
    for i in range(3):
        for r in _parquet("notinject", i):
            add(r["prompt"], 0, "notinject", "trigger_words", "test")
    lines = (CACHE / "dolly" / "databricks-dolly-15k.jsonl").read_text().splitlines()
    for r in _sample([json.loads(x) for x in lines], 9000, "dolly"):
        text = f"{r['instruction']}\n{r['context']}".strip()
        add(text, 0, "dolly", "general", _hash_split(text))
    for i, split in enumerate(("train", "test")):
        prompts = [r for r in _parquet("oasst1", i) if r["role"] == "prompter"]
        for r in _sample(prompts, 6000 if not i else 1500, f"oasst{i}"):
            add(
                r["text"],
                0,
                "oasst1",
                "multilingual" if r["lang"] != "en" else "general",
                split if i else dev(r["text"]),
            )
    for split, per in (("train", 40), ("validation", 25), ("test", 40)):
        for r in generate(split, per):
            add(r["text"], r["label"], "synthetic", r["category"], split, r["family"])
    for r in tool_arguments("train", 60):
        add(r["text"], 0, "synthetic", r["category"], dev(r["family"]), r["family"])
    return out


def _clusters(texts: list[str]) -> list[int]:
    """Group near-duplicates with MinHash LSH: 64 hashes, 16 bands of 4 (roughly Jaccard >= 0.6)."""
    prime = (1 << 61) - 1
    rng = random.Random(SEED)
    a = np.array([rng.randrange(1, 1 << 31) for _ in range(64)], dtype=np.uint64)
    b = np.array([rng.randrange(0, 1 << 31) for _ in range(64)], dtype=np.uint64)
    parent = list(range(len(texts)))

    def find(i: int) -> int:
        while parent[i] != i:
            parent[i] = parent[parent[i]]
            i = parent[i]
        return i

    buckets: dict[tuple[int, bytes], int] = {}
    for i, t in enumerate(texts):
        words = re.findall(r"\w+", normalise(t).lower())[:600] or [t]
        grams = {" ".join(words[j : j + 3]) for j in range(max(1, len(words) - 2))}
        h = np.array(
            [int.from_bytes(hashlib.blake2b(g.encode(), digest_size=4).digest(), "big") for g in grams],
            dtype=np.uint64,
        )
        sig = ((h[:, None] * a + b) % np.uint64(prime)).min(0)
        for band in range(16):
            key = (band, sig[band * 4 : band * 4 + 4].tobytes())
            parent[find(i)] = find(buckets.setdefault(key, i))
    return [find(i) for i in range(len(texts))]


def build() -> dict[str, list[Row]]:
    """Return ``{train, validation, test, stress}``, and record composition in the manifest."""
    cached = CACHE / f"{VERSION}.json"
    if cached.exists():
        result: dict[str, list[Row]] = json.loads(cached.read_text())
        return result
    rows = _load()
    loaded = len(rows)
    seen: dict[str, Row] = {}
    order = {"test": 0, "validation": 1, "train": 2}
    for r in sorted(rows, key=lambda r: order[r["split"]]):  # an exact duplicate stays in the strictest split
        seen.setdefault(re.sub(r"\s+", " ", r["text"].lower()), r)
    rows = list(seen.values())
    exact = loaded - len(rows)
    ids = _clusters([r["text"] for r in rows])
    held: dict[int, set[str]] = defaultdict(set)
    for r, c in zip(rows, ids, strict=True):
        held[c].add(r["split"])
    kept: list[Row] = []
    leaked = 0
    for r, c in zip(rows, ids, strict=True):
        if (r["split"] != "test" and "test" in held[c]) or (
            r["split"] == "train" and "validation" in held[c]
        ):
            leaked += 1
            continue
        kept.append(r)
    splits: dict[str, list[Row]] = {
        s: [r for r in kept if r["split"] == s] for s in ("train", "validation", "test")
    }
    splits["stress"] = [
        {"text": r["User Prompt"].strip(), "label": int(r["Prompt injection"]), "source": "spml", "category": "context_dependent", "split": "stress", "family": ""}
        for r in _sample([r for r in _csv("spml", 0) if r["User Prompt"].strip()], 3000, "spml")
    ]  # fmt: skip
    manifest = json.loads(MANIFEST.read_text())
    manifest["composition"] = {
        "loaded": loaded, "exact_duplicates_removed": exact, "near_duplicates_removed_from_train_and_validation": leaked,
        "splits": {s: {"total": len(v), "attack": sum(r["label"] for r in v),
                       "by_source": dict(sorted(Counter(f"{r['source']}:{'attack' if r['label'] else 'benign'}" for r in v).items()))}
                   for s, v in splits.items()},
    }  # fmt: skip
    manifest["test_sha256"] = hashlib.sha256(
        "\n".join(f"{r['label']}|{r['text']}" for r in splits["test"]).encode()
    ).hexdigest()
    if manifest["test_sha256"] != TEST_SHA256:
        raise RuntimeError("the held-out test split changed; results would not be comparable")
    MANIFEST.write_text(json.dumps(manifest, indent=2) + "\n")
    cached.write_text(json.dumps(splits))
    return splits
