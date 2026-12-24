"""``agentguard-bench``: reproduce every published number. Reports land in ``benchmarks/reports``."""

from __future__ import annotations

import argparse
import json
import os
from pathlib import Path
from typing import Any

from agentguard_security.classifiers.semantic import default_classifier
from agentguard_security.detectors.injection import InjectionDetector

from agentguard_bench import datasets, suites
from agentguard_bench.metrics import environment
from agentguard_bench.synthetic import tool_arguments

REPORTS = Path(__file__).resolve().parents[2] / "reports"


def save(name: str, report: dict[str, Any]) -> None:
    REPORTS.mkdir(parents=True, exist_ok=True)
    (REPORTS / f"{name}.json").write_text(json.dumps({"name": name, **report}, indent=2) + "\n")
    for variant, m in report["results"].items():
        shown = {k: v for k, v in m.items() if not isinstance(v, dict | list)}
        print(f"{name}/{variant}: {shown}")


def injection() -> None:
    """The held-out test split, and SPML separately because its labels depend on unseen prompts."""
    data = datasets.build()
    procs = max(1, (os.cpu_count() or 2) - 3)
    detector = InjectionDetector(default_classifier()).version
    data["tool_arguments"] = tool_arguments("test", 60)
    for name, split in (
        ("injection-heldout", "test"),
        ("injection-stress-spml", "stress"),
        ("injection-tool-arguments", "tool_arguments"),
    ):
        config = {
            "dataset": datasets.VERSION,
            "split": split,
            "threshold": suites.THRESHOLD,
            "detector": detector,
        }
        save(
            name,
            {
                "config": config,
                "environment": environment(),
                "results": suites.evaluate_rows(data[split], procs),
            },
        )


def main() -> None:
    p = argparse.ArgumentParser(prog="agentguard-bench", description=__doc__)
    sub = p.add_subparsers(dest="cmd", required=True)
    for name, text in (("models", "fetch the pinned embedding model"), ("datasets", "fetch and build the corpora"),
                       ("train", "retrain the injection head"), ("injection", "evaluate on held-out data"),
                       ("sensitive", "evaluate sensitive-data detection"), ("authorization", "check policy decisions")):  # fmt: skip
        sub.add_parser(name, help=text)
    load = sub.add_parser("load", help="load-test a running gateway")
    load.add_argument("--url", default="http://127.0.0.1:8000")
    load.add_argument("--requests", type=int, default=2000, help="per concurrency level and scenario")
    load.add_argument("--soak", type=int, default=0, help="additional requests at the highest concurrency")
    a = p.parse_args()
    if a.cmd == "models":
        from agentguard_bench.train import fetch_model

        print(fetch_model())
    elif a.cmd == "datasets":
        datasets.fetch()
        print({k: len(v) for k, v in datasets.build().items()})
    elif a.cmd == "train":
        from agentguard_bench.train import train

        print(json.dumps(train(), indent=2))
    elif a.cmd == "injection":
        injection()
    elif a.cmd == "sensitive":
        save("sensitive-data", suites.sensitive())
    elif a.cmd == "authorization":
        save(
            "authorization",
            suites.authorization(os.environ.get("AGENTGUARD_OPA_URL", "http://localhost:58181")),
        )
    elif a.cmd == "load":
        from agentguard_bench.load import run

        save("load", run(a.url, a.requests, a.soak))


if __name__ == "__main__":
    main()
