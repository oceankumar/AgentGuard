"""Condense coverage.py's JSON report into the few numbers the documentation quotes."""

import json
import re
import subprocess
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
files = json.loads((ROOT / "var/coverage.json").read_text())["files"]


def share(prefix: str) -> float:
    s = [f["summary"] for p, f in files.items() if p.startswith(prefix)]
    done = sum(x["covered_lines"] + x["covered_branches"] for x in s)
    return round(done / sum(x["num_statements"] + x["num_branches"] for x in s), 4)


def count(cmd: list[str], pattern: str) -> int:
    out = subprocess.run(cmd, cwd=ROOT, capture_output=True, text=True, check=True).stdout
    return sum(map(int, re.findall(pattern, out)))


python = count(["venv/bin/pytest", "tests", "--collect-only", "-q"], r"(\d+) tests? collected")
rego = len(re.findall(r"^test_", (ROOT / "security/rego/agentguard_test.rego").read_text(), re.M))
ts = count(["npm", "test", "-s", "-w", "packages/sdk-typescript"], r"Tests\s+(\d+) passed")
e2e = count(["npx", "-w", "apps/dashboard", "playwright", "test", "--list"], r"Total: (\d+) tests")
out = {"security": share("security/"), "gateway": share("apps/gateway/"), "sdk_python": share("packages/sdk-python/"),
       "measure": "lines and branches", "tests": python + rego + ts + e2e, "tests_by_suite": {"python": python, "rego": rego, "typescript": ts, "browser": e2e}}  # fmt: skip
(ROOT / "benchmarks/reports/coverage.json").write_text(json.dumps(out, indent=2) + "\n")
print(out)
