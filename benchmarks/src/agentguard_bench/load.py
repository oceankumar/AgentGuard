"""Closed-loop load test against a real gateway over HTTP.

Every simulated agent waits for its answer before sending the next request. Clients run in separate
processes on the same machine as the gateway, so numbers include their CPU competition. This is
synthetic traffic, not production usage.
"""

from __future__ import annotations

import asyncio
import json
import os
import subprocess
import sys
import time
import uuid
from collections import Counter
from concurrent.futures import ProcessPoolExecutor
from typing import Any

import httpx
import psutil

from agentguard_bench.metrics import environment, latency

LEVELS = (1, 10, 25, 50, 100)
SCENARIOS: dict[str, dict[str, Any]] = {
    "policy_only": {"enabled": False},
    "deterministic_detection": {"enabled": True, "semantic_enabled": False},
    "semantic_detection": {"enabled": True, "semantic_enabled": True},
}
ARGS = {"resource": "public_records", "limit": 10}
Sample = tuple[float, float, float, str]


def _shard(url: str, key: str, agents: list[str], count: int, duration: float | None) -> list[Sample]:
    """One client process. Returns ``(latency, gateway_ms, tool_ms, outcome)`` per request."""
    out: list[Sample] = []

    async def agent(c: httpx.AsyncClient, slug: str, n: int) -> None:
        body = {"agent_id": slug, "session_id": f"load-{slug}", "tool": "database.read", "arguments": ARGS}
        end = time.monotonic() + duration if duration else None
        i = 0
        while (time.monotonic() < end) if end else (i < n):
            i += 1
            t = time.perf_counter()
            try:
                r = await c.post("/api/v1/gateway/execute", json=body)
                ms = (time.perf_counter() - t) * 1000
                d = r.json()
                if r.status_code == 200:
                    out.append((ms, d["processing_time_ms"], d["tool_time_ms"] or 0.0, d["decision"]))
                else:
                    out.append((ms, 0.0, 0.0, f"http_{r.status_code}"))
            except httpx.TimeoutException:
                out.append((0.0, 0.0, 0.0, "timeout"))
            except httpx.HTTPError as exc:
                out.append((0.0, 0.0, 0.0, type(exc).__name__))

    async def main() -> None:
        limits = httpx.Limits(max_connections=len(agents), max_keepalive_connections=len(agents))
        async with httpx.AsyncClient(
            base_url=url, headers={"Authorization": f"Bearer {key}"}, timeout=30, limits=limits
        ) as c:
            await asyncio.gather(*(agent(c, a, count // len(agents)) for a in agents))

    asyncio.run(main())
    return out


class Rig:
    """A throwaway workspace with 100 agents, one policy and one read-only demo tool."""

    def __init__(self, url: str) -> None:
        self.url = url
        self.c = httpx.Client(
            base_url=f"{url}/api/v1", headers={"Origin": "http://localhost:3000"}, timeout=30
        )
        me = self._post(
            "/auth/register",
            {
                "email": f"bench-{uuid.uuid4().hex[:10]}@example.com",
                "name": "Benchmark",
                "password": uuid.uuid4().hex,
                "workspace_name": "Load test",
            },
        )
        self.ws = me["workspaces"][0]["workspace_id"]
        schema = {
            "type": "object",
            "properties": {"resource": {"type": "string"}, "limit": {"type": "integer"}},
            "required": ["resource"],
        }
        tool = self._post(
            "/tools",
            {
                "name": "database.read",
                "category": "database",
                "risk": "low",
                "handler": "demo.database.read",
                "input_schema": schema,
            },
        )
        policy = self._post(
            "/policies",
            {
                "applies_to_all": True,
                "source": "name: bench\nrules:\n  - {tool: database.read, action: allow}\n  - {tool: database.delete, action: block}\n  - {tool: '*', action: block, when: {parameters: [{path: limit, op: gt, value: 1000}]}}",
            },
        )
        self._post(f"/policies/{policy['id']}/activate", {})
        self.agents = [f"load-{i}" for i in range(max(LEVELS))]
        for a in self.agents:
            self._post(
                "/agents",
                {"name": a, "slug": a, "rate_limit_per_minute": 100_000, "tools": [{"tool_id": tool["id"]}]},
            )
        self.key = self._post("/api-keys", {"name": "bench"})["key"]

    def _post(self, path: str, body: Any) -> Any:
        r = self.c.post(path, json=body)
        r.raise_for_status()
        return r.json()

    def configure(self, injection: dict[str, Any]) -> None:
        r = self.c.patch(f"/workspaces/{self.ws}", json={"settings": {"injection": injection}})
        r.raise_for_status()

    def drive(
        self, concurrency: int, count: int, duration: float | None = None
    ) -> tuple[list[Sample], float]:
        procs = min(4, concurrency)
        groups = [self.agents[:concurrency][i::procs] for i in range(procs)]
        t0 = time.perf_counter()
        with ProcessPoolExecutor(procs) as pool:
            jobs = [
                pool.submit(_shard, self.url, self.key, g, count * len(g) // concurrency, duration)
                for g in groups
            ]
            samples = [s for j in jobs for s in j.result()]
        return samples, time.perf_counter() - t0


def _servers(url: str) -> list[psutil.Process]:
    port = int(url.rsplit(":", 1)[1])
    pids = subprocess.run(
        ["lsof", f"-tiTCP:{port}", "-sTCP:LISTEN"], capture_output=True, text=True, check=False
    ).stdout.split()
    found: dict[int, psutil.Process] = {}
    for pid in pids:
        p = psutil.Process(int(pid))
        found |= {q.pid: q for q in [p, *p.children(recursive=True)]}
    return list(found.values())


def _summarise(samples: list[Sample], wall: float) -> dict[str, Any]:
    ok = [s for s in samples if s[3] in {"allow", "redact"}]
    n = len(samples)
    return {
        "requests": n, "requests_per_second": round(n / wall, 1), "outcomes": dict(Counter(s[3] for s in samples)),
        "error_rate": round(1 - len(ok) / n, 6), "timeout_rate": round(sum(s[3] == "timeout" for s in samples) / n, 6),
        "end_to_end": latency([s[0] for s in ok]), "gateway_overhead": latency([s[1] for s in ok]), "tool": latency([s[2] for s in ok]),
    }  # fmt: skip


def _cold_start() -> dict[str, float]:
    code = ("import time,json;t=time.perf_counter();from agentguard_security.classifiers.semantic import default_classifier as d;c=d();"
            "a=time.perf_counter();c.score(['hello world']);b=time.perf_counter();c.score(['hello world']);e=time.perf_counter();"
            "print(json.dumps({'load_ms':(a-t)*1000,'first_score_ms':(b-a)*1000,'warm_score_ms':(e-b)*1000}))")  # fmt: skip
    out = subprocess.run([sys.executable, "-c", code], capture_output=True, text=True, check=True).stdout
    return {k: round(v, 2) for k, v in json.loads(out).items()}


def _policy_engine_outage(rig: Rig) -> dict[str, Any]:
    """Restart OPA under load. Requests must be denied, never waved through, and then recover."""
    with ProcessPoolExecutor(1) as pool:
        job = pool.submit(_shard, rig.url, rig.key, rig.agents[:10], 0, 12.0)
        time.sleep(3)
        t0 = time.perf_counter()
        subprocess.run(["docker", "compose", "stop", "-t", "1", "opa"], check=True, capture_output=True)
        time.sleep(2)
        subprocess.run(["docker", "compose", "start", "opa"], check=True, capture_output=True)
        down = time.perf_counter() - t0
        samples = job.result()
    ready = rig.c.get("/health/ready").json()
    after = _shard(rig.url, rig.key, rig.agents[:1], 20, None)
    return {
        "outage_s": round(down, 1), "requests": len(samples), "outcomes": dict(Counter(s[3] for s in samples)),
        "ready_after": ready["status"], "outcomes_after_recovery": dict(Counter(s[3] for s in after)),
    }  # fmt: skip


def _spread(rigs: list[Rig], requests: int) -> dict[str, Any]:
    """100 agents, ten in each of ten workspaces."""
    t0 = time.perf_counter()
    with ProcessPoolExecutor(len(rigs)) as pool:
        jobs = [pool.submit(_shard, r.url, r.key, r.agents[:10], requests // len(rigs), None) for r in rigs]
        samples = [s for j in jobs for s in j.result()]
    return _summarise(samples, time.perf_counter() - t0)


def run(url: str, requests: int, soak: int = 0) -> dict[str, Any]:
    rig = Rig(url)
    results: dict[str, Any] = {}
    servers = _servers(url)
    for scenario, injection in SCENARIOS.items():
        rig.configure(injection)
        rig.drive(10, 200)  # warm-up
        for level in LEVELS:
            before = [p.cpu_times() for p in servers]
            samples, wall = rig.drive(level, requests if level > 1 else max(200, requests // 5))
            after = [p.cpu_times() for p in servers]
            m = _summarise(samples, wall)
            cpu = sum(b.user + b.system - a.user - a.system for a, b in zip(before, after, strict=True))
            m |= {"concurrency": level, "gateway_cpu_percent": round(100 * cpu / wall, 1),
                  "gateway_rss_mb": round(sum(p.memory_info().rss for p in servers) / 2**20, 1)}  # fmt: skip
            results[f"{scenario}@{level}"] = m
            print(
                f"{scenario}@{level}: {m['requests_per_second']} rps, overhead {m['gateway_overhead']}",
                flush=True,
            )
    # The audit chain orders writes within one workspace, so also measure many workspaces at once.
    rigs = [Rig(url) for _ in range(10)]
    results["semantic_detection_10_workspaces"] = _spread(rigs, requests)
    if soak:
        results["soak_10_workspaces"] = _spread(rigs, soak)
    results["cold_start"] = _cold_start()
    if os.environ.get("AGENTGUARD_BENCH_OUTAGE") == "1":
        results["policy_engine_outage"] = _policy_engine_outage(rig)
    total = sum(m.get("requests", 0) for m in results.values())
    verify = rig.c.get("/audit/verify", timeout=120).json()
    results["audit_chain"] = {"valid": verify["valid"], "events_verified": verify["events"]}
    return {
        "config": {
            "gateway_processes": len(servers), "client_processes": 4, "levels": list(LEVELS), "total_requests": total,
            "tool": "demo.database.read", "policies": 1, "note": "synthetic closed-loop traffic; clients share the machine",
        },
        "environment": environment(), "results": results,
    }  # fmt: skip
