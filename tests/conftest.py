"""Integration fixtures: real Postgres, Redis and OPA; nothing is mocked.

Tests run against the compose infrastructure in a database of their own, created per xdist worker.
"""

from __future__ import annotations

import os
import secrets
import subprocess
import sys
import uuid
from collections.abc import AsyncIterator, Awaitable, Callable, Iterator
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

import asyncpg
import httpx
import pytest

ROOT = Path(__file__).resolve().parents[1]
ORIGIN = "http://localhost:3000"


class _Quiet(dict[str, str]):
    """Keeps local credentials out of assertion output."""

    def __repr__(self) -> str:
        return "<environment>"


def _load_env() -> dict[str, str]:
    env: dict[str, str] = {}
    path = ROOT / ".env"
    if path.exists():
        for line in path.read_text().splitlines():
            if "=" in line and not line.startswith("#"):
                k, v = line.split("=", 1)
                env[k] = v
        for k, v in env.items():
            for name, value in env.items():
                v = v.replace(f"${{{name}}}", value)
            env[k] = v
    return env | dict(os.environ)


@pytest.fixture(scope="session")
def infra(worker_id: str) -> Iterator[dict[str, str]]:
    """Create and migrate a throwaway database, connected to as the least-privilege role."""
    import asyncio

    env = _load_env()
    name = f"agentguard_test_{worker_id}_{secrets.token_hex(3)}"
    admin = env["AGENTGUARD_MIGRATION_URL"].replace("+asyncpg", "")

    async def sql(url: str, *statements: str) -> None:
        c = await asyncpg.connect(url)
        for s in statements:
            await c.execute(s)
        await c.close()

    asyncio.run(sql(admin, f'CREATE DATABASE "{name}"'))
    swap = lambda url: url.rsplit("/", 1)[0] + f"/{name}"  # noqa: E731
    env["AGENTGUARD_MIGRATION_URL"] = swap(env["AGENTGUARD_MIGRATION_URL"])
    env["AGENTGUARD_DATABASE_URL"] = swap(env["AGENTGUARD_DATABASE_URL"])
    db = {"gw0": 1, "gw1": 2, "gw2": 3, "gw3": 4, "gw4": 5, "gw5": 6}.get(worker_id, 7)
    env["AGENTGUARD_REDIS_URL"] = env["AGENTGUARD_REDIS_URL"].rsplit("/", 1)[0] + f"/{db}"
    env["AGENTGUARD_ENV"] = "test"
    subprocess.run(
        [sys.executable, "-m", "alembic", "-c", "apps/gateway/alembic.ini", "upgrade", "head"],
        cwd=ROOT,
        env=env,
        check=True,
        capture_output=True,
    )
    yield _Quiet(env)
    asyncio.run(sql(admin, f'DROP DATABASE "{name}" WITH (FORCE)'))


@pytest.fixture(scope="session")
def worker_id(request: pytest.FixtureRequest) -> str:
    return getattr(request.config, "workerinput", {}).get("workerid", "main")


@pytest.fixture(scope="session")
async def app(infra: dict[str, str]) -> AsyncIterator[Any]:
    for k, v in infra.items():
        if k.startswith("AGENTGUARD_"):
            os.environ[k] = v
    os.environ["AGENTGUARD_AUTH_ATTEMPTS_PER_MINUTE"] = "100000"
    os.environ["AGENTGUARD_API_REQUESTS_PER_MINUTE"] = "100000"
    os.environ["AGENTGUARD_LOG_LEVEL"] = "INFO"
    from agentguard_gateway.config import Settings, get_settings
    from agentguard_gateway.main import create_app

    get_settings.cache_clear()
    application = create_app(Settings())
    async with application.router.lifespan_context(application):
        await application.state.ag.redis.flushdb()
        yield application


@pytest.fixture
async def anon(app: Any) -> AsyncIterator[httpx.AsyncClient]:
    async with _client(app) as c:
        yield c


def _client(app: Any, **headers: str) -> httpx.AsyncClient:
    return httpx.AsyncClient(
        transport=httpx.ASGITransport(app=app, raise_app_exceptions=False),
        base_url="http://test/api/v1",
        headers={"Origin": ORIGIN, **headers},
    )


READ_SCHEMA = {
    "type": "object",
    "properties": {
        "resource": {"type": "string", "maxLength": 64},
        "limit": {"type": "integer", "minimum": 1, "maximum": 100},
    },
    "required": ["resource"],
}
WRITE_SCHEMA = {
    "type": "object",
    "properties": {"resource": {"type": "string"}, "record": {"type": "object"}},
    "required": ["resource", "record"],
}
EMAIL_SCHEMA = {
    "type": "object",
    "properties": {k: {"type": "string"} for k in ("to", "subject", "body")},
    "required": ["to", "body"],
}
TOOLS: dict[str, dict[str, Any]] = {
    "database.read": {"category": "database", "risk": "low", "handler": "demo.database.read", "input_schema": READ_SCHEMA},
    "database.write": {"category": "database", "risk": "medium", "handler": "demo.database.write", "input_schema": WRITE_SCHEMA},
    "database.delete": {"category": "database", "risk": "high", "handler": "demo.database.delete", "input_schema": READ_SCHEMA},
    "email.send": {"category": "email", "risk": "medium", "handler": "demo.email.send", "input_schema": EMAIL_SCHEMA},
    "documents.search": {"category": "read_only", "risk": "low", "handler": "demo.documents.search",
                         "input_schema": {"type": "object", "properties": {"query": {"type": "string"}, "limit": {"type": "integer"}}, "required": ["query"]}},
    "file.read": {"category": "file", "risk": "low", "handler": "demo.file.read",
                  "input_schema": {"type": "object", "properties": {"path": {"type": "string"}}, "required": ["path"]}},
    "wait": {"category": "custom", "risk": "low", "handler": "demo.wait", "timeout_ms": 100,
             "input_schema": {"type": "object", "properties": {"seconds": {"type": "number"}}, "required": ["seconds"]}},
    "local.echo": {"category": "custom", "risk": "low", "handler": "external",
                   "input_schema": {"type": "object", "properties": {"text": {"type": "string"}}, "required": ["text"]}},
}  # fmt: skip


@dataclass
class Tenant:
    """A signed-in owner with one agent, every demo tool and an API key bound to that agent."""

    app: Any
    client: httpx.AsyncClient
    workspace_id: str
    user_id: str
    email: str
    tools: dict[str, str] = field(default_factory=dict)
    agent_id: str = ""
    slug: str = ""
    api: httpx.AsyncClient = None  # type: ignore[assignment]

    async def call(
        self,
        tool: str,
        arguments: dict[str, Any],
        *,
        mode: str = "execute",
        key: str | None = None,
        **body: Any,
    ) -> httpx.Response:
        headers = {"Idempotency-Key": key} if key else {}
        return await self.api.post(
            f"/gateway/{mode}",
            json={"agent_id": self.slug, "tool": tool, "arguments": arguments, **body},
            headers=headers,
        )

    async def policy(self, source: str, *, activate: bool = True, assign: bool = True) -> dict[str, Any]:
        r = await self.client.post(
            "/policies", json={"source": source, "agent_ids": [self.agent_id] if assign else []}
        )
        assert r.status_code == 201, r.text
        if activate:
            assert (await self.client.post(f"/policies/{r.json()['id']}/activate")).status_code == 200
        return r.json()

    async def rows(self, resource: str) -> list[dict[str, Any]]:
        """Read side effects straight from the database, not through the gateway."""
        from agentguard_gateway.models import DemoObject
        from sqlalchemy import select

        async with self.app.state.ag.db.session(uuid.UUID(self.workspace_id)) as s:
            return [
                r.data for r in await s.scalars(select(DemoObject).where(DemoObject.resource == resource))
            ]

    async def settings(self, **patch: Any) -> None:
        ws = (await self.client.get(f"/workspaces/{self.workspace_id}")).json()
        r = await self.client.patch(
            f"/workspaces/{self.workspace_id}", json={"settings": ws["settings"] | patch}
        )
        assert r.status_code == 200, r.text


MakeTenant = Callable[[], Awaitable[Tenant]]


async def register(app: Any, name: str = "Test") -> tuple[httpx.AsyncClient, dict[str, Any], str]:
    c = _client(app)
    email = f"{uuid.uuid4().hex[:12]}@example.com"
    r = await c.post(
        "/auth/register", json={"email": email, "name": name, "password": "correct horse battery"}
    )
    assert r.status_code == 201, r.text
    return c, r.json(), email


@pytest.fixture
async def make_tenant(app: Any) -> AsyncIterator[MakeTenant]:
    opened: list[httpx.AsyncClient] = []

    async def make() -> Tenant:
        c, me, email = await register(app)
        ws = me["workspaces"][0]["workspace_id"]
        c.headers["X-Workspace-ID"] = ws
        t = Tenant(app, c, ws, me["id"], email)
        for name, spec in TOOLS.items():
            r = await c.post("/tools", json={"name": name, **spec})
            assert r.status_code == 201, r.text
            t.tools[name] = r.json()["id"]
        r = await c.post("/agents", json={"name": "Agent", "slug": "agent", "rate_limit_per_minute": 10000, "risk_threshold": 0.95,
                                          "tools": [{"tool_id": i} for i in t.tools.values()]})  # fmt: skip
        assert r.status_code == 201, r.text
        t.agent_id, t.slug = r.json()["id"], "agent"
        r = await c.post("/api-keys", json={"name": "k", "agent_id": t.agent_id})
        assert r.status_code == 201, r.text
        t.api = _client(app, Authorization=f"Bearer {r.json()['key']}")
        opened.extend([c, t.api])
        return t

    yield make
    for c in opened:
        await c.aclose()


@pytest.fixture
async def tenant(make_tenant: MakeTenant) -> Tenant:
    return await make_tenant()
