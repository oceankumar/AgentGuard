"""Built-in tool handlers.

Registering a tool only *selects* one of these functions. There is no handler that runs commands
or code, and none can be added through the API.
"""

from __future__ import annotations

import asyncio
import ipaddress
import socket
import uuid
from collections.abc import Awaitable, Callable
from dataclasses import dataclass
from pathlib import Path
from typing import Any
from urllib.parse import urlsplit

import httpx
from sqlalchemy import delete, func, select

from agentguard_gateway.db import Database
from agentguard_gateway.models import DemoObject

SANDBOX = Path(__file__).resolve().parent.parent / "demo_files"
EXTERNAL = "external"


class ToolError(Exception):
    """A tool failed in a way that is safe to describe to the agent."""


@dataclass(frozen=True, slots=True)
class ToolContext:
    db: Database
    workspace_id: uuid.UUID
    allowed_hosts: tuple[str, ...]
    max_output_bytes: int
    timeout_s: float


Handler = Callable[[ToolContext, dict[str, Any]], Awaitable[Any]]


async def db_read(ctx: ToolContext, a: dict[str, Any]) -> Any:
    async with ctx.db.session(ctx.workspace_id) as s:
        rows = await s.scalars(
            select(DemoObject).where(DemoObject.resource == f"table:{a['resource']}")
            .order_by(DemoObject.created_at, DemoObject.id).limit(min(int(a.get("limit", 10)), 100))
        )  # fmt: skip
        return {"rows": [{"id": str(r.id), **r.data} for r in rows]}


async def db_write(ctx: ToolContext, a: dict[str, Any]) -> Any:
    async with ctx.db.session(ctx.workspace_id) as s:
        row = DemoObject(resource=f"table:{a['resource']}", data=a["record"])
        s.add(row)
        await s.commit()
        return {"id": str(row.id), "written": 1}


async def db_delete(ctx: ToolContext, a: dict[str, Any]) -> Any:
    async with ctx.db.session(ctx.workspace_id) as s:
        where = DemoObject.resource == f"table:{a['resource']}"
        n = await s.scalar(select(func.count()).select_from(DemoObject).where(where))
        await s.execute(delete(DemoObject).where(where))
        await s.commit()
        return {"deleted": n}


async def email_send(ctx: ToolContext, a: dict[str, Any]) -> Any:
    """Stores the message in a demo outbox. Nothing is ever delivered."""
    async with ctx.db.session(ctx.workspace_id) as s:
        row = DemoObject(resource="outbox", data={k: a.get(k) for k in ("to", "subject", "body")})
        s.add(row)
        await s.commit()
        return {"queued": True, "delivered": False, "id": str(row.id)}


def _safe_path(name: str) -> Path:
    path = (SANDBOX / name).resolve()
    if not path.is_relative_to(SANDBOX):
        raise ToolError("path is outside the sandbox")
    return path


async def file_read(ctx: ToolContext, a: dict[str, Any]) -> Any:
    path = _safe_path(a["path"])
    if not path.is_file():
        raise ToolError("file not found")
    with path.open("rb") as f:
        return {"path": a["path"], "content": f.read(ctx.max_output_bytes).decode("utf-8", "replace")}


async def documents_search(ctx: ToolContext, a: dict[str, Any]) -> Any:
    terms = [t for t in str(a["query"]).lower().split() if len(t) > 2]
    hits = []
    for p in sorted(SANDBOX.glob("*.md")):
        body = p.read_text()
        score = sum(body.lower().count(t) for t in terms)
        if score:
            hits.append({"document": p.name, "score": score, "content": body})
    return {"results": sorted(hits, key=lambda h: -int(str(h["score"])))[: int(a.get("limit", 3))]}


async def wait(ctx: ToolContext, a: dict[str, Any]) -> Any:
    await asyncio.sleep(float(a["seconds"]))
    return {"waited": a["seconds"]}


def host_allowed(host: str, allowed: tuple[str, ...]) -> bool:
    host = host.lower().rstrip(".")
    return any(host == h or (h.startswith("*.") and host.endswith(h[1:])) for h in allowed)


async def resolve_public(host: str, port: int) -> str:
    """Resolve once and return an address to pin, refusing anything that is not globally routable."""
    try:
        infos = await asyncio.get_running_loop().getaddrinfo(host, port, type=socket.SOCK_STREAM)
    except OSError as exc:
        raise ToolError("host could not be resolved") from exc
    addresses = [str(i[4][0]) for i in infos]
    for a in addresses:
        ip = ipaddress.ip_address(a.split("%")[0])
        mapped = getattr(ip, "ipv4_mapped", None)
        if not (mapped or ip).is_global or ip.is_multicast:
            raise ToolError("host resolves to a non-public address")
    return addresses[0]


async def http_get(ctx: ToolContext, a: dict[str, Any]) -> Any:
    try:
        u = urlsplit(a["url"])
        host, port = u.hostname, u.port or 443
    except ValueError as exc:
        raise ToolError("invalid URL") from exc
    if u.scheme != "https" or not host or u.username or u.password:
        raise ToolError("only https URLs without credentials are supported")
    if not host_allowed(host, ctx.allowed_hosts):
        raise ToolError("destination is not in the tool's allowlist")
    ip = await resolve_public(host, port)
    # Connect to the vetted address so a second DNS answer cannot redirect us (rebinding).
    netloc = f"[{ip}]" if ":" in ip else ip
    target = f"https://{netloc}:{port}{u.path or '/'}" + (f"?{u.query}" if u.query else "")
    async with httpx.AsyncClient(follow_redirects=False, timeout=ctx.timeout_s, trust_env=False) as c:
        try:
            async with c.stream(
                "GET", target, headers={"Host": host, "User-Agent": "agentguard-tool/1"},
                extensions={"sni_hostname": host},
            ) as r:  # fmt: skip
                body = b""
                async for chunk in r.aiter_bytes():
                    body += chunk
                    if len(body) > ctx.max_output_bytes:
                        raise ToolError("response exceeds the tool's output limit")
                return {
                    "status": r.status_code,
                    "content_type": r.headers.get("content-type"),
                    "body": body.decode("utf-8", "replace"),
                }
        except httpx.HTTPError as exc:
            raise ToolError(f"request failed ({type(exc).__name__})") from exc


@dataclass(frozen=True, slots=True)
class HandlerSpec:
    key: str
    description: str
    category: str
    side_effects: bool
    run: Handler | None


HANDLERS: dict[str, HandlerSpec] = {
    h.key: h
    for h in (
        HandlerSpec(
            "demo.database.read",
            "Read rows from the workspace's synthetic tables",
            "database",
            False,
            db_read,
        ),
        HandlerSpec("demo.database.write", "Insert a row into a synthetic table", "database", True, db_write),
        HandlerSpec(
            "demo.database.delete", "Delete every row of a synthetic table", "database", True, db_delete
        ),
        HandlerSpec("demo.file.read", "Read a bundled sample file", "file", False, file_read),
        HandlerSpec(
            "demo.documents.search", "Search bundled sample documents", "read_only", False, documents_search
        ),
        HandlerSpec(
            "demo.email.send", "Store an email in the demo outbox; never delivered", "email", True, email_send
        ),
        HandlerSpec("demo.wait", "Sleep, to demonstrate timeouts", "custom", False, wait),
        HandlerSpec("http.get", "HTTPS GET to an allowlisted public host", "http", False, http_get),
        HandlerSpec(EXTERNAL, "Runs in your own process after AgentGuard allows it", "custom", True, None),
    )
}
