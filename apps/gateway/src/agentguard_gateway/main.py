"""Application factory and cross-cutting HTTP behaviour."""

from __future__ import annotations

import logging
import re
import time
import uuid
from collections.abc import AsyncIterator
from contextlib import asynccontextmanager
from typing import Any

from fastapi import APIRouter, FastAPI, Request, Response
from fastapi.exceptions import RequestValidationError
from fastapi.responses import JSONResponse
from opentelemetry import trace
from opentelemetry.propagate import extract
from prometheus_client import CONTENT_TYPE_LATEST, generate_latest
from redis.exceptions import RedisError
from sqlalchemy import text
from sqlalchemy.exc import DBAPIError
from starlette.exceptions import HTTPException
from starlette.types import ASGIApp, Message, Receive, Scope, Send

from agentguard_gateway import telemetry
from agentguard_gateway.auth import State
from agentguard_gateway.config import Settings, get_settings
from agentguard_gateway.crypto import same
from agentguard_gateway.errors import ApiError, not_found
from agentguard_gateway.routers import (
    agents,
    approvals,
    auth,
    benchmarks,
    gateway,
    monitoring,
    policies,
    tools,
    workspaces,
)
from agentguard_gateway.state import AppState

log = logging.getLogger("agentguard")
tracer = trace.get_tracer("agentguard.http")
_CORRELATION = re.compile(r"^[A-Za-z0-9_\-]{8,64}$")
_HEADERS = [
    (b"x-content-type-options", b"nosniff"), (b"x-frame-options", b"DENY"), (b"referrer-policy", b"no-referrer"),
    (b"content-security-policy", b"default-src 'none'; frame-ancestors 'none'"),
]  # fmt: skip


def _error(
    status: int,
    code: str,
    message: str,
    correlation_id: str,
    details: Any = None,
    headers: dict[str, str] | None = None,
) -> JSONResponse:
    body = {"error": {"code": code, "message": message, "request_id": correlation_id, "details": details}}
    return JSONResponse(body, status, headers)


async def _read_body(receive: Receive, limit: int) -> bytes | None:
    """Buffer the body, or return ``None`` once it exceeds ``limit``, whatever Content-Length said."""
    parts: list[bytes] = []
    size = 0
    while True:
        m = await receive()
        if m["type"] != "http.request":
            return b"".join(parts)
        parts.append(m.get("body", b""))
        size += len(parts[-1])
        if size > limit:
            return None
        if not m.get("more_body"):
            return b"".join(parts)


def _replay(body: bytes, receive: Receive) -> Receive:
    sent = False

    async def replay() -> Message:
        nonlocal sent
        if sent:
            return await receive()  # disconnect notifications, needed by the event stream
        sent = True
        return {"type": "http.request", "body": body, "more_body": False}

    return replay


class EdgeMiddleware:
    """Correlation ids, body limit, security headers, tracing and metrics.

    Plain ASGI rather than BaseHTTPMiddleware, which would buffer the event stream.
    """

    def __init__(self, app: ASGIApp, settings: Settings) -> None:
        self.app = app
        self.settings = settings

    async def __call__(self, scope: Scope, receive: Receive, send: Send) -> None:
        if scope["type"] != "http":
            return await self.app(scope, receive, send)
        started = time.perf_counter()
        headers = {k.decode("latin-1"): v.decode("latin-1") for k, v in scope["headers"]}
        given = headers.get("x-request-id", "")
        cid = given if _CORRELATION.match(given) else uuid.uuid4().hex
        scope.setdefault("state", {}).update(started=started, correlation_id=cid)
        telemetry.correlation.set(cid)
        status = 500
        limit = self.settings.max_body_bytes

        async def wrapped(m: Message) -> None:
            nonlocal status
            if m["type"] == "http.response.start":
                status = m["status"]
                docs = scope["path"] in {"/docs", "/openapi.json"}
                extra = [h for h in _HEADERS if not (docs and h[0] == b"content-security-policy")]
                m["headers"] = [*m["headers"], (b"x-request-id", cid.encode()), *extra]
            await send(m)

        declared = headers.get("content-length", "0")
        with tracer.start_as_current_span("http.request", context=extract(headers)) as span:
            body = await _read_body(receive, limit) if declared.isdigit() and int(declared) <= limit else None
            if body is None:
                await _error(413, "body_too_large", f"Request body exceeds {limit} bytes", cid)(
                    scope, receive, wrapped
                )
            else:
                await self.app(scope, _replay(body, receive), wrapped)
            route = getattr(scope.get("route"), "path", "unmatched")
            span.set_attribute("http.route", route)
            span.set_attribute("http.response.status_code", status)
        if not route.endswith("/stream"):
            telemetry.HTTP.labels(scope["method"], route, str(status)).observe(time.perf_counter() - started)
        return None


ops = APIRouter(tags=["observability"])


@ops.get("/health/live")
async def live() -> dict[str, str]:
    return {"status": "ok"}


@ops.get("/health/ready")
async def ready(state: State, response: Response) -> dict[str, Any]:
    """Ready only when every dependency enforcement relies on is reachable."""
    checks: dict[str, bool] = {}
    try:
        async with state.db.engine.connect() as c:
            await c.execute(text("SELECT 1"))
        checks["database"] = True
    except (DBAPIError, OSError):
        checks["database"] = False
    try:
        checks["redis"] = bool(await state.redis.ping())
    except (RedisError, OSError):
        checks["redis"] = False
    checks["policy_engine"] = await state.opa.healthy()
    ok = all(checks.values())
    response.status_code = 200 if ok else 503
    return {
        "status": "ready" if ok else "unavailable",
        "checks": checks,
        "semantic_classifier": state.injection.semantic is not None,
    }


@ops.get("/metrics", include_in_schema=False)
async def metrics(request: Request, state: State) -> Response:
    token = state.settings.metrics_token
    if token is None or not token.get_secret_value():
        raise not_found("Endpoint")
    if not same(request.headers.get("authorization", ""), f"Bearer {token.get_secret_value()}"):
        raise ApiError(401, "unauthenticated", "Metrics need the operator's bearer token")
    return Response(generate_latest(), media_type=CONTENT_TYPE_LATEST)


def create_app(settings: Settings | None = None) -> FastAPI:
    settings = settings or get_settings()
    telemetry.configure(settings)

    @asynccontextmanager
    async def lifespan(app: FastAPI) -> AsyncIterator[None]:
        app.state.ag = AppState.create(settings)
        if app.state.ag.injection.semantic is None:
            log.warning(
                "semantic classifier not found; run `make models`. Rules-only injection detection is active"
            )
        yield
        await app.state.ag.close()

    app = FastAPI(
        title="AgentGuard Gateway", version="1.0.0", lifespan=lifespan, redoc_url=None,
        docs_url=None if settings.env == "production" else "/docs",
        description="Security, governance and observability gateway for AI agents.",
    )  # fmt: skip
    app.add_middleware(EdgeMiddleware, settings=settings)
    for r in (auth, workspaces, agents, tools, policies, gateway, approvals, monitoring, benchmarks):
        app.include_router(r.router, prefix="/api/v1")
    app.include_router(ops, prefix="/api/v1")

    def cid(request: Request) -> str:
        return str(getattr(request.state, "correlation_id", ""))

    @app.exception_handler(ApiError)
    async def _api(request: Request, exc: ApiError) -> JSONResponse:
        return _error(exc.status, exc.code, exc.message, cid(request), exc.details, exc.headers)

    @app.exception_handler(RequestValidationError)
    async def _invalid(request: Request, exc: RequestValidationError) -> JSONResponse:
        # Pydantic echoes the rejected input by default; it may hold secrets, so it is dropped.
        details = [{"path": ".".join(map(str, e["loc"])), "message": e["msg"]} for e in exc.errors()[:20]]
        return _error(422, "invalid_request", "Request is not valid", cid(request), details)

    @app.exception_handler(HTTPException)
    async def _http(request: Request, exc: HTTPException) -> JSONResponse:
        code = {404: "not_found", 405: "method_not_allowed"}.get(exc.status_code, "http_error")
        return _error(exc.status_code, code, str(exc.detail), cid(request), headers=dict(exc.headers or {}))

    @app.exception_handler(DBAPIError)
    async def _db(request: Request, exc: DBAPIError) -> JSONResponse:
        telemetry.FAIL_CLOSED.labels("database").inc()
        log.error(
            "database error %s %s", getattr(exc.orig, "sqlstate", None), type(exc.orig).__name__, exc_info=exc
        )
        return _error(
            503,
            "storage_unavailable",
            "The request could not be recorded, so it was not carried out",
            cid(request),
        )

    @app.exception_handler(Exception)
    async def _unexpected(request: Request, exc: Exception) -> JSONResponse:
        log.error("unhandled error", exc_info=exc)
        return _error(500, "internal_error", "Something went wrong", cid(request))

    return app


def __getattr__(name: str) -> Any:
    # Lazy so that importing this module (tests, OpenAPI export) needs no environment.
    if name == "app":
        globals()["app"] = create_app()
        return globals()["app"]
    raise AttributeError(name)
