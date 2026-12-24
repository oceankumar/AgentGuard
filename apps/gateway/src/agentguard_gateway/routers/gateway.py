from __future__ import annotations

import time
import uuid
from datetime import datetime
from typing import Annotated, Any, Literal

from fastapi import APIRouter, Depends, Header, Query, Request
from pydantic import BaseModel, ConfigDict
from sqlalchemy import select

from agentguard_gateway.auth import EVALUATE, EXECUTE, AgentReader, Db, Principal, State, require
from agentguard_gateway.errors import not_found
from agentguard_gateway.models import ExecutionTrace, GatewayRequest
from agentguard_gateway.pagination import Cursor, Limit, Page, paginate
from agentguard_gateway.schemas import ActionRequest, GatewayResponse, OutputReport, OutputVerdict
from agentguard_gateway.services.pipeline import Pipeline, load_response

router = APIRouter(prefix="/gateway", tags=["gateway"])
IdempotencyKey = Annotated[str | None, Header(alias="Idempotency-Key", min_length=8, max_length=128)]


class RequestOut(BaseModel):
    model_config = ConfigDict(from_attributes=True)
    id: uuid.UUID
    agent_id: uuid.UUID | None
    agent_name: str
    tool_name: str
    session_id: str | None
    environment: str
    mode: str
    decision: str
    status: str
    reason: str
    risk_score: float
    risk_level: str
    gateway_ms: float
    tool_ms: float | None
    created_at: datetime


class RequestDetail(GatewayResponse):
    agent_id: uuid.UUID | None
    agent_name: str
    tool_name: str
    session_id: str | None
    correlation_id: str
    environment: str
    mode: str
    arguments: dict[str, Any]
    detector_version: str | None
    created_at: datetime


class Stage(BaseModel):
    stage: str
    status: str
    duration_ms: float
    detail: dict[str, Any]


class TraceOut(BaseModel):
    request_id: uuid.UUID
    decision: str
    status: str
    stages: list[Stage]


def _pipeline(request: Request, state: State, p: Principal, db: Db) -> Pipeline:
    return Pipeline(
        state, p, db, getattr(request.state, "started", time.perf_counter()), request.state.correlation_id
    )


# Agents have their own per-agent limits, so the management API limit does not apply here.
@router.post("/evaluate")
async def evaluate(
    body: ActionRequest,
    request: Request,
    state: State,
    db: Db,
    p: Annotated[Principal, Depends(require(EVALUATE, limited=False))],
) -> GatewayResponse:
    """Decide without executing. For tools that run in your own process."""
    return await _pipeline(request, state, p, db).run(body, "evaluate", None)


@router.post("/execute")
async def execute(
    body: ActionRequest, request: Request, state: State, db: Db,
    p: Annotated[Principal, Depends(require(EXECUTE, limited=False))], idempotency_key: IdempotencyKey = None,
) -> GatewayResponse:  # fmt: skip
    """Decide and, when allowed, run the registered handler. Blocked calls never reach it."""
    return await _pipeline(request, state, p, db).run(body, "execute", idempotency_key)


@router.post("/requests/{request_id}/output")
async def report_output(
    request_id: uuid.UUID, body: OutputReport, request: Request, state: State, db: Db,
    p: Annotated[Principal, Depends(require(EVALUATE, limited=False))],
) -> OutputVerdict:  # fmt: skip
    """Submit an external tool's result for inspection; use the returned output, not the original."""
    return await _pipeline(request, state, p, db).report_output(request_id, body)


@router.get("/requests")
async def list_requests(
    p: AgentReader, db: Db, limit: Limit = 50, cursor: Cursor = None, agent_id: uuid.UUID | None = None,
    decision: Literal["allow", "redact", "require_approval", "block"] | None = None,
    environment: Literal["development", "staging", "production"] | None = None,
    tool: Annotated[str | None, Query(max_length=128)] = None,
) -> Page[RequestOut]:  # fmt: skip
    stmt = select(GatewayRequest)
    bound = p.agent_id or agent_id
    for value, col in ((bound, GatewayRequest.agent_id), (decision, GatewayRequest.decision),
                       (environment, GatewayRequest.environment), (tool, GatewayRequest.tool_name)):  # fmt: skip
        if value:
            stmt = stmt.where(col == value)
    rows, nxt = await paginate(db, stmt, GatewayRequest, limit, cursor)
    return Page(items=[RequestOut.model_validate(r) for r in rows], next_cursor=nxt)


async def _row(db: Db, p: Principal, request_id: uuid.UUID) -> GatewayRequest:
    row = await db.scalar(select(GatewayRequest).where(GatewayRequest.id == request_id))
    if row is None or (p.agent_id and p.agent_id != row.agent_id):
        raise not_found("Request")
    return row


@router.get("/requests/{request_id}")
async def get_request(request_id: uuid.UUID, p: AgentReader, db: Db) -> RequestDetail:
    row = await _row(db, p, request_id)
    base = await load_response(db, row)
    return RequestDetail(
        **base.model_dump(), agent_id=row.agent_id, agent_name=row.agent_name, tool_name=row.tool_name, session_id=row.session_id,
        correlation_id=row.correlation_id, environment=row.environment, mode=row.mode, arguments=row.arguments_redacted,
        detector_version=row.detector_version, created_at=row.created_at,
    )  # fmt: skip


@router.get("/requests/{request_id}/trace")
async def get_trace(request_id: uuid.UUID, p: AgentReader, db: Db) -> TraceOut:
    row = await _row(db, p, request_id)
    t = await db.scalar(select(ExecutionTrace).where(ExecutionTrace.request_id == request_id))
    return TraceOut(request_id=row.id, decision=row.decision, status=row.status, stages=t.stages if t else [])
