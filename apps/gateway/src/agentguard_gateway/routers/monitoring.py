"""Events, incidents, audit log and analytics."""

from __future__ import annotations

import csv
import io
import json
import uuid
from collections.abc import AsyncIterator
from datetime import UTC, datetime, timedelta
from itertools import pairwise
from typing import Annotated, Any, Literal

from fastapi import APIRouter, Depends, Header, Query, Request
from fastapi.responses import StreamingResponse
from pydantic import BaseModel, ConfigDict, Field
from sqlalchemy import Text, case, cast, func, select
from sqlalchemy.dialects.postgresql import INTERVAL

from agentguard_gateway.auth import (
    AUDIT,
    INCIDENTS,
    READ,
    AgentReader,
    Db,
    Principal,
    Reader,
    State,
    principal,
    require,
)
from agentguard_gateway.errors import ApiError, not_found
from agentguard_gateway.models import (
    Agent,
    Approval,
    AuditEvent,
    GatewayRequest,
    Incident,
    IncidentEvent,
    SecurityFinding,
    WorkspaceMember,
)  # fmt: skip
from agentguard_gateway.pagination import Cursor, Limit, Page, paginate
from agentguard_gateway.routers.gateway import RequestOut
from agentguard_gateway.services import audit, events

router = APIRouter()
Env = Literal["development", "staging", "production"]
Sev = Literal["low", "medium", "high", "critical"]


# --- security events ----------------------------------------------------------------------------


class EventOut(BaseModel):
    model_config = ConfigDict(from_attributes=True)
    id: uuid.UUID
    request_id: uuid.UUID
    agent_id: uuid.UUID | None
    category: str
    detector: str
    detector_version: str
    rule: str
    severity: str
    confidence: float
    message: str
    location: str
    details: dict[str, Any]
    created_at: datetime


class EventDetail(EventOut):
    request: RequestOut


@router.get("/events", tags=["events"])
async def list_events(
    p: AgentReader, db: Db, limit: Limit = 50, cursor: Cursor = None, severity: Sev | None = None,
    category: Annotated[str | None, Query(max_length=48)] = None, agent_id: uuid.UUID | None = None,
) -> Page[EventOut]:  # fmt: skip
    stmt = select(SecurityFinding)
    for value, col in (
        (severity, SecurityFinding.severity),
        (category, SecurityFinding.category),
        (p.agent_id or agent_id, SecurityFinding.agent_id),
    ):
        if value:
            stmt = stmt.where(col == value)
    rows, nxt = await paginate(db, stmt, SecurityFinding, limit, cursor)
    return Page(items=[EventOut.model_validate(r) for r in rows], next_cursor=nxt)


@router.get("/events/stream", tags=["events"])
async def stream_events(
    request: Request, state: State, workspace_id: uuid.UUID, last_event_id: Annotated[str | None, Header(alias="Last-Event-ID", pattern=r"^\d+-\d+$")] = None,
) -> StreamingResponse:  # fmt: skip
    """Server-Sent Events for one workspace. Reconnecting clients resume from Last-Event-ID."""
    # Not a dependency: the connection may live for hours and must not hold a database session.
    async with state.db.session() as db:
        p = await principal(request, state, db, request.headers.get("authorization"), workspace_id)
    if READ not in p.permissions or p.workspace_id != workspace_id:
        raise not_found("Workspace")
    if p.agent_id:
        raise ApiError(403, "forbidden", "Agent-bound keys cannot watch the whole workspace")

    async def allowed() -> bool:
        try:
            async with state.db.session() as s:
                await principal(request, state, s, request.headers.get("authorization"), workspace_id)
        except ApiError:
            return False
        return True

    return StreamingResponse(
        events.subscribe(state.redis, workspace_id, last_event_id, allowed), media_type="text/event-stream",
        headers={"Cache-Control": "no-cache, no-transform", "X-Accel-Buffering": "no"},
    )  # fmt: skip


@router.get("/events/{event_id}", tags=["events"])
async def get_event(event_id: uuid.UUID, p: AgentReader, db: Db) -> EventDetail:
    f = await db.scalar(select(SecurityFinding).where(SecurityFinding.id == event_id))
    if f is None or (p.agent_id and f.agent_id != p.agent_id):
        raise not_found("Event")
    r = await db.scalar(select(GatewayRequest).where(GatewayRequest.id == f.request_id))
    return EventDetail(**EventOut.model_validate(f).model_dump(), request=RequestOut.model_validate(r))


# --- incidents ----------------------------------------------------------------------------------


class IncidentOut(BaseModel):
    model_config = ConfigDict(from_attributes=True)
    id: uuid.UUID
    title: str
    severity: str
    status: str
    category: str
    agent_id: uuid.UUID | None
    tool_name: str
    event_count: int
    assigned_to: uuid.UUID | None
    resolution_notes: str
    first_seen_at: datetime
    last_seen_at: datetime


class IncidentDetail(IncidentOut):
    requests: list[RequestOut]


class IncidentPatch(BaseModel):
    model_config = ConfigDict(extra="forbid")
    status: Literal["open", "investigating", "resolved", "false_positive"] | None = None
    assigned_to: uuid.UUID | None = None
    resolution_notes: str | None = Field(default=None, max_length=4000)


@router.get("/incidents", tags=["incidents"])
async def list_incidents(
    p: Reader, db: Db, limit: Limit = 50, cursor: Cursor = None, severity: Sev | None = None,
    status: Literal["open", "investigating", "resolved", "false_positive"] | None = None,
) -> Page[IncidentOut]:  # fmt: skip
    stmt = select(Incident)
    if status:
        stmt = stmt.where(Incident.status == status)
    if severity:
        stmt = stmt.where(Incident.severity == severity)
    rows, nxt = await paginate(db, stmt, Incident, limit, cursor, "last_seen_at")
    return Page(items=[IncidentOut.model_validate(r) for r in rows], next_cursor=nxt)


async def _incident(db: Db, incident_id: uuid.UUID) -> Incident:
    i = await db.scalar(select(Incident).where(Incident.id == incident_id))
    if i is None:
        raise not_found("Incident")
    return i


@router.get("/incidents/{incident_id}", tags=["incidents"])
async def get_incident(incident_id: uuid.UUID, p: Reader, db: Db) -> IncidentDetail:
    i = await _incident(db, incident_id)
    rows = await db.scalars(
        select(GatewayRequest).join(IncidentEvent, IncidentEvent.request_id == GatewayRequest.id)
        .where(IncidentEvent.incident_id == incident_id).order_by(GatewayRequest.created_at.desc()).limit(100)
    )  # fmt: skip
    return IncidentDetail(
        **IncidentOut.model_validate(i).model_dump(), requests=[RequestOut.model_validate(r) for r in rows]
    )


@router.patch("/incidents/{incident_id}", tags=["incidents"])
async def update_incident(
    incident_id: uuid.UUID, body: IncidentPatch, p: Annotated[Principal, Depends(require(INCIDENTS))], db: Db
) -> IncidentOut:
    i = await _incident(db, incident_id)
    fields = body.model_fields_set
    if body.status in {"open", "investigating"} and i.status in {"resolved", "false_positive"}:
        # A newer open incident may already exist for the same agent, tool and category.
        clash = await db.scalar(select(Incident.id).where(
            Incident.agent_id == i.agent_id, Incident.tool_name == i.tool_name, Incident.category == i.category,
            Incident.status.in_(["open", "investigating"]),
        ))  # fmt: skip
        if clash:
            raise ApiError(
                409,
                "newer_incident",
                "A newer incident is already open for this agent and tool",
                {"incident_id": str(clash)},
            )
    if body.assigned_to and not await db.get(WorkspaceMember, (p.workspace_id, body.assigned_to)):
        raise not_found("Member")
    if body.status:
        i.status = body.status
    if "assigned_to" in fields:
        i.assigned_to = body.assigned_to
    if body.resolution_notes is not None:
        i.resolution_notes = body.resolution_notes
    await audit.append(
        db,
        p.workspace_id,
        "incident.updated",
        actor=p.actor,
        agent_id=i.agent_id,
        incident_id=str(i.id),
        status=i.status,
        changed=sorted(fields),
    )
    await db.commit()
    return IncidentOut.model_validate(i)


# --- audit log ----------------------------------------------------------------------------------


class AuditOut(BaseModel):
    id: uuid.UUID
    seq: int
    action: str
    actor: str
    request_id: uuid.UUID | None
    agent_id: uuid.UUID | None
    decision: str | None
    details: dict[str, Any]
    hash: str
    created_at: datetime


def _audit_out(e: AuditEvent) -> AuditOut:
    b = json.loads(e.body)
    return AuditOut(id=e.id, seq=e.seq, action=e.action, actor=b["actor"], request_id=e.request_id, agent_id=e.agent_id,
                    decision=e.decision, details=b["details"], hash=e.hash, created_at=e.created_at)  # fmt: skip


Auditor = Annotated[Principal, Depends(require(AUDIT))]


def _audit_query(
    action: str | None,
    agent_id: uuid.UUID | None,
    decision: str | None,
    since: datetime | None,
    until: datetime | None,
) -> Any:
    stmt = select(AuditEvent)
    if action:
        stmt = stmt.where(AuditEvent.action.startswith(action, autoescape=True))
    if agent_id:
        stmt = stmt.where(AuditEvent.agent_id == agent_id)
    if decision:
        stmt = stmt.where(AuditEvent.decision == decision)
    if since:
        stmt = stmt.where(AuditEvent.created_at >= since)
    return stmt.where(AuditEvent.created_at < until) if until else stmt


Action = Annotated[str | None, Query(max_length=64, description="Prefix match, e.g. 'policy.'")]
DecisionQ = Literal["allow", "redact", "require_approval", "block"]


@router.get("/audit", tags=["audit"])
async def list_audit(
    p: Auditor, db: Db, limit: Limit = 50, before_seq: Annotated[int | None, Query(ge=1)] = None, action: Action = None,
    agent_id: uuid.UUID | None = None, decision: DecisionQ | None = None, since: datetime | None = None, until: datetime | None = None,
) -> Page[AuditOut]:  # fmt: skip
    await audit.seal_now(db)
    stmt = _audit_query(action, agent_id, decision, since, until)
    if before_seq:
        stmt = stmt.where(AuditEvent.seq < before_seq)
    rows = list(await db.scalars(stmt.order_by(AuditEvent.seq.desc()).limit(limit + 1)))
    return Page(
        items=[_audit_out(e) for e in rows[:limit]],
        next_cursor=str(rows[limit - 1].seq) if len(rows) > limit else None,
    )


@router.get("/audit/verify", tags=["audit"])
async def verify_audit(p: Auditor, db: Db) -> dict[str, Any]:
    """Recompute the workspace's hash chain."""
    return await audit.verify(db)


def csv_safe(v: Any) -> str:
    """Neutralise spreadsheet formulas: agent-controlled text ends up in these cells."""
    s = "" if v is None else str(v)
    return "'" + s if s[:1] in "=+-@\t\r" and s[:1] else s


@router.get("/audit/export", tags=["audit"])
async def export_audit(
    p: Auditor, state: State, format: Literal["csv", "json"] = "json", action: Action = None, agent_id: uuid.UUID | None = None,
    decision: DecisionQ | None = None, since: datetime | None = None, until: datetime | None = None,
) -> StreamingResponse:  # fmt: skip
    """Stream every matching event. JSON is newline-delimited and keeps the hashed body verbatim."""
    async with state.db.session(p.workspace_id) as s:
        await audit.seal_now(s)
        await audit.append(s, p.workspace_id, "audit.exported", actor=p.actor, format=format)
        await s.commit()
    stmt = (
        _audit_query(action, agent_id, decision, since, until)
        .order_by(AuditEvent.seq)
        .execution_options(yield_per=500)
    )

    async def rows() -> AsyncIterator[str]:
        async with state.db.session(p.workspace_id) as s:
            if format == "csv":
                yield "seq,created_at,action,actor,agent_id,request_id,decision,details,hash\r\n"
            result = await s.stream(stmt)
            async for e in result.scalars():
                if format == "json":
                    yield (
                        json.dumps({"seq": e.seq, "prev_hash": e.prev_hash, "hash": e.hash, "body": e.body})
                        + "\n"
                    )
                    continue
                o, buf = _audit_out(e), io.StringIO()
                csv.writer(buf).writerow([csv_safe(x) for x in (
                    o.seq, o.created_at.isoformat(), o.action, o.actor, o.agent_id, o.request_id, o.decision, json.dumps(o.details), o.hash,
                )])  # fmt: skip
                yield buf.getvalue()

    ext, media = ("csv", "text/csv") if format == "csv" else ("ndjson", "application/x-ndjson")
    return StreamingResponse(
        rows(),
        media_type=media,
        headers={"Content-Disposition": f'attachment; filename="agentguard-audit.{ext}"'},
    )


# --- analytics ----------------------------------------------------------------------------------

Range = Literal["1h", "24h", "7d", "30d"]
_RANGES: dict[str, tuple[timedelta, timedelta]] = {
    "1h": (timedelta(hours=1), timedelta(minutes=2)), "24h": (timedelta(days=1), timedelta(hours=1)),
    "7d": (timedelta(days=7), timedelta(hours=6)), "30d": (timedelta(days=30), timedelta(days=1)),
}  # fmt: skip


class SeriesPoint(BaseModel):
    at: datetime
    allow: int = 0
    redact: int = 0
    require_approval: int = 0
    block: int = 0


class AgentCount(BaseModel):
    agent_id: uuid.UUID | None
    name: str
    requests: int
    blocked: int


class Overview(BaseModel):
    total: int
    allowed: int
    redacted: int
    blocked: int
    approval_required: int
    pending_approvals: int
    active_agents: int
    registered_agents: int
    p50_ms: float | None
    p95_ms: float | None
    sensitive_findings: int
    open_incidents: int
    series: list[SeriesPoint]
    top_agents: list[AgentCount]


class Latency(BaseModel):
    p50_ms: float | None
    p95_ms: float | None
    p99_ms: float | None
    count: int
    histogram: list[dict[str, Any]]


class SecurityStats(BaseModel):
    categories: dict[str, int]
    severities: dict[str, int]
    rules: list[dict[str, Any]]
    incidents: dict[str, int]


def _where(range_: str, environment: str | None) -> list[Any]:
    out = [GatewayRequest.created_at >= datetime.now(UTC) - _RANGES[range_][0]]
    return [*out, GatewayRequest.environment == environment] if environment else out


def _pct(q: float) -> Any:
    return func.percentile_cont(q).within_group(GatewayRequest.gateway_ms)


def _round(v: float | None) -> float | None:
    return None if v is None else round(v, 2)


@router.get("/analytics/overview", tags=["analytics"])
async def overview(p: Reader, db: Db, range: Range = "24h", environment: Env | None = None) -> Overview:
    where = _where(range, environment)
    span, step = _RANGES[range]

    def n(d: str) -> Any:
        return func.count(case((GatewayRequest.decision == d, 1)))

    t = (await db.execute(
        select(func.count(), n("allow"), n("redact"), n("block"), n("require_approval"),
               func.count(func.distinct(GatewayRequest.agent_id)), _pct(0.5), _pct(0.95)).select_from(GatewayRequest).where(*where)
    )).one()  # fmt: skip
    bucket = func.date_bin(
        cast(step, INTERVAL),
        GatewayRequest.created_at,
        datetime(2025, 1, 1, tzinfo=UTC),
    )
    counts: dict[datetime, dict[str, int]] = {}
    for at, d, c in await db.execute(
        select(bucket, GatewayRequest.decision, func.count())
        .where(*where)
        .group_by(bucket, GatewayRequest.decision)
    ):
        counts.setdefault(at, {})[d] = c
    series = []
    if counts:
        # Emit empty buckets too, so a quiet period reads as zero rather than as a straight line.
        epoch = datetime(2025, 1, 1, tzinfo=UTC)
        now = datetime.now(UTC)
        at = epoch + step * ((now - span - epoch) // step)
        while at <= now:
            series.append(SeriesPoint(at=at, **counts.get(at, {})))
            at += step
    top = await db.execute(
        select(GatewayRequest.agent_id, func.max(GatewayRequest.agent_name), func.count(), n("block")).where(*where)
        .group_by(GatewayRequest.agent_id).order_by(func.count().desc()).limit(8)
    )  # fmt: skip
    sensitive = await db.scalar(
        select(func.count()).select_from(SecurityFinding).join(GatewayRequest, GatewayRequest.id == SecurityFinding.request_id)
        .where(SecurityFinding.category == "sensitive_data", *where)
    )  # fmt: skip
    pending = await db.scalar(
        select(func.count())
        .select_from(Approval)
        .where(
            Approval.status.in_(["pending", "clarification_requested"]),
            Approval.expires_at > datetime.now(UTC),
        )
    )
    return Overview(
        total=t[0], allowed=t[1], redacted=t[2], blocked=t[3], approval_required=t[4], active_agents=t[5], p50_ms=_round(t[6]),
        p95_ms=_round(t[7]), pending_approvals=pending or 0, sensitive_findings=sensitive or 0,
        registered_agents=await db.scalar(select(func.count()).select_from(Agent)) or 0,
        open_incidents=await db.scalar(select(func.count()).select_from(Incident).where(Incident.status.in_(["open", "investigating"]))) or 0,
        series=series, top_agents=[AgentCount(agent_id=a, name=nm, requests=c, blocked=b) for a, nm, c, b in top],
    )  # fmt: skip


@router.get("/analytics/latency", tags=["analytics"])
async def latency(p: Reader, db: Db, range: Range = "24h", environment: Env | None = None) -> Latency:
    """Gateway time per request, excluding the tool itself."""
    where = _where(range, environment)
    t = (
        await db.execute(
            select(_pct(0.5), _pct(0.95), _pct(0.99), func.count()).select_from(GatewayRequest).where(*where)
        )
    ).one()
    edges = [5, 10, 15, 20, 30, 40, 50, 75, 100, 250]
    b = func.width_bucket(GatewayRequest.gateway_ms, cast(edges, type_=_float_array()))
    counts = {i: c for i, c in await db.execute(select(b, func.count()).where(*where).group_by(b))}
    labels = [f"<{edges[0]}", *[f"{a}–{z}" for a, z in pairwise(edges)], f"≥{edges[-1]}"]
    return Latency(p50_ms=_round(t[0]), p95_ms=_round(t[1]), p99_ms=_round(t[2]), count=t[3],
                   histogram=[{"bucket": lab, "count": counts.get(i, 0)} for i, lab in enumerate(labels)] if t[3] else [])  # fmt: skip


def _float_array() -> Any:
    from sqlalchemy import Float
    from sqlalchemy.dialects.postgresql import ARRAY

    return ARRAY(Float(53))


@router.get("/analytics/security", tags=["analytics"])
async def security(p: Reader, db: Db, range: Range = "24h", environment: Env | None = None) -> SecurityStats:
    where = _where(range, environment)

    async def group(col: Any) -> dict[str, int]:
        q = (
            select(col, func.count())
            .select_from(SecurityFinding)
            .join(GatewayRequest, GatewayRequest.id == SecurityFinding.request_id)
        )
        return {
            k: c for k, c in await db.execute(q.where(*where).group_by(col).order_by(func.count().desc()))
        }

    rules = await group(SecurityFinding.detector + cast(":", Text) + SecurityFinding.rule)
    inc = {k: c for k, c in await db.execute(select(Incident.status, func.count()).group_by(Incident.status))}
    return SecurityStats(categories=await group(SecurityFinding.category), severities=await group(SecurityFinding.severity),
                         rules=[{"rule": k, "count": c} for k, c in list(rules.items())[:10]], incidents=inc)  # fmt: skip
