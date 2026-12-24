from __future__ import annotations

import uuid
from datetime import UTC, datetime
from typing import Annotated, Any, Literal

from fastapi import APIRouter, Depends
from pydantic import BaseModel, Field
from sqlalchemy import select, update

from agentguard_gateway.auth import APPROVALS, EXECUTE, AgentReader, Db, Principal, State, require
from agentguard_gateway.errors import conflict, forbidden, not_found
from agentguard_gateway.models import Approval, GatewayRequest, SecurityFinding
from agentguard_gateway.pagination import Cursor, Limit, Page, paginate
from agentguard_gateway.services import audit, events

router = APIRouter(prefix="/approvals", tags=["approvals"])
Status = Literal["pending", "clarification_requested", "approved", "rejected", "expired", "consumed"]
OPEN = ("pending", "clarification_requested")


class ApprovalOut(BaseModel):
    id: uuid.UUID
    request_id: uuid.UUID
    status: str
    agent_id: uuid.UUID
    agent_name: str
    environment: str
    tool_name: str
    arguments: dict[str, Any]
    risk_score: float
    risk_level: str
    reasons: list[str]
    matched_policies: list[dict[str, Any]]
    findings: list[dict[str, Any]]
    thread: list[dict[str, Any]]
    requested_by: uuid.UUID | None
    decided_by: uuid.UUID | None
    decided_at: datetime | None
    created_at: datetime
    expires_at: datetime


class DecisionIn(BaseModel):
    note: str = Field(default="", max_length=1000)


class MessageIn(BaseModel):
    message: str = Field(min_length=1, max_length=1000)


def _effective(a: Approval) -> str:
    """Expiry takes effect immediately, whether or not the worker has swept yet."""
    return "expired" if a.status in {*OPEN, "approved"} and a.expires_at <= datetime.now(UTC) else a.status


async def _out(db: Db, rows: list[Approval]) -> list[ApprovalOut]:
    ids = [a.request_id for a in rows]
    reqs = {r.id: r for r in await db.scalars(select(GatewayRequest).where(GatewayRequest.id.in_(ids)))}
    found: dict[uuid.UUID, list[dict[str, Any]]] = {}
    for f in await db.scalars(select(SecurityFinding).where(SecurityFinding.request_id.in_(ids))):
        found.setdefault(f.request_id, []).append({
            "category": f.category, "rule": f.rule, "severity": f.severity, "confidence": f.confidence, "message": f.message,
            "location": f.location,
        })  # fmt: skip
    return [
        ApprovalOut(
            id=a.id, request_id=a.request_id, status=_effective(a), agent_id=a.agent_id, agent_name=r.agent_name,
            environment=r.environment, tool_name=r.tool_name, arguments=r.arguments_redacted, risk_score=r.risk_score,
            risk_level=r.risk_level, reasons=a.reasons, matched_policies=r.matched_policies, findings=found.get(r.id, []),
            thread=a.thread, requested_by=a.requested_by, decided_by=a.decided_by, decided_at=a.decided_at,
            created_at=a.created_at, expires_at=a.expires_at,
        )
        for a in rows if (r := reqs[a.request_id])
    ]  # fmt: skip


@router.get("")
async def list_approvals(
    p: AgentReader, db: Db, status: Status | None = None, limit: Limit = 50, cursor: Cursor = None
) -> Page[ApprovalOut]:
    stmt = select(Approval)
    now = datetime.now(UTC)
    if status == "expired":
        stmt = stmt.where(
            (Approval.status == "expired")
            | (Approval.status.in_([*OPEN, "approved"]) & (Approval.expires_at <= now))
        )
    elif status in {*OPEN, "approved"}:
        stmt = stmt.where(Approval.status == status, Approval.expires_at > now)
    elif status:
        stmt = stmt.where(Approval.status == status)
    if p.agent_id:
        stmt = stmt.where(Approval.agent_id == p.agent_id)
    rows, nxt = await paginate(db, stmt, Approval, limit, cursor)
    return Page(items=await _out(db, rows), next_cursor=nxt)


async def _get(db: Db, p: Principal, approval_id: uuid.UUID) -> Approval:
    a = await db.scalar(select(Approval).where(Approval.id == approval_id))
    if a is None or (p.agent_id and p.agent_id != a.agent_id):
        raise not_found("Approval")
    return a


@router.get("/{approval_id}")
async def get_approval(approval_id: uuid.UUID, p: AgentReader, db: Db) -> ApprovalOut:
    return (await _out(db, [await _get(db, p, approval_id)]))[0]


async def _transition(
    state: State, db: Db, p: Principal, approval_id: uuid.UUID, allowed: tuple[str, ...], to: str, note: str
) -> ApprovalOut:
    """Compare-and-set: of two concurrent reviewers, exactly one succeeds."""
    a = await _get(db, p, approval_id)
    now = datetime.now(UTC)
    entry = [{"by": p.actor, "action": to, "message": note, "at": now.isoformat()}]
    values: dict[str, Any] = {"status": to, "thread": Approval.thread.op("||")(entry)}
    if to in {"approved", "rejected"}:
        values |= {"decided_by": p.user_id, "decided_at": now}
    done = await db.execute(
        update(Approval).where(Approval.id == approval_id, Approval.status.in_(allowed), Approval.expires_at > now)
        .values(values).execution_options(synchronize_session=False)
    )  # fmt: skip
    if done.rowcount != 1:  # type: ignore[attr-defined]
        await db.refresh(a)
        raise conflict("invalid_transition", f"This approval is {_effective(a).replace('_', ' ')}")
    if to == "rejected":
        await db.execute(
            update(GatewayRequest)
            .where(GatewayRequest.id == a.request_id)
            .values(status="decided")
            .execution_options(synchronize_session=False)
        )
    await audit.append(
        db,
        p.workspace_id,
        f"approval.{to}",
        actor=p.actor,
        request_id=a.request_id,
        agent_id=a.agent_id,
        approval_id=str(a.id),
    )
    await db.commit()
    await db.refresh(a)
    await events.publish(
        state.redis,
        p.workspace_id,
        "approval",
        {"id": str(a.id), "status": to, "request_id": str(a.request_id)},
    )
    return (await _out(db, [a]))[0]


Reviewer = Annotated[Principal, Depends(require(APPROVALS))]


@router.post("/{approval_id}/approve")
async def approve(approval_id: uuid.UUID, body: DecisionIn, p: Reviewer, state: State, db: Db) -> ApprovalOut:
    """Approve once, for exactly the request that was submitted."""
    a = await _get(db, p, approval_id)
    if p.settings.require_separate_approver and a.requested_by and a.requested_by == p.user_id:
        raise forbidden("This workspace requires someone else to approve your requests")
    return await _transition(state, db, p, approval_id, OPEN, "approved", body.note)


@router.post("/{approval_id}/reject")
async def reject(approval_id: uuid.UUID, body: DecisionIn, p: Reviewer, state: State, db: Db) -> ApprovalOut:
    return await _transition(state, db, p, approval_id, (*OPEN, "approved"), "rejected", body.note)


@router.post("/{approval_id}/request-clarification")
async def request_clarification(
    approval_id: uuid.UUID, body: MessageIn, p: Reviewer, state: State, db: Db
) -> ApprovalOut:
    return await _transition(state, db, p, approval_id, ("pending",), "clarification_requested", body.message)


@router.post("/{approval_id}/clarify")
async def clarify(
    approval_id: uuid.UUID,
    body: MessageIn,
    p: Annotated[Principal, Depends(require(EXECUTE))],
    state: State,
    db: Db,
) -> ApprovalOut:
    """Answer a reviewer's question. Works with an API key, so an agent can respond itself."""
    return await _transition(state, db, p, approval_id, ("clarification_requested",), "pending", body.message)
