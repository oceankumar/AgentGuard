from __future__ import annotations

import re
import uuid
from datetime import UTC, date, datetime, timedelta
from typing import Annotated, Any, Literal

from fastapi import APIRouter, Depends
from pydantic import BaseModel, ConfigDict, Field
from sqlalchemy import case, delete, func, select
from sqlalchemy.exc import IntegrityError

from agentguard_gateway.auth import AGENTS, POLICIES, Db, Principal, Reader, require
from agentguard_gateway.errors import conflict, forbidden, not_found
from agentguard_gateway.models import (
    Agent,
    AgentPolicy,
    AgentTool,
    GatewayRequest,
    Policy,
    SecurityFinding,
    Tool,
    UsageRecord,
)
from agentguard_gateway.services import audit

router = APIRouter(prefix="/agents", tags=["agents"])
Env = Literal["development", "staging", "production"]


class ToolGrant(BaseModel):
    tool_id: uuid.UUID
    permissions: list[Annotated[str, Field(max_length=64)]] = Field(default_factory=list, max_length=50)


class AgentFields(BaseModel):
    description: str = Field(default="", max_length=1000)
    framework: str = Field(default="custom", min_length=1, max_length=64)
    environment: Env = "development"
    risk_threshold: float = Field(default=0.7, ge=0, le=1)
    rate_limit_per_minute: int = Field(default=60, ge=1, le=100_000)
    daily_request_limit: int | None = Field(default=None, ge=1)
    daily_token_budget: int | None = Field(default=None, ge=1)


class AgentIn(AgentFields):
    name: str = Field(min_length=1, max_length=120)
    slug: str | None = Field(default=None, pattern=r"^[a-z0-9][a-z0-9_-]{0,63}$")
    tools: list[ToolGrant] = Field(default_factory=list, max_length=200)
    policy_ids: list[uuid.UUID] = Field(default_factory=list, max_length=100)


class AgentPatch(BaseModel):
    model_config = ConfigDict(extra="forbid")
    name: str | None = Field(default=None, min_length=1, max_length=120)
    description: str | None = Field(default=None, max_length=1000)
    framework: str | None = Field(default=None, min_length=1, max_length=64)
    environment: Env | None = None
    status: Literal["active", "suspended"] | None = None
    risk_threshold: float | None = Field(default=None, ge=0, le=1)
    rate_limit_per_minute: int | None = Field(default=None, ge=1, le=100_000)
    daily_request_limit: int | None = Field(default=None, ge=1)
    daily_token_budget: int | None = Field(default=None, ge=1)
    tools: list[ToolGrant] | None = Field(default=None, max_length=200)
    policy_ids: list[uuid.UUID] | None = Field(default=None, max_length=100)


class AgentOut(AgentFields):
    model_config = ConfigDict(from_attributes=True)
    id: uuid.UUID
    name: str
    slug: str
    status: str
    created_at: datetime
    last_activity_at: datetime | None = None
    tools: list[ToolGrant] = Field(default_factory=list)
    policy_ids: list[uuid.UUID] = Field(default_factory=list)


class DayUsage(BaseModel):
    day: date
    requests: int
    blocked: int
    executed: int
    tokens: int


class RiskPoint(BaseModel):
    at: datetime
    average: float
    maximum: float
    requests: int


class AgentActivity(BaseModel):
    requests: int
    blocked: int
    pending: int
    findings: dict[str, int]
    risk_trend: list[RiskPoint]
    usage: list[DayUsage]


async def _hydrate(db: Db, agents: list[Agent]) -> list[AgentOut]:
    ids = [a.id for a in agents]
    out = {a.id: AgentOut.model_validate(a) for a in agents}
    for g in await db.scalars(select(AgentTool).where(AgentTool.agent_id.in_(ids))):
        out[g.agent_id].tools.append(ToolGrant(tool_id=g.tool_id, permissions=g.permissions))
    for link in await db.scalars(select(AgentPolicy).where(AgentPolicy.agent_id.in_(ids))):
        out[link.agent_id].policy_ids.append(link.policy_id)
    # Derived rather than stored: updating a column per request would serialise the agent's traffic.
    last = await db.execute(
        select(GatewayRequest.agent_id, func.max(GatewayRequest.created_at))
        .where(GatewayRequest.agent_id.in_(ids))
        .group_by(GatewayRequest.agent_id)
    )
    for agent_id, at in last:
        if agent_id:
            out[agent_id].last_activity_at = at
    return list(out.values())


async def _get(db: Db, agent_id: uuid.UUID) -> Agent:
    a = await db.scalar(select(Agent).where(Agent.id == agent_id))
    if a is None:
        raise not_found("Agent")
    return a


async def _set_tools(db: Db, agent_id: uuid.UUID, grants: list[ToolGrant]) -> None:
    ids = {g.tool_id for g in grants}
    if len(set(await db.scalars(select(Tool.id).where(Tool.id.in_(ids))))) != len(ids):
        raise not_found("Tool")
    await db.execute(delete(AgentTool).where(AgentTool.agent_id == agent_id))
    db.add_all(
        AgentTool(agent_id=agent_id, tool_id=g.tool_id, permissions=g.permissions)
        for g in {g.tool_id: g for g in grants}.values()
    )


async def _set_policies(db: Db, p: Principal, agent_id: uuid.UUID, policy_ids: list[uuid.UUID]) -> None:
    wanted = set(policy_ids)
    current = set(await db.scalars(select(AgentPolicy.policy_id).where(AgentPolicy.agent_id == agent_id)))
    if wanted == current:
        return
    if POLICIES not in p.permissions:
        # Otherwise a developer could detach the policy that constrains their own agent.
        raise forbidden("Changing an agent's policies needs policy permissions")
    if len(set(await db.scalars(select(Policy.id).where(Policy.id.in_(wanted))))) != len(wanted):
        raise not_found("Policy")
    await db.execute(delete(AgentPolicy).where(AgentPolicy.agent_id == agent_id))
    db.add_all(AgentPolicy(agent_id=agent_id, policy_id=x) for x in wanted)


@router.get("")
async def list_agents(p: Reader, db: Db, environment: Env | None = None) -> list[AgentOut]:
    stmt = select(Agent).order_by(Agent.created_at)
    if environment:
        stmt = stmt.where(Agent.environment == environment)
    return await _hydrate(db, list(await db.scalars(stmt.limit(1000))))


Writer = Annotated[Principal, Depends(require(AGENTS))]


@router.post("", status_code=201)
async def create_agent(body: AgentIn, p: Writer, db: Db) -> AgentOut:
    slug = body.slug or (re.sub(r"[^a-z0-9]+", "-", body.name.lower()).strip("-")[:64] or "agent")
    agent = Agent(
        id=uuid.uuid4(),
        slug=slug,
        name=body.name,
        status="active",
        **{k: getattr(body, k) for k in AgentFields.model_fields},
    )
    db.add(agent)
    try:
        await db.flush()
    except IntegrityError as exc:
        raise conflict("slug_taken", f"An agent with the slug '{slug}' already exists") from exc
    await _set_tools(db, agent.id, body.tools)
    await _set_policies(db, p, agent.id, body.policy_ids)
    await audit.append(
        db,
        p.workspace_id,
        "agent.created",
        actor=p.actor,
        agent_id=agent.id,
        name=agent.name,
        environment=agent.environment,
    )
    await db.commit()
    return await get_agent(agent.id, p, db)


@router.get("/{agent_id}")
async def get_agent(agent_id: uuid.UUID, p: Reader, db: Db) -> AgentOut:
    agent = await _get(db, agent_id)
    await db.refresh(agent)
    return (await _hydrate(db, [agent]))[0]


@router.patch("/{agent_id}")
async def update_agent(agent_id: uuid.UUID, body: AgentPatch, p: Writer, db: Db) -> AgentOut:
    agent = await _get(db, agent_id)
    data: dict[str, Any] = body.model_dump(exclude_unset=True, exclude={"tools", "policy_ids"})
    for k, v in data.items():
        if v is None and k not in {"daily_request_limit", "daily_token_budget"}:
            continue
        setattr(agent, k, v)
    if body.tools is not None:
        await _set_tools(db, agent_id, body.tools)
    if body.policy_ids is not None:
        await _set_policies(db, p, agent_id, body.policy_ids)
    await audit.append(
        db,
        p.workspace_id,
        "agent.updated",
        actor=p.actor,
        agent_id=agent_id,
        changed=sorted(body.model_fields_set),
    )
    await db.commit()
    return await get_agent(agent_id, p, db)


@router.delete("/{agent_id}", status_code=204)
async def delete_agent(agent_id: uuid.UUID, p: Writer, db: Db) -> None:
    agent = await _get(db, agent_id)
    await audit.append(db, p.workspace_id, "agent.deleted", actor=p.actor, agent_id=agent_id, name=agent.name)
    await db.delete(agent)
    await db.commit()


@router.get("/{agent_id}/activity")
async def agent_activity(agent_id: uuid.UUID, p: Reader, db: Db) -> AgentActivity:
    """Last seven days of requests, plus thirty days of rolled-up usage."""
    await _get(db, agent_id)
    since = datetime.now(UTC) - timedelta(days=7)
    mine = (GatewayRequest.agent_id == agent_id) & (GatewayRequest.created_at >= since)
    total, blocked, pending = (
        await db.execute(select(
            func.count(), func.count(case((GatewayRequest.decision == "block", 1))),
            func.count(case((GatewayRequest.status == "pending_approval", 1))),
        ).select_from(GatewayRequest).where(mine))
    ).one()  # fmt: skip
    cats = await db.execute(
        select(SecurityFinding.category, func.count()).where(SecurityFinding.agent_id == agent_id, SecurityFinding.created_at >= since)
        .group_by(SecurityFinding.category)
    )  # fmt: skip
    bucket = func.date_trunc("hour", GatewayRequest.created_at)
    trend = await db.execute(
        select(bucket, func.avg(GatewayRequest.risk_score), func.max(GatewayRequest.risk_score), func.count())
        .where(mine).group_by(bucket).order_by(bucket)
    )  # fmt: skip
    usage = await db.scalars(
        select(UsageRecord)
        .where(UsageRecord.agent_id == agent_id, UsageRecord.day >= (since - timedelta(days=23)).date())
        .order_by(UsageRecord.day)
    )
    return AgentActivity(
        requests=total, blocked=blocked, pending=pending, findings={c: n for c, n in cats},
        risk_trend=[RiskPoint(at=t, average=round(a, 4), maximum=m, requests=n) for t, a, m, n in trend],
        usage=[DayUsage(day=u.day, requests=u.requests, blocked=u.blocked, executed=u.executed, tokens=u.tokens) for u in usage],
    )  # fmt: skip
