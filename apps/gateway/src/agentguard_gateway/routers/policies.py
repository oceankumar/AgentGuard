from __future__ import annotations

import uuid
from datetime import datetime
from typing import Annotated, Any, Literal

from agentguard_security.policies.engine import PolicyMatch, PolicyUnavailable
from agentguard_security.policies.models import (
    PolicyDocument,
    PolicyError,
    dump_policy,
    parse_policy,
)
from agentguard_security.types import Decision, Environment, ToolCategory
from fastapi import APIRouter, Depends
from pydantic import BaseModel, ConfigDict, Field
from sqlalchemy import delete, select
from sqlalchemy.exc import IntegrityError

from agentguard_gateway.auth import POLICIES, SIMULATE, Db, Principal, Reader, State, require
from agentguard_gateway.errors import ApiError, conflict, not_found
from agentguard_gateway.models import Agent, AgentPolicy, Policy, PolicyVersion
from agentguard_gateway.services import audit
from agentguard_gateway.services.validation import destinations

router = APIRouter(prefix="/policies", tags=["policies"])


class PolicySource(BaseModel):
    source: str | None = Field(default=None, max_length=100_000, description="YAML or JSON text")
    document: dict[str, Any] | None = Field(default=None, description="Structured alternative to source")
    note: str = Field(default="", max_length=300)


class PolicyIn(PolicySource):
    applies_to_all: bool = False
    agent_ids: list[uuid.UUID] = Field(default_factory=list, max_length=1000)


class PolicyPatch(PolicySource):
    applies_to_all: bool | None = None
    agent_ids: list[uuid.UUID] | None = Field(default=None, max_length=1000)
    status: Literal["inactive"] | None = Field(
        default=None, description="Deactivate; use /activate to turn on"
    )


class PolicyOut(BaseModel):
    model_config = ConfigDict(from_attributes=True)
    id: uuid.UUID
    name: str
    description: str
    status: str
    active_version: int | None
    latest_version: int
    applies_to_all: bool
    agent_ids: list[uuid.UUID] = Field(default_factory=list)
    created_at: datetime
    updated_at: datetime


class VersionOut(BaseModel):
    model_config = ConfigDict(from_attributes=True)
    version: int
    source: str
    document: dict[str, Any]
    note: str
    created_by: uuid.UUID | None
    created_at: datetime


class PolicyDetail(PolicyOut):
    source: str
    document: dict[str, Any]


class VersionRef(BaseModel):
    version: int | None = Field(default=None, ge=1)


class Signals(BaseModel):
    risk_score: float = Field(default=0, ge=0, le=1)
    injection_confidence: float = Field(default=0, ge=0, le=1)
    sensitive_types: list[str] = Field(default_factory=list)


class SimulationIn(BaseModel):
    tool: str = Field(max_length=128)
    category: ToolCategory = ToolCategory.CUSTOM
    environment: Environment = Environment.DEVELOPMENT
    arguments: dict[str, Any] = Field(default_factory=dict)
    signals: Signals = Field(default_factory=Signals)
    requests_in_window: dict[Literal["60", "3600", "86400"], int] = Field(default_factory=dict)
    at: datetime | None = Field(default=None, description="Evaluate time rules as of this moment")
    version: int | None = Field(default=None, ge=1)
    source: str | None = Field(default=None, max_length=100_000, description="Try an unsaved draft instead")


class RuleExplanation(BaseModel):
    rule_id: str
    action: Decision
    matched: bool


class SimulationOut(BaseModel):
    decision: Decision
    matched: list[PolicyMatch]
    rules: list[RuleExplanation]
    explanation: str


def _parse(src: str | dict[str, Any]) -> PolicyDocument:
    try:
        return parse_policy(src)
    except PolicyError as exc:
        raise ApiError(422, "invalid_policy", "Policy is not valid", exc.errors) from exc


def _read(body: PolicySource) -> tuple[PolicyDocument, str] | None:
    if body.source is not None:
        return _parse(body.source), body.source
    if body.document is not None:
        doc = _parse(body.document)
        return doc, dump_policy(doc)
    return None


def _version(
    policy_id: uuid.UUID, n: int, doc: PolicyDocument, source: str, note: str, by: uuid.UUID | None
) -> PolicyVersion:
    return PolicyVersion(
        policy_id=policy_id,
        version=n,
        source=source,
        document=doc.model_dump(mode="json", by_alias=True),
        note=note,
        created_by=by,
    )


async def _get(db: Db, policy_id: uuid.UUID, *, lock: bool = False) -> Policy:
    stmt = select(Policy).where(Policy.id == policy_id)
    pol = await db.scalar(stmt.with_for_update() if lock else stmt)
    if pol is None:
        raise not_found("Policy")
    return pol


async def _get_version(db: Db, policy_id: uuid.UUID, n: int) -> PolicyVersion:
    v = await db.scalar(
        select(PolicyVersion).where(PolicyVersion.policy_id == policy_id, PolicyVersion.version == n)
    )
    if v is None:
        raise not_found("Policy version")
    return v


async def _detail(db: Db, pol: Policy) -> PolicyDetail:
    await db.refresh(pol)
    v = await _get_version(db, pol.id, pol.latest_version)
    out = PolicyDetail(**PolicyOut.model_validate(pol).model_dump(), source=v.source, document=v.document)
    out.agent_ids = list(
        await db.scalars(select(AgentPolicy.agent_id).where(AgentPolicy.policy_id == pol.id))
    )
    return out


async def _assign(db: Db, policy_id: uuid.UUID, agent_ids: list[uuid.UUID]) -> None:
    wanted = set(agent_ids)
    if len(set(await db.scalars(select(Agent.id).where(Agent.id.in_(wanted))))) != len(wanted):
        raise not_found("Agent")
    await db.execute(delete(AgentPolicy).where(AgentPolicy.policy_id == policy_id))
    db.add_all(AgentPolicy(agent_id=a, policy_id=policy_id) for a in wanted)


Writer = Annotated[Principal, Depends(require(POLICIES))]


@router.get("")
async def list_policies(p: Reader, db: Db) -> list[PolicyOut]:
    out = {
        x.id: PolicyOut.model_validate(x)
        for x in await db.scalars(select(Policy).order_by(Policy.created_at))
    }
    for link in await db.scalars(select(AgentPolicy)):
        out[link.policy_id].agent_ids.append(link.agent_id)
    return list(out.values())


@router.post("", status_code=201)
async def create_policy(body: PolicyIn, p: Writer, db: Db) -> PolicyDetail:
    """Create a draft. It has no effect until activated."""
    parsed = _read(body)
    if parsed is None:
        raise ApiError(422, "invalid_policy", "Provide 'source' or 'document'")
    doc, source = parsed
    pol = Policy(
        id=uuid.uuid4(),
        name=doc.name,
        description=doc.description or "",
        status="draft",
        latest_version=1,
        applies_to_all=body.applies_to_all,
    )
    db.add(pol)
    try:
        await db.flush()
    except IntegrityError as exc:
        raise conflict("name_taken", f"A policy named '{doc.name}' already exists") from exc
    db.add(_version(pol.id, 1, doc, source, body.note or "Initial version", p.user_id))
    await _assign(db, pol.id, body.agent_ids)
    await audit.append(
        db, p.workspace_id, "policy.created", actor=p.actor, policy_id=str(pol.id), name=pol.name
    )
    await db.commit()
    return await _detail(db, pol)


@router.post("/validate")
async def validate_policy(body: PolicySource, p: Reader) -> dict[str, Any]:
    parsed = _read(body)
    if parsed is None:
        raise ApiError(422, "invalid_policy", "Provide 'source' or 'document'")
    doc, _ = parsed
    return {"valid": True, "document": doc.model_dump(mode="json", by_alias=True), "source": dump_policy(doc)}


@router.post("/simulate")
async def simulate_draft(
    body: SimulationIn, p: Annotated[Principal, Depends(require(SIMULATE))], state: State
) -> SimulationOut:
    """Evaluate an unsaved draft."""
    if body.source is None:
        raise ApiError(422, "invalid_policy", "Provide 'source'")
    return await _simulate(state, _parse(body.source), "draft", 0, body)


@router.get("/{policy_id}")
async def get_policy(policy_id: uuid.UUID, p: Reader, db: Db) -> PolicyDetail:
    return await _detail(db, await _get(db, policy_id))


@router.patch("/{policy_id}")
async def update_policy(policy_id: uuid.UUID, body: PolicyPatch, p: Writer, db: Db) -> PolicyDetail:
    """Save a new version. An active policy keeps enforcing its active version until re-activated."""
    pol = await _get(db, policy_id, lock=True)
    changed = []
    if parsed := _read(body):
        doc, source = parsed
        pol.latest_version += 1
        pol.name, pol.description = doc.name, doc.description or ""
        db.add(_version(pol.id, pol.latest_version, doc, source, body.note, p.user_id))
        changed.append(f"version {pol.latest_version}")
    if body.applies_to_all is not None:
        pol.applies_to_all = body.applies_to_all
        changed.append("applies_to_all")
    if body.agent_ids is not None:
        await _assign(db, pol.id, body.agent_ids)
        changed.append("agents")
    if body.status:
        pol.status, pol.active_version = "inactive", None
        changed.append("deactivated")
    try:
        await db.flush()
    except IntegrityError as exc:
        raise conflict("name_taken", "Another policy already has this name") from exc
    await audit.append(
        db, p.workspace_id, "policy.updated", actor=p.actor, policy_id=str(policy_id), changed=changed
    )
    await db.commit()
    return await _detail(db, pol)


@router.delete("/{policy_id}", status_code=204)
async def delete_policy(policy_id: uuid.UUID, p: Writer, db: Db) -> None:
    pol = await _get(db, policy_id, lock=True)
    if pol.status == "active":
        raise conflict("policy_active", "Deactivate the policy before deleting it")
    await audit.append(
        db, p.workspace_id, "policy.deleted", actor=p.actor, policy_id=str(policy_id), name=pol.name
    )
    await db.delete(pol)
    await db.commit()


async def _simulate(
    state: State, doc: PolicyDocument, policy_id: str, version: int, body: SimulationIn
) -> SimulationOut:
    usage = {"60": 1, "3600": 1, "86400": 1} | {str(k): v for k, v in body.requests_in_window.items()}
    try:
        res = await state.opa.evaluate(
            policies=[doc.compile(policy_id, version)],
            request={
                "tool": body.tool, "category": body.category.value, "environment": body.environment.value,
                "arguments": body.arguments, "destinations": destinations(body.arguments),
            },
            signals=body.signals.model_dump(), usage=usage, now_ns=int(body.at.timestamp() * 1e9) if body.at else None,
        )  # fmt: skip
    except PolicyUnavailable as exc:
        raise ApiError(503, "policy_engine_unavailable", "The policy engine is unavailable") from exc
    hit = {m.rule_id for m in res.matched}
    if doc.environments and body.environment.value not in doc.environments:
        why = f"This policy only applies in {', '.join(doc.environments)}, so it does not affect the request."
    elif not res.matched:
        why = "No rule matched and the policy has no default action, so it does not object."
    elif hit == {"default"}:
        why = f"No rule matched, so the policy's default action ({res.decision.value}) applies."
    else:
        top = max(res.matched, key=lambda m: m.action.rank)
        why = f"Rule '{top.rule_id}' decides: {top.reason}."
        if len(res.matched) > 1:
            why += f" {len(res.matched)} rules matched; the strictest action always wins."
    return SimulationOut(
        decision=res.decision, matched=res.matched, explanation=why,
        rules=[RuleExplanation(rule_id=r.id or "", action=r.action, matched=r.id in hit) for r in doc.rules],
    )  # fmt: skip


@router.post("/{policy_id}/simulate")
async def simulate(
    policy_id: uuid.UUID,
    body: SimulationIn,
    p: Annotated[Principal, Depends(require(SIMULATE))],
    state: State,
    db: Db,
) -> SimulationOut:
    pol = await _get(db, policy_id)
    if body.source is not None:
        return await _simulate(state, _parse(body.source), str(pol.id), 0, body)
    v = await _get_version(db, pol.id, body.version or pol.latest_version)
    return await _simulate(state, PolicyDocument.model_validate(v.document), str(pol.id), v.version, body)


@router.post("/{policy_id}/activate")
async def activate(policy_id: uuid.UUID, p: Writer, db: Db, body: VersionRef | None = None) -> PolicyDetail:
    pol = await _get(db, policy_id, lock=True)
    n = (body and body.version) or pol.latest_version
    v = await _get_version(db, pol.id, n)
    PolicyDocument.model_validate(v.document)  # stored versions must still satisfy the current schema
    before, pol.active_version, pol.status = pol.active_version, n, "active"
    await audit.append(
        db,
        p.workspace_id,
        "policy.activated",
        actor=p.actor,
        policy_id=str(policy_id),
        version=n,
        previous=before,
    )
    await db.commit()
    return await _detail(db, pol)


@router.post("/{policy_id}/rollback")
async def rollback(policy_id: uuid.UUID, p: Writer, db: Db, body: VersionRef | None = None) -> PolicyDetail:
    """Re-publish an earlier version as a new one and activate it. History is never rewritten."""
    pol = await _get(db, policy_id, lock=True)
    target = (body and body.version) or (pol.active_version or pol.latest_version) - 1
    if target < 1:
        raise conflict("no_earlier_version", "There is no earlier version to roll back to")
    v = await _get_version(db, pol.id, target)
    doc = PolicyDocument.model_validate(v.document)
    pol.latest_version += 1
    db.add(_version(pol.id, pol.latest_version, doc, v.source, f"Rollback to version {target}", p.user_id))
    pol.active_version, pol.status = pol.latest_version, "active"
    pol.name, pol.description = doc.name, doc.description or ""
    await audit.append(
        db,
        p.workspace_id,
        "policy.rolled_back",
        actor=p.actor,
        policy_id=str(policy_id),
        restored=target,
        version=pol.latest_version,
    )
    await db.commit()
    return await _detail(db, pol)


@router.get("/{policy_id}/versions")
async def versions(policy_id: uuid.UUID, p: Reader, db: Db) -> list[VersionOut]:
    await _get(db, policy_id)
    rows = await db.scalars(
        select(PolicyVersion)
        .where(PolicyVersion.policy_id == policy_id)
        .order_by(PolicyVersion.version.desc())
    )
    return [VersionOut.model_validate(v) for v in rows]
