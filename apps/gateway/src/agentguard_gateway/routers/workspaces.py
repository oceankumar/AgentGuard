from __future__ import annotations

import uuid
from datetime import UTC, datetime, timedelta
from typing import Annotated, Literal

from fastapi import APIRouter, Depends
from pydantic import BaseModel, ConfigDict, EmailStr, Field
from sqlalchemy import func, select

from agentguard_gateway.auth import (
    API_KEY_SCOPES,
    KEYS,
    MEMBERS,
    REVEAL,
    SETTINGS,
    CurrentUser,
    Db,
    Principal,
    Reader,
    State,
    require,
)  # fmt: skip
from agentguard_gateway.crypto import decrypt, digest, new_api_key
from agentguard_gateway.db import bind_workspace
from agentguard_gateway.errors import ApiError, conflict, forbidden, not_found
from agentguard_gateway.models import (
    Agent,
    ApiKey,
    SensitiveToken,
    User,
    Workspace,
    WorkspaceMember,
)
from agentguard_gateway.services import audit
from agentguard_gateway.workspace_settings import WorkspaceSettings

router = APIRouter(tags=["workspaces"])
Role = Literal["owner", "administrator", "developer", "security_reviewer", "viewer"]


class WorkspaceIn(BaseModel):
    name: str = Field(min_length=1, max_length=120)


class WorkspacePatch(BaseModel):
    name: str | None = Field(default=None, min_length=1, max_length=120)
    settings: WorkspaceSettings | None = None


class WorkspaceOut(BaseModel):
    model_config = ConfigDict(from_attributes=True)
    id: uuid.UUID
    name: str
    is_demo: bool
    settings: WorkspaceSettings
    created_at: datetime


class MemberIn(BaseModel):
    email: EmailStr
    role: Role


class RoleIn(BaseModel):
    role: Role


class MemberOut(BaseModel):
    user_id: uuid.UUID
    email: str
    name: str
    role: str
    created_at: datetime


class KeyIn(BaseModel):
    name: str = Field(min_length=1, max_length=120)
    scopes: list[Literal["read", "gateway:evaluate", "gateway:execute"]] = Field(
        default=["gateway:evaluate", "gateway:execute", "read"], min_length=1
    )
    agent_id: uuid.UUID | None = Field(
        default=None, description="Restrict the key to one agent (recommended)"
    )
    expires_in_days: int | None = Field(default=90, ge=1, le=730)


class KeyOut(BaseModel):
    model_config = ConfigDict(from_attributes=True)
    id: uuid.UUID
    name: str
    prefix: str
    scopes: list[str]
    agent_id: uuid.UUID | None
    expires_at: datetime | None
    revoked_at: datetime | None
    last_used_at: datetime | None
    created_at: datetime


class KeyCreated(KeyOut):
    key: str = Field(description="Shown once; only its hash is stored")


def _same(p: Principal, workspace_id: uuid.UUID) -> None:
    if p.workspace_id != workspace_id:
        raise not_found("Workspace")


@router.get("/workspaces")
async def list_workspaces(user: CurrentUser, db: Db) -> list[WorkspaceOut]:
    rows = await db.scalars(
        select(Workspace).join(WorkspaceMember, WorkspaceMember.workspace_id == Workspace.id)
        .where(WorkspaceMember.user_id == user.id).order_by(WorkspaceMember.created_at)
    )  # fmt: skip
    return [WorkspaceOut.model_validate(w) for w in rows]


@router.post("/workspaces", status_code=201)
async def create_workspace(body: WorkspaceIn, user: CurrentUser, db: Db) -> WorkspaceOut:
    owned = await db.scalar(
        select(func.count())
        .select_from(WorkspaceMember)
        .where(WorkspaceMember.user_id == user.id, WorkspaceMember.role == "owner")
    )
    if (owned or 0) >= 20:
        raise conflict("workspace_limit", "You can own at most 20 workspaces")
    ws = Workspace(id=uuid.uuid4(), name=body.name, settings={})
    db.add(ws)
    await db.flush()
    db.add(WorkspaceMember(workspace_id=ws.id, user_id=user.id, role="owner"))
    bind_workspace(db, ws.id)
    await audit.append(db, ws.id, "workspace.created", actor=f"user:{user.id}")
    await db.commit()
    await db.refresh(ws)
    return WorkspaceOut.model_validate(ws)


@router.get("/workspaces/{workspace_id}")
async def get_workspace(workspace_id: uuid.UUID, p: Reader, db: Db) -> WorkspaceOut:
    _same(p, workspace_id)
    return WorkspaceOut.model_validate(await db.get_one(Workspace, workspace_id))


@router.patch("/workspaces/{workspace_id}")
async def update_workspace(
    workspace_id: uuid.UUID, body: WorkspacePatch, p: Annotated[Principal, Depends(require(SETTINGS))], db: Db
) -> WorkspaceOut:
    _same(p, workspace_id)
    ws = await db.get_one(Workspace, workspace_id)
    changed = []
    if body.name:
        ws.name = body.name
        changed.append("name")
    if body.settings:
        new = body.settings.model_dump(mode="json")
        old = WorkspaceSettings.model_validate(ws.settings).model_dump(mode="json")
        changed += [f"settings.{k}" for k in new if new[k] != old[k]]
        ws.settings = new
    await audit.append(db, p.workspace_id, "workspace.updated", actor=p.actor, changed=changed)
    await db.commit()
    return WorkspaceOut.model_validate(ws)


@router.get("/workspaces/{workspace_id}/members")
async def list_members(workspace_id: uuid.UUID, p: Reader, db: Db) -> list[MemberOut]:
    _same(p, workspace_id)
    rows = await db.execute(
        select(WorkspaceMember, User).join(User, User.id == WorkspaceMember.user_id)
        .where(WorkspaceMember.workspace_id == workspace_id).order_by(WorkspaceMember.created_at)
    )  # fmt: skip
    return [
        MemberOut(user_id=u.id, email=u.email, name=u.name, role=m.role, created_at=m.created_at)
        for m, u in rows
    ]


Manager = Annotated[Principal, Depends(require(MEMBERS))]


def _may_assign(p: Principal, *roles: str) -> None:
    if p.role != "owner" and "owner" in roles:
        raise forbidden("Only an owner can grant or change the owner role")


@router.post("/workspaces/{workspace_id}/members", status_code=201)
async def add_member(workspace_id: uuid.UUID, body: MemberIn, p: Manager, db: Db) -> MemberOut:
    _same(p, workspace_id)
    _may_assign(p, body.role)
    user = await db.scalar(select(User).where(User.email == body.email.lower()))
    if user is None:
        raise not_found("An AgentGuard account with that email was")
    if await db.get(WorkspaceMember, (workspace_id, user.id)):
        raise conflict("already_member", "This person is already a member")
    m = WorkspaceMember(workspace_id=workspace_id, user_id=user.id, role=body.role)
    db.add(m)
    await audit.append(db, p.workspace_id, "member.added", actor=p.actor, member=str(user.id), role=body.role)
    await db.commit()
    await db.refresh(m)
    return MemberOut(user_id=user.id, email=user.email, name=user.name, role=m.role, created_at=m.created_at)


async def _guard_last_owner(db: Db, workspace_id: uuid.UUID, member: WorkspaceMember) -> None:
    if member.role != "owner":
        return
    owners = list(await db.scalars(
        select(WorkspaceMember.user_id).where(WorkspaceMember.workspace_id == workspace_id, WorkspaceMember.role == "owner").with_for_update()
    ))  # fmt: skip
    if len(owners) == 1:
        raise conflict("last_owner", "A workspace needs at least one owner")


@router.patch("/workspaces/{workspace_id}/members/{user_id}")
async def change_role(
    workspace_id: uuid.UUID, user_id: uuid.UUID, body: RoleIn, p: Manager, db: Db
) -> dict[str, str]:
    _same(p, workspace_id)
    m = await db.get(WorkspaceMember, (workspace_id, user_id))
    if m is None:
        raise not_found("Member")
    _may_assign(p, body.role, m.role)
    if body.role != "owner":
        await _guard_last_owner(db, workspace_id, m)
    m.role = body.role
    await audit.append(
        db, p.workspace_id, "member.role_changed", actor=p.actor, member=str(user_id), role=body.role
    )
    await db.commit()
    return {"role": m.role}


@router.delete("/workspaces/{workspace_id}/members/{user_id}", status_code=204)
async def remove_member(workspace_id: uuid.UUID, user_id: uuid.UUID, p: Manager, db: Db) -> None:
    _same(p, workspace_id)
    m = await db.get(WorkspaceMember, (workspace_id, user_id))
    if m is None:
        raise not_found("Member")
    _may_assign(p, m.role)
    await _guard_last_owner(db, workspace_id, m)
    await db.delete(m)
    await audit.append(db, p.workspace_id, "member.removed", actor=p.actor, member=str(user_id))
    await db.commit()


KeyManager = Annotated[Principal, Depends(require(KEYS))]


@router.get("/api-keys")
async def list_keys(p: KeyManager, db: Db) -> list[KeyOut]:
    return [
        KeyOut.model_validate(k) for k in await db.scalars(select(ApiKey).order_by(ApiKey.created_at.desc()))
    ]


@router.post("/api-keys", status_code=201)
async def create_key(body: KeyIn, p: KeyManager, db: Db) -> KeyCreated:
    if not set(body.scopes) <= (API_KEY_SCOPES & p.permissions):
        raise forbidden("A key cannot have more access than you do")
    if body.agent_id and not await db.scalar(select(Agent.id).where(Agent.id == body.agent_id)):
        raise not_found("Agent")
    raw, prefix = new_api_key()
    key = ApiKey(
        id=uuid.uuid4(), name=body.name, prefix=prefix, key_hash=digest(raw), scopes=sorted(set(body.scopes)),
        agent_id=body.agent_id, created_by=p.user_id,
        expires_at=datetime.now(UTC) + timedelta(days=body.expires_in_days) if body.expires_in_days else None,
    )  # fmt: skip
    db.add(key)
    await audit.append(
        db,
        p.workspace_id,
        "api_key.created",
        actor=p.actor,
        key_id=str(key.id),
        prefix=prefix,
        scopes=key.scopes,
    )
    await db.commit()
    await db.refresh(key)
    return KeyCreated(**KeyOut.model_validate(key).model_dump(), key=raw)


@router.delete("/api-keys/{key_id}", status_code=204)
async def revoke_key(key_id: uuid.UUID, p: KeyManager, db: Db) -> None:
    key = await db.scalar(select(ApiKey).where(ApiKey.id == key_id))
    if key is None:
        raise not_found("API key")
    if key.revoked_at is None:
        key.revoked_at = datetime.now(UTC)
        await audit.append(
            db, p.workspace_id, "api_key.revoked", actor=p.actor, key_id=str(key.id), prefix=key.prefix
        )
        await db.commit()


class RevealIn(BaseModel):
    token: str = Field(max_length=80)
    justification: str = Field(min_length=5, max_length=300)


@router.post("/sensitive-tokens/reveal")
async def reveal(
    body: RevealIn, p: Annotated[Principal, Depends(require(REVEAL))], state: State, db: Db
) -> dict[str, str]:
    """Exchange a reversible token for its original value. Always audited."""
    t = await db.scalar(
        select(SensitiveToken).where(
            SensitiveToken.token == body.token, SensitiveToken.expires_at > datetime.now(UTC)
        )
    )
    if t is None:
        raise not_found("Token")
    await audit.append(
        db,
        p.workspace_id,
        "sensitive_token.revealed",
        actor=p.actor,
        token=body.token,
        type=t.type,
        justification=body.justification,
    )
    await db.commit()
    try:
        return {"type": t.type, "value": decrypt(t.ciphertext)}
    except Exception as exc:
        raise ApiError(410, "token_unreadable", "Token was issued under a previous server key") from exc
