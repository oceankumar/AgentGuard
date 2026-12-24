"""Authentication and authorisation dependencies."""

from __future__ import annotations

import uuid
from collections.abc import AsyncIterator, Awaitable, Callable
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta
from typing import Annotated

from fastapi import Depends, Header, Request
from sqlalchemy import select, update
from sqlalchemy.ext.asyncio import AsyncSession

from agentguard_gateway.crypto import digest
from agentguard_gateway.db import bind_workspace
from agentguard_gateway.errors import ApiError, forbidden
from agentguard_gateway.models import ApiKey, User, UserSession, Workspace, WorkspaceMember
from agentguard_gateway.services.limits import enforce_rate
from agentguard_gateway.state import AppState
from agentguard_gateway.workspace_settings import WorkspaceSettings

ACCESS_COOKIE = "ag_access"
REFRESH_COOKIE = "ag_refresh"

READ = "read"
EVALUATE = "gateway:evaluate"
EXECUTE = "gateway:execute"
AGENTS = "agents:write"
TOOLS = "tools:write"
POLICIES = "policies:write"
APPROVALS = "approvals:decide"
INCIDENTS = "incidents:write"
KEYS = "keys:write"
AUDIT = "audit:read"
BENCHMARKS = "benchmarks:run"
REVEAL = "tokens:reveal"
SETTINGS = "settings:write"
MEMBERS = "members:write"
SIMULATE = "policies:simulate"

_DEV = {READ, EVALUATE, EXECUTE, AGENTS, TOOLS, KEYS, BENCHMARKS, SIMULATE}
_REVIEW = {READ, POLICIES, APPROVALS, INCIDENTS, AUDIT, REVEAL, BENCHMARKS, SIMULATE}
_ADMIN = _DEV | _REVIEW | {SETTINGS, MEMBERS}
ROLE_PERMISSIONS: dict[str, frozenset[str]] = {
    "owner": frozenset(_ADMIN),
    "administrator": frozenset(_ADMIN),
    "developer": frozenset(_DEV),
    "security_reviewer": frozenset(_REVIEW),
    "viewer": frozenset({READ}),
}
# API keys drive agents. They can never approve, edit policy or manage anything.
API_KEY_SCOPES = frozenset({READ, EVALUATE, EXECUTE})


@dataclass(frozen=True, slots=True)
class Principal:
    workspace_id: uuid.UUID
    permissions: frozenset[str]
    settings: WorkspaceSettings
    role: str
    user_id: uuid.UUID | None = None
    api_key_id: uuid.UUID | None = None
    agent_id: uuid.UUID | None = None

    @property
    def actor(self) -> str:
        return f"user:{self.user_id}" if self.user_id else f"api_key:{self.api_key_id}"


def get_state(request: Request) -> AppState:
    state: AppState = request.app.state.ag
    return state


State = Annotated[AppState, Depends(get_state)]


def client_ip(request: Request, state: AppState) -> str:
    if state.settings.trust_proxy and (fwd := request.headers.get("x-forwarded-for")):
        return fwd.rsplit(",", 1)[-1].strip()
    return request.client.host if request.client else "unknown"


async def get_db(state: State) -> AsyncIterator[AsyncSession]:
    async with state.db.session() as s:
        yield s


Db = Annotated[AsyncSession, Depends(get_db)]


def check_origin(request: Request, state: AppState) -> None:
    """CSRF defence for cookie auth: unsafe methods must come from an allowed origin."""
    if request.method in {"GET", "HEAD", "OPTIONS"}:
        return
    if request.headers.get("origin", "").rstrip("/") not in state.settings.origins:
        raise ApiError(403, "bad_origin", "Request origin is not allowed")


async def current_user(request: Request, state: State, db: Db) -> User:
    token = request.cookies.get(ACCESS_COOKIE)
    if not token:
        raise ApiError(401, "unauthenticated", "Sign in to continue")
    check_origin(request, state)
    user = await db.scalar(
        select(User).join(UserSession, UserSession.user_id == User.id).where(
            UserSession.access_hash == digest(token), UserSession.revoked_at.is_(None),
            UserSession.access_expires_at > datetime.now(UTC),
        )
    )  # fmt: skip
    if user is None:
        raise ApiError(401, "session_expired", "Your session has expired")
    return user


CurrentUser = Annotated[User, Depends(current_user)]


async def _from_api_key(token: str, db: AsyncSession) -> Principal:
    row = (
        await db.execute(
            select(ApiKey, Workspace.settings).join(Workspace, Workspace.id == ApiKey.workspace_id)
            .where(ApiKey.key_hash == digest(token))
        )
    ).one_or_none()  # fmt: skip
    now = datetime.now(UTC)
    if row is None or row[0].revoked_at or (row[0].expires_at and row[0].expires_at <= now):
        raise ApiError(401, "invalid_api_key", "API key is invalid, expired or revoked")
    key: ApiKey = row[0]
    if key.last_used_at is None or now - key.last_used_at > timedelta(minutes=5):
        # Coarse on purpose: writing on every request would serialise callers on this row.
        await db.execute(
            update(ApiKey)
            .where(ApiKey.id == key.id)
            .values(last_used_at=now)
            .execution_options(synchronize_session=False)
        )
        await db.commit()
    return Principal(
        workspace_id=key.workspace_id, permissions=frozenset(key.scopes) & API_KEY_SCOPES, role="api_key",
        settings=WorkspaceSettings.model_validate(row[1]), api_key_id=key.id, agent_id=key.agent_id,
    )  # fmt: skip


async def principal(
    request: Request,
    state: State,
    db: Db,
    authorization: Annotated[str | None, Header()] = None,
    x_workspace_id: Annotated[uuid.UUID | None, Header()] = None,
) -> Principal:
    if authorization:
        scheme, _, token = authorization.partition(" ")
        if scheme.lower() != "bearer" or not token:
            raise ApiError(401, "unauthenticated", "Expected 'Authorization: Bearer <api key>'")
        # The key decides the tenant, so this one lookup has to happen before scoping.
        async with state.db.session(unscoped=True) as auth_db:
            p = await _from_api_key(token.strip(), auth_db)
    else:
        user = await current_user(request, state, db)
        stmt = (
            select(WorkspaceMember, Workspace.settings)
            .join(Workspace, Workspace.id == WorkspaceMember.workspace_id)
            .where(WorkspaceMember.user_id == user.id)
            .order_by(WorkspaceMember.created_at)
            .limit(1)
        )
        # EventSource cannot send headers, so the stream passes the workspace as a query parameter.
        wanted = x_workspace_id or request.query_params.get("workspace_id")
        if wanted:
            try:
                stmt = stmt.where(WorkspaceMember.workspace_id == uuid.UUID(str(wanted)))
            except ValueError as exc:
                raise ApiError(422, "invalid_request", "workspace_id must be a UUID") from exc
        row = (await db.execute(stmt)).one_or_none()
        if row is None:
            raise ApiError(404, "not_found", "Workspace not found")
        p = Principal(
            workspace_id=row[0].workspace_id, permissions=ROLE_PERMISSIONS[row[0].role], role=row[0].role,
            settings=WorkspaceSettings.model_validate(row[1]), user_id=user.id,
        )  # fmt: skip
    bind_workspace(db, p.workspace_id)
    return p


def require(
    permission: str, *, limited: bool = True, own_agent: bool = False
) -> Callable[..., Awaitable[Principal]]:
    async def dep(p: Annotated[Principal, Depends(principal)], state: State) -> Principal:
        if permission not in p.permissions:
            raise forbidden()
        if permission == READ and p.agent_id and not own_agent:
            # A hijacked agent must not be able to study the policies, people or incidents around it.
            raise forbidden("This API key can only read its own agent's requests and approvals")
        if limited:
            await enforce_rate(state.redis, f"api:{p.actor}", state.settings.api_requests_per_minute)
        return p

    return dep


Reader = Annotated[Principal, Depends(require(READ))]
# For endpoints that filter by the agent a key is bound to.
AgentReader = Annotated[Principal, Depends(require(READ, own_agent=True))]
