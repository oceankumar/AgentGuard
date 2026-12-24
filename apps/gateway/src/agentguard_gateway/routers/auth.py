from __future__ import annotations

import uuid
from datetime import UTC, datetime, timedelta
from typing import Annotated, Any

from fastapi import APIRouter, Request, Response
from pydantic import AfterValidator, BaseModel, EmailStr, Field
from sqlalchemy import or_, select, update
from sqlalchemy.exc import IntegrityError
from sqlalchemy.ext.asyncio import AsyncSession

from agentguard_gateway.auth import (
    ACCESS_COOKIE,
    REFRESH_COOKIE,
    ROLE_PERMISSIONS,
    CurrentUser,
    Db,
    State,
    check_origin,
    client_ip,
)
from agentguard_gateway.crypto import digest, hash_password, new_token, verify_password
from agentguard_gateway.db import WORKSPACE, bind_workspace
from agentguard_gateway.errors import ApiError
from agentguard_gateway.models import User, UserSession, Workspace, WorkspaceMember
from agentguard_gateway.services import audit
from agentguard_gateway.services.limits import enforce_rate
from agentguard_gateway.state import AppState

router = APIRouter(prefix="/auth", tags=["auth"])


def _strong(v: str) -> str:
    if len(set(v)) < 5:
        raise ValueError("password is too repetitive")
    return v


class RegisterIn(BaseModel):
    email: EmailStr
    name: str = Field(min_length=1, max_length=120)
    password: Annotated[str, Field(min_length=12, max_length=128), AfterValidator(_strong)]
    workspace_name: str = Field(default="My workspace", min_length=1, max_length=120)


class LoginIn(BaseModel):
    email: EmailStr
    password: str = Field(max_length=128)


class Membership(BaseModel):
    workspace_id: uuid.UUID
    name: str
    role: str
    is_demo: bool
    permissions: list[str]


class Me(BaseModel):
    id: uuid.UUID
    email: str
    name: str
    workspaces: list[Membership]


async def _me(db: AsyncSession, user: User) -> Me:
    rows = await db.execute(
        select(Workspace, WorkspaceMember.role).join(WorkspaceMember, WorkspaceMember.workspace_id == Workspace.id)
        .where(WorkspaceMember.user_id == user.id).order_by(WorkspaceMember.created_at)
    )  # fmt: skip
    return Me(id=user.id, email=user.email, name=user.name, workspaces=[
        Membership(workspace_id=w.id, name=w.name, role=role, is_demo=w.is_demo, permissions=sorted(ROLE_PERMISSIONS[role]))
        for w, role in rows
    ])  # fmt: skip


def _set_cookies(response: Response, state: AppState, access: str, refresh: str) -> None:
    s = state.settings
    common: dict[str, Any] = {"httponly": True, "secure": s.secure_cookies, "samesite": "lax"}
    response.set_cookie(ACCESS_COOKIE, access, max_age=s.access_ttl_s, path="/", **common)
    response.set_cookie(REFRESH_COOKIE, refresh, max_age=s.refresh_ttl_s, path="/api/v1/auth", **common)


async def _open_session(db: AsyncSession, state: AppState, user_id: uuid.UUID, response: Response) -> None:
    access, refresh = new_token(), new_token()
    now = datetime.now(UTC)
    db.add(UserSession(
        user_id=user_id, access_hash=digest(access), refresh_hash=digest(refresh),
        access_expires_at=now + timedelta(seconds=state.settings.access_ttl_s),
        refresh_expires_at=now + timedelta(seconds=state.settings.refresh_ttl_s),
    ))  # fmt: skip
    _set_cookies(response, state, access, refresh)


async def _audit(state: AppState, db: AsyncSession, user_id: uuid.UUID, action: str) -> None:
    """Record an account event in every workspace the user belongs to."""
    ids = list(
        await db.scalars(select(WorkspaceMember.workspace_id).where(WorkspaceMember.user_id == user_id))
    )
    for ws in ids:
        async with state.db.session(ws) as s:
            await audit.append(s, ws, action, actor=f"user:{user_id}")
            await s.commit()


async def _throttle(request: Request, state: AppState, email: str) -> None:
    limit = state.settings.auth_attempts_per_minute
    await enforce_rate(state.redis, f"auth-ip:{client_ip(request, state)}", limit * 3)
    await enforce_rate(state.redis, f"auth-email:{digest(email.lower())}", limit)


@router.post("/register", status_code=201)
async def register(body: RegisterIn, request: Request, response: Response, state: State, db: Db) -> Me:
    """Create an account and its first workspace, then sign in."""
    if not state.settings.allow_registration:
        raise ApiError(403, "registration_closed", "Registration is disabled on this server")
    check_origin(request, state)
    await _throttle(request, state, body.email)
    user = User(
        id=uuid.uuid4(), email=body.email.lower(), name=body.name, password_hash=hash_password(body.password)
    )
    ws = Workspace(id=uuid.uuid4(), name=body.workspace_name)
    db.add_all([user, ws])
    try:
        await db.flush()
    except IntegrityError as exc:
        raise ApiError(409, "email_taken", "An account with this email already exists") from exc
    db.add(WorkspaceMember(workspace_id=ws.id, user_id=user.id, role="owner"))
    await _open_session(db, state, user.id, response)
    bind_workspace(db, ws.id)
    await audit.append(db, ws.id, "auth.registered", actor=f"user:{user.id}")
    await db.commit()
    return await _me(db, user)


@router.post("/login")
async def login(body: LoginIn, request: Request, response: Response, state: State, db: Db) -> Me:
    check_origin(request, state)
    await _throttle(request, state, body.email)
    user = await db.scalar(select(User).where(User.email == body.email.lower()))
    if not verify_password(user.password_hash if user else None, body.password) or user is None:
        if user:
            await _audit(state, db, user.id, "auth.login_failed")
        raise ApiError(401, "invalid_credentials", "Email or password is incorrect")
    await _open_session(db, state, user.id, response)
    await db.commit()
    await _audit(state, db, user.id, "auth.login")
    return await _me(db, user)


@router.post("/refresh")
async def refresh(request: Request, response: Response, state: State, db: Db) -> Me:
    """Rotate both tokens. Replaying an already rotated refresh token revokes the session."""
    check_origin(request, state)
    token = request.cookies.get(REFRESH_COOKIE)
    if not token:
        raise ApiError(401, "unauthenticated", "Sign in to continue")
    h, now = digest(token), datetime.now(UTC)
    s = await db.scalar(
        select(UserSession)
        .where(or_(UserSession.refresh_hash == h, UserSession.previous_refresh_hash == h))
        .with_for_update()
    )
    if s is None or s.revoked_at or s.refresh_expires_at <= now:
        raise ApiError(401, "session_expired", "Your session has expired")
    if s.previous_refresh_hash == h:
        s.revoked_at = now
        await db.commit()
        await _audit(state, db, s.user_id, "auth.refresh_reuse_detected")
        raise ApiError(401, "session_expired", "Your session has expired")
    access, new_refresh = new_token(), new_token()
    s.previous_refresh_hash, s.refresh_hash, s.access_hash = h, digest(new_refresh), digest(access)
    s.access_expires_at = now + timedelta(seconds=state.settings.access_ttl_s)
    user = await db.get_one(User, s.user_id)
    await db.commit()
    _set_cookies(response, state, access, new_refresh)
    return await _me(db, user)


@router.post("/logout", status_code=204)
async def logout(user: CurrentUser, request: Request, response: Response, state: State, db: Db) -> None:
    await db.execute(
        update(UserSession)
        .where(UserSession.access_hash == digest(request.cookies[ACCESS_COOKIE]))
        .values(revoked_at=datetime.now(UTC))
    )
    await db.commit()
    response.delete_cookie(ACCESS_COOKIE, path="/")
    response.delete_cookie(REFRESH_COOKIE, path="/api/v1/auth")
    await _audit(state, db, user.id, "auth.logout")


@router.get("/me")
async def me(user: CurrentUser, db: Db) -> Me:
    assert WORKSPACE not in db.info
    return await _me(db, user)
