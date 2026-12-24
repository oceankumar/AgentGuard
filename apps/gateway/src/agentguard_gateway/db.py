"""Database session with tenant isolation enforced beneath the query layer.

A session is bound to one workspace. Every ORM statement touching a tenant-owned table gets a
``workspace_id`` filter automatically, and running one without a bound workspace raises. Handlers
cannot forget the filter because they never write it.
"""

from __future__ import annotations

import uuid
from collections.abc import AsyncIterator
from contextlib import asynccontextmanager
from functools import lru_cache
from typing import Any, cast

from sqlalchemy import ClauseElement, Table, event
from sqlalchemy.ext.asyncio import (
    AsyncEngine,
    AsyncSession,
    async_sessionmaker,
    create_async_engine,
)
from sqlalchemy.orm import ORMExecuteState, Session, with_loader_criteria
from sqlalchemy.sql.visitors import iterate

from agentguard_gateway.models import Base, TenantMixin

WORKSPACE = "workspace_id"
# Only for authentication lookups and worker sweeps, which run before or across tenants.
UNSCOPED = "unscoped"


class TenantViolation(RuntimeError):
    """A tenant-owned table was accessed without, or outside of, a workspace scope."""


@lru_cache(maxsize=1)
def _tenant_tables() -> frozenset[str]:
    return frozenset(m.local_table.name for m in Base.registry.mappers if issubclass(m.class_, TenantMixin))  # type: ignore[attr-defined]


class ScopedSession(Session):
    pass


@event.listens_for(ScopedSession, "do_orm_execute")
def _scope(state: ORMExecuteState) -> None:
    if state.session.info.get(UNSCOPED) or state.is_column_load or state.is_relationship_load:
        return
    # Walk the whole statement: `all_mappers` misses joins, subqueries and `select_from`.
    touches_tenant = any(
        isinstance(e, Table) and e.name in _tenant_tables()
        for e in iterate(cast(ClauseElement, state.statement))
    )
    ws = state.session.info.get(WORKSPACE)
    if ws is None:
        if touches_tenant:
            raise TenantViolation("tenant-owned table queried without a workspace scope")
        return
    state.statement = state.statement.options(
        with_loader_criteria(
            TenantMixin,
            lambda cls: cls.workspace_id == ws,
            include_aliases=True,
            track_closure_variables=True,
        )
    )


@event.listens_for(ScopedSession, "before_flush")
def _stamp(session: Session, *_: Any) -> None:
    ws = session.info.get(WORKSPACE)
    if session.info.get(UNSCOPED):
        return
    for obj in session.new | session.dirty | session.deleted:
        if isinstance(obj, TenantMixin):
            if ws is None:
                raise TenantViolation("tenant-owned row written without a workspace scope")
            if obj.workspace_id is None:
                obj.workspace_id = ws
            elif obj.workspace_id != ws:
                raise TenantViolation("row belongs to another workspace")


class Database:
    def __init__(self, url: str, **engine_args: Any) -> None:
        self.engine: AsyncEngine = create_async_engine(url, pool_pre_ping=False, **engine_args)
        self._factory = async_sessionmaker(
            self.engine, class_=AsyncSession, sync_session_class=ScopedSession, expire_on_commit=False
        )

    @asynccontextmanager
    async def session(
        self, workspace_id: uuid.UUID | None = None, *, unscoped: bool = False
    ) -> AsyncIterator[AsyncSession]:
        async with self._factory() as s:
            if workspace_id:
                bind_workspace(s, workspace_id)
            if unscoped:
                s.info[UNSCOPED] = True
            yield s

    async def dispose(self) -> None:
        await self.engine.dispose()


def bind_workspace(session: AsyncSession, workspace_id: uuid.UUID) -> None:
    current = session.info.get(WORKSPACE)
    if current is not None and current != workspace_id:
        raise TenantViolation("session is already bound to another workspace")
    session.info[WORKSPACE] = workspace_id
