"""Keyset pagination over ``(created_at, id)``, stable while new rows arrive."""

from __future__ import annotations

import base64
import uuid
from datetime import datetime
from typing import Annotated, Any

from fastapi import Query
from pydantic import BaseModel
from sqlalchemy import Select, tuple_
from sqlalchemy.ext.asyncio import AsyncSession

from agentguard_gateway.errors import ApiError

Limit = Annotated[int, Query(ge=1, le=200)]
Cursor = Annotated[str | None, Query(max_length=200)]


class Page[T](BaseModel):
    items: list[T]
    next_cursor: str | None = None


def _decode(cursor: str) -> tuple[datetime, uuid.UUID]:
    try:
        at, _, id_ = base64.urlsafe_b64decode(cursor.encode()).decode().partition("|")
        return datetime.fromisoformat(at), uuid.UUID(id_)
    except ValueError as exc:
        raise ApiError(422, "invalid_cursor", "Pagination cursor is invalid") from exc


async def paginate(
    db: AsyncSession, stmt: Select[Any], model: Any, limit: int, cursor: str | None, at: str = "created_at"
) -> tuple[list[Any], str | None]:
    col = getattr(model, at)
    if cursor:
        stmt = stmt.where(tuple_(col, model.id) < _decode(cursor))
    rows = list((await db.scalars(stmt.order_by(col.desc(), model.id.desc()).limit(limit + 1))).all())
    if len(rows) <= limit:
        return rows, None
    last = rows[limit - 1]
    return rows[:limit], base64.urlsafe_b64encode(
        f"{getattr(last, at).isoformat()}|{last.id}".encode()
    ).decode()
