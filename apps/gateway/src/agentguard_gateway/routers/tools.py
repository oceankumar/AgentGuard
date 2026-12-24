from __future__ import annotations

import re
import uuid
from datetime import datetime
from typing import Annotated, Any, Literal

from fastapi import APIRouter, Depends
from pydantic import BaseModel, ConfigDict, Field, field_validator
from sqlalchemy import select
from sqlalchemy.exc import IntegrityError

from agentguard_gateway.auth import TOOLS, Db, Principal, Reader, require
from agentguard_gateway.errors import ApiError, conflict, not_found
from agentguard_gateway.models import Tool
from agentguard_gateway.services import audit
from agentguard_gateway.services.handlers import HANDLERS
from agentguard_gateway.services.validation import check_schema

router = APIRouter(prefix="/tools", tags=["tools"])
Env = Literal["development", "staging", "production"]
Category = Literal[
    "read_only", "database", "file", "http", "email", "code_execution", "administrative", "custom"
]
Risk = Literal["low", "medium", "high", "critical"]
Permission = Annotated[str, Field(min_length=1, max_length=64)]


class _Fields(BaseModel):
    model_config = ConfigDict(extra="forbid")

    @field_validator("allowed_hosts", check_fields=False)
    @classmethod
    def _hosts(cls, v: list[str] | None) -> list[str] | None:
        for h in v or []:
            if not re.fullmatch(r"(?:\*\.)?(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,24}", h):
                raise ValueError(f"{h!r} is not a hostname (lowercase, optional leading '*.')")
        return v

    @field_validator("input_schema", check_fields=False)
    @classmethod
    def _input(cls, v: dict[str, Any] | None) -> dict[str, Any] | None:
        return check_schema(v) if v is not None else None

    @field_validator("output_schema", check_fields=False)
    @classmethod
    def _output(cls, v: dict[str, Any] | None) -> dict[str, Any] | None:
        return check_schema(v, is_input=False) if v is not None else None

    @field_validator("handler", check_fields=False)
    @classmethod
    def _handler(cls, v: str | None) -> str | None:
        if v is not None and v not in HANDLERS:
            raise ValueError(f"unknown handler; choose one of {', '.join(HANDLERS)}")
        return v


class ToolIn(_Fields):
    name: str = Field(pattern=r"^[A-Za-z0-9_-]+(\.[A-Za-z0-9_-]+)*$", max_length=128)
    description: str = Field(default="", max_length=1000)
    category: Category
    risk: Risk = "medium"
    handler: str = "external"
    input_schema: dict[str, Any] = Field(default_factory=lambda: {"type": "object", "properties": {}})
    output_schema: dict[str, Any] | None = None
    required_permissions: list[Permission] = Field(default_factory=list, max_length=50)
    environments: list[Env] = Field(default=["development", "staging", "production"], min_length=1)
    allowed_hosts: list[str] = Field(default_factory=list, max_length=100)
    timeout_ms: int = Field(default=5000, ge=50, le=60_000)
    max_output_bytes: int = Field(default=65_536, ge=256, le=262_144)
    requires_approval: bool = False
    inspect_output: bool = True
    enabled: bool = True


class ToolPatch(_Fields):
    description: str | None = Field(default=None, max_length=1000)
    category: Category | None = None
    risk: Risk | None = None
    handler: str | None = None
    input_schema: dict[str, Any] | None = None
    output_schema: dict[str, Any] | None = None
    required_permissions: list[Permission] | None = Field(default=None, max_length=50)
    environments: list[Env] | None = Field(default=None, min_length=1)
    allowed_hosts: list[str] | None = Field(default=None, max_length=100)
    timeout_ms: int | None = Field(default=None, ge=50, le=60_000)
    max_output_bytes: int | None = Field(default=None, ge=256, le=262_144)
    requires_approval: bool | None = None
    inspect_output: bool | None = None
    enabled: bool | None = None


class ToolOut(ToolIn):
    model_config = ConfigDict(from_attributes=True, extra="ignore")
    id: uuid.UUID
    revision: int
    created_at: datetime


class HandlerOut(BaseModel):
    key: str
    description: str
    category: str
    side_effects: bool


def _consistent(t: ToolIn | Tool) -> None:
    if t.handler == "http.get" and not t.allowed_hosts:
        raise ApiError(422, "allowlist_required", "The http.get handler needs at least one allowed host")
    if t.category == "code_execution" and t.handler != "external":
        raise ApiError(422, "unsupported", "AgentGuard has no code-execution handler; use 'external'")


@router.get("/handlers")
async def list_handlers(p: Reader) -> list[HandlerOut]:
    """Handlers compiled into this gateway. New ones cannot be registered through the API."""
    return [
        HandlerOut(key=h.key, description=h.description, category=h.category, side_effects=h.side_effects)
        for h in HANDLERS.values()
    ]


@router.get("")
async def list_tools(p: Reader, db: Db) -> list[ToolOut]:
    return [ToolOut.model_validate(t) for t in await db.scalars(select(Tool).order_by(Tool.name).limit(1000))]


Writer = Annotated[Principal, Depends(require(TOOLS))]


async def _get(db: Db, tool_id: uuid.UUID) -> Tool:
    t = await db.scalar(select(Tool).where(Tool.id == tool_id))
    if t is None:
        raise not_found("Tool")
    return t


@router.post("", status_code=201)
async def create_tool(body: ToolIn, p: Writer, db: Db) -> ToolOut:
    _consistent(body)
    t = Tool(id=uuid.uuid4(), revision=1, **body.model_dump())
    db.add(t)
    try:
        await db.flush()
    except IntegrityError as exc:
        raise conflict("name_taken", f"A tool named '{body.name}' already exists") from exc
    await audit.append(
        db,
        p.workspace_id,
        "tool.created",
        actor=p.actor,
        tool_id=str(t.id),
        name=t.name,
        category=t.category,
        risk=t.risk,
    )
    await db.commit()
    await db.refresh(t)
    return ToolOut.model_validate(t)


@router.get("/{tool_id}")
async def get_tool(tool_id: uuid.UUID, p: Reader, db: Db) -> ToolOut:
    return ToolOut.model_validate(await _get(db, tool_id))


@router.patch("/{tool_id}")
async def update_tool(tool_id: uuid.UUID, body: ToolPatch, p: Writer, db: Db) -> ToolOut:
    t = await _get(db, tool_id)
    for k, v in body.model_dump(exclude_unset=True).items():
        if v is not None or k == "output_schema":
            setattr(t, k, v)
    _consistent(t)
    t.revision += 1
    await audit.append(
        db,
        p.workspace_id,
        "tool.updated",
        actor=p.actor,
        tool_id=str(t.id),
        name=t.name,
        revision=t.revision,
        changed=sorted(body.model_fields_set),
    )
    await db.commit()
    return ToolOut.model_validate(t)


@router.delete("/{tool_id}", status_code=204)
async def delete_tool(tool_id: uuid.UUID, p: Writer, db: Db) -> None:
    t = await _get(db, tool_id)
    await audit.append(db, p.workspace_id, "tool.deleted", actor=p.actor, tool_id=str(t.id), name=t.name)
    await db.delete(t)
    await db.commit()
