"""Relational schema. JSONB is reserved for genuinely variable documents."""

from __future__ import annotations

import uuid
from datetime import datetime
from typing import Any

from sqlalchemy import (
    BigInteger,
    Boolean,
    CheckConstraint,
    Date,
    DateTime,
    Float,
    ForeignKey,
    Identity,
    Index,
    Integer,
    MetaData,
    String,
    Text,
    UniqueConstraint,
    func,
    text,
)  # fmt: skip
from sqlalchemy.dialects.postgresql import JSONB, UUID
from sqlalchemy.orm import DeclarativeBase, Mapped, declared_attr, mapped_column

Json = dict[str, Any]
JsonList = list[Any]


class Base(DeclarativeBase):
    metadata = MetaData(naming_convention={
        "ix": "ix_%(column_0_label)s", "uq": "uq_%(table_name)s_%(column_0_name)s",
        "ck": "ck_%(table_name)s_%(constraint_name)s", "pk": "pk_%(table_name)s",
        "fk": "fk_%(table_name)s_%(column_0_name)s_%(referred_table_name)s",
    })  # fmt: skip
    type_annotation_map = {  # noqa: RUF012
        uuid.UUID: UUID(as_uuid=True), datetime: DateTime(timezone=True), Json: JSONB, JsonList: JSONB,
    }  # fmt: skip


def _pk() -> Mapped[uuid.UUID]:
    return mapped_column(primary_key=True, default=uuid.uuid4)


def _now() -> Mapped[datetime]:
    return mapped_column(server_default=func.now(), default=None)


def _enum(column: str, *values: str) -> CheckConstraint:
    return CheckConstraint(f"{column} IN ({', '.join(repr(v) for v in values)})", name=column)


ROLES = ("owner", "administrator", "developer", "security_reviewer", "viewer")
ENVIRONMENTS = ("development", "staging", "production")
DECISIONS = ("allow", "redact", "require_approval", "block")
SEVERITIES = ("low", "medium", "high", "critical")
CATEGORIES = ("read_only", "database", "file", "http", "email", "code_execution", "administrative", "custom")


class TenantMixin:
    """Marks a table as workspace-owned; see :mod:`agentguard_gateway.db`."""

    @declared_attr
    def workspace_id(cls) -> Mapped[uuid.UUID]:
        return mapped_column(ForeignKey("workspaces.id", ondelete="CASCADE"), nullable=False)


class User(Base):
    __tablename__ = "users"
    id: Mapped[uuid.UUID] = _pk()
    email: Mapped[str] = mapped_column(String(320), unique=True)
    name: Mapped[str] = mapped_column(String(120))
    password_hash: Mapped[str] = mapped_column(String(255))
    created_at: Mapped[datetime] = _now()


class UserSession(Base):
    __tablename__ = "user_sessions"
    __table_args__ = (Index("ix_user_sessions_user", "user_id"),)
    id: Mapped[uuid.UUID] = _pk()
    user_id: Mapped[uuid.UUID] = mapped_column(ForeignKey("users.id", ondelete="CASCADE"))
    access_hash: Mapped[str] = mapped_column(String(64), unique=True)
    refresh_hash: Mapped[str] = mapped_column(String(64), unique=True)
    # The refresh token this one replaced. Seeing it again means it was stolen.
    previous_refresh_hash: Mapped[str | None] = mapped_column(String(64), index=True)
    access_expires_at: Mapped[datetime]
    refresh_expires_at: Mapped[datetime]
    revoked_at: Mapped[datetime | None]
    created_at: Mapped[datetime] = _now()


class Workspace(Base):
    __tablename__ = "workspaces"
    id: Mapped[uuid.UUID] = _pk()
    name: Mapped[str] = mapped_column(String(120))
    is_demo: Mapped[bool] = mapped_column(Boolean, default=False, server_default=text("false"))
    settings: Mapped[Json] = mapped_column(default=dict, server_default=text("'{}'::jsonb"))
    created_at: Mapped[datetime] = _now()


class WorkspaceMember(Base):
    """Not a TenantMixin: membership is what decides which workspace a session may bind to."""

    __tablename__ = "workspace_members"
    __table_args__ = (_enum("role", *ROLES), Index("ix_workspace_members_user", "user_id"))
    workspace_id: Mapped[uuid.UUID] = mapped_column(
        ForeignKey("workspaces.id", ondelete="CASCADE"), primary_key=True
    )
    user_id: Mapped[uuid.UUID] = mapped_column(ForeignKey("users.id", ondelete="CASCADE"), primary_key=True)
    role: Mapped[str] = mapped_column(String(32))
    created_at: Mapped[datetime] = _now()


class Agent(TenantMixin, Base):
    __tablename__ = "agents"
    __table_args__ = (
        UniqueConstraint("workspace_id", "slug", name="uq_agents_workspace_slug"),
        _enum("environment", *ENVIRONMENTS), _enum("status", "active", "suspended"),
        CheckConstraint("risk_threshold BETWEEN 0 AND 1", name="risk_threshold"),
    )  # fmt: skip
    id: Mapped[uuid.UUID] = _pk()
    slug: Mapped[str] = mapped_column(String(64))
    name: Mapped[str] = mapped_column(String(120))
    description: Mapped[str] = mapped_column(String(1000), default="")
    framework: Mapped[str] = mapped_column(String(64), default="custom")
    environment: Mapped[str] = mapped_column(String(16))
    status: Mapped[str] = mapped_column(String(16), default="active")
    risk_threshold: Mapped[float] = mapped_column(Float, default=0.7)
    rate_limit_per_minute: Mapped[int] = mapped_column(Integer, default=60)
    daily_request_limit: Mapped[int | None]
    daily_token_budget: Mapped[int | None]
    created_at: Mapped[datetime] = _now()


class ApiKey(TenantMixin, Base):
    __tablename__ = "api_keys"
    __table_args__ = (Index("ix_api_keys_workspace", "workspace_id"),)
    id: Mapped[uuid.UUID] = _pk()
    name: Mapped[str] = mapped_column(String(120))
    prefix: Mapped[str] = mapped_column(String(16), unique=True)
    key_hash: Mapped[str] = mapped_column(String(64), unique=True)
    scopes: Mapped[JsonList]
    agent_id: Mapped[uuid.UUID | None] = mapped_column(ForeignKey("agents.id", ondelete="CASCADE"))
    created_by: Mapped[uuid.UUID | None] = mapped_column(ForeignKey("users.id", ondelete="SET NULL"))
    expires_at: Mapped[datetime | None]
    revoked_at: Mapped[datetime | None]
    last_used_at: Mapped[datetime | None]
    created_at: Mapped[datetime] = _now()


class Tool(TenantMixin, Base):
    __tablename__ = "tools"
    __table_args__ = (
        UniqueConstraint("workspace_id", "name", name="uq_tools_workspace_name"),
        _enum("category", *CATEGORIES), _enum("risk", *SEVERITIES),
        CheckConstraint("timeout_ms BETWEEN 50 AND 60000", name="timeout_ms"),
    )  # fmt: skip
    id: Mapped[uuid.UUID] = _pk()
    name: Mapped[str] = mapped_column(String(128))
    description: Mapped[str] = mapped_column(String(1000), default="")
    category: Mapped[str] = mapped_column(String(32))
    risk: Mapped[str] = mapped_column(String(16))
    handler: Mapped[str] = mapped_column(String(64))
    input_schema: Mapped[Json]
    output_schema: Mapped[Json | None]
    required_permissions: Mapped[JsonList] = mapped_column(default=list)
    environments: Mapped[JsonList] = mapped_column(default=lambda: list(ENVIRONMENTS))
    allowed_hosts: Mapped[JsonList] = mapped_column(default=list)
    timeout_ms: Mapped[int] = mapped_column(Integer, default=5000)
    max_output_bytes: Mapped[int] = mapped_column(Integer, default=65536)
    requires_approval: Mapped[bool] = mapped_column(Boolean, default=False)
    inspect_output: Mapped[bool] = mapped_column(Boolean, default=True)
    enabled: Mapped[bool] = mapped_column(Boolean, default=True)
    # Bumped on every change so an approval cannot outlive the definition it was granted for.
    revision: Mapped[int] = mapped_column(Integer, default=1)
    created_at: Mapped[datetime] = _now()


class AgentTool(TenantMixin, Base):
    __tablename__ = "agent_tools"
    agent_id: Mapped[uuid.UUID] = mapped_column(ForeignKey("agents.id", ondelete="CASCADE"), primary_key=True)
    tool_id: Mapped[uuid.UUID] = mapped_column(ForeignKey("tools.id", ondelete="CASCADE"), primary_key=True)
    permissions: Mapped[JsonList] = mapped_column(default=list)
    created_at: Mapped[datetime] = _now()


class Policy(TenantMixin, Base):
    __tablename__ = "policies"
    __table_args__ = (
        UniqueConstraint("workspace_id", "name", name="uq_policies_workspace_name"),
        _enum("status", "draft", "active", "inactive"),
    )
    id: Mapped[uuid.UUID] = _pk()
    name: Mapped[str] = mapped_column(String(120))
    description: Mapped[str] = mapped_column(String(1000), default="")
    status: Mapped[str] = mapped_column(String(16), default="draft")
    active_version: Mapped[int | None]
    latest_version: Mapped[int] = mapped_column(Integer, default=1)
    # Applies to every agent in the workspace, now and in future.
    applies_to_all: Mapped[bool] = mapped_column(Boolean, default=False)
    created_at: Mapped[datetime] = _now()
    updated_at: Mapped[datetime] = mapped_column(server_default=func.now(), onupdate=func.now())


class PolicyVersion(TenantMixin, Base):
    __tablename__ = "policy_versions"
    __table_args__ = (UniqueConstraint("policy_id", "version", name="uq_policy_versions_version"),)
    id: Mapped[uuid.UUID] = _pk()
    policy_id: Mapped[uuid.UUID] = mapped_column(ForeignKey("policies.id", ondelete="CASCADE"))
    version: Mapped[int]
    source: Mapped[str] = mapped_column(Text)
    document: Mapped[Json]
    note: Mapped[str] = mapped_column(String(300), default="")
    created_by: Mapped[uuid.UUID | None] = mapped_column(ForeignKey("users.id", ondelete="SET NULL"))
    created_at: Mapped[datetime] = _now()


class AgentPolicy(TenantMixin, Base):
    __tablename__ = "agent_policies"
    agent_id: Mapped[uuid.UUID] = mapped_column(ForeignKey("agents.id", ondelete="CASCADE"), primary_key=True)
    policy_id: Mapped[uuid.UUID] = mapped_column(
        ForeignKey("policies.id", ondelete="CASCADE"), primary_key=True
    )
    created_at: Mapped[datetime] = _now()


class AgentSession(TenantMixin, Base):
    __tablename__ = "agent_sessions"
    __table_args__ = (UniqueConstraint("agent_id", "external_id", name="uq_agent_sessions_external"),)
    id: Mapped[uuid.UUID] = _pk()
    agent_id: Mapped[uuid.UUID] = mapped_column(ForeignKey("agents.id", ondelete="CASCADE"))
    external_id: Mapped[str] = mapped_column(String(128))
    created_at: Mapped[datetime] = _now()


class GatewayRequest(TenantMixin, Base):
    __tablename__ = "gateway_requests"
    __table_args__ = (
        Index("ix_gateway_requests_ws_created", "workspace_id", text("created_at DESC"), text("id DESC")),
        Index("ix_gateway_requests_agent_created", "agent_id", text("created_at DESC")),
        Index("uq_gateway_requests_idempotency", "agent_id", "idempotency_key", unique=True,
              postgresql_where=text("idempotency_key IS NOT NULL")),
        _enum("decision", *DECISIONS), _enum("mode", "evaluate", "execute"),
        _enum("status", "decided", "pending_approval", "executing", "completed", "failed", "timed_out"),
    )  # fmt: skip
    id: Mapped[uuid.UUID] = _pk()
    agent_id: Mapped[uuid.UUID | None] = mapped_column(ForeignKey("agents.id", ondelete="SET NULL"))
    agent_name: Mapped[str] = mapped_column(String(120))
    tool_id: Mapped[uuid.UUID | None] = mapped_column(ForeignKey("tools.id", ondelete="SET NULL"))
    tool_name: Mapped[str] = mapped_column(String(128))
    session_id: Mapped[str | None] = mapped_column(String(128))
    correlation_id: Mapped[str] = mapped_column(String(64))
    environment: Mapped[str] = mapped_column(String(16))
    mode: Mapped[str] = mapped_column(String(16))
    decision: Mapped[str] = mapped_column(String(20))
    status: Mapped[str] = mapped_column(String(20))
    reason: Mapped[str] = mapped_column(String(500))
    risk_score: Mapped[float] = mapped_column(Float)
    risk_level: Mapped[str] = mapped_column(String(16))
    risk: Mapped[Json]
    matched_policies: Mapped[JsonList] = mapped_column(default=list)
    arguments_redacted: Mapped[Json]
    output_redacted: Mapped[Any | None] = mapped_column(JSONB)
    error: Mapped[str | None] = mapped_column(String(300))
    detector_version: Mapped[str | None] = mapped_column(String(120))
    # Time spent deciding and recording, excluding the tool itself.
    gateway_ms: Mapped[float] = mapped_column(Float)
    tool_ms: Mapped[float | None] = mapped_column(Float)
    tokens: Mapped[int] = mapped_column(Integer, default=0)
    idempotency_key: Mapped[str | None] = mapped_column(String(128))
    fingerprint: Mapped[str] = mapped_column(String(64))
    approval_id: Mapped[uuid.UUID | None]
    created_at: Mapped[datetime] = _now()


class ExecutionTrace(TenantMixin, Base):
    """One row per request; stages are always read together, so they stay one document."""

    __tablename__ = "execution_traces"
    request_id: Mapped[uuid.UUID] = mapped_column(
        ForeignKey("gateway_requests.id", ondelete="CASCADE"), primary_key=True
    )
    stages: Mapped[JsonList]
    created_at: Mapped[datetime] = _now()


class SecurityFinding(TenantMixin, Base):
    __tablename__ = "security_findings"
    __table_args__ = (
        Index("ix_security_findings_ws_created", "workspace_id", text("created_at DESC"), text("id DESC")),
        Index("ix_security_findings_request", "request_id"), _enum("severity", *SEVERITIES),
    )  # fmt: skip
    id: Mapped[uuid.UUID] = _pk()
    request_id: Mapped[uuid.UUID] = mapped_column(ForeignKey("gateway_requests.id", ondelete="CASCADE"))
    agent_id: Mapped[uuid.UUID | None] = mapped_column(ForeignKey("agents.id", ondelete="SET NULL"))
    category: Mapped[str] = mapped_column(String(48))
    detector: Mapped[str] = mapped_column(String(48))
    detector_version: Mapped[str] = mapped_column(String(120))
    rule: Mapped[str] = mapped_column(String(64))
    severity: Mapped[str] = mapped_column(String(16))
    confidence: Mapped[float] = mapped_column(Float)
    message: Mapped[str] = mapped_column(String(300))
    location: Mapped[str] = mapped_column(String(300))
    details: Mapped[Json]
    created_at: Mapped[datetime] = _now()


class Approval(TenantMixin, Base):
    __tablename__ = "approvals"
    __table_args__ = (
        Index("ix_approvals_ws_status", "workspace_id", "status", text("created_at DESC")),
        UniqueConstraint("request_id", name="uq_approvals_request"),
        _enum("status", "pending", "clarification_requested", "approved", "rejected", "expired", "consumed"),
    )  # fmt: skip
    id: Mapped[uuid.UUID] = _pk()
    request_id: Mapped[uuid.UUID] = mapped_column(ForeignKey("gateway_requests.id", ondelete="CASCADE"))
    agent_id: Mapped[uuid.UUID] = mapped_column(ForeignKey("agents.id", ondelete="CASCADE"))
    tool_id: Mapped[uuid.UUID] = mapped_column(ForeignKey("tools.id", ondelete="CASCADE"))
    status: Mapped[str] = mapped_column(String(32), default="pending")
    # HMAC over workspace, agent, tool revision, arguments, environment, policy versions and expiry.
    binding: Mapped[str] = mapped_column(String(64))
    reasons: Mapped[JsonList] = mapped_column(default=list)
    thread: Mapped[JsonList] = mapped_column(default=list)
    requested_by: Mapped[uuid.UUID | None] = mapped_column(ForeignKey("users.id", ondelete="SET NULL"))
    decided_by: Mapped[uuid.UUID | None] = mapped_column(ForeignKey("users.id", ondelete="SET NULL"))
    decided_at: Mapped[datetime | None]
    consumed_at: Mapped[datetime | None]
    expires_at: Mapped[datetime]
    created_at: Mapped[datetime] = _now()


class AuditHead(TenantMixin, Base):
    __tablename__ = "audit_heads"
    # A real primary key: append_audit relies on it to keep one chain per workspace.
    workspace_id: Mapped[uuid.UUID] = mapped_column(
        ForeignKey("workspaces.id", ondelete="CASCADE"), primary_key=True
    )
    seq: Mapped[int] = mapped_column(BigInteger, default=0)
    hash: Mapped[str] = mapped_column(String(64))
    # Retention moves the chain's starting point forward; verification resumes from here.
    pruned_seq: Mapped[int] = mapped_column(BigInteger, default=0)
    pruned_hash: Mapped[str] = mapped_column(String(64))


class AuditOutbox(TenantMixin, Base):
    """Committed events waiting to join the chain. The runtime role reaches it only through functions."""

    __tablename__ = "audit_outbox"
    __table_args__ = (Index("ix_audit_outbox_workspace", "workspace_id", "id"),)
    id: Mapped[int] = mapped_column(BigInteger, Identity(always=True), primary_key=True)
    event_id: Mapped[uuid.UUID]
    body: Mapped[str] = mapped_column(Text)


class AuditEvent(TenantMixin, Base):
    """Written only by database functions."""

    __tablename__ = "audit_events"
    __table_args__ = (
        UniqueConstraint("workspace_id", "seq", name="uq_audit_events_seq"),
        Index("ix_audit_events_ws_action", "workspace_id", "action"),
        Index("ix_audit_events_request", "request_id"),
    )
    id: Mapped[uuid.UUID] = _pk()
    seq: Mapped[int] = mapped_column(BigInteger)
    action: Mapped[str] = mapped_column(String(64))
    request_id: Mapped[uuid.UUID | None]
    agent_id: Mapped[uuid.UUID | None]
    decision: Mapped[str | None] = mapped_column(String(20))
    # Canonical JSON: exactly what is hashed.
    body: Mapped[str] = mapped_column(Text)
    prev_hash: Mapped[str] = mapped_column(String(64))
    hash: Mapped[str] = mapped_column(String(64))
    created_at: Mapped[datetime]


class Incident(TenantMixin, Base):
    __tablename__ = "incidents"
    __table_args__ = (
        Index("ix_incidents_ws_last", "workspace_id", text("last_seen_at DESC")),
        Index("uq_incidents_open_group", "workspace_id", "agent_id", "tool_name", "category", unique=True,
              postgresql_where=text("status IN ('open', 'investigating')")),
        _enum("severity", *SEVERITIES), _enum("status", "open", "investigating", "resolved", "false_positive"),
    )  # fmt: skip
    id: Mapped[uuid.UUID] = _pk()
    title: Mapped[str] = mapped_column(String(200))
    severity: Mapped[str] = mapped_column(String(16))
    status: Mapped[str] = mapped_column(String(20), default="open")
    category: Mapped[str] = mapped_column(String(48))
    agent_id: Mapped[uuid.UUID | None] = mapped_column(ForeignKey("agents.id", ondelete="SET NULL"))
    tool_name: Mapped[str] = mapped_column(String(128))
    event_count: Mapped[int] = mapped_column(Integer, default=1)
    assigned_to: Mapped[uuid.UUID | None] = mapped_column(ForeignKey("users.id", ondelete="SET NULL"))
    resolution_notes: Mapped[str] = mapped_column(String(4000), default="")
    first_seen_at: Mapped[datetime] = _now()
    last_seen_at: Mapped[datetime] = _now()


class IncidentEvent(TenantMixin, Base):
    __tablename__ = "incident_events"
    incident_id: Mapped[uuid.UUID] = mapped_column(
        ForeignKey("incidents.id", ondelete="CASCADE"), primary_key=True
    )
    request_id: Mapped[uuid.UUID] = mapped_column(
        ForeignKey("gateway_requests.id", ondelete="CASCADE"), primary_key=True
    )
    created_at: Mapped[datetime] = _now()


class SensitiveToken(TenantMixin, Base):
    """Encrypted originals behind reversible tokens. Exists only for workspaces that opted in."""

    __tablename__ = "sensitive_tokens"
    token: Mapped[str] = mapped_column(String(80), primary_key=True)
    type: Mapped[str] = mapped_column(String(32))
    ciphertext: Mapped[str] = mapped_column(Text)
    expires_at: Mapped[datetime]
    created_at: Mapped[datetime] = _now()


class BenchmarkRun(TenantMixin, Base):
    __tablename__ = "benchmark_runs"
    __table_args__ = (
        Index("ix_benchmark_runs_ws_created", "workspace_id", text("created_at DESC")),
        _enum("status", "queued", "running", "completed", "failed"),
    )
    id: Mapped[uuid.UUID] = _pk()
    name: Mapped[str] = mapped_column(String(160))
    kind: Mapped[str] = mapped_column(String(32))
    status: Mapped[str] = mapped_column(String(16), default="queued")
    config: Mapped[Json] = mapped_column(default=dict)
    environment: Mapped[Json] = mapped_column(default=dict)
    error: Mapped[str | None] = mapped_column(String(300))
    started_at: Mapped[datetime | None]
    finished_at: Mapped[datetime | None]
    created_at: Mapped[datetime] = _now()


class BenchmarkResult(TenantMixin, Base):
    __tablename__ = "benchmark_results"
    __table_args__ = (UniqueConstraint("run_id", "variant", name="uq_benchmark_results_variant"),)
    id: Mapped[uuid.UUID] = _pk()
    run_id: Mapped[uuid.UUID] = mapped_column(ForeignKey("benchmark_runs.id", ondelete="CASCADE"))
    variant: Mapped[str] = mapped_column(String(80))
    metrics: Mapped[Json]
    created_at: Mapped[datetime] = _now()


class UsageRecord(TenantMixin, Base):
    """Daily per-agent rollup maintained by the worker."""

    __tablename__ = "usage_records"
    agent_id: Mapped[uuid.UUID] = mapped_column(ForeignKey("agents.id", ondelete="CASCADE"), primary_key=True)
    day: Mapped[Any] = mapped_column(Date, primary_key=True)
    requests: Mapped[int] = mapped_column(Integer, default=0)
    blocked: Mapped[int] = mapped_column(Integer, default=0)
    executed: Mapped[int] = mapped_column(Integer, default=0)
    tokens: Mapped[int] = mapped_column(BigInteger, default=0)
    tool_ms: Mapped[float] = mapped_column(Float, default=0)


class DemoObject(TenantMixin, Base):
    """State behind the safe demonstration tools: synthetic rows and undelivered emails."""

    __tablename__ = "demo_objects"
    __table_args__ = (Index("ix_demo_objects_lookup", "workspace_id", "resource"),)
    id: Mapped[uuid.UUID] = _pk()
    resource: Mapped[str] = mapped_column(String(64))
    data: Mapped[Json]
    created_at: Mapped[datetime] = _now()
