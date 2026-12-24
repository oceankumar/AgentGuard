"""Gateway wire format."""

from __future__ import annotations

import uuid
from datetime import datetime
from typing import Any

from agentguard_security.detectors.injection import UntrustedContent
from agentguard_security.policies.engine import PolicyMatch
from agentguard_security.risk.engine import RiskAssessment
from agentguard_security.types import Decision, Environment, Finding
from pydantic import BaseModel, ConfigDict, Field


class ActionContext(BaseModel):
    model_config = ConfigDict(extra="forbid")

    environment: Environment | None = Field(
        default=None, description="Must match the agent's registered environment when given"
    )
    untrusted_content: list[UntrustedContent] = Field(
        default_factory=list, max_length=20,
        description="External content the agent read before proposing this action",
    )  # fmt: skip
    tokens_used: int = Field(
        default=0, ge=0, le=100_000_000, description="LLM tokens to count against the budget"
    )


class ActionRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    agent_id: str = Field(min_length=1, max_length=64, description="Agent UUID or slug")
    session_id: str | None = Field(default=None, max_length=128)
    tool: str = Field(min_length=1, max_length=128)
    arguments: dict[str, Any] = Field(default_factory=dict)
    context: ActionContext = Field(default_factory=ActionContext)
    approval_id: uuid.UUID | None = Field(default=None, description="Redeems an approved request")


class ApprovalRef(BaseModel):
    id: uuid.UUID
    status: str
    expires_at: datetime


class GatewayResponse(BaseModel):
    request_id: uuid.UUID
    decision: Decision
    status: str
    reason: str
    risk_score: float
    risk_level: str
    risk: RiskAssessment
    matched_policies: list[PolicyMatch]
    findings: list[Finding]
    redacted_arguments: dict[str, Any] | None = Field(
        default=None, description="Present when the decision is 'redact': use these, not the originals"
    )
    approval: ApprovalRef | None = None
    output: Any | None = None
    error: str | None = None
    processing_time_ms: float
    tool_time_ms: float | None = None
    replayed: bool = False


class OutputReport(BaseModel):
    model_config = ConfigDict(extra="forbid")

    output: Any | None = None
    error: str | None = Field(default=None, max_length=300)
    duration_ms: float = Field(default=0, ge=0)


class OutputVerdict(BaseModel):
    request_id: uuid.UUID
    withheld: bool
    output: Any | None
    findings: list[Finding]
