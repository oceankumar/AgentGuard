from __future__ import annotations

from datetime import datetime
from enum import StrEnum
from typing import Any

from pydantic import BaseModel, ConfigDict, Field


class Decision(StrEnum):
    ALLOW = "allow"
    REDACT = "redact"
    REQUIRE_APPROVAL = "require_approval"
    BLOCK = "block"


class _Model(BaseModel):
    # Ignore unknown fields so a newer gateway does not break an older SDK.
    model_config = ConfigDict(extra="ignore", frozen=True)


class Finding(_Model):
    category: str
    detector: str
    rule: str
    severity: str
    confidence: float
    message: str
    location: str = "input"


class PolicyMatch(_Model):
    policy_id: str
    policy_name: str
    version: int
    rule_id: str
    action: Decision
    reason: str


class Approval(_Model):
    id: str
    status: str
    expires_at: datetime


class UntrustedContent(_Model):
    """External text the agent read before proposing an action."""

    source: str
    content: str


class Result(_Model):
    request_id: str
    decision: Decision
    status: str
    reason: str
    risk_score: float
    risk_level: str
    matched_policies: list[PolicyMatch] = Field(default_factory=list)
    findings: list[Finding] = Field(default_factory=list)
    redacted_arguments: dict[str, Any] | None = None
    approval: Approval | None = None
    output: Any = None
    error: str | None = None
    processing_time_ms: float
    tool_time_ms: float | None = None
    replayed: bool = False

    @property
    def allowed(self) -> bool:
        return self.decision in {Decision.ALLOW, Decision.REDACT}


class OutputVerdict(_Model):
    request_id: str
    withheld: bool
    output: Any = None
    findings: list[Finding] = Field(default_factory=list)
