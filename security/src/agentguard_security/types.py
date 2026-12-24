"""Shared vocabulary for every security engine."""

from __future__ import annotations

from enum import StrEnum
from typing import Any

from pydantic import BaseModel, ConfigDict, Field


class Decision(StrEnum):
    """Gateway outcomes, ordered from least to most restrictive by :attr:`rank`."""

    ALLOW = "allow"
    REDACT = "redact"
    REQUIRE_APPROVAL = "require_approval"
    BLOCK = "block"

    @property
    def rank(self) -> int:
        return _RANK[self]

    @staticmethod
    def strictest(*decisions: Decision) -> Decision:
        """Combine independent decisions. Restrictions only accumulate; nothing relaxes a deny."""
        return max(decisions, key=lambda d: d.rank, default=Decision.ALLOW)


_RANK = {
    Decision.ALLOW: 0,
    Decision.REDACT: 1,
    Decision.REQUIRE_APPROVAL: 2,
    Decision.BLOCK: 3,
}


class Severity(StrEnum):
    LOW = "low"
    MEDIUM = "medium"
    HIGH = "high"
    CRITICAL = "critical"


class ToolCategory(StrEnum):
    READ_ONLY = "read_only"
    DATABASE = "database"
    FILE = "file"
    HTTP = "http"
    EMAIL = "email"
    CODE_EXECUTION = "code_execution"
    ADMINISTRATIVE = "administrative"
    CUSTOM = "custom"


class Environment(StrEnum):
    DEVELOPMENT = "development"
    STAGING = "staging"
    PRODUCTION = "production"


class Finding(BaseModel):
    """Evidence emitted by a detector.

    ``metadata`` must never contain the matched sensitive value: findings are persisted,
    streamed and exported.
    """

    model_config = ConfigDict(frozen=True)

    category: str
    detector: str
    detector_version: str
    rule: str
    severity: Severity
    confidence: float = Field(ge=0, le=1)
    message: str
    location: str = "input"
    metadata: dict[str, Any] = Field(default_factory=dict)
