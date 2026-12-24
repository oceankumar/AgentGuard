"""Explainable risk scoring.

Signals combine as ``1 - prod(1 - weight * value)``: bounded, monotonic and independent of order.
The score ranks requests by observable signals. It is not a calibrated probability of attack.
"""

from __future__ import annotations

import hashlib
import json
from collections.abc import Sequence
from enum import StrEnum

from pydantic import BaseModel, Field, field_validator, model_validator

from agentguard_security.types import Environment, Finding, Severity, ToolCategory

ENGINE = "risk-1.0.0"

DEFAULT_WEIGHTS: dict[str, float] = {
    "tool_sensitivity": 0.35,
    "environment": 0.10,
    "injection_confidence": 0.85,
    "sensitive_data": 0.50,
    "request_frequency": 0.25,
    "resource_consumption": 0.15,
    "security_history": 0.30,
    "policy_violation": 0.60,
}
_TOOL_RISK = {Severity.LOW: 0.1, Severity.MEDIUM: 0.4, Severity.HIGH: 0.75, Severity.CRITICAL: 1.0}
_CATEGORY_RISK = {
    ToolCategory.READ_ONLY: 0.0, ToolCategory.DATABASE: 0.3, ToolCategory.FILE: 0.3,
    ToolCategory.HTTP: 0.4, ToolCategory.EMAIL: 0.5, ToolCategory.CUSTOM: 0.3,
    ToolCategory.CODE_EXECUTION: 1.0, ToolCategory.ADMINISTRATIVE: 0.9,
}  # fmt: skip
_SENSITIVE = {Severity.LOW: 0.1, Severity.MEDIUM: 0.45, Severity.HIGH: 0.75, Severity.CRITICAL: 1.0}


class RiskLevel(StrEnum):
    LOW = "low"
    MEDIUM = "medium"
    HIGH = "high"
    CRITICAL = "critical"


class RiskConfig(BaseModel):
    weights: dict[str, float] = Field(default_factory=dict)
    medium: float = Field(default=0.3, gt=0, lt=1)
    high: float = Field(default=0.6, gt=0, lt=1)
    critical: float = Field(default=0.85, gt=0, lt=1)

    @field_validator("weights")
    @classmethod
    def _valid(cls, v: dict[str, float]) -> dict[str, float]:
        if unknown := set(v) - set(DEFAULT_WEIGHTS):
            raise ValueError(f"unknown risk signals: {sorted(unknown)}")
        if any(not 0 <= w <= 1 for w in v.values()):
            raise ValueError("weights must be between 0 and 1")
        return v

    @model_validator(mode="after")
    def _ordered(self) -> RiskConfig:
        if not self.medium < self.high < self.critical:
            raise ValueError("risk levels must satisfy medium < high < critical")
        return self

    @property
    def version(self) -> str:
        """Changes whenever the effective configuration does, so old scores stay interpretable."""
        blob = json.dumps(self.model_dump(mode="json"), sort_keys=True)
        return f"{ENGINE}+{hashlib.sha256(blob.encode()).hexdigest()[:8]}"

    def level(self, score: float) -> RiskLevel:
        if score >= self.critical:
            return RiskLevel.CRITICAL
        if score >= self.high:
            return RiskLevel.HIGH
        return RiskLevel.MEDIUM if score >= self.medium else RiskLevel.LOW


class RiskInputs(BaseModel):
    tool_risk: Severity
    tool_category: ToolCategory
    environment: Environment
    injection_confidence: float = 0.0
    findings: Sequence[Finding] = ()
    requests_last_minute: int = 0
    requests_per_minute_limit: int = 60
    budget_used: float = 0.0
    recent_blocks: int = 0
    policy_violation: bool = False


class Contribution(BaseModel):
    signal: str
    value: float
    weight: float
    contribution: float
    explanation: str


class RiskAssessment(BaseModel):
    score: float
    level: RiskLevel
    version: str
    contributions: list[Contribution]


def assess(inp: RiskInputs, config: RiskConfig | None = None) -> RiskAssessment:
    cfg = config or RiskConfig()
    weights = DEFAULT_WEIGHTS | cfg.weights
    sensitive = [f for f in inp.findings if f.category == "sensitive_data"]
    rate = inp.requests_last_minute / max(1, inp.requests_per_minute_limit)
    signals: dict[str, tuple[float, str]] = {
        "tool_sensitivity": (
            max(_TOOL_RISK[inp.tool_risk], _CATEGORY_RISK[inp.tool_category]),
            f"{inp.tool_risk.value}-risk {inp.tool_category.value} tool",
        ),
        "environment": (
            {Environment.DEVELOPMENT: 0.0, Environment.STAGING: 0.4, Environment.PRODUCTION: 1.0}[inp.environment],
            f"{inp.environment.value} environment",
        ),
        "injection_confidence": (
            inp.injection_confidence, f"injection detector confidence {inp.injection_confidence:.2f}",
        ),
        "sensitive_data": (
            max((_SENSITIVE[f.severity] for f in sensitive), default=0.0),
            f"{len(sensitive)} sensitive data finding(s)",
        ),
        "request_frequency": (
            max(0.0, min(1.0, (rate - 0.5) * 2)), f"{rate:.0%} of the per-minute request limit",
        ),
        "resource_consumption": (
            max(0.0, min(1.0, (inp.budget_used - 0.5) * 2)), f"{inp.budget_used:.0%} of the daily budget",
        ),
        "security_history": (
            min(1.0, inp.recent_blocks / 5), f"{inp.recent_blocks} blocked request(s) in the last hour",
        ),
        "policy_violation": (float(inp.policy_violation), "request violates an assigned policy"),
    }  # fmt: skip
    rest = 1.0
    contributions = []
    for name, (value, why) in signals.items():
        c = weights[name] * value
        rest *= 1 - c
        if c > 0:
            contributions.append(Contribution(
                signal=name, value=round(value, 4), weight=weights[name], contribution=round(c, 4), explanation=why,
            ))  # fmt: skip
    score = round(1 - rest, 4)
    contributions.sort(key=lambda c: -c.contribution)
    return RiskAssessment(
        score=score, level=cfg.level(score), version=cfg.version, contributions=contributions
    )
