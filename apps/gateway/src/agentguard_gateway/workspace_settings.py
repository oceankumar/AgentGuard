"""Per-workspace security configuration stored in ``workspaces.settings``."""

from __future__ import annotations

from agentguard_security.detectors.injection import InjectionConfig
from agentguard_security.redaction.sensitive import SensitiveConfig
from agentguard_security.risk.engine import RiskConfig
from pydantic import BaseModel, ConfigDict, Field


class WorkspaceSettings(BaseModel):
    model_config = ConfigDict(extra="forbid")

    injection: InjectionConfig = Field(default_factory=InjectionConfig)
    sensitive: SensitiveConfig = Field(default_factory=SensitiveConfig)
    risk: RiskConfig = Field(default_factory=RiskConfig)
    # When true, nobody can approve a request they submitted themselves.
    require_separate_approver: bool = False
    request_retention_days: int = Field(default=90, ge=1, le=3650)
    audit_retention_days: int = Field(default=365, ge=30, le=3650)
