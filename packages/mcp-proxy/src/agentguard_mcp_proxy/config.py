"""Proxy configuration: which upstream servers exist and exactly which of their tools are exposed."""

from __future__ import annotations

import os
import re
from pathlib import Path

import yaml
from pydantic import BaseModel, ConfigDict, Field, model_validator


class Upstream(BaseModel):
    model_config = ConfigDict(extra="forbid")

    name: str = Field(pattern=r"^[A-Za-z0-9_-]{1,32}$")
    command: str | None = None
    args: list[str] = Field(default_factory=list)
    # The upstream process gets only these variables, never the proxy's own environment or API key.
    env: dict[str, str] = Field(default_factory=dict)
    cwd: str | None = None
    url: str | None = None
    tools: list[str] = Field(
        min_length=1, description="Upstream tools to expose; everything else stays hidden"
    )

    @model_validator(mode="after")
    def _transport(self) -> Upstream:
        if (self.command is None) == (self.url is None):
            raise ValueError("set exactly one of 'command' and 'url'")
        return self


class ProxyConfig(BaseModel):
    model_config = ConfigDict(extra="forbid")

    endpoint: str = "http://localhost:8000"
    agent_id: str
    api_key_env: str = "AGENTGUARD_API_KEY"
    call_timeout_s: float = Field(default=30, gt=0, le=600)
    wait_for_approval_s: float = Field(default=0, ge=0, le=900)
    upstreams: list[Upstream] = Field(min_length=1)

    @model_validator(mode="after")
    def _unique(self) -> ProxyConfig:
        names = [u.name for u in self.upstreams]
        if len(names) != len(set(names)):
            raise ValueError("upstream names must be unique")
        return self

    @property
    def api_key(self) -> str:
        key = os.environ.get(self.api_key_env, "")
        if not key:
            raise ValueError(f"environment variable {self.api_key_env} is not set")
        return key


def load(path: Path) -> ProxyConfig:
    """Read YAML, substituting ``${VAR}`` from the environment. Unset variables are an error."""

    def sub(m: re.Match[str]) -> str:
        if m.group(1) not in os.environ:
            raise ValueError(f"environment variable {m.group(1)} is not set")
        return os.environ[m.group(1)]

    return ProxyConfig.model_validate(yaml.safe_load(re.sub(r"\$\{(\w+)\}", sub, path.read_text())))
