"""Policy documents: what a workspace author writes, validated before it can be activated."""

from __future__ import annotations

import re
from typing import Any, Literal
from zoneinfo import ZoneInfo

import yaml
from pydantic import BaseModel, ConfigDict, Field, ValidationError, field_validator, model_validator

from agentguard_security.redaction.sensitive import SENSITIVE_TYPES
from agentguard_security.types import Decision, Environment, ToolCategory

Op = Literal[
    "eq", "ne", "gt", "gte", "lt", "lte", "in", "not_in", "contains", "matches", "exists", "not_exists"
]
_NUMERIC = {"gt", "gte", "lt", "lte"}
Weekday = Literal["mon", "tue", "wed", "thu", "fri", "sat", "sun"]
WINDOWS = (60, 3600, 86400)


class Strict(BaseModel):
    model_config = ConfigDict(extra="forbid")


class ParameterCondition(Strict):
    path: str = Field(min_length=1, max_length=200, pattern=r"^[A-Za-z0-9_\-]+(\.[A-Za-z0-9_\-]+)*$")
    op: Op
    value: Any = None

    @model_validator(mode="after")
    def _shape(self) -> ParameterCondition:
        if self.op in _NUMERIC and (isinstance(self.value, bool) or not isinstance(self.value, int | float)):
            raise ValueError(f"'{self.op}' needs a numeric value")
        if self.op in {"in", "not_in"} and not isinstance(self.value, list):
            raise ValueError(f"'{self.op}' needs a list value")
        if self.op == "matches":
            if not isinstance(self.value, str) or len(self.value) > 500:
                raise ValueError("'matches' needs a regular expression of at most 500 characters")
            if re.search(r"\(\?(?:[=!<]|P=)|\\[1-9]", self.value):
                raise ValueError("lookaround and backreferences are not supported (RE2 syntax)")
            try:
                re.compile(self.value)
            except re.error as exc:
                raise ValueError(f"invalid regular expression: {exc}") from exc
        return self


class DestinationCondition(Strict):
    """Matches when a destination host is in ``in``, or falls outside ``not_in``."""

    in_: list[str] | None = Field(default=None, alias="in", max_length=200)
    not_in: list[str] | None = Field(default=None, max_length=200)
    model_config = ConfigDict(extra="forbid", populate_by_name=True)

    @model_validator(mode="after")
    def _one(self) -> DestinationCondition:
        if (self.in_ is None) == (self.not_in is None):
            raise ValueError("set exactly one of 'in' and 'not_in'")
        return self


class SensitiveCondition(Strict):
    types: list[str] = Field(default_factory=list)

    @field_validator("types")
    @classmethod
    def _known(cls, v: list[str]) -> list[str]:
        if bad := set(v) - set(SENSITIVE_TYPES):
            raise ValueError(f"unknown sensitive data types: {sorted(bad)}")
        return v


class TimeCondition(Strict):
    """Matches outside the given window, e.g. outside business hours."""

    outside_days: list[Weekday] = ["mon", "tue", "wed", "thu", "fri"]
    start: str = Field(default="09:00", pattern=r"^([01]\d|2[0-3]):[0-5]\d$")
    end: str = Field(default="18:00", pattern=r"^([01]\d|2[0-3]):[0-5]\d$")
    timezone: str = "UTC"

    @field_validator("timezone")
    @classmethod
    def _tz(cls, v: str) -> str:
        try:
            ZoneInfo(v)
        except Exception as exc:
            raise ValueError(f"unknown timezone {v!r}") from exc
        return v

    @model_validator(mode="after")
    def _order(self) -> TimeCondition:
        if self.start >= self.end:
            raise ValueError("start must be before end")
        return self


class QuotaCondition(Strict):
    """Matches once the agent has made more than ``max_requests`` calls in the window."""

    max_requests: int = Field(ge=0, le=10_000_000)
    window_seconds: Literal[60, 3600, 86400] = 60


class Conditions(Strict):
    parameters: list[ParameterCondition] = Field(default_factory=list, max_length=20)
    destinations: DestinationCondition | None = None
    sensitive_data: SensitiveCondition | None = None
    risk_score_gte: float | None = Field(default=None, ge=0, le=1)
    injection_confidence_gte: float | None = Field(default=None, ge=0, le=1)
    time: TimeCondition | None = None
    quota: QuotaCondition | None = None

    @property
    def needs_signals(self) -> bool:
        return any(
            c is not None for c in (self.sensitive_data, self.risk_score_gte, self.injection_confidence_gte)
        )


class PolicyRule(Strict):
    id: str | None = Field(default=None, max_length=64, pattern=r"^[A-Za-z0-9_\-]+$")
    tool: str = Field(default="*", min_length=1, max_length=128, pattern=r"^[A-Za-z0-9_.\-*]+$")
    category: ToolCategory | None = None
    action: Decision
    when: Conditions = Field(default_factory=Conditions)
    reason: str | None = Field(default=None, max_length=300)


class PolicyDocument(Strict):
    name: str = Field(min_length=1, max_length=120)
    description: str | None = Field(default=None, max_length=1000)
    environment: Environment | list[Environment] | None = None
    default_action: Decision | None = None
    rules: list[PolicyRule] = Field(default_factory=list, max_length=200)

    @model_validator(mode="after")
    def _ids(self) -> PolicyDocument:
        if not self.rules and self.default_action is None:
            raise ValueError("a policy needs at least one rule or a default_action")
        for i, r in enumerate(self.rules):
            r.id = r.id or f"rule-{i + 1}"
        ids = [r.id for r in self.rules]
        if len(ids) != len(set(ids)):
            raise ValueError("rule ids must be unique within a policy")
        return self

    @property
    def environments(self) -> list[str]:
        e = self.environment
        return [] if e is None else [x.value for x in e] if isinstance(e, list) else [e.value]

    def compile(self, policy_id: str, version: int) -> dict[str, Any]:
        """Produce the fully populated shape the Rego module expects: no key is ever absent."""

        def minutes(hhmm: str) -> int:
            return int(hhmm[:2]) * 60 + int(hhmm[3:])

        rules = []
        for r in self.rules:
            w = r.when.model_dump(mode="json", by_alias=True)
            for p in w["parameters"]:
                p["path"] = p["path"].split(".")
            if w["time"]:
                w["time"] |= {"start": minutes(w["time"]["start"]), "end": minutes(w["time"]["end"])}
            rules.append({
                "id": r.id, "tool": r.tool, "category": r.category.value if r.category else None,
                "action": r.action.value, "reason": r.reason, "when": w, "needs_signals": r.when.needs_signals,
            })  # fmt: skip
        return {
            "id": policy_id, "name": self.name, "version": version, "environments": self.environments,
            "default_action": self.default_action.value if self.default_action else None, "rules": rules,
        }  # fmt: skip


class PolicyError(ValueError):
    """A policy document is malformed. ``errors`` is safe to show to its author."""

    def __init__(self, errors: list[dict[str, str]]) -> None:
        super().__init__("; ".join(f"{e['path']}: {e['message']}" for e in errors))
        self.errors = errors


def parse_policy(source: str | dict[str, Any]) -> PolicyDocument:
    """Parse YAML/JSON text or a mapping. Raises :class:`PolicyError` with field paths."""
    if isinstance(source, str):
        if len(source) > 100_000:
            raise PolicyError([{"path": "$", "message": "policy is too large"}])
        if re.search(r"(?:^|[\s\[,])[&*][A-Za-z0-9_]+\s*(?:$|[\n,\]])", source, re.M):
            # Aliases enable exponential expansion and add nothing here.
            raise PolicyError([{"path": "$", "message": "YAML anchors and aliases are not supported"}])
        try:
            data = yaml.safe_load(source)
        except yaml.YAMLError as exc:
            mark = getattr(exc, "problem_mark", None)
            where = f"line {mark.line + 1}, column {mark.column + 1}" if mark else "$"
            raise PolicyError(
                [{"path": where, "message": getattr(exc, "problem", None) or "invalid YAML"}]
            ) from exc
    else:
        data = source
    if not isinstance(data, dict):
        raise PolicyError([{"path": "$", "message": "policy must be a mapping"}])
    try:
        return PolicyDocument.model_validate(data)
    except ValidationError as exc:
        raise PolicyError([
            {"path": ".".join(map(str, e["loc"])) or "$", "message": e["msg"].removeprefix("Value error, ")}
            for e in exc.errors()
        ]) from exc  # fmt: skip


def dump_policy(doc: PolicyDocument) -> str:
    return yaml.safe_dump(
        doc.model_dump(mode="json", by_alias=True, exclude_none=True, exclude_defaults=True), sort_keys=False
    )
