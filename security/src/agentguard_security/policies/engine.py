"""Open Policy Agent client.

Policies travel with each query, so OPA holds no tenant state and can never serve a stale bundle.
Anything other than a well-formed answer raises :class:`PolicyUnavailable`; callers must deny.
"""

from __future__ import annotations

import time
from typing import Any

import httpx
from pydantic import BaseModel, ValidationError

from agentguard_security.types import Decision

EXPECTED_ENGINE = "policy-1.0.0"


class PolicyUnavailable(RuntimeError):
    """The policy engine could not produce a trustworthy decision."""


class PolicyMatch(BaseModel):
    policy_id: str
    policy_name: str
    version: int
    rule_id: str
    action: Decision
    reason: str


class PolicyResult(BaseModel):
    engine: str
    decision: Decision
    matched: list[PolicyMatch]
    deferred: bool


class OpaEngine:
    def __init__(self, url: str, timeout_s: float = 1.0, client: httpx.AsyncClient | None = None) -> None:
        self._http = client or httpx.AsyncClient(
            base_url=url, timeout=timeout_s,
            limits=httpx.Limits(max_connections=100, max_keepalive_connections=50),
        )  # fmt: skip

    async def evaluate(
        self,
        *,
        policies: list[dict[str, Any]],
        request: dict[str, Any],
        signals: dict[str, Any] | None,
        usage: dict[str, int] | None = None,
        now_ns: int | None = None,
    ) -> PolicyResult:
        body = {
            "input": {
                "policies": policies, "request": request, "signals": signals,
                "usage": usage or {}, "now_ns": now_ns or time.time_ns(),
            }
        }  # fmt: skip
        try:
            r = await self._http.post("/v1/data/agentguard/policy/result", json=body)
            r.raise_for_status()
            result = PolicyResult.model_validate(r.json()["result"])
        except (httpx.HTTPError, KeyError, ValueError, ValidationError) as exc:
            raise PolicyUnavailable(type(exc).__name__) from exc
        if result.engine != EXPECTED_ENGINE:
            raise PolicyUnavailable(f"unexpected policy module {result.engine}")
        return result

    async def healthy(self) -> bool:
        try:
            await self.evaluate(policies=[], request={}, signals=None)
        except PolicyUnavailable:
            return False
        return True

    async def aclose(self) -> None:
        await self._http.aclose()
