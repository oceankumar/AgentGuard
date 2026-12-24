"""The enforcement path. Everything that can cause a tool to run goes through :class:`Pipeline`.

Order matters: the decision and its audit record are committed *before* any tool runs, so a
failure at any earlier point leaves the action unexecuted.
"""

from __future__ import annotations

import asyncio
import json
import logging
import secrets
import time
import uuid
from collections.abc import Iterator
from contextlib import contextmanager
from dataclasses import dataclass, field
from datetime import UTC, datetime, timedelta
from typing import Any, Literal

from agentguard_security.policies.engine import PolicyMatch, PolicyUnavailable
from agentguard_security.policies.models import PolicyDocument
from agentguard_security.redaction.sensitive import (
    DEFAULT_HANDLING,
    Handling,
    Match,
    SensitiveDataDetector,
    mask,
)
from agentguard_security.risk.engine import RiskAssessment, RiskInputs, assess
from agentguard_security.types import Decision, Environment, Finding, Severity, ToolCategory
from opentelemetry import trace
from redis.exceptions import RedisError
from sqlalchemy import case, or_, select, text, update
from sqlalchemy.dialects.postgresql import insert
from sqlalchemy.exc import IntegrityError
from sqlalchemy.ext.asyncio import AsyncSession

from agentguard_gateway import telemetry
from agentguard_gateway.auth import Principal
from agentguard_gateway.crypto import encrypt, keyed_digest, same
from agentguard_gateway.errors import ApiError, conflict, forbidden, not_found
from agentguard_gateway.models import (
    SEVERITIES,
    Agent,
    AgentPolicy,
    AgentSession,
    AgentTool,
    Approval,
    ExecutionTrace,
    GatewayRequest,
    Incident,
    IncidentEvent,
    Policy,
    PolicyVersion,
    SecurityFinding,
    SensitiveToken,
    Tool,
)  # fmt: skip
from agentguard_gateway.schemas import (
    ActionRequest,
    ApprovalRef,
    GatewayResponse,
    OutputReport,
    OutputVerdict,
)
from agentguard_gateway.services import audit, events
from agentguard_gateway.services.handlers import (
    EXTERNAL,
    HANDLERS,
    ToolContext,
    ToolError,
    host_allowed,
)
from agentguard_gateway.services.limits import Usage, record_block, record_request
from agentguard_gateway.services.validation import destinations, validate
from agentguard_gateway.state import AppState

log = logging.getLogger(__name__)
tracer = trace.get_tracer("agentguard.gateway")

# Never stored or shown in clear, whatever a workspace configures.
ALWAYS_MASK = frozenset(t for t, h in DEFAULT_HANDLING.items() if h in {Handling.BLOCK, Handling.MASK})
_MAX_STORED = 2000
_INCIDENT_CATEGORIES = {
    "prompt_injection", "indirect_prompt_injection", "sensitive_data", "policy_violation", "unauthorized_action",
}  # fmt: skip


def _shorten(v: Any) -> Any:
    if isinstance(v, str):
        return v if len(v) <= _MAX_STORED else v[:_MAX_STORED] + f"… [{len(v) - _MAX_STORED} more characters]"
    if isinstance(v, dict):
        return {k: _shorten(x) for k, x in list(v.items())[:200]}
    if isinstance(v, list):
        return [_shorten(x) for x in v[:200]]
    return v


@dataclass(slots=True)
class Stages:
    items: list[dict[str, Any]] = field(default_factory=list)

    @contextmanager
    def run(self, name: str) -> Iterator[dict[str, Any]]:
        detail: dict[str, Any] = {}
        t0 = time.perf_counter()
        status = "ok"
        with tracer.start_as_current_span(f"gateway.{name}"):
            try:
                yield detail
            except Exception:
                status = "error"
                raise
            finally:
                ms = (time.perf_counter() - t0) * 1000
                telemetry.STAGE.labels(name).observe(ms / 1000)
                status = detail.pop("status", status)
                self.items.append(
                    {"stage": name, "status": status, "duration_ms": round(ms, 3), "detail": detail}
                )

    def skip(self, name: str, why: str) -> None:
        self.items.append({"stage": name, "status": "skipped", "duration_ms": 0, "detail": {"reason": why}})


@dataclass(slots=True)
class Resolved:
    agent: Agent
    tool: Tool | None
    grant: AgentTool | None
    policies: list[dict[str, Any]]


@dataclass(slots=True)
class Verdict:
    decision: Decision = Decision.ALLOW
    reasons: list[str] = field(default_factory=list)
    matched: list[PolicyMatch] = field(default_factory=list)
    findings: list[Finding] = field(default_factory=list)
    redact: set[str] = field(default_factory=set)
    violation: bool = False

    def apply(self, decision: Decision, reason: str) -> None:
        """Restrictions accumulate; the headline reason comes from the strictest one."""
        if decision is Decision.ALLOW:
            return
        if decision.rank > self.decision.rank:
            self.reasons.insert(0, reason)
        elif reason not in self.reasons:
            self.reasons.append(reason)
        self.decision = Decision.strictest(self.decision, decision)


class Pipeline:
    def __init__(
        self, state: AppState, principal: Principal, db: AsyncSession, started: float, correlation_id: str
    ) -> None:
        self.state = state
        self.p = principal
        self.db = db
        self.started = started
        self.correlation_id = correlation_id
        self.sensitive = SensitiveDataDetector(principal.settings.sensitive)
        self.stages = Stages()
        self._tokens: list[SensitiveToken] = []

    # --- entry points ---------------------------------------------------------------------------

    async def run(
        self, req: ActionRequest, mode: Literal["evaluate", "execute"], idempotency_key: str | None
    ) -> GatewayResponse:
        self.stages.items.append({
            "stage": "authentication", "status": "ok", "detail": {"actor": self.p.actor.split(":")[0]},
            "duration_ms": round((time.perf_counter() - self.started) * 1000, 3),
        })  # fmt: skip
        with self.stages.run("resolution") as d:
            r = await self._resolve(req)
            d["policies"] = len(r.policies)
        agent, tool = r.agent, r.tool
        fingerprint = keyed_digest(
            "request", [str(agent.id), req.tool, req.arguments, mode, str(req.approval_id)]
        )
        if idempotency_key and (replay := await self._replay(agent.id, idempotency_key, fingerprint)):
            return replay

        usage = await record_request(self.state.redis, agent.id, req.context.tokens_used)
        if usage.last_minute > agent.rate_limit_per_minute:
            telemetry.RATE_LIMITED.inc()
            raise ApiError(429, "rate_limited", "Agent exceeded its per-minute request limit",
                           headers={"Retry-After": str(60 - int(time.time()) % 60)})  # fmt: skip

        verdict = Verdict()
        with self.stages.run("authorization") as d:
            self._authorize(req, r, usage, verdict)
            d["result"] = verdict.reasons[0] if verdict.reasons else "permitted"
            d["status"] = "blocked" if verdict.violation else "ok"
        deferred = False
        if verdict.violation:
            self.stages.skip("policy", "already denied")
        else:
            deferred = await self._policy(req, r, usage, verdict, None)
        injection = 0.0
        detector_version = None
        if verdict.decision is Decision.BLOCK or tool is None:
            self.stages.skip("inspection", "already denied")
        else:
            injection, detector_version = await self._inspect(req, tool, verdict)

        risk = self._risk(r, usage, verdict, injection)
        if deferred and verdict.decision is not Decision.BLOCK:
            await self._policy(req, r, usage, verdict, {
                "risk_score": risk.score, "injection_confidence": injection,
                "sensitive_types": sorted({f.metadata["type"] for f in verdict.findings if f.category == "sensitive_data"}),
            })  # fmt: skip
            risk = self._risk(r, usage, verdict, injection)
        with self.stages.run("risk_decision") as d:
            if risk.score >= agent.risk_threshold:
                verdict.apply(
                    Decision.REQUIRE_APPROVAL,
                    f"risk score {risk.score:.2f} reaches the agent's threshold of {agent.risk_threshold:.2f}",
                )
            if tool and tool.requires_approval:
                verdict.apply(Decision.REQUIRE_APPROVAL, "tool always requires approval")
            d |= {
                "risk_score": risk.score,
                "level": risk.level.value,
                "decision": verdict.decision.value,
                "risk_version": risk.version,
                "status": {Decision.BLOCK: "blocked", Decision.REQUIRE_APPROVAL: "flagged"}.get(
                    verdict.decision, "ok"
                ),
            }
        return await self._commit(req, r, mode, verdict, risk, detector_version, fingerprint, idempotency_key)

    # --- resolution -----------------------------------------------------------------------------

    async def _resolve(self, req: ActionRequest) -> Resolved:
        try:
            match: Any = or_(Agent.id == uuid.UUID(req.agent_id), Agent.slug == req.agent_id)
        except ValueError:
            match = Agent.slug == req.agent_id
        agent = await self.db.scalar(select(Agent).where(match))
        if agent is None:
            raise not_found("Agent")
        if self.p.agent_id and self.p.agent_id != agent.id:
            raise forbidden("This API key is bound to a different agent")
        row = (
            await self.db.execute(
                select(Tool, AgentTool)
                .outerjoin(AgentTool, (AgentTool.tool_id == Tool.id) & (AgentTool.agent_id == agent.id))
                .where(Tool.name == req.tool)
            )
        ).one_or_none()
        compiled = await load_policies(self.db, agent.id)
        return Resolved(agent, row[0] if row else None, row[1] if row else None, compiled)

    async def _replay(self, agent_id: uuid.UUID, key: str, fingerprint: str) -> GatewayResponse | None:
        prior = await self.db.scalar(
            select(GatewayRequest).where(
                GatewayRequest.agent_id == agent_id, GatewayRequest.idempotency_key == key
            )
        )
        if prior is None:
            return None
        if not same(prior.fingerprint, fingerprint):
            raise conflict("idempotency_mismatch", "This idempotency key was used for a different request")
        if prior.status == "executing":
            raise conflict("in_progress", "The original request is still executing")
        return await load_response(self.db, prior, replayed=True)

    # --- decision stages ------------------------------------------------------------------------

    def _authorize(self, req: ActionRequest, r: Resolved, usage: Usage, v: Verdict) -> None:
        agent, tool = r.agent, r.tool

        def deny(
            rule: str,
            message: str,
            category: str = "unauthorized_action",
            sev: Severity = Severity.HIGH,
            **meta: Any,
        ) -> None:
            v.apply(Decision.BLOCK, message)
            v.violation = True
            v.findings.append(Finding(
                category=category, detector="authorization", detector_version="authorization-1.0.0", rule=rule,
                severity=sev, confidence=1.0, message=message[:300], metadata=meta,
            ))  # fmt: skip

        if agent.status != "active":
            return deny("agent_suspended", "agent is suspended")
        if tool is None:
            return deny("unknown_tool", "tool is not registered")
        if not tool.enabled:
            return deny("tool_disabled", "tool is disabled")
        if r.grant is None:
            return deny("tool_not_permitted", "agent is not permitted to use this tool")
        if missing := set(tool.required_permissions) - set(r.grant.permissions):
            return deny(
                "missing_permission", f"agent lacks required permission: {', '.join(sorted(missing))}"
            )
        if req.context.environment and req.context.environment.value != agent.environment:
            return deny(
                "environment_mismatch",
                f"request claims {req.context.environment.value} but the agent is registered for {agent.environment}",
            )
        if agent.environment not in tool.environments:
            return deny("tool_environment", f"tool is not available in {agent.environment}")
        if problems := validate(tool.input_schema, req.arguments):
            return deny(
                "invalid_arguments",
                "arguments do not match the tool's schema",
                "invalid_request",
                Severity.LOW,
                errors=problems,
            )
        if tool.allowed_hosts or tool.category == "http":
            outside = [
                h for h in destinations(req.arguments) if not host_allowed(h, tuple(tool.allowed_hosts))
            ]
            if outside:
                return deny(
                    "destination_not_allowed", "destination is not in the tool's allowlist", hosts=outside[:5]
                )
        if agent.daily_request_limit is not None and usage.today > agent.daily_request_limit:
            return deny(
                "daily_limit", "agent reached its daily request limit", "budget_exceeded", Severity.MEDIUM
            )
        if agent.daily_token_budget is not None and usage.tokens_today > agent.daily_token_budget:
            return deny(
                "token_budget", "agent exhausted its daily token budget", "budget_exceeded", Severity.MEDIUM
            )
        return None

    async def _policy(
        self, req: ActionRequest, r: Resolved, usage: Usage, v: Verdict, signals: dict[str, Any] | None
    ) -> bool:
        with self.stages.run("policy" if signals is None else "policy_signals") as d:
            if not r.policies:
                d["result"] = "no policies assigned"
                return False
            assert r.tool is not None
            try:
                res = await self.state.opa.evaluate(
                    policies=r.policies,
                    request={
                        "tool": req.tool, "category": r.tool.category, "environment": r.agent.environment,
                        "arguments": req.arguments, "destinations": destinations(req.arguments),
                    },
                    signals=signals, usage=usage.counts,
                )  # fmt: skip
            except PolicyUnavailable as exc:
                log.error("policy engine unavailable: %s", exc)
                telemetry.FAIL_CLOSED.labels("policy_engine").inc()
                v.apply(Decision.BLOCK, "policy engine is unavailable, so the request was denied")
                v.findings.append(Finding(
                    category="system", detector="policy", detector_version="opa", rule="policy_engine_unavailable",
                    severity=Severity.HIGH, confidence=1.0, message="Failed closed: no policy decision",
                ))  # fmt: skip
                d["status"] = "error"
                return False
            seen = {(m.policy_id, m.rule_id) for m in v.matched}
            for m in res.matched:
                if (m.policy_id, m.rule_id) in seen:
                    continue
                v.matched.append(m)
                v.apply(m.action, f"{m.policy_name}: {m.reason}")
                if m.action is Decision.REDACT:
                    v.redact |= set(DEFAULT_HANDLING)
                if m.action is Decision.BLOCK:
                    v.violation = True
                    v.findings.append(Finding(
                        category="policy_violation", detector="policy", detector_version=res.engine, rule=m.rule_id,
                        severity=Severity.HIGH, confidence=1.0, message=f"{m.policy_name}: {m.reason}"[:300],
                        metadata={"policy_id": m.policy_id, "policy_version": m.version},
                    ))  # fmt: skip
            d |= {"decision": res.decision.value, "matched": len(res.matched), "deferred": res.deferred}
            if v.violation:
                d["status"] = "blocked"
            return res.deferred

    async def _inspect(self, req: ActionRequest, tool: Tool, v: Verdict) -> tuple[float, str]:
        cfg = self.p.settings.injection
        with self.stages.run("inspection") as d:
            found = self.sensitive.inspect(req.arguments)
            v.findings += found
            for f in found:
                kind = str(f.metadata["type"])
                handling = self.sensitive.config.action_for(kind)
                label = kind.replace("_", " ")
                if handling is Handling.BLOCK:
                    v.apply(Decision.BLOCK, f"arguments contain a protected value ({label})")
                elif handling is Handling.REQUIRE_APPROVAL:
                    v.apply(Decision.REQUIRE_APPROVAL, f"arguments contain sensitive data ({label})")
                elif handling in {Handling.MASK, Handling.TOKENIZE}:
                    v.redact.add(kind)
                    v.apply(Decision.REDACT, f"{label} is redacted before the tool runs")
            res = await self.state.injection.detect(
                req.arguments, config=cfg, untrusted=req.context.untrusted_content, tool_name=req.tool,
                tool_category=ToolCategory(tool.category),
            )  # fmt: skip
            v.findings += res.findings
            if cfg.enabled and cfg.mode != "monitor" and res.confidence >= cfg.threshold:
                hard = cfg.mode == "block" or res.confidence >= cfg.block_threshold
                v.apply(Decision.BLOCK if hard else Decision.REQUIRE_APPROVAL,
                        f"possible prompt injection (confidence {res.confidence:.2f})")  # fmt: skip
            if res.llm_failed and cfg.llm_failure == "require_approval":
                v.apply(Decision.REQUIRE_APPROVAL, "ambiguous content could not be checked by the LLM judge")
            telemetry.DETECTOR.observe(res.elapsed_ms / 1000)
            d |= {
                "injection_confidence": round(res.confidence, 4), "layers": {k: round(x, 4) for k, x in res.layers.items()},
                "sensitive_findings": len(found), "detector_ms": round(res.elapsed_ms, 3),
                "status": "flagged" if v.findings else "ok",
            }  # fmt: skip
            return res.confidence, self.state.injection.version

    def _risk(self, r: Resolved, usage: Usage, v: Verdict, injection: float) -> RiskAssessment:
        a, t = r.agent, r.tool
        used = [usage.today / a.daily_request_limit if a.daily_request_limit else 0.0,
                usage.tokens_today / a.daily_token_budget if a.daily_token_budget else 0.0]  # fmt: skip
        return assess(RiskInputs(
            tool_risk=Severity(t.risk) if t else Severity.CRITICAL,
            tool_category=ToolCategory(t.category) if t else ToolCategory.CUSTOM,
            environment=Environment(a.environment), injection_confidence=injection, findings=v.findings,
            requests_last_minute=usage.last_minute, requests_per_minute_limit=a.rate_limit_per_minute,
            budget_used=max(used), recent_blocks=usage.recent_blocks, policy_violation=v.violation,
        ), self.p.settings.risk)  # fmt: skip

    # --- persistence and execution --------------------------------------------------------------

    def _stored(self, value: Any) -> Any:
        """A form of ``value`` that is safe to persist, stream and show to reviewers."""
        cfg = self.sensitive.config
        types = ALWAYS_MASK | {t for t in DEFAULT_HANDLING if cfg.action_for(t) is not Handling.ALLOW}
        return _shorten(self.sensitive.redact_value(value, frozenset(types)))

    def _redact_for_use(self, value: Any, types: set[str]) -> Any:
        cfg = self.sensitive.config
        issued: dict[str, str] = {}

        def replace(m: Match, original: str) -> str:
            if cfg.action_for(m.type) is not Handling.TOKENIZE:
                return mask(m, original)
            if original not in issued:
                issued[original] = f"tok_{m.type}_{secrets.token_urlsafe(16)}"
                self._tokens.append(SensitiveToken(
                    token=issued[original], type=m.type, ciphertext=encrypt(original),
                    expires_at=datetime.now(UTC) + timedelta(days=1),
                ))  # fmt: skip
            return issued[original]

        return self.sensitive.redact_value(value, frozenset(types), replace)

    def _binding(self, req: ActionRequest, r: Resolved, mode: str, expires_at: datetime) -> str:
        assert r.tool is not None
        return keyed_digest("approval", {
            "workspace": str(self.p.workspace_id), "agent": str(r.agent.id), "environment": r.agent.environment,
            "tool": f"{r.tool.id}@{r.tool.revision}", "mode": mode, "arguments": req.arguments,
            "policies": sorted(f"{p['id']}@{p['version']}" for p in r.policies), "expires": expires_at.isoformat(),
        })  # fmt: skip

    async def _redeem(self, req: ActionRequest, r: Resolved, mode: str) -> Approval:
        """Atomically consume an approval, or refuse with a precise reason."""
        now = datetime.now(UTC)
        agent_id = r.agent.id  # rollback expires ORM state
        a = await self.db.scalar(select(Approval).where(Approval.id == req.approval_id))
        problem = None
        if a is None or a.agent_id != r.agent.id:
            problem = "approval does not exist for this agent"
        elif a.expires_at <= now or a.status == "expired":
            problem = "approval has expired"
        elif a.status != "approved":
            problem = {"consumed": "approval was already used", "rejected": "approval was rejected"}.get(
                a.status, "request has not been approved"
            )
        elif not same(a.binding, self._binding(req, r, mode, a.expires_at)):
            problem = "the request, tool or policies changed after approval"
        else:
            used = await self.db.execute(
                update(Approval).where(Approval.id == a.id, Approval.status == "approved", Approval.expires_at > now)
                .values(status="consumed", consumed_at=now).execution_options(synchronize_session=False)
            )  # fmt: skip
            if used.rowcount != 1:  # type: ignore[attr-defined]
                problem = "approval was already used"
        if problem or a is None:
            await self.db.rollback()
            await audit.append(self.db, self.p.workspace_id, "approval.use_refused", actor=self.p.actor,
                               agent_id=agent_id, approval_id=str(req.approval_id), reason=problem)  # fmt: skip
            await self.db.commit()
            raise conflict("approval_invalid", (problem or "").capitalize())
        await self.db.execute(
            update(GatewayRequest).where(GatewayRequest.id == a.request_id).values(status="decided")
            .execution_options(synchronize_session=False)
        )  # fmt: skip
        return a

    async def _commit(
        self, req: ActionRequest, r: Resolved, mode: Literal["evaluate", "execute"], v: Verdict, risk: RiskAssessment,
        detector_version: str | None, fingerprint: str, idempotency_key: str | None,
    ) -> GatewayResponse:  # fmt: skip
        agent, tool = r.agent, r.tool
        rid = uuid.uuid4()
        approval: Approval | None = None
        if req.approval_id and v.decision is not Decision.BLOCK:
            # Approval lifts the approval requirement only. Blocks and redaction still apply.
            approval = await self._redeem(req, r, mode)
            v.decision = Decision.REDACT if v.redact else Decision.ALLOW
            v.reasons.insert(0, "approved by a reviewer")
        runnable = v.decision in {Decision.ALLOW, Decision.REDACT}
        if mode == "execute" and tool and tool.handler == EXTERNAL and runnable:
            raise ApiError(
                422,
                "external_tool",
                "This tool runs in your process: call /gateway/evaluate, then report its output",
            )
        effective = (
            self._redact_for_use(req.arguments, v.redact) if v.decision is Decision.REDACT else req.arguments
        )
        will_run = runnable and mode == "execute"
        status = (
            "executing"
            if will_run
            else "pending_approval"
            if v.decision is Decision.REQUIRE_APPROVAL
            else "decided"
        )
        reason = "; ".join(v.reasons)[:500] or "no policy or detector objected"
        row = GatewayRequest(
            id=rid, agent_id=agent.id, agent_name=agent.name, tool_id=tool.id if tool else None, tool_name=req.tool,
            session_id=req.session_id, correlation_id=self.correlation_id, environment=agent.environment, mode=mode,
            decision=v.decision.value, status=status, reason=reason, risk_score=risk.score, risk_level=risk.level.value,
            risk=risk.model_dump(mode="json"), matched_policies=[m.model_dump(mode="json") for m in v.matched],
            arguments_redacted=self._stored(req.arguments), detector_version=detector_version,
            tokens=req.context.tokens_used, idempotency_key=idempotency_key, fingerprint=fingerprint,
            approval_id=approval.id if approval else None, gateway_ms=0, workspace_id=self.p.workspace_id,
        )  # fmt: skip
        ref: ApprovalRef | None = None
        audit_started = time.perf_counter()
        with self.stages.run("audit") as d:
            row.gateway_ms = round((time.perf_counter() - self.started) * 1000, 3)
            self.db.add(row)
            try:
                await self.db.flush()
            except IntegrityError as exc:
                await self.db.rollback()
                if idempotency_key and "idempotency" in str(exc.orig):
                    raise conflict(
                        "in_progress", "Another request with this idempotency key is being processed"
                    ) from exc
                raise
            self._add_findings(rid, agent.id, v.findings)
            self.db.add_all(self._tokens)
            if req.session_id:
                await self.db.execute(
                    insert(AgentSession).values(id=uuid.uuid4(), workspace_id=self.p.workspace_id, agent_id=agent.id, external_id=req.session_id)
                    .on_conflict_do_nothing(constraint="uq_agent_sessions_external")
                )  # fmt: skip
            if status == "pending_approval":
                assert tool is not None
                expires = datetime.now(UTC) + timedelta(seconds=self.state.settings.approval_ttl_s)
                pending = Approval(
                    id=uuid.uuid4(), request_id=rid, agent_id=agent.id, tool_id=tool.id, reasons=v.reasons, status="pending",
                    binding=self._binding(req, r, mode, expires), expires_at=expires, requested_by=self.p.user_id, thread=[],
                )  # fmt: skip
                self.db.add(pending)
                ref = ApprovalRef(id=pending.id, status="pending", expires_at=expires)
            # The stored trace commits together with the audit event, so if it exists, so does the event.
            audited = {
                "stage": "audit",
                "status": "ok",
                "duration_ms": round((time.perf_counter() - audit_started) * 1000, 3),
                "detail": {"recorded": "in the same transaction as the decision"},
            }
            trace_row = ExecutionTrace(request_id=rid, stages=[*self.stages.items, audited])
            self.db.add(trace_row)
            await self._incident(rid, agent, req.tool, v)
            await audit.enqueue(
                self.db, self.p.workspace_id, "gateway.decision", actor=self.p.actor, request_id=rid, agent_id=agent.id,
                decision=v.decision.value, tool=req.tool, mode=mode, reason=reason, risk_score=risk.score,
                risk_version=risk.version, detector_version=detector_version, gateway_ms=row.gateway_ms,
                policy_versions=[f"{m.policy_id}@{m.version}" for m in v.matched],
                approval_id=str(approval.id) if approval else str(ref.id) if ref else None,
                findings=[{"category": f.category, "rule": f.rule, "severity": f.severity.value} for f in v.findings[:20]],
            )  # fmt: skip
            await self.db.commit()
            # Nothing may run, and nobody is told anything, before the event is part of the chain.
            await self.state.sealer.seal(self.p.workspace_id)
            d["recorded"] = "in the same transaction as the decision"
        if v.decision is Decision.BLOCK:
            try:
                await record_block(self.state.redis, agent.id)
            except (RedisError, OSError):
                log.warning("block counter not updated")

        resp = GatewayResponse(
            request_id=rid, decision=v.decision, status=status, reason=reason, risk_score=risk.score,
            risk_level=risk.level.value, risk=risk, matched_policies=v.matched, findings=v.findings, approval=ref,
            redacted_arguments=effective if v.decision is Decision.REDACT else None, processing_time_ms=0,
        )  # fmt: skip
        if will_run and tool:
            await self._execute(tool, effective, row, trace_row, resp)
        total = (time.perf_counter() - self.started) * 1000
        resp.processing_time_ms = round(total - (resp.tool_time_ms or 0), 3)
        telemetry.DECISIONS.labels(v.decision.value, mode).inc()
        telemetry.OVERHEAD.labels(mode).observe(resp.processing_time_ms / 1000)
        await events.publish(self.state.redis, self.p.workspace_id, "request", summary(row, resp))
        return resp

    def _add_findings(self, rid: uuid.UUID, agent_id: uuid.UUID | None, findings: list[Finding]) -> None:
        self.db.add_all(
            SecurityFinding(
                request_id=rid, agent_id=agent_id, category=f.category, detector=f.detector,
                detector_version=f.detector_version[:120], rule=f.rule[:64], severity=f.severity.value,
                confidence=f.confidence, message=f.message[:300], location=f.location[:300], details=f.metadata,
            )
            for f in findings
        )  # fmt: skip

    async def _incident(self, rid: uuid.UUID, agent: Agent, tool_name: str, v: Verdict) -> None:
        rank = {s: i for i, s in enumerate(SEVERITIES)}
        # Anything that changed the outcome counts; low-severity evidence on allowed calls does not.
        relevant = [
            f for f in v.findings
            if f.category in _INCIDENT_CATEGORIES and (v.decision is Decision.BLOCK or rank[f.severity.value] >= 2)
        ]  # fmt: skip
        if not relevant:
            return
        top = max(relevant, key=lambda f: rank[f.severity.value])
        order = case({s: i for i, s in enumerate(SEVERITIES)}, value=Incident.severity)
        stmt = insert(Incident).values(
            id=uuid.uuid4(), workspace_id=self.p.workspace_id, category=top.category, severity=top.severity.value,
            title=f"{top.category.replace('_', ' ').capitalize()} on {tool_name}"[:200], agent_id=agent.id,
            tool_name=tool_name, status="open", event_count=1, resolution_notes="",
        )  # fmt: skip
        iid = await self.db.scalar(
            stmt.on_conflict_do_update(
                index_elements=["workspace_id", "agent_id", "tool_name", "category"],
                index_where=text("status IN ('open', 'investigating')"),
                set_={
                    "event_count": Incident.event_count + 1, "last_seen_at": datetime.now(UTC),
                    "severity": case((order < rank[top.severity.value], top.severity.value), else_=Incident.severity),
                },
            ).returning(Incident.id)
        )  # fmt: skip
        self.db.add(IncidentEvent(incident_id=iid, request_id=rid))

    async def _execute(
        self,
        tool: Tool,
        args: dict[str, Any],
        row: GatewayRequest,
        trace_row: ExecutionTrace,
        resp: GatewayResponse,
    ) -> None:
        spec = HANDLERS.get(tool.handler)
        output: Any = None
        error: str | None = None
        status = "completed"
        with self.stages.run("execution") as d:
            t0 = time.perf_counter()
            try:
                if spec is None or spec.run is None:
                    raise ToolError("tool has no executable handler")
                ctx = ToolContext(
                    self.state.db,
                    self.p.workspace_id,
                    tuple(tool.allowed_hosts),
                    tool.max_output_bytes,
                    tool.timeout_ms / 1000,
                )
                async with asyncio.timeout(tool.timeout_ms / 1000):
                    output = await spec.run(ctx, args)
                if len(json.dumps(output, default=str).encode()) > tool.max_output_bytes:
                    raise ToolError("output exceeds the tool's limit")
                if tool.output_schema and validate(tool.output_schema, output):
                    raise ToolError("output does not match the tool's schema")
            except TimeoutError:
                status, error, output = "timed_out", f"tool exceeded its {tool.timeout_ms} ms timeout", None
            except ToolError as exc:
                status, error, output = "failed", str(exc), None
            except Exception as exc:  # a tool bug must not leak internals or leave the request open
                log.exception("tool handler failed")
                status, error, output = "failed", f"tool failed ({type(exc).__name__})", None
            tool_ms = round((time.perf_counter() - t0) * 1000, 3)
            d["status"] = "ok" if status == "completed" else "error"
            if error:
                d["error"] = error
        telemetry.TOOL.labels(tool.category).observe(tool_ms / 1000)
        found: list[Finding] = []
        if output is not None and tool.inspect_output:
            output, found, withheld = await self._inspect_output(output)
            if withheld:
                error = "output withheld: it contains a likely prompt injection"
        elif not tool.inspect_output:
            self.stages.skip("output_inspection", "disabled for this tool")
        resp.status, resp.error, resp.output, resp.tool_time_ms = status, error, output, tool_ms
        resp.findings = [*resp.findings, *found]
        await self._finish(row, trace_row, status, output, error, tool_ms, found)

    async def _inspect_output(self, output: Any) -> tuple[Any, list[Finding], bool]:
        cfg = self.p.settings.injection
        with self.stages.run("output_inspection") as d:
            found = self.sensitive.inspect(output, "output")
            types = {str(f.metadata["type"]) for f in found
                     if self.sensitive.config.action_for(str(f.metadata["type"])) is not Handling.ALLOW}  # fmt: skip
            res = await self.state.injection.detect(
                output, config=cfg, location="output", treat_as_untrusted=True
            )
            withheld = cfg.enabled and cfg.mode != "monitor" and res.confidence >= cfg.block_threshold
            if withheld:
                output = None
            elif types:
                output = self._redact_for_use(output, types)
            d |= {
                "status": "blocked" if withheld else "redacted" if types else "flagged" if res.findings else "ok",
                "injection_confidence": round(res.confidence, 4), "sensitive_findings": len(found),
            }  # fmt: skip
            return output, [*found, *res.findings], withheld

    async def _finish(
        self, row: GatewayRequest, trace_row: ExecutionTrace, status: str, output: Any, error: str | None,
        tool_ms: float, found: list[Finding],
    ) -> None:  # fmt: skip
        row.status, row.error, row.tool_ms = status, error, tool_ms
        row.output_redacted = self._stored(output)
        row.gateway_ms = round((time.perf_counter() - self.started) * 1000 - tool_ms, 3)
        trace_row.stages = list(self.stages.items)
        self._add_findings(row.id, row.agent_id, found)
        self.db.add_all(t for t in self._tokens if t not in self.db)
        await audit.enqueue(
            self.db, self.p.workspace_id, "gateway.execution", actor=self.p.actor, request_id=row.id, agent_id=row.agent_id,
            decision=row.decision, tool=row.tool_name, status=status, error=error, tool_ms=tool_ms,
            findings=[{"category": f.category, "rule": f.rule, "severity": f.severity.value} for f in found[:20]],
        )  # fmt: skip
        await self.db.commit()
        self.state.sealer.seal_soon(self.p.workspace_id)

    async def report_output(self, request_id: uuid.UUID, report: OutputReport) -> OutputVerdict:
        """Inspect what an externally executed tool returned, before the agent sees it."""
        row = await self.db.scalar(
            select(GatewayRequest).where(GatewayRequest.id == request_id).with_for_update()
        )
        if row is None or (self.p.agent_id and self.p.agent_id != row.agent_id):
            raise not_found("Request")
        if row.mode != "evaluate" or row.decision not in {"allow", "redact"} or row.status != "decided":
            raise conflict("not_reportable", "This request does not accept an output report")
        trace_row = await self.db.scalar(
            select(ExecutionTrace).where(ExecutionTrace.request_id == request_id)
        )
        assert trace_row is not None
        before = row.gateway_ms
        self.stages.items = list(trace_row.stages)
        self.stages.items.append({
            "stage": "execution", "status": "error" if report.error else "ok", "duration_ms": report.duration_ms,
            "detail": {"external": True},
        })  # fmt: skip
        found: list[Finding] = []
        output, withheld = report.output, False
        if output is not None:
            output, found, withheld = await self._inspect_output(output)
        error = "output withheld: it contains a likely prompt injection" if withheld else report.error
        await self._finish(row, trace_row, "failed" if report.error else "completed", output, error, 0, found)
        row.tool_ms, row.gateway_ms = report.duration_ms, before
        await self.db.commit()
        return OutputVerdict(request_id=request_id, withheld=withheld, output=output, findings=found)


async def load_policies(db: AsyncSession, agent_id: uuid.UUID) -> list[dict[str, Any]]:
    rows = await db.execute(
        select(Policy.id, PolicyVersion.version, PolicyVersion.document)
        .join(
            PolicyVersion,
            (PolicyVersion.policy_id == Policy.id) & (PolicyVersion.version == Policy.active_version),
        )
        .outerjoin(AgentPolicy, (AgentPolicy.policy_id == Policy.id) & (AgentPolicy.agent_id == agent_id))
        .where(Policy.status == "active", or_(Policy.applies_to_all, AgentPolicy.agent_id.is_not(None)))
        .order_by(Policy.id)
    )
    return [PolicyDocument.model_validate(doc).compile(str(pid), ver) for pid, ver, doc in rows]


def summary(row: GatewayRequest, resp: GatewayResponse) -> dict[str, Any]:
    """The live-monitor payload. Contains no arguments or outputs."""
    return {
        "id": str(row.id), "agent_id": str(row.agent_id), "agent_name": row.agent_name, "tool": row.tool_name,
        "environment": row.environment, "mode": row.mode, "decision": resp.decision.value, "status": resp.status,
        "reason": resp.reason, "risk_score": resp.risk_score, "risk_level": resp.risk_level,
        "findings": len(resp.findings), "categories": sorted({f.category for f in resp.findings}),
        "gateway_ms": resp.processing_time_ms, "tool_ms": resp.tool_time_ms, "created_at": datetime.now(UTC).isoformat(),
        "approval_id": str(resp.approval.id) if resp.approval else None,
    }  # fmt: skip


async def load_response(db: AsyncSession, row: GatewayRequest, *, replayed: bool = False) -> GatewayResponse:
    findings = await db.scalars(
        select(SecurityFinding)
        .where(SecurityFinding.request_id == row.id)
        .order_by(SecurityFinding.created_at)
    )
    a = await db.scalar(select(Approval).where(Approval.request_id == row.id))
    return GatewayResponse(
        request_id=row.id, decision=Decision(row.decision), status=row.status, reason=row.reason, risk_score=row.risk_score,
        risk_level=row.risk_level, risk=RiskAssessment.model_validate(row.risk),
        matched_policies=[PolicyMatch.model_validate(m) for m in row.matched_policies],
        findings=[
            Finding(category=f.category, detector=f.detector, detector_version=f.detector_version, rule=f.rule,
                    severity=Severity(f.severity), confidence=f.confidence, message=f.message, location=f.location, metadata=f.details)
            for f in findings
        ],
        redacted_arguments=row.arguments_redacted if row.decision == "redact" else None, output=row.output_redacted, error=row.error,
        approval=ApprovalRef(id=a.id, status=a.status, expires_at=a.expires_at) if a else None,
        processing_time_ms=row.gateway_ms, tool_time_ms=row.tool_ms, replayed=replayed,
    )  # fmt: skip
