"""Background jobs. Each one is safe to run twice: expiry, retention and rollups are idempotent."""

from __future__ import annotations

import asyncio
import logging
import uuid
from datetime import UTC, datetime, timedelta
from typing import Any

from agentguard_bench.suites import run_suite
from agentguard_gateway.crypto import keyed_digest
from agentguard_gateway.db import Database
from agentguard_gateway.models import (
    Approval,
    AuditHead,
    BenchmarkResult,
    BenchmarkRun,
    GatewayRequest,
    SensitiveToken,
    UsageRecord,
    UserSession,
    Workspace,
)
from agentguard_gateway.services import audit
from agentguard_gateway.workspace_settings import WorkspaceSettings
from sqlalchemy import case, delete, func, select, text, update
from sqlalchemy.dialects.postgresql import insert

log = logging.getLogger("agentguard.worker")
Ctx = dict[str, Any]


async def expire_approvals(ctx: Ctx) -> int:
    """Close overdue approvals. The gateway already refuses them; this keeps the lists honest."""
    db: Database = ctx["db"]
    async with db.session(unscoped=True) as s:
        rows = (
            await s.execute(
                update(Approval)
                .where(
                    Approval.status.in_(["pending", "clarification_requested", "approved"]),
                    Approval.expires_at <= datetime.now(UTC),
                )
                .values(status="expired")
                .returning(Approval.id, Approval.workspace_id, Approval.request_id, Approval.agent_id)
                .execution_options(synchronize_session=False)
            )
        ).all()
        await s.execute(
            update(GatewayRequest)
            .where(GatewayRequest.id.in_([r.request_id for r in rows]))
            .values(status="decided")
        )
        for r in sorted(rows, key=lambda r: str(r.workspace_id)):  # stable lock order across workers
            await audit.append(
                s, r.workspace_id, "approval.expired", actor="system:worker", request_id=r.request_id,
                agent_id=r.agent_id, approval_id=str(r.id),
            )  # fmt: skip
        await s.commit()
    return len(rows)


async def close_interrupted(ctx: Ctx) -> int:
    """A gateway that died mid-execution leaves a request 'executing'. Its outcome is unknown."""
    db: Database = ctx["db"]
    async with db.session(unscoped=True) as s:
        rows = (
            await s.execute(
                update(GatewayRequest)
                .where(
                    GatewayRequest.status == "executing",
                    GatewayRequest.created_at < datetime.now(UTC) - timedelta(minutes=5),
                )
                .values(status="failed", error="interrupted: the outcome of this execution is unknown")
                .returning(GatewayRequest.id, GatewayRequest.workspace_id, GatewayRequest.agent_id)
                .execution_options(synchronize_session=False)
            )
        ).all()
        for r in sorted(rows, key=lambda r: str(r.workspace_id)):
            await audit.append(
                s,
                r.workspace_id,
                "gateway.interrupted",
                actor="system:worker",
                request_id=r.id,
                agent_id=r.agent_id,
            )
        await s.commit()
    return len(rows)


async def roll_up_usage(ctx: Ctx) -> int:
    """Recompute today's and yesterday's per-agent totals from the request log."""
    db: Database = ctx["db"]
    day = func.date(func.timezone("UTC", GatewayRequest.created_at))
    since = datetime.now(UTC).replace(hour=0, minute=0, second=0, microsecond=0) - timedelta(days=1)
    async with db.session(unscoped=True) as s:
        rows = (
            await s.execute(
                select(
                    GatewayRequest.workspace_id, GatewayRequest.agent_id, day.label("day"), func.count().label("requests"),
                    func.count(case((GatewayRequest.decision == "block", 1))).label("blocked"),
                    func.count(case((GatewayRequest.status == "completed", 1))).label("executed"),
                    func.coalesce(func.sum(GatewayRequest.tokens), 0).label("tokens"),
                    func.coalesce(func.sum(GatewayRequest.tool_ms), 0).label("tool_ms"),
                )
                .where(GatewayRequest.created_at >= since, GatewayRequest.agent_id.is_not(None))
                .group_by(GatewayRequest.workspace_id, GatewayRequest.agent_id, day)
            )
        ).mappings().all()  # fmt: skip
        if rows:
            stmt = insert(UsageRecord).values([dict(r) for r in rows])
            cols = ("requests", "blocked", "executed", "tokens", "tool_ms")
            await s.execute(
                stmt.on_conflict_do_update(
                    constraint="pk_usage_records", set_={c: stmt.excluded[c] for c in cols}
                )
            )
            await s.commit()
    return len(rows)


async def enforce_retention(ctx: Ctx) -> dict[str, int]:
    db: Database = ctx["db"]
    now = datetime.now(UTC)
    removed = {"requests": 0, "audit": 0}
    async with db.session(unscoped=True) as s:
        await s.execute(delete(SensitiveToken).where(SensitiveToken.expires_at <= now))
        await s.execute(delete(UserSession).where(UserSession.refresh_expires_at <= now))
        workspaces = [
            (w.id, WorkspaceSettings.model_validate(w.settings)) for w in await s.scalars(select(Workspace))
        ]
        await s.commit()
        for ws, cfg in workspaces:
            old = delete(GatewayRequest).where(
                GatewayRequest.workspace_id == ws, GatewayRequest.created_at < now - timedelta(days=cfg.request_retention_days)
            )  # fmt: skip
            removed["requests"] += (await s.execute(old)).rowcount  # type: ignore[attr-defined]
            cut = now - timedelta(days=cfg.audit_retention_days)
            n = await s.scalar(text("SELECT prune_audit(:ws, :before)"), {"ws": ws, "before": cut})
            removed["audit"] += n or 0
            await s.commit()
    return removed


async def seal_leftover_audit(ctx: Ctx) -> int:
    """Seal events that a gateway committed but could not seal before it stopped."""
    db: Database = ctx["db"]
    async with db.session(unscoped=True) as s:
        n = await s.scalar(text("SELECT seal_all_audit()"))
        await s.commit()
    return n or 0


async def anchor_audit_heads(ctx: Ctx) -> int:
    """Log signed chain heads. Shipped off-host, they expose a rewritten audit table."""
    db: Database = ctx["db"]
    async with db.session(unscoped=True) as s:
        heads = list(await s.scalars(select(AuditHead)))
    for h in heads:
        signature = keyed_digest("audit-anchor", [str(h.workspace_id), h.seq, h.hash])
        log.info(
            "audit_anchor workspace=%s seq=%d hash=%s signature=%s", h.workspace_id, h.seq, h.hash, signature
        )
    return len(heads)


async def run_benchmark(ctx: Ctx, *, run_id: str, workspace_id: str) -> None:
    db: Database = ctx["db"]
    ws, rid = uuid.UUID(workspace_id), uuid.UUID(run_id)
    async with db.session(ws) as s:
        run = await s.scalar(select(BenchmarkRun).where(BenchmarkRun.id == rid))
        if run is None or run.status not in {"queued", "running"}:
            return
        run.status, run.started_at = "running", datetime.now(UTC)
        await s.commit()
        try:
            report = await asyncio.to_thread(run_suite, run.kind, ctx["settings"].opa_url)
            run.config = run.config | report["config"]
            run.environment = report["environment"]
            await s.execute(delete(BenchmarkResult).where(BenchmarkResult.run_id == rid))
            s.add_all(BenchmarkResult(run_id=rid, variant=k, metrics=v) for k, v in report["results"].items())
            run.status = "completed"
        except Exception as exc:
            log.exception("benchmark failed")
            run.status, run.error = "failed", f"{type(exc).__name__}: evaluation did not complete"
        run.finished_at = datetime.now(UTC)
        await s.commit()
