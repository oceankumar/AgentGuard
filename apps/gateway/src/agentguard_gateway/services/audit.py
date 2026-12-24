"""Append-only, hash-chained audit log.

Each workspace has its own chain: ``hash = sha256(prev_hash | seq | body)``. ``append_audit`` runs
in the database, holds a short per-workspace lock and is the only write path granted to the
runtime role. The chain makes tampering *evident*, not impossible: whoever can rewrite the whole
table can also recompute it, so anchor the head hash somewhere else (see docs/audit-log.md).
"""

from __future__ import annotations

import asyncio
import hashlib
import json
import uuid
from datetime import UTC, datetime
from typing import Any
from weakref import WeakValueDictionary

from sqlalchemy import select, text
from sqlalchemy.ext.asyncio import AsyncSession

from agentguard_gateway.crypto import canonical
from agentguard_gateway.models import AuditEvent, AuditHead

GENESIS = "0" * 64
_APPEND = text("SELECT append_audit(:ws, :id, :body)")
_NO_WAIT = text("SET LOCAL synchronous_commit TO off")
_FLUSH_WAL = text("SELECT pg_logical_emit_message(false, 'agentguard', '', true)")


_locks: WeakValueDictionary[uuid.UUID, asyncio.Lock] = WeakValueDictionary()


def _event(
    action: str, *, actor: str, request_id: uuid.UUID | None = None, agent_id: uuid.UUID | None = None,
    decision: str | None = None, **details: Any,
) -> str:  # fmt: skip
    return canonical({
        "action": action, "actor": actor, "at": datetime.now(UTC).isoformat(),
        "request_id": str(request_id) if request_id else None,
        "agent_id": str(agent_id) if agent_id else None, "decision": decision, "details": details,
    })  # fmt: skip


async def append(db: AsyncSession, workspace_id: uuid.UUID, action: str, **event: Any) -> None:
    """Add an event to the current transaction. Call last: it locks the chain until commit."""
    await db.flush()
    await db.execute(_APPEND, {"ws": workspace_id, "id": uuid.uuid4(), "body": _event(action, **event)})


async def append_and_commit(db: AsyncSession, workspace_id: uuid.UUID, action: str, **event: Any) -> None:
    """Append and commit for the request path. Returns once the transaction is on disk.

    The chain lock is the one thing all requests of a workspace share, so as little as possible
    happens while it is held:

    * An in-process lock lets one connection per gateway process queue for it, instead of all.
    * The commit does not wait for the disk while holding it. The wait comes afterwards, where
      concurrent requests share one flush. A crash in between loses the transaction, but by then
      nothing has run and nobody has been answered.
    """
    await db.flush()
    await db.execute(_NO_WAIT)
    params = {"ws": workspace_id, "id": uuid.uuid4(), "body": _event(action, **event)}
    async with _locks.setdefault(workspace_id, asyncio.Lock()):
        await db.execute(_APPEND, params)
        await db.commit()
    await db.execute(_FLUSH_WAL)
    await db.commit()


def chain_hash(prev: str, seq: int, body: str) -> str:
    return hashlib.sha256(f"{prev}|{seq}|{body}".encode()).hexdigest()


async def verify(db: AsyncSession) -> dict[str, Any]:
    """Recompute the bound workspace's chain and report the first inconsistency, if any."""
    head = await db.scalar(select(AuditHead))
    if head is None:
        return {"valid": True, "events": 0, "head_seq": 0, "head_hash": GENESIS, "pruned_through": 0}
    prev, expected, checked = head.pruned_hash, head.pruned_seq + 1, 0
    # The head is read first; events appended meanwhile are left for the next verification.
    stream = await db.stream(
        select(AuditEvent).where(AuditEvent.seq <= head.seq).order_by(AuditEvent.seq)
        .execution_options(yield_per=1000)
    )  # fmt: skip
    problem: str | None = None
    async for e in stream.scalars():
        if e.seq != expected:
            problem = f"event {expected} is missing"
        elif e.prev_hash != prev or e.hash != chain_hash(prev, e.seq, e.body):
            problem = f"event {e.seq} was modified"
        elif not _columns_match(e):
            problem = f"event {e.seq} has indexed columns that differ from its signed body"
        if problem:
            break
        prev, expected, checked = e.hash, expected + 1, checked + 1
    if not problem and (expected - 1 != head.seq or prev != head.hash):
        problem = "the chain ends before its recorded head"
    return {
        "valid": problem is None, "problem": problem, "events": checked, "head_seq": head.seq,
        "head_hash": head.hash, "pruned_through": head.pruned_seq,
    }  # fmt: skip


def _columns_match(e: AuditEvent) -> bool:
    b = json.loads(e.body)
    return (
        b["action"] == e.action and b["decision"] == e.decision
        and b["request_id"] == (str(e.request_id) if e.request_id else None)
        and b["agent_id"] == (str(e.agent_id) if e.agent_id else None)
        and datetime.fromisoformat(b["at"]) == e.created_at
    )  # fmt: skip
