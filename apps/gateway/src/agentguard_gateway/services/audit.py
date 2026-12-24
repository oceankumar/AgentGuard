"""Append-only, hash-chained audit log.

Each workspace has its own chain: ``hash = sha256(prev_hash | seq | body)``. Only database functions
write it; the runtime role has no other access. Configuration changes use ``append``. Requests use
``enqueue`` and a :class:`Sealer`, because they are too frequent to queue for the chain one by one. The chain makes tampering *evident*, not impossible: whoever can rewrite the whole
table can also recompute it, so anchor the head hash somewhere else (see docs/audit-log.md).
"""

from __future__ import annotations

import asyncio
import hashlib
import json
import logging
import uuid
from datetime import UTC, datetime
from typing import Any
from weakref import WeakValueDictionary

from sqlalchemy import select, text
from sqlalchemy.ext.asyncio import AsyncSession

from agentguard_gateway.crypto import canonical
from agentguard_gateway.db import Database
from agentguard_gateway.models import AuditEvent, AuditHead

log = logging.getLogger(__name__)
GENESIS = "0" * 64
_APPEND = text("SELECT append_audit(:ws, :id, :body)")
_ENQUEUE = text("SELECT enqueue_audit(:ws, :id, :body)")
_SEAL = text("SELECT seal_audit(:ws)")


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


async def enqueue(db: AsyncSession, workspace_id: uuid.UUID, action: str, **event: Any) -> None:
    """Add an event to the current transaction without locking the chain.

    It commits together with what it describes. Seal it with :class:`Sealer` before acting on it.
    """
    await db.flush()
    await db.execute(_ENQUEUE, {"ws": workspace_id, "id": uuid.uuid4(), "body": _event(action, **event)})


class Sealer:
    """Moves committed events from the outbox into the hash chain, many requests per transaction.

    The chain is strictly ordered, so sealing takes turns. Requests that arrive while one batch is
    being sealed share the next one, which keeps the cost per request falling as load rises.
    """

    def __init__(self, database: Database) -> None:
        self._db = database
        self._next: dict[uuid.UUID, asyncio.Task[None]] = {}
        self._locks: WeakValueDictionary[uuid.UUID, asyncio.Lock] = WeakValueDictionary()

    def _join(self, ws: uuid.UUID) -> asyncio.Task[None]:
        task = self._next.get(ws)
        if task is None:
            task = self._next[ws] = asyncio.create_task(self._run(ws))
        return task

    async def seal(self, ws: uuid.UUID) -> None:
        """Return once everything this caller has committed is part of the chain, or raise."""
        # Shielded: one disconnecting client must not cancel the batch for the others.
        await asyncio.shield(self._join(ws))

    def seal_soon(self, ws: uuid.UUID) -> None:
        """For events nothing depends on any more. The worker picks up whatever this misses."""
        self._join(ws).add_done_callback(_log_failure)

    async def _run(self, ws: uuid.UUID) -> None:
        async with self._locks.setdefault(ws, asyncio.Lock()):
            # From here on, new callers may have committed too late for this batch.
            del self._next[ws]
            async with self._db.session(ws) as s:
                while (await s.scalar(_SEAL, {"ws": ws}) or 0) >= 1000:
                    await s.commit()
                await s.commit()


def _log_failure(task: asyncio.Task[None]) -> None:
    if not task.cancelled() and (exc := task.exception()):
        log.warning("audit sealing failed, leaving it to the worker: %s", type(exc).__name__)


async def seal_now(db: AsyncSession) -> None:
    """Seal the bound workspace's waiting events, so that a reader sees everything up to now."""
    await db.execute(_SEAL, {"ws": db.info["workspace_id"]})
    await db.commit()


def chain_hash(prev: str, seq: int, body: str) -> str:
    return hashlib.sha256(f"{prev}|{seq}|{body}".encode()).hexdigest()


async def verify(db: AsyncSession) -> dict[str, Any]:
    """Recompute the bound workspace's chain and report the first inconsistency, if any."""
    await seal_now(db)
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
