"""Live monitoring over one capped Redis stream per workspace.

Subscribers pull with their own cursor. A slow client falls behind and is told it missed events;
it never makes the gateway buffer on its behalf.
"""

from __future__ import annotations

import asyncio
import json
import logging
import uuid
from collections.abc import AsyncIterator, Awaitable, Callable
from typing import Any

from redis.asyncio import Redis
from redis.exceptions import RedisError

log = logging.getLogger(__name__)
MAX_EVENTS = 1000
BATCH = 100


def _key(ws: uuid.UUID) -> str:
    return f"ag:events:{ws}"


async def publish(redis: Redis, ws: uuid.UUID, kind: str, data: dict[str, Any]) -> None:
    """Best effort: the database is the record, this is only the live view."""
    try:
        await redis.xadd(
            _key(ws),
            {"kind": kind, "data": json.dumps(data, default=str)},
            maxlen=MAX_EVENTS,
            approximate=True,
        )
    except (RedisError, OSError) as exc:
        log.warning("event publish failed: %s", type(exc).__name__)


def _frame(kind: str, data: str, id_: str | None = None) -> str:
    return (f"id: {id_}\n" if id_ else "") + f"event: {kind}\ndata: {data}\n\n"


def _before(a: str, b: str) -> bool:
    return tuple(map(int, a.split("-"))) < tuple(map(int, b.split("-")))


async def subscribe(
    redis: Redis, ws: uuid.UUID, last_id: str | None, still_allowed: Callable[[], Awaitable[bool]]
) -> AsyncIterator[str]:
    key = _key(ws)
    cursor: str
    if last_id:
        cursor = last_id
        oldest: Any = await redis.xrange(key, count=1)
        if oldest and _before(cursor, oldest[0][0]):
            yield _frame("gap", "{}")
    else:
        newest: Any = await redis.xrevrange(key, count=1)
        cursor = newest[0][0] if newest else "0-0"
    yield "retry: 2000\n" + _frame("ready", "{}")
    loop = asyncio.get_running_loop()
    recheck = loop.time() + 30
    while True:
        # Shorter than the client's socket timeout; also bounds how long a disconnect goes unnoticed.
        got: Any = await redis.xread({key: cursor}, count=BATCH, block=1000)
        if loop.time() >= recheck:
            if not await still_allowed():
                yield _frame("unauthorized", "{}")
                return
            recheck = loop.time() + 30
            yield ": keep-alive\n\n"
        for _, entries in got or []:
            for id_, f in entries:
                cursor = id_
                yield _frame(f["kind"], f["data"], id_)
