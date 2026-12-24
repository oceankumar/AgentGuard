"""Redis-backed counters. If Redis is down nothing is assumed to be within its limits."""

from __future__ import annotations

import time
import uuid
from dataclasses import dataclass

from agentguard_security.policies.models import WINDOWS
from redis.asyncio import Redis
from redis.exceptions import RedisError

from agentguard_gateway.errors import ApiError


def _unavailable() -> ApiError:
    return ApiError(503, "limits_unavailable", "Usage limits cannot be checked, so the request was refused")


async def enforce_rate(redis: Redis, key: str, limit: int, window_s: int = 60) -> None:
    slot = int(time.time()) // window_s
    name = f"ag:rate:{key}:{slot}"
    try:
        async with redis.pipeline(transaction=False) as p:
            p.incr(name)
            p.expire(name, window_s * 2)
            count = int((await p.execute())[0])
    except (RedisError, OSError) as exc:
        raise _unavailable() from exc
    if count > limit:
        retry = window_s - int(time.time()) % window_s
        raise ApiError(429, "rate_limited", "Too many requests", headers={"Retry-After": str(retry)})


@dataclass(frozen=True, slots=True)
class Usage:
    counts: dict[str, int]
    recent_blocks: int
    tokens_today: int

    @property
    def last_minute(self) -> int:
        return self.counts["60"]

    @property
    def today(self) -> int:
        return self.counts["86400"]


def _k(agent: uuid.UUID, what: str, window: int, now: float) -> str:
    return f"ag:usage:{agent}:{what}:{window}:{int(now) // window}"


async def record_request(redis: Redis, agent: uuid.UUID, tokens: int) -> Usage:
    """Count this request in every fixed window and return the totals, this request included."""
    now = time.time()
    try:
        async with redis.pipeline(transaction=False) as p:
            for w in WINDOWS:
                p.incr(_k(agent, "req", w, now))
                p.expire(_k(agent, "req", w, now), w * 2)
            p.incrby(_k(agent, "tok", 86400, now), tokens)
            p.expire(_k(agent, "tok", 86400, now), 86400 * 2)
            p.get(_k(agent, "blk", 3600, now))
            out = await p.execute()
    except (RedisError, OSError) as exc:
        raise _unavailable() from exc
    n = len(WINDOWS)
    return Usage(
        counts={str(w): int(out[i * 2]) for i, w in enumerate(WINDOWS)},
        tokens_today=int(out[n * 2]), recent_blocks=int(out[n * 2 + 2] or 0),
    )  # fmt: skip


async def record_block(redis: Redis, agent: uuid.UUID) -> None:
    now = time.time()
    async with redis.pipeline(transaction=False) as p:
        p.incr(_k(agent, "blk", 3600, now))
        p.expire(_k(agent, "blk", 3600, now), 7200)
        await p.execute()
