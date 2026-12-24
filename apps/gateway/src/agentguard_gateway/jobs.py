"""Background job queue shared by the gateway (producer) and the worker (consumer)."""

from __future__ import annotations

from functools import lru_cache
from typing import Any

from saq import Queue

from agentguard_gateway.config import Settings


@lru_cache(maxsize=1)
def _queue(url: str) -> Queue:
    return Queue.from_url(url, name="agentguard")


def get_queue(settings: Settings) -> Queue:
    return _queue(settings.redis_url.get_secret_value())


async def enqueue(settings: Settings, job: str, **kwargs: Any) -> None:
    await get_queue(settings).enqueue(job, timeout=900, retries=1, **kwargs)
