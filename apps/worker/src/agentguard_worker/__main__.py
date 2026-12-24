"""``python -m agentguard_worker``: consumes the job queue and runs scheduled maintenance."""

from __future__ import annotations

import asyncio
from typing import Any

from agentguard_gateway import telemetry
from agentguard_gateway.config import get_settings
from agentguard_gateway.db import Database
from agentguard_gateway.jobs import get_queue
from saq import CronJob, Worker

from agentguard_worker import jobs


async def startup(ctx: dict[str, Any]) -> None:
    s = get_settings()
    ctx["settings"] = s
    ctx["db"] = Database(s.database_url.get_secret_value(), pool_size=5, max_overflow=5)


async def shutdown(ctx: dict[str, Any]) -> None:
    await ctx["db"].dispose()


def build() -> Worker[Any]:
    settings = get_settings()
    telemetry.configure(settings)
    return Worker(
        get_queue(settings),
        functions=[jobs.run_benchmark],
        cron_jobs=[
            CronJob(jobs.expire_approvals, cron="* * * * *", timeout=60),
            CronJob(jobs.close_interrupted, cron="* * * * *", timeout=60),
            CronJob(jobs.seal_leftover_audit, cron="* * * * *", timeout=60),
            CronJob(jobs.roll_up_usage, cron="*/5 * * * *", timeout=120),
            CronJob(jobs.anchor_audit_heads, cron="0 * * * *", timeout=60),
            CronJob(jobs.enforce_retention, cron="17 3 * * *", timeout=1800),
        ],
        concurrency=4,
        startup=startup,
        shutdown=shutdown,
    )


if __name__ == "__main__":
    asyncio.run(build().start())
