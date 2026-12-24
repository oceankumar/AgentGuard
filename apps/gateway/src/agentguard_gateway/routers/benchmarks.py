from __future__ import annotations

import csv
import io
import json
import uuid
from datetime import datetime
from typing import Annotated, Any, Literal

from fastapi import APIRouter, Depends, Response
from pydantic import BaseModel, ConfigDict, Field
from redis.exceptions import RedisError
from sqlalchemy import func, select

from agentguard_gateway.auth import BENCHMARKS, Db, Principal, Reader, State, require
from agentguard_gateway.errors import ApiError, conflict, not_found
from agentguard_gateway.jobs import enqueue
from agentguard_gateway.models import BenchmarkResult, BenchmarkRun
from agentguard_gateway.services import audit

router = APIRouter(prefix="/benchmarks", tags=["benchmarks"])


class RunIn(BaseModel):
    suite: Literal["quick", "sensitive", "authorization"] = "quick"
    name: str | None = Field(default=None, max_length=160)


class RunOut(BaseModel):
    model_config = ConfigDict(from_attributes=True)
    id: uuid.UUID
    name: str
    kind: str
    status: str
    config: dict[str, Any]
    environment: dict[str, Any]
    error: str | None
    started_at: datetime | None
    finished_at: datetime | None
    created_at: datetime


class ResultOut(BaseModel):
    model_config = ConfigDict(from_attributes=True)
    variant: str
    metrics: dict[str, Any]


@router.get("")
async def list_runs(p: Reader, db: Db) -> list[RunOut]:
    return [
        RunOut.model_validate(r)
        for r in await db.scalars(select(BenchmarkRun).order_by(BenchmarkRun.created_at.desc()).limit(100))
    ]


@router.post("/run", status_code=202)
async def start_run(
    body: RunIn, p: Annotated[Principal, Depends(require(BENCHMARKS))], state: State, db: Db
) -> RunOut:
    """Queue an evaluation on the worker, using the datasets bundled with this server."""
    busy = await db.scalar(
        select(func.count()).select_from(BenchmarkRun).where(BenchmarkRun.status.in_(["queued", "running"]))
    )
    if busy:
        raise conflict("already_running", "A benchmark is already queued or running in this workspace")
    run = BenchmarkRun(
        id=uuid.uuid4(),
        name=body.name or f"{body.suite.capitalize()} evaluation",
        kind=body.suite,
        status="queued",
        config={"suite": body.suite, "source": "dashboard"},
        environment={},
    )
    db.add(run)
    await audit.append(
        db, p.workspace_id, "benchmark.started", actor=p.actor, run_id=str(run.id), suite=body.suite
    )
    await db.commit()
    await db.refresh(run)
    try:
        await enqueue(state.settings, "run_benchmark", run_id=str(run.id), workspace_id=str(p.workspace_id))
    except (RedisError, OSError) as exc:
        run.status, run.error = "failed", "could not be queued"
        await db.commit()
        raise ApiError(503, "queue_unavailable", "The job queue is unavailable") from exc
    return RunOut.model_validate(run)


async def _run(db: Db, run_id: uuid.UUID) -> BenchmarkRun:
    r = await db.scalar(select(BenchmarkRun).where(BenchmarkRun.id == run_id))
    if r is None:
        raise not_found("Benchmark")
    return r


@router.get("/{run_id}")
async def get_run(run_id: uuid.UUID, p: Reader, db: Db) -> RunOut:
    return RunOut.model_validate(await _run(db, run_id))


async def _results(db: Db, run_id: uuid.UUID) -> list[BenchmarkResult]:
    await _run(db, run_id)
    return list(
        await db.scalars(
            select(BenchmarkResult).where(BenchmarkResult.run_id == run_id).order_by(BenchmarkResult.variant)
        )
    )


@router.get("/{run_id}/results")
async def get_results(run_id: uuid.UUID, p: Reader, db: Db) -> list[ResultOut]:
    return [ResultOut.model_validate(r) for r in await _results(db, run_id)]


@router.get("/{run_id}/export")
async def export_results(
    run_id: uuid.UUID, p: Reader, db: Db, format: Literal["json", "csv"] = "json"
) -> Response:
    run, rows = await _run(db, run_id), await _results(db, run_id)
    name = f'attachment; filename="agentguard-benchmark-{run_id}.{format}"'
    if format == "json":
        body = json.dumps(
            {
                "run": RunOut.model_validate(run).model_dump(mode="json"),
                "results": [ResultOut.model_validate(r).model_dump() for r in rows],
            },
            indent=2,
        )
        return Response(body, media_type="application/json", headers={"Content-Disposition": name})
    buf = io.StringIO()
    w = csv.writer(buf)
    w.writerow(["variant", "metric", "value"])
    for r in rows:
        for k, v in r.metrics.items():
            w.writerow([r.variant, k, json.dumps(v) if isinstance(v, dict | list) else v])
    return Response(buf.getvalue(), media_type="text/csv", headers={"Content-Disposition": name})
