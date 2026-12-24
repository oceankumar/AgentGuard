"""Metrics, traces and structured logs. None of them ever carry arguments or outputs."""

from __future__ import annotations

import json
import logging
import sys
from contextvars import ContextVar
from datetime import UTC, datetime

from opentelemetry import trace
from opentelemetry.exporter.otlp.proto.http.trace_exporter import OTLPSpanExporter
from opentelemetry.sdk.resources import Resource
from opentelemetry.sdk.trace import TracerProvider
from opentelemetry.sdk.trace.export import BatchSpanProcessor
from prometheus_client import Counter, Histogram

from agentguard_gateway.config import Settings

correlation: ContextVar[str | None] = ContextVar("correlation", default=None)

_FAST = (0.001, 0.0025, 0.005, 0.01, 0.02, 0.03, 0.05, 0.075, 0.1, 0.25, 0.5, 1, 2.5, 5)
# Labels are closed sets (stages, decisions, categories, route templates), never tenant data.
DECISIONS = Counter("agentguard_decisions_total", "Gateway decisions", ["decision", "mode"])
OVERHEAD = Histogram(
    "agentguard_gateway_overhead_seconds",
    "Time added by the gateway, excluding tools",
    ["mode"],
    buckets=_FAST,
)
STAGE = Histogram("agentguard_stage_seconds", "Duration of each pipeline stage", ["stage"], buckets=_FAST)
DETECTOR = Histogram("agentguard_detector_seconds", "Prompt-injection detector latency", buckets=_FAST)
TOOL = Histogram("agentguard_tool_seconds", "Tool execution time", ["category"])
RATE_LIMITED = Counter("agentguard_rate_limited_total", "Requests refused by agent rate limits")
FAIL_CLOSED = Counter(
    "agentguard_fail_closed_total", "Requests denied because a dependency failed", ["dependency"]
)
HTTP = Histogram(
    "agentguard_http_seconds", "HTTP request duration", ["method", "route", "status"], buckets=_FAST
)


class JsonFormatter(logging.Formatter):
    def format(self, record: logging.LogRecord) -> str:
        out: dict[str, object] = {
            "ts": datetime.fromtimestamp(record.created, UTC).isoformat(), "level": record.levelname.lower(),
            "logger": record.name, "message": record.getMessage(), "correlation_id": correlation.get(),
        }  # fmt: skip
        ctx = trace.get_current_span().get_span_context()
        if ctx.is_valid:
            out["trace_id"] = f"{ctx.trace_id:032x}"
        if record.exc_info and record.exc_info[0]:
            # Type and location only: exception messages can embed SQL parameters or payloads.
            tb = record.exc_info[2]
            while tb and tb.tb_next:
                tb = tb.tb_next
            where = f"{tb.tb_frame.f_code.co_filename}:{tb.tb_lineno}" if tb else None
            out["exception"] = {"type": record.exc_info[0].__name__, "at": where}
        return json.dumps(out)


def configure(settings: Settings) -> None:
    handler = logging.StreamHandler(sys.stdout)
    handler.setFormatter(JsonFormatter())
    logging.basicConfig(level=settings.log_level, handlers=[handler], force=True)
    for noisy in ("httpx", "httpcore", "uvicorn.access"):
        logging.getLogger(noisy).setLevel(logging.WARNING)
    if settings.otlp_endpoint:
        provider = TracerProvider(resource=Resource.create({"service.name": "agentguard-gateway"}))
        provider.add_span_processor(BatchSpanProcessor(OTLPSpanExporter(endpoint=settings.otlp_endpoint)))
        trace.set_tracer_provider(provider)
