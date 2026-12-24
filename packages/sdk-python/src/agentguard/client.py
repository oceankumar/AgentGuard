"""Synchronous and asynchronous clients.

The logic lives in generators that yield "send this" or "sleep this long". Two small drivers run
them, so both clients share one implementation of retries, approvals and error handling.
"""

from __future__ import annotations

import asyncio
import functools
import inspect
import random
import time
import uuid
from collections.abc import Awaitable, Callable, Generator, Sequence
from typing import Any, ParamSpec, Self, TypeVar, cast

import httpx

from agentguard.errors import (
    ActionBlocked,
    ApiError,
    ApprovalRejected,
    ApprovalRequired,
    ApprovalTimeout,
    ConnectionFailed,
    OutputWithheld,
)
from agentguard.models import Decision, OutputVerdict, Result, UntrustedContent

P = ParamSpec("P")
R = TypeVar("R")
Args = dict[str, Any]
Step = httpx.Request | float
Flow = Generator[Step, Any, R]
_RETRY_STATUS = {429, 502, 503, 504}
_POLL_S = 2.0


class _Core:
    def __init__(
        self, api_key: str, endpoint: str = "http://localhost:8000", agent_id: str | None = None, *,
        session_id: str | None = None, timeout: float = 30.0, max_retries: int = 2,
    ) -> None:  # fmt: skip
        """Create a client.

        ``agent_id`` is the agent's slug or UUID. ``max_retries`` covers connection failures and
        429/502/503/504 answers, and only for calls that are safe to repeat.
        """
        if not api_key:
            raise ValueError("api_key is required")
        self.agent_id = agent_id
        self.session_id = session_id
        self._retries = max_retries
        self._timeout = timeout
        self._base = endpoint.rstrip("/") + "/api/v1"
        self._headers = {"Authorization": f"Bearer {api_key}", "User-Agent": "agentguard-python/1.0.0"}

    def __repr__(self) -> str:  # never includes the key
        return f"{type(self).__name__}(endpoint={self._base!r}, agent_id={self.agent_id!r})"

    # --- shared flows -------------------------------------------------------------------------

    def _call(
        self,
        method: str,
        path: str,
        body: Any = None,
        *,
        headers: dict[str, str] | None = None,
        safe: bool = True,
    ) -> Flow[Any]:
        request = httpx.Request(
            method, self._base + path, json=body, headers=self._headers | (headers or {}),
            extensions={"timeout": httpx.Timeout(self._timeout).as_dict()},
        )  # fmt: skip
        attempts = self._retries + 1 if safe else 1
        for attempt in range(attempts):
            last = attempt == attempts - 1
            outcome = yield request
            if isinstance(outcome, httpx.HTTPError):
                if last:
                    raise ConnectionFailed(
                        f"AgentGuard is unreachable ({type(outcome).__name__})"
                    ) from outcome
                delay = 0.0
            else:
                response = cast(httpx.Response, outcome)
                if response.is_success:
                    return response.json()
                error = _error(response)
                retryable = error.status in _RETRY_STATUS or error.code == "in_progress"
                if last or not retryable:
                    raise error
                delay = _retry_after(response)
            yield max(delay, 0.2 * 2**attempt + random.uniform(0, 0.1))  # noqa: S311
        raise AssertionError("unreachable")

    def _action(
        self, mode: str, tool: str, arguments: Args | None, *, agent_id: str | None = None, session_id: str | None = None,
        environment: str | None = None, untrusted_content: Sequence[UntrustedContent | tuple[str, str]] = (), tokens_used: int = 0,
        idempotency_key: str | None = None, approval_id: str | None = None, wait_for_approval: float | None = None,
    ) -> Flow[Result]:  # fmt: skip
        agent = agent_id or self.agent_id
        if not agent:
            raise ValueError("agent_id is required, on the client or on the call")
        content = [
            u if isinstance(u, UntrustedContent) else UntrustedContent(source=u[0], content=u[1])
            for u in untrusted_content
        ]
        body: dict[str, Any] = {
            "agent_id": agent, "session_id": session_id or self.session_id, "tool": tool, "arguments": arguments or {},
            "context": {"environment": environment, "tokens_used": tokens_used, "untrusted_content": [c.model_dump() for c in content]},
            "approval_id": approval_id,
        }  # fmt: skip
        key = idempotency_key or uuid.uuid4().hex
        result = yield from self._submit(mode, body, key)
        if (
            result.decision is not Decision.REQUIRE_APPROVAL
            or not wait_for_approval
            or result.approval is None
        ):
            return result
        yield from self._await_approval(result, wait_for_approval)
        # A new key: the first one already names the "approval required" answer.
        return (
            yield from self._submit(mode, body | {"approval_id": result.approval.id}, f"{key[:118]}:approved")
        )

    def _submit(self, mode: str, body: Args, key: str) -> Flow[Result]:
        if mode == "execute":
            # Retrying is safe because the gateway runs each key at most once.
            data = yield from self._call("POST", "/gateway/execute", body, headers={"Idempotency-Key": key})
        else:
            # Evaluating with an approval consumes it, so that call is never repeated.
            data = yield from self._call("POST", "/gateway/evaluate", body, safe=body["approval_id"] is None)
        return Result.model_validate(data)

    def _await_approval(self, result: Result, timeout: float) -> Flow[None]:
        assert result.approval is not None
        deadline = time.monotonic() + timeout
        while True:
            state = yield from self._call("GET", f"/approvals/{result.approval.id}")
            if state["status"] == "approved":
                return
            if state["status"] in {"rejected", "expired", "consumed"}:
                raise ApprovalRejected(result, f"Approval {state['status']}")
            if time.monotonic() >= deadline:
                raise ApprovalTimeout(result, "No reviewer decided in time")
            yield min(_POLL_S, max(0.05, deadline - time.monotonic()))

    def _report(
        self, request_id: str, output: Any, error: str | None, duration_ms: float
    ) -> Flow[OutputVerdict]:
        body = {"output": output, "error": error, "duration_ms": duration_ms}
        data = yield from self._call("POST", f"/gateway/requests/{request_id}/output", body, safe=False)
        return OutputVerdict.model_validate(data)

    def _get(self, request_id: str) -> Flow[Result]:
        return Result.model_validate((yield from self._call("GET", f"/gateway/requests/{request_id}")))


def _error(r: httpx.Response) -> ApiError:
    try:
        e = r.json()["error"]
        return ApiError(r.status_code, e["code"], e["message"], e.get("request_id"), e.get("details"))
    except (ValueError, KeyError, TypeError):
        return ApiError(r.status_code, "http_error", "Unexpected response from the gateway")


def _retry_after(r: httpx.Response) -> float:
    try:
        return min(60.0, float(r.headers.get("retry-after", 0)))
    except ValueError:
        return 0.0


def require_allowed(result: Result) -> Result:
    """Return ``result`` when the action may proceed; raise the matching error otherwise."""
    if result.decision is Decision.REQUIRE_APPROVAL:
        raise ApprovalRequired(result)
    if not result.allowed:
        raise ActionBlocked(result)
    return result


def _bind(fn: Callable[..., Any], args: tuple[Any, ...], kwargs: Args) -> Args:
    bound = inspect.signature(fn).bind(*args, **kwargs)
    bound.apply_defaults()
    return dict(bound.arguments)


class AgentGuard(_Core):
    """Synchronous client. Thread-safe; reuse one instance."""

    def __init__(self, *args: Any, transport: httpx.BaseTransport | None = None, **kwargs: Any) -> None:
        super().__init__(*args, **kwargs)
        self._http = httpx.Client(transport=transport)

    def _drive(self, flow: Flow[R]) -> R:
        value: Any = None
        try:
            while True:
                step = flow.send(value)
                if isinstance(step, float | int):
                    time.sleep(step)
                    value = None
                    continue
                try:
                    value = self._http.send(step)
                except httpx.HTTPError as exc:
                    value = exc
        except StopIteration as done:
            return cast(R, done.value)

    def evaluate(self, tool: str, arguments: Args | None = None, **options: Any) -> Result:
        """Ask for a decision without running anything."""
        return self._drive(self._action("evaluate", tool, arguments, **options))

    def execute(self, tool: str, arguments: Args | None = None, **options: Any) -> Result:
        """Run a gateway-hosted tool if it is allowed. Inspect ``result.decision``.

        Options: ``agent_id``, ``session_id``, ``environment``, ``untrusted_content``, ``tokens_used``,
        ``idempotency_key``, ``approval_id`` and ``wait_for_approval`` (seconds).
        """
        return self._drive(self._action("execute", tool, arguments, **options))

    def report_output(
        self, request_id: str, output: Any = None, *, error: str | None = None, duration_ms: float = 0
    ) -> OutputVerdict:
        """Have the result of a locally run tool inspected. Use the returned output."""
        return self._drive(self._report(request_id, output, error, duration_ms))

    def get_request(self, request_id: str) -> Result:
        return self._drive(self._get(request_id))

    def protect(self, tool: str, **options: Any) -> Callable[[Callable[P, R]], Callable[P, R]]:
        """Decorate a local function so that it only runs once AgentGuard allows the call.

        The function receives redacted arguments when policy asks for redaction, and callers
        receive the inspected output.
        """

        def wrap(fn: Callable[P, R]) -> Callable[P, R]:
            @functools.wraps(fn)
            def inner(*args: P.args, **kwargs: P.kwargs) -> R:
                call = _bind(fn, args, kwargs)
                result = require_allowed(self.evaluate(tool, call, **options))
                started = time.perf_counter()
                try:
                    output: Any = fn(**(result.redacted_arguments or call))  # type: ignore[call-arg]
                except Exception as exc:
                    self.report_output(result.request_id, error=type(exc).__name__, duration_ms=_ms(started))
                    raise
                verdict = self.report_output(result.request_id, output, duration_ms=_ms(started))
                if verdict.withheld:
                    raise OutputWithheld(result, "Tool output was withheld")
                return cast(R, verdict.output)

            return inner

        return wrap

    def close(self) -> None:
        self._http.close()

    def __enter__(self) -> Self:
        return self

    def __exit__(self, *_: object) -> None:
        self.close()


class AsyncAgentGuard(_Core):
    """Asynchronous client with the same interface."""

    def __init__(self, *args: Any, transport: httpx.AsyncBaseTransport | None = None, **kwargs: Any) -> None:
        super().__init__(*args, **kwargs)
        self._http = httpx.AsyncClient(transport=transport)

    async def _drive(self, flow: Flow[R]) -> R:
        value: Any = None
        try:
            while True:
                step = flow.send(value)
                if isinstance(step, float | int):
                    await asyncio.sleep(step)
                    value = None
                    continue
                try:
                    value = await self._http.send(step)
                except httpx.HTTPError as exc:
                    value = exc
        except StopIteration as done:
            return cast(R, done.value)

    async def evaluate(self, tool: str, arguments: Args | None = None, **options: Any) -> Result:
        """Ask for a decision without running anything."""
        return await self._drive(self._action("evaluate", tool, arguments, **options))

    async def execute(self, tool: str, arguments: Args | None = None, **options: Any) -> Result:
        """Run a gateway-hosted tool if it is allowed. See :meth:`AgentGuard.execute`."""
        return await self._drive(self._action("execute", tool, arguments, **options))

    async def report_output(
        self, request_id: str, output: Any = None, *, error: str | None = None, duration_ms: float = 0
    ) -> OutputVerdict:
        """Have the result of a locally run tool inspected. Use the returned output."""
        return await self._drive(self._report(request_id, output, error, duration_ms))

    async def get_request(self, request_id: str) -> Result:
        return await self._drive(self._get(request_id))

    def protect(
        self, tool: str, **options: Any
    ) -> Callable[[Callable[P, Awaitable[R]]], Callable[P, Awaitable[R]]]:
        """Asynchronous counterpart of :meth:`AgentGuard.protect`."""

        def wrap(fn: Callable[P, Awaitable[R]]) -> Callable[P, Awaitable[R]]:
            @functools.wraps(fn)
            async def inner(*args: P.args, **kwargs: P.kwargs) -> R:
                call = _bind(fn, args, kwargs)
                result = require_allowed(await self.evaluate(tool, call, **options))
                started = time.perf_counter()
                try:
                    output: Any = await fn(**(result.redacted_arguments or call))  # type: ignore[call-arg]
                except Exception as exc:
                    await self.report_output(
                        result.request_id, error=type(exc).__name__, duration_ms=_ms(started)
                    )
                    raise
                verdict = await self.report_output(result.request_id, output, duration_ms=_ms(started))
                if verdict.withheld:
                    raise OutputWithheld(result, "Tool output was withheld")
                return cast(R, verdict.output)

            return inner

        return wrap

    async def aclose(self) -> None:
        await self._http.aclose()

    async def __aenter__(self) -> Self:
        return self

    async def __aexit__(self, *_: object) -> None:
        await self.aclose()


def _ms(started: float) -> float:
    return round((time.perf_counter() - started) * 1000, 3)
