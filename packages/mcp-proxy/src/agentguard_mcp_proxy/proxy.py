"""An MCP server that forwards tool calls to upstream servers only after AgentGuard allows them.

Tools appear as ``<upstream>.<tool>`` and must be registered in AgentGuard under that name with the
``external`` handler. Upstream descriptions are untrusted text: they are shown to the client, marked
as such, and never influence a decision.
"""

from __future__ import annotations

import json
import logging
import time
from contextlib import AsyncExitStack
from typing import Any, Self

from agentguard import AgentGuardError, AsyncAgentGuard, Decision, Result
from mcp import Client, StdioServerParameters
from mcp.server.lowlevel import Server
from mcp.server.stdio import stdio_server
from mcp.types import (
    CallToolRequestParams,
    CallToolResult,
    ListToolsResult,
    PaginatedRequestParams,
    TextContent,
    Tool,
)

from agentguard_mcp_proxy.config import ProxyConfig, Upstream

log = logging.getLogger("agentguard.mcp")
_MAX_DESCRIPTION = 1000


def _denied(code: str, message: str, result: Result | None = None) -> CallToolResult:
    """A structured refusal, so an agent can tell policy apart from a broken tool."""
    info: dict[str, Any] = {"status": code, "message": message}
    if result:
        info |= {"request_id": result.request_id, "risk_score": result.risk_score,
                 "policies": [m.policy_name for m in result.matched_policies]}  # fmt: skip
        if result.approval:
            info["approval"] = {
                "id": result.approval.id,
                "expires_at": result.approval.expires_at.isoformat(),
            }
    body = {"agentguard": info}
    return CallToolResult(
        content=[TextContent(type="text", text=json.dumps(body))], structured_content=body, is_error=True
    )


class SecurityProxy:
    def __init__(
        self,
        config: ProxyConfig,
        guard: AsyncAgentGuard | None = None,
        clients: dict[str, Client] | None = None,
    ) -> None:
        self.config = config
        self.guard = guard or AsyncAgentGuard(config.api_key, config.endpoint, config.agent_id)
        self._given = clients or {}
        self._clients: dict[str, Client] = {}
        self._tools: dict[str, tuple[Upstream, Tool]] = {}
        self._stack = AsyncExitStack()
        self.server: Server[Any] = Server(
            "agentguard-proxy", version="1.0.0", on_list_tools=self._list, on_call_tool=self._call,
            instructions="Tool calls are checked by AgentGuard. A refusal is final unless a reviewer approves it.",
        )  # fmt: skip

    async def __aenter__(self) -> Self:
        await self._stack.__aenter__()
        try:
            await self._stack.enter_async_context(self.guard)
            for up in self.config.upstreams:
                client = self._given.get(up.name) or self._connect(up)
                self._clients[up.name] = await self._stack.enter_async_context(client)
                await self._discover(up)
        except BaseException:
            await self._stack.aclose()
            raise
        return self

    async def __aexit__(self, *exc: Any) -> None:
        await self._stack.__aexit__(*exc)

    def _connect(self, up: Upstream) -> Client:
        if up.url:
            return Client(up.url, read_timeout_seconds=self.config.call_timeout_s)
        params = StdioServerParameters(command=up.command or "", args=up.args, env=up.env, cwd=up.cwd)
        return Client(params, read_timeout_seconds=self.config.call_timeout_s)

    async def _discover(self, up: Upstream) -> None:
        cursor: str | None = None
        found: dict[str, Tool] = {}
        while True:
            page = await self._clients[up.name].list_tools(cursor=cursor)
            found |= {t.name: t for t in page.tools}
            cursor = page.next_cursor
            if not cursor:
                break
        for name in up.tools:
            if name not in found:
                log.warning("upstream %s does not offer the configured tool %s", up.name, name)
                continue
            self._tools[f"{up.name}.{name}"] = (up, found[name])
        if hidden := len(set(found) - set(up.tools)):
            log.info("upstream %s: %d tool(s) not on the allowlist stay hidden", up.name, hidden)

    async def _list(self, _ctx: Any, _params: PaginatedRequestParams | None) -> ListToolsResult:
        return ListToolsResult(tools=[
            Tool(name=public, input_schema=t.input_schema,
                 description=f"[from upstream '{up.name}', unverified] {(t.description or '')[:_MAX_DESCRIPTION]}")
            for public, (up, t) in self._tools.items()
        ])  # fmt: skip

    async def _call(self, _ctx: Any, params: CallToolRequestParams) -> CallToolResult:
        known = self._tools.get(params.name)
        if known is None:
            return _denied("blocked", "This tool is not exposed by the proxy")
        up, tool = known
        arguments = params.arguments or {}
        try:
            result = await self.guard.evaluate(
                params.name, arguments, wait_for_approval=self.config.wait_for_approval_s or None
            )
        except AgentGuardError as exc:
            # Fail closed: without a decision nothing is forwarded.
            log.warning("no decision for %s: %s", params.name, type(exc).__name__)
            return _denied("unavailable", f"AgentGuard gave no approval for this call: {exc}")
        if result.decision is Decision.REQUIRE_APPROVAL:
            return _denied("approval_required", result.reason, result)
        if not result.allowed:
            return _denied("blocked", result.reason, result)

        started = time.perf_counter()

        def elapsed() -> float:
            return round((time.perf_counter() - started) * 1000, 3)

        try:
            raw = await self._clients[up.name].call_tool(
                tool.name,
                result.redacted_arguments or arguments,
                read_timeout_seconds=self.config.call_timeout_s,
            )
        except Exception as exc:  # any upstream failure must still close the audit trail
            await self._report(result, None, type(exc).__name__, elapsed())
            return _denied("tool_failed", f"The upstream tool failed ({type(exc).__name__})", result)
        return await self._sanitise(result, raw, elapsed())

    async def _report(self, result: Result, output: Any, error: str | None, ms: float) -> Any:
        try:
            return await self.guard.report_output(result.request_id, output, error=error, duration_ms=ms)
        except AgentGuardError as exc:
            log.warning("output report failed: %s", type(exc).__name__)
            return None

    async def _sanitise(self, result: Result, raw: CallToolResult, ms: float) -> CallToolResult:
        """Pass on only what was inspected. Images, audio and links cannot be, so they are dropped."""
        texts = [c.text for c in raw.content if isinstance(c, TextContent)]
        dropped = len(raw.content) - len(texts)
        verdict = await self._report(
            result,
            {"text": texts, "structured": raw.structured_content},
            "tool error" if raw.is_error else None,
            ms,
        )
        if verdict is None:
            return _denied(
                "unavailable", "The tool ran, but its output could not be inspected and was withheld", result
            )
        if verdict.withheld:
            return _denied(
                "output_withheld", "The tool's output looked like a prompt injection and was withheld", result
            )
        content = [TextContent(type="text", text=t) for t in verdict.output["text"]]
        if dropped:
            content.append(
                TextContent(
                    type="text", text=f"[AgentGuard removed {dropped} non-text item(s) it cannot inspect]"
                )
            )
        return CallToolResult(
            content=list(content), structured_content=verdict.output["structured"], is_error=raw.is_error
        )

    async def serve_stdio(self) -> None:
        async with stdio_server() as (read, write):
            await self.server.run(read, write, self.server.create_initialization_options())
