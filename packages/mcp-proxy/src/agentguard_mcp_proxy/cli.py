from __future__ import annotations

import argparse
import asyncio
import logging
import sys
from pathlib import Path

from agentguard_mcp_proxy.config import load
from agentguard_mcp_proxy.proxy import SecurityProxy


async def _serve(path: Path) -> None:
    async with SecurityProxy(load(path)) as proxy:
        await proxy.serve_stdio()


def main() -> None:
    parser = argparse.ArgumentParser(
        prog="agentguard-mcp-proxy", description="Serve allowlisted MCP tools through AgentGuard, over stdio."
    )
    parser.add_argument("config", type=Path, help="path to the YAML configuration")
    args = parser.parse_args()
    # stdout belongs to the protocol.
    logging.basicConfig(stream=sys.stderr, level=logging.INFO, format="%(levelname)s %(name)s: %(message)s")
    try:
        asyncio.run(_serve(args.config))
    except (ValueError, OSError) as exc:
        sys.exit(f"agentguard-mcp-proxy: {exc}")
