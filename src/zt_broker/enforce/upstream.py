# SPDX-License-Identifier: Apache-2.0
"""Pooled upstream MCP client connecting the broker to the Sentinel tool server."""

from __future__ import annotations

import asyncio
from contextlib import AsyncExitStack
from typing import Any, cast

import httpx
from mcp import Client
from mcp.client.streamable_http import streamable_http_client
from mcp.shared._httpx_utils import create_mcp_http_client
from mcp.types import CallToolResult, ListToolsResult, RequestParamsMeta, TextContent

from zt_broker.domain.exceptions import UpstreamError
from zt_broker.observability.logging import get_logger

_LOGGER = get_logger("enforce.upstream")

AGENT_META_KEY = "sentinel/agent"


class UpstreamMCPClient:
    """Maintains a pooled MCP Streamable HTTP session to the upstream tool server."""

    def __init__(
        self,
        upstream_url: str,
        broker_token: str,
        timeout_s: float = 25.0,
    ) -> None:
        self._url = upstream_url
        self._token = broker_token
        self._timeout_s = timeout_s
        self._stack: AsyncExitStack | None = None
        self._client: Client | None = None
        self._tools_cache: ListToolsResult | None = None
        self._lock = asyncio.Lock()

    @property
    def is_connected(self) -> bool:
        """Return True if upstream MCP client session is open."""
        return self._client is not None

    async def connect(self, wait_seconds: int = 60) -> None:
        """Wait for upstream tool server and establish a pooled MCP client session."""
        await self._wait_for_server(wait_seconds)
        stack = AsyncExitStack()
        http_client = create_mcp_http_client(headers={"Authorization": f"Bearer {self._token}"})
        try:
            client = await stack.enter_async_context(
                Client(streamable_http_client(self._url, http_client=http_client))
            )
            tools = await client.list_tools()
        except Exception as exc:
            await stack.aclose()
            raise UpstreamError(f"Failed to connect to upstream MCP at {self._url}: {exc}") from exc
        self._stack = stack
        self._client = client
        self._tools_cache = tools
        _LOGGER.info("upstream_connected", upstream_url=self._url, tool_count=len(tools.tools))

    async def close(self) -> None:
        """Close the upstream MCP session cleanly."""
        if self._stack is not None:
            await self._stack.aclose()
            self._stack = None
            self._client = None
            self._tools_cache = None

    async def list_tools(self) -> ListToolsResult:
        """Return tools advertised by the upstream MCP server."""
        if self._tools_cache is not None:
            return self._tools_cache
        if self._client is None:
            raise UpstreamError("Upstream MCP client is not connected")
        self._tools_cache = await self._client.list_tools()
        return self._tools_cache

    async def call_tool(
        self,
        tool_name: str,
        args: dict[str, Any],
        verified_agent: str,
    ) -> tuple[str, bool]:
        """Forward an authorized tool call upstream with verified agent attribution."""
        if self._client is None:
            raise UpstreamError("Upstream MCP client is not connected")
        try:
            meta = cast(RequestParamsMeta, {AGENT_META_KEY: verified_agent})
            result: CallToolResult = await asyncio.wait_for(
                self._client.call_tool(
                    tool_name,
                    args,
                    meta=meta,
                ),
                timeout=self._timeout_s,
            )
        except TimeoutError as exc:
            raise UpstreamError(f"Upstream call timed out after {self._timeout_s}s") from exc
        except Exception as exc:
            raise UpstreamError(f"Upstream call error ({type(exc).__name__}): {exc}") from exc

        output = "\n".join(c.text for c in result.content if isinstance(c, TextContent))
        return output, bool(result.is_error)

    async def _wait_for_server(self, seconds: int) -> None:
        async with httpx.AsyncClient(timeout=2.0) as probe:
            for attempt in range(seconds):
                try:
                    await probe.get(self._url)
                    return
                except httpx.TransportError:
                    if attempt == 0:
                        _LOGGER.info("waiting_for_upstream", upstream_url=self._url)
                    await asyncio.sleep(1.0)
        raise UpstreamError(f"Upstream MCP server at {self._url} unreachable after {seconds}s")
