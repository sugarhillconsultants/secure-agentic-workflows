"""Minimal authenticated MCP client used by the lab smoke tests and the crash test."""

from __future__ import annotations

import json
from typing import Any

import anyio
import httpx2
from mcp import Client
from mcp.client.streamable_http import streamable_http_client


class ToolCallFailed(Exception):
    pass


async def _call(url: str, token: str, name: str, args: dict[str, Any]) -> dict[str, Any]:
    async with httpx2.AsyncClient(headers={"Authorization": f"Bearer {token}"}, timeout=20) as http:
        async with Client(streamable_http_client(url, http_client=http)) as client:
            result = await client.call_tool(name, args)
    text = " ".join(getattr(c, "text", "") for c in result.content)
    if result.is_error:
        raise ToolCallFailed(text)
    if result.structured_content is not None:
        return dict(result.structured_content)
    return json.loads(text)


def call_tool(url: str, token: str, name: str, args: dict[str, Any]) -> dict[str, Any]:
    return anyio.run(_call, url, token, name, args)


def http_status(url: str, token: str | None) -> int:
    """Status of a bare MCP request: shows the 401 from the bearer middleware."""
    headers = {
        "Content-Type": "application/json",
        "Accept": "application/json, text/event-stream",
        "MCP-Protocol-Version": "2026-07-28",
    }
    if token:
        headers["Authorization"] = f"Bearer {token}"
    body = {"jsonrpc": "2.0", "id": 1, "method": "tools/list", "params": {}}
    with httpx2.Client(timeout=10) as http:
        return http.post(url, headers=headers, json=body).status_code
