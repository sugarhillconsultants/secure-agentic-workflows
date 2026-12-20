"""Minimal authenticated MCP client.

`call_tool` is the bare client (smoke tests, crash test). Orchestrators use `call_allowed`, which
enforces the server allowlist (ADR 0003, M5b): only listed servers, only the audience listed for
each, and only while the server offers exactly the listed tools, checked in the same session as
every call. A server that has gained a tool (say, a shell) or answers as another server is
refused before the call is made.
"""

from __future__ import annotations

import json
from typing import Any

import anyio
import httpx2
from mcp import Client
from mcp.client.streamable_http import streamable_http_client


class ToolCallFailed(Exception):
    pass


class UntrustedServer(ToolCallFailed):
    """The server, the tool or the token's audience is not on the allowlist."""


async def _untrusted(client, url: str, expect: dict[str, Any]) -> str:
    info = client.server_info
    if info is not None and info.name != expect["server_name"]:
        return f"{url} answers as {info.name!r}, not {expect['server_name']!r}"
    offered = {t.name for t in (await client.list_tools()).tools}
    listed = set(expect["tools"])
    if offered != listed:
        extra, missing = sorted(offered - listed), sorted(listed - offered)
        return (
            f"{url} offers tools that differ from the allowlist"
            + (f"; not listed: {extra}" if extra else "")
            + (f"; missing: {missing}" if missing else "")
        )
    return ""


async def _call(
    url: str, token: str, name: str, args: dict[str, Any], expect: dict[str, Any] | None = None
) -> dict[str, Any]:
    problem = ""
    async with httpx2.AsyncClient(headers={"Authorization": f"Bearer {token}"}, timeout=20) as http:
        async with Client(streamable_http_client(url, http_client=http)) as client:
            if expect is not None:
                problem = await _untrusted(client, url, expect)
            # Raised outside the session (an exception inside it surfaces as an ExceptionGroup).
            result = None if problem else await client.call_tool(name, args)
    if problem:
        raise UntrustedServer(problem)
    text = " ".join(getattr(c, "text", "") for c in result.content)
    if result.is_error:
        raise ToolCallFailed(text)
    if result.structured_content is not None:
        return dict(result.structured_content)
    return json.loads(text)


def call_tool(url: str, token: str, name: str, args: dict[str, Any]) -> dict[str, Any]:
    return anyio.run(_call, url, token, name, args)


def load_allowlist(path) -> dict[str, dict[str, Any]]:
    from pathlib import Path

    return json.loads(Path(path).read_text())["servers"]


def call_allowed(
    allowlist: dict[str, dict[str, Any]],
    url: str,
    audience: str,
    token: str,
    name: str,
    args: dict[str, Any],
) -> dict[str, Any]:
    """call_tool, but only to an allowlisted server, with the token for that server's listed
    audience, for a listed tool, while the server offers exactly the listed tools."""
    entry = next((e for e in allowlist.values() if e["url"] == url), None)
    if entry is None:
        raise UntrustedServer(f"{url} is not on the MCP server allowlist")
    if audience != entry["audience"]:
        raise UntrustedServer(
            f"a token for {audience!r} must not be sent to {url} (listed for {entry['audience']!r})"
        )
    if name not in entry["tools"]:
        raise UntrustedServer(f"tool {name!r} is not on the allowlist for {url}")
    return anyio.run(_call, url, token, name, args, entry)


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
