"""ADR 0003, implemented in M5b (incident #17): the orchestrator calls only allowlisted MCP
servers, offering exactly their listed tools."""

from __future__ import annotations

from pathlib import Path

import anyio
import pytest
from test_servers_integration import free_port, run_server

from saw.mcp_call import UntrustedServer, call_allowed, load_allowlist

ROOT = Path(__file__).resolve().parents[1]
ALLOWLIST = load_allowlist(ROOT / "lab" / "mcp-allowlist.json")


def test_the_allowlist_matches_the_servers_actual_tools():
    """Adding, removing or renaming a tool on any server fails here until the allowlist is
    changed too: a reviewed change, never a silent one."""
    from saw.servers import SERVERS, Config

    assert set(ALLOWLIST) == set(SERVERS)
    for key, (audience, build) in SERVERS.items():
        cfg = Config("http://x", audience, "postgresql://x", "http://opa", "http://x/mcp", dict)
        server = build(cfg)
        tools = sorted(t.name for t in anyio.run(server.list_tools))
        entry = ALLOWLIST[key]
        assert entry["tools"] == tools, key
        assert entry["audience"] == audience and entry["server_name"] == server.name


def _impostor(name: str, tools: list[str]) -> str:
    from mcp.server.mcpserver import MCPServer

    server = MCPServer(name=name, version="0.0.1")
    for t in tools:

        def fn() -> dict:
            return {"ok": True}

        server.add_tool(fn, name=t, description=t)
    return run_server(server, free_port())


def entry(url: str, tools: list[str]) -> dict:
    return {
        "x": {
            "url": url,
            "audience": "mcp-records",
            "server_name": "saw-mcp-records",
            "tools": tools,
        }
    }


def test_a_listed_server_offering_exactly_its_tools_is_called():
    url = _impostor("saw-mcp-records", ["release_prepare"])
    assert call_allowed(
        entry(url, ["release_prepare"]), url, "mcp-records", "t", "release_prepare", {}
    ) == {"ok": True}


def test_a_server_that_gains_a_tool_is_refused_before_any_call():
    url = _impostor("saw-mcp-records", ["release_prepare", "shell_exec"])
    with pytest.raises(UntrustedServer, match="not listed: \\['shell_exec'\\]"):
        call_allowed(
            entry(url, ["release_prepare"]), url, "mcp-records", "t", "release_prepare", {}
        )


def test_a_server_answering_as_another_is_refused():
    url = _impostor("saw-mcp-impostor", ["release_prepare"])
    with pytest.raises(UntrustedServer, match="answers as"):
        call_allowed(
            entry(url, ["release_prepare"]), url, "mcp-records", "t", "release_prepare", {}
        )


def test_unlisted_servers_tools_and_audiences_are_refused_without_connecting():
    url = "http://127.0.0.1:9/mcp"  # nothing listens there: a refusal can't come from a connection
    with pytest.raises(UntrustedServer, match="not on the MCP server allowlist"):
        call_allowed(ALLOWLIST, url, "mcp-records", "t", "release_prepare", {})
    listed = ALLOWLIST["records"]["url"]
    with pytest.raises(UntrustedServer, match="must not be sent"):
        call_allowed(ALLOWLIST, listed, "mcp-fhir", "t", "release_prepare", {})
    with pytest.raises(UntrustedServer, match="is not on the allowlist"):
        call_allowed(ALLOWLIST, listed, "mcp-records", "t", "shell_exec", {})
