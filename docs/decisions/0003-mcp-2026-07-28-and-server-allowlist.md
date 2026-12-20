# ADR 0003: MCP 2026-07-28 and a server allowlist

## Status

Accepted (Milestone 0, 2026-12-15)

## Context

Tools are reached over the Model Context Protocol. The current stable revision is 2026-07-28 (stateless core; servers are OAuth 2.1 resource servers; W3C trace context reserved in `_meta`; `Mcp-Method`/`Mcp-Name` headers on Streamable HTTP). Third-party MCP servers are code we would be trusting (OWASP ASI04).

## Decision

- Build every MCP server to **2026-07-28 over Streamable HTTP**, as an OAuth 2.1 resource server publishing Protected Resource Metadata (RFC 9728).
- The orchestrator connects only to servers on a signed **allowlist** (name, URL, image digest, expected token audience). Anything else is refused and alerted.
- Propagate `traceparent` in `_meta` so every tool call joins the workflow trace.
- Run the official MCP conformance tests in CI from M1.

## Consequences

- No dynamic discovery of new servers at runtime; adding one is a reviewed change.
- The Enterprise-Managed Authorization extension (stable on the MCP blog) is the production pattern we emulate with Keycloak; SDK support is checked in M1.

## As built (M5b, 2026-12-20)

Built late (incident #17). `lab/mcp-allowlist.json` names each server's URL, token audience, server name and exact tool set; `saw.mcp_call.call_allowed` checks all four before every call, in the same session, so a server that gains a tool (for example a shell) or answers as another server is refused before the call. A test fails whenever a server's tools and the list disagree, which makes every tool change a reviewed change. Not yet done: signing the list, and pinning the digest of the lab-built server image; both are production-readiness items.
