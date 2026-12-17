# ADR 0004: Delegated user identity (Workflows A-C)

## Status

Accepted (Milestone 0, 2026-12-15); amended 2026-12-17 (audience scopes, lab exception)

## Context

In Workflows A-C a named employee starts the work. The agent must act with that person's authority, not a shared service account, and each MCP server must receive a token meant only for it.

## Decision

- Employees sign in to Keycloak (standing in for Entra ID / Okta).
- The orchestrator, a **confidential client**, uses Keycloak **Standard Token Exchange (V2, RFC 8693)** to swap the user's token for a short-lived token whose audience is one MCP server and whose scopes are the workflow's minimum.
- V2 supports exchanging an internal token for another internal token, which is what we need. We do **not** enable legacy token exchange (V1, deprecated), which is the version that allowed impersonation.
- The audit record names both the user (token subject) and the agent (requesting client). Whether V2 emits an RFC 8693 `act` claim is checked in M1; if not, the gateway adds the actor to the audit record itself.

## Consequences

- Tokens live for minutes, never hours. Keycloak caps an exchanged token's lifetime at the subject token's, and "Allow exchange token expiration after subject token expiration" stays off.
- **Per-server audiences are optional client scopes** (`mcp-matters`, …) with an audience mapper, granted only to the clients that may reach that server. An employee's sign-in token therefore names no MCP server; the orchestrator requests `scope=<server>&audience=<server>` and receives a token for that one server. Keycloak's `audience` parameter only narrows what the client could already get, never adds.
- **Lab exception:** the lab enables the password grant (Direct Access Grants) on the orchestrator so smoke tests can sign in synthetic users without a browser. Production uses authorization code with PKCE; the password grant is never enabled outside the lab.
- Users without the role cannot start the workflow, and the exchanged token cannot exceed the user's own rights.
