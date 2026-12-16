# ADR 0004: Delegated user identity (Workflows A-C)

## Status

Accepted (Milestone 0, 2026-12-15)

## Context

In Workflows A-C a named employee starts the work. The agent must act with that person's authority, not a shared service account, and each MCP server must receive a token meant only for it.

## Decision

- Employees sign in to Keycloak (standing in for Entra ID / Okta).
- The orchestrator, a **confidential client**, uses Keycloak **Standard Token Exchange (V2, RFC 8693)** to swap the user's token for a short-lived token whose audience is one MCP server and whose scopes are the workflow's minimum.
- V2 supports exchanging an internal token for another internal token, which is what we need. We do **not** enable legacy token exchange (V1, deprecated), which is the version that allowed impersonation.
- The audit record names both the user (token subject) and the agent (requesting client). Whether V2 emits an RFC 8693 `act` claim is checked in M1; if not, the gateway adds the actor to the audit record itself.

## Consequences

- Tokens live for minutes, never hours.
- Users without the role cannot start the workflow, and the exchanged token cannot exceed the user's own rights.
