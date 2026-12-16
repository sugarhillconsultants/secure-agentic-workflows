# ADR 0012: Workload identity for autonomous workflows

## Status

Accepted (Milestone 0, 2026-12-15)

## Context

Workflow D starts from a security event, not a person. It must never borrow a human administrator's identity to act.

## Decision

- Workflow D components run as dedicated Keycloak **confidential clients** using client credentials, each with only the scopes its role needs: the analyst can read events and incident context; only the executor holds response scopes, and only for the predefined operations (ADR 0013).
- Tokens are short-lived and audience-bound to one MCP server.
- Accountability is recorded as: workload identity + triggering event IDs + policy version + approver (if any).
- Lesson applied: Microsoft reported an ARTEX-driven intrusion that used a leaked client secret to sign in as a service principal and reach Key Vault within minutes. So workload secrets are never in code or images, are rotated, and are scoped so a leak reaches as little as possible.

## Consequences

- Two identity patterns to test and explain. Worth it: it is the difference between an AI that "acts as an admin" and one that holds a narrow, auditable permission.
