# ADR 0014: Execution integrity

## Status

Accepted (Milestone 0, 2026-12-15)

## Context

Crashes, retries and redeployments must never produce duplicate, half-done or unauthorised side effects, and a compromised orchestrator must not be enough to act.

## Decision

- **Independent resource authorisation:** every MCP server validates the token's audience, scopes and the caller's authority itself, regardless of what the orchestrator or OPA decided.
- **Transactional outbox:** a side effect is written to an outbox in the same database transaction as the workflow state change, then delivered once.
- **Idempotency keys** on every side effect; a resumed workflow checks what already happened before acting.
- **Compensating actions** for multi-step side effects that fail partway.
- **Approvals** expire, are single-use, are bound to the action hash, and are **revalidated at execution** (the approver and requester must still hold their rights).
- **Workflow versioning:** checkpoints record the graph version; a run resumes only under a compatible version, otherwise it is escalated.

## Consequences

- More moving parts in M1, but it is the foundation every later milestone relies on.
