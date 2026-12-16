# ADR 0005: Policy as code with OPA

## Status

Accepted (Milestone 0, 2026-12-15)

## Context

Authorisation rules must be reviewable by a security team independently of agent code, versioned, and tested.

## Decision

- Write policy in **OPA/Rego**. The orchestrator asks the policy decision point before **every** tool call with: identity (user or workload), role, workflow, tool, target, data classification, risk tier, remaining step and spend budget.
- Decisions: `allow`, `deny`, or `require_approval(tier)`.
- Policies have unit tests covering every role × tool × data-class combination; CI fails on an untested rule.

## Consequences

- Policy changes are code reviews, not prompt edits.
- OPA decides before the call; the resource still checks after (ADR 0014). Neither alone is trusted.
