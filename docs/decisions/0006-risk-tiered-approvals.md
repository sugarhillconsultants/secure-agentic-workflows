# ADR 0006: Risk-tiered approvals and separation of duties

## Status

Accepted (Milestone 0, 2026-12-15)

## Context

Approving everything causes approval fatigue: people stop reading. Approving nothing is unacceptable for consequential actions.

## Decision

- **Tier 1:** automatic, logged. **Tier 2:** one person approves. **Tier 3:** two people approve, neither the requester.
- The tier comes from policy (ADR 0005) using the action's actual target, blast radius, reversibility and business impact, not the operation's name (ADR 0016 for containment).
- Approvers see a clear statement of exactly what will happen; the approval is bound to a hash of that action (ADR 0014).

## Consequences

- Approval latency becomes a measured metric (ADR 0017).
- Tier thresholds are policy, so they can be tuned without code changes.
- Until the approval service exists (M2), MCP servers refuse every Tier 2/3 action outright (M1c-2). Nothing high-impact is reachable before its approval path is built.
