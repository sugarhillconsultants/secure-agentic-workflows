# ADR 0005: Policy as code with OPA

## Status

Accepted (Milestone 0, 2026-12-15); amended 2026-12-17 (fail-closed rule, differential testing)

## Context

Authorisation rules must be reviewable by a security team independently of agent code, versioned, and tested.

## Decision

- Write policy in **OPA/Rego**. The orchestrator asks the policy decision point before **every** tool call with: identity (user or workload), role, workflow, tool, target, data classification, risk tier, remaining step and spend budget.
- Decisions: `allow`, `deny`, or `require_approval(tier)`.
- Policies have unit tests covering every role × tool × data-class combination; CI fails on an untested rule.
- **Fail closed on missing or mistyped input** (amended 2026-12-17, incident #4). Never negate a comparison over `input` directly: in Rego, `not input.x.y <= 900` is false when `y` is missing, and values of different types compare by type order. Every check is a positive helper that demands the right type (`is_number`, `== true`), and `not` applies only to helpers. A lint test fails the build if `not input.` reappears.
- **Differential testing.** An independent oracle (`tests/policy_oracle.py`), written from the ADR tables, is compared with OPA on every identity × workflow × tool × data class × fact-variant combination. Any disagreement fails CI. Coverage must stay at or above 95%.
- OPA is fetched from the official release and verified against a pinned SHA-256 (`make opa`).

## Consequences

- Policy changes are code reviews, not prompt edits.
- OPA decides before the call; the resource still checks after (ADR 0014). Neither alone is trusted.
