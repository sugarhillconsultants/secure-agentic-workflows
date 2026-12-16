# ADR 0016: Containment safety

## Status

Accepted (Milestone 0, 2026-12-15)

## Context

A defensive agent can harm the organisation it protects: lock out real users, block a shared proxy, cascade failures (OWASP ASI08). The FBI's December 2026 guidance on AI-enabled attacks also tells defenders to vet indicators before acting, such as blocking IP addresses, and to weigh several signals together rather than treating single events as conclusive.

## Decision

- **Tier by impact** (ADR 0006): incident records, extra monitoring, disabling a synthetic honeytoken and time-limited restriction of an isolated lab resource are Tier 1; blocking an address that could affect legitimate users and revoking a real employee's sessions are Tier 2; disabling a privileged identity is Tier 2 or 3; interrupting a production service or changing organisation-wide policy is Tier 3.
- **Abuse controls:** independent evidence validation, blast-radius limits, rate limits and action budgets, evidence expiry, resource-server authorisation, expiry and rollback, circuit breakers, and a kill switch outside the agent's reach.
- **Deception grading:** a decoy access is a suspicious observation; synthetic-credential use is elevated suspicion; deception plus identity events is a higher-confidence incident; only several independent corroborating signals make an incident eligible for automatic response.

## Consequences

- Automatic response is rarer than in a naive design. That is the point: speed without safety is not an improvement.
