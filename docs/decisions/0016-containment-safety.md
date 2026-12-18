# ADR 0016: Containment safety

## Status

Accepted (Milestone 0, 2026-12-15)

## Context

A defensive agent can harm the organisation it protects: lock out real users, block a shared proxy, cascade failures (OWASP ASI08). The FBI's December 2026 guidance on AI-enabled attacks also tells defenders to vet indicators before acting, such as blocking IP addresses, and to weigh several signals together rather than treating single events as conclusive.

## Decision

- **Tier by impact** (ADR 0006): incident records, extra monitoring, disabling a synthetic honeytoken and time-limited restriction of an isolated lab resource are Tier 1; blocking an address that could affect legitimate users and revoking a real employee's sessions are Tier 2; disabling a privileged identity is Tier 2 or 3; interrupting a production service or changing organisation-wide policy is Tier 3.
- **Abuse controls:** independent evidence validation, blast-radius limits, rate limits and action budgets, evidence expiry, resource-server authorisation, expiry and rollback, circuit breakers, and a kill switch outside the agent's reach.
- **Deception grading:** a decoy access is a suspicious observation; synthetic-credential use is elevated suspicion; deception plus identity events is a higher-confidence incident; only several independent corroborating signals make an incident eligible for automatic response.

- **The resource server re-derives the facts (M3a-2).** Before any containment action, the containment server rebuilds the incident from the event store and its own action log: whether the target appears in the incident's evidence, protected and shared networks, repeats, the per-incident budget (3) and the circuit breaker (5 automatic actions an hour). It passes those facts to the policy; nothing is taken from the caller.
- **Circuit breaker in policy:** containment is automatic only when the server reports an explicitly closed breaker (`context.circuit_open == false`); missing or mistyped means a person decides.
- **Kill switch:** a file only the operator can create (`make lab-kill`), mounted read-only into the containment server and checked before anything else. Unconfigured counts as engaged. Recovery (`containment_lift`) is deliberately not blocked by it.

## Consequences

- Automatic response is rarer than in a naive design. That is the point: speed without safety is not an improvement.
