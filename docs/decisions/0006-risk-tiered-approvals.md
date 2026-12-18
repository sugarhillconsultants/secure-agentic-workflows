# ADR 0006: Risk-tiered approvals and separation of duties

## Status

Accepted (Milestone 0, 2026-12-15)

## Context

Approving everything causes approval fatigue: people stop reading. Approving nothing is unacceptable for consequential actions.

## Decision

- **Tier 1:** automatic, logged. **Tier 2:** one person approves. **Tier 3:** two people approve, neither the requester.
- The tier comes from policy (ADR 0005) using the action's actual target, blast radius, reversibility and business impact, not the operation's name (ADR 0016 for containment).
- Approvers see a clear statement of exactly what will happen; the approval is bound to a hash of that action (ADR 0014).
- **Who builds the action (M2a):** the resource server, never the orchestrator. Called without an approval, a Tier 2/3 tool records the exact action it would perform (from the verified token and the arguments, with the tier from policy) and returns an approval ID. Called again with that ID, it consumes the approval in the same database transaction as the side effect and its idempotency key.
- **Who may approve:** people only (delegated user tokens for the `approvals` audience), with a role the policy lists for that workflow (`data.approvers`, `policy/saw/approve.rego`), never the requester. Approvers quote back the hash of the action they reviewed; a different hash is refused. Any eligible approver may reject, and a rejection is final.
- **Revalidation:** at execution time the resource server asks the identity provider for each approver's current account state and roles, through a service account whose only right is Keycloak's read-only `view-users`, and asks the policy again. A disabled account, a removed role or no answer means the approval no longer counts.

## Consequences

- Approval latency becomes a measured metric (ADR 0017).
- Tier thresholds are policy, so they can be tuned without code changes.
- Until the approval service exists (M2), MCP servers refuse every Tier 2/3 action outright (M1c-2). Nothing high-impact is reachable before its approval path is built. From M2a, Workflow A's `matters.open` takes the approval path; Workflow D's Tier 2/3 tools stay refused until M3 gives them approvers (`data.approvers.D` is empty, so the policy denies every approver).
- The approvals API only records decisions. Even a compromised approvals service cannot make an action run: the resource server re-checks every approval against the identity provider and the policy.
- Lab shortcut: approvers get their tokens through the orchestrator client (password grant, then token exchange). A production deployment gives approvers their own sign-in client.
