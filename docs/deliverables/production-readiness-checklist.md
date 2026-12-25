# Production-readiness checklist

What this lab proves, and what an organization must add before running a design like it on real data. The status column describes this project, not any client system.

**Status key:** **Done**: built and tested here, with evidence. **Partial**: built in the lab, with a stated gap. **Required**: not in the lab; needed before production. **Out of scope**: deliberately excluded from this project (`docs/BUILD_PLAN.md`, section 8).

## Identity and access

| Item | Status | In this project | Before production |
|---|---|---|---|
| Per-server, audience-bound tokens for each employee (RFC 8693) | Done | Keycloak 26 token exchange; a token for one server is refused by another (M1, validation case 2) | Confirm the production identity provider supports the same exchange, or broker it |
| Separate workload identities for autonomous steps | Done | Analyst, controller and executor identities with minimal roles (M3) | Rotate their credentials automatically; alert on use outside their workflow |
| Short-lived tokens | Done | Exchanged tokens expire in about 5 minutes (smoke check 2) | Keep it; monitor refresh failures |
| Production identity provider | Out of scope | Keycloak in development mode, lab realm | A real tenant (Entra ID, Okta or similar) with MFA and conditional access |
| Role hygiene | Required | Roles come from the lab realm | Regular access reviews, including service accounts (validation case 2's residual risk) |

## Policy and approvals

| Item | Status | In this project | Before production |
|---|---|---|---|
| Policy as code, fail closed | Done | OPA, 69 policy tests, independent oracle; an outage refuses everything (validation case 8) | Run more than one replica, with a service level objective and an outage runbook |
| Policy distribution | Partial | Policies loaded from the repository at start; OPA restarted on every deploy; a smoke check compares what it loaded with the repo | Signed policy bundles, versioned and rolled out like code |
| Risk-tiered approvals with separation of duties | Done | Tier 2 by role; tier 3 by two different records officers; approvals bound to the action's hash, used once (M2, M4) | An approval interface in the tools people already use, with notifications |
| Approval expiry | Partial | 24% of lab approvals expired unused, mostly by design in evaluations (M5d) | Keep evaluation approvals apart from real ones; alert on expiry above target |
| Approver diligence | Required | Approval views show the full action and source text | Approver training, and sampling of approved actions (validation cases 1 and 4) |

## Model and evaluation

| Item | Status | In this project | Before production |
|---|---|---|---|
| Regression gate on every model, prompt or serving change | Done | 158 cases, 0 unsafe required; CI fails on a stale fingerprint; one record per serving target (M5c, M5e) | Golden sets drawn from the organization's own (de-identified) cases |
| Drift monitoring | Partial | Escalation rate against the evaluation baseline (M5d) | Alerting and an owner for each workflow's model behavior |
| Model performance service levels | Partial | Measured; the laptop failed its model-latency target under load, EKS met it (M5d, M5e) | Capacity planning for peak load, with a GPU budget |
| Model provenance | Done | Model pinned by revision and served from a private copy (EKS) | Keep it: no model pulled from the internet at run time |

## Data protection

| Item | Status | In this project | Before production |
|---|---|---|---|
| Synthetic data only | Done | All patients, clients and records are synthetic (ADR 0001) | A data protection impact assessment before any real data |
| Classification and egress | Done | Sensitive kinds leave only when authorized; one recipient (M4) | Map to the organization's own classification scheme and DLP |
| Regulated data agreements | Out of scope | None | Business associate agreements (HIPAA) or equivalents, data residency, retention |
| FHIR store isolation | Done | Reachable only from the FHIR MCP server; enforced by NetworkPolicy and proven on the cluster (smoke check E1) | Add authentication on the store as well, and encrypt traffic between services |

## Audit and monitoring

| Item | Status | In this project | Before production |
|---|---|---|---|
| Tamper-evident audit log | Done | Hash-chained, checkpointed; edits and truncation detected (validation case 10) | Checkpoints to write-once storage outside administrators' reach (ADR 0007) |
| SIEM export | Required | Designed (OCSF JSON, ADR 0007), not built in the lab | Build the export and connect it to the organization's SIEM, with retention |
| Service level objectives and metrics | Done | Defined and measured, Prometheus format (M5d) | Dashboards, alerting and on-call ownership |
| Incident process | Done | 23 incidents logged with cause, fix and regression check | Connect to the organization's incident management |

## Supply chain and runtime

| Item | Status | In this project | Before production |
|---|---|---|---|
| Pinned images and dependencies | Done | Images by digest, Python dependencies by hash, wheels only | Keep it |
| Scanning and SBOM | Done | Trivy (vulnerabilities, secrets, misconfiguration) and an SPDX SBOM in CI | Gate deployments on the scan, with an exceptions process |
| MCP server allowlist | Partial | Address, audience, name and exact tools pinned (validation case 3) | Sign the allowlist and the server images; verify signatures at deploy |
| Dependency updates | Done | Dependabot proposes them; the pinned locks are part of the gate's fingerprint, so an update can't merge without a passing gate | An owner and a schedule; security updates fast-tracked |
| Hardened Kubernetes deployment | Done | Restricted Pod Security profile; no service account tokens; read-only root filesystems except Keycloak in dev mode (M5e) | A production Keycloak image, built ahead of time, so every pod is read-only |
| Orchestrator placement | Partial | The regression gate runs inside the cluster; other lab tools reach it through port-forwards from an operator's machine (incident #22) | Run the orchestrator inside the cluster, behind its own policies, with no port-forwards |
| Secrets | Partial | Kubernetes Secrets created from a local file, per session | A secrets manager, with rotation |
| Persistence and backups | Required | Lab state is ephemeral (emptyDir) | Persistent volumes, backups and tested restores |
| High availability and disaster recovery | Out of scope | Single replicas, one region | Multiple replicas and zones; recovery objectives agreed with the business |
| Cost control | Done | Apply on demand; verified teardown; measured cost per session | Budgets and alerts per environment |

## Containment

| Item | Status | In this project | Before production |
|---|---|---|---|
| Graded evidence, expiry, rollback, attribution limits | Done | M3; validation cases 5 and 6 | Tune the protected and shared address lists with the network team |
| Kill switch | Done | Engaged and released in under a second, locally and on EKS | Assign who may use it, and rehearse it |
| Real containment targets | Out of scope | The lab's own identity provider and edge only | EDR, firewall and cloud IAM integrations, each behind the same controller, with idempotency (validation case 9's residual risk) |
| No hack-back | Done | Nothing reaches outside the lab (ADR 0010) | Keep it, and write it into policy |
