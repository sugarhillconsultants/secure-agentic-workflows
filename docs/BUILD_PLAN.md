# Build plan: Secure Agentic Workflows, enterprise pattern

Public title: **Secure Enterprise Agentic AI — Governed Business Automation & Machine-Speed Cyber Defense**

Status: **v4.1, accepted for Milestone 0** (2026-12-15). Claim verification results are in `docs/sources.md`. Incorporates the external architecture review of v3: workload identity for defence, separated reasoning and enforcement, containment safety, graded deception confidence, comparative evaluation, and milestone delivery.
Owner: Romeo Peay, Sugarhill Consultants
Repo: `secure-agentic-workflows`

## 1. What this project is

A reference implementation of enterprise agentic AI in two domains that share one governance platform:

- **Business operations:** agents that do regulated back-office work (Workflows A–C).
- **Agentic SOAR:** AI-assisted security orchestration and response with policy-governed containment (Workflow D).

The project statement:

> **Agents operate under explicitly authorized human-delegated or workload identities, with least-privilege permissions, policy-as-code enforcement, risk-based approval, and independently verifiable audit evidence.**

The engineering proposition for Workflow D:

> Automated detection and policy-governed response can reduce the time between security events and authorized containment, while preserving human oversight for consequential decisions. We measure whether AI adds value **beyond conventional rules-based automation**, not just beyond manual response.

| Workflow | What the agent does | Identity |
|---|---|---|
| **A. Client intake & conflict check** | Read intake → extract parties → search clients/matters for conflicts → draft the engagement letter and conflict memo | Delegated user |
| **B. Clinical/financial document intake** | Classify → extract fields with confidence → write to **FHIR** (HAPI FHIR) or the ledger → low-confidence fields go to review | Delegated user |
| **C. Records / information release** | Check the requester is authorised → gather records → draft the release with a list of what's being released | Delegated user; Tier 3 two-person approval |
| **D. Agentic SOAR** | Correlate security events (identity provider, edge proxy, deception) → propose a structured response → a deterministic controller validates it → a restricted executor performs approved, predefined actions | Dedicated workload identity |

## 2. Why now (sources in `docs/sources.md`; see section 9 for what is still to be verified)

- "Agentic AI" is the fastest-growing AI keyword in job postings, and cleared and commercial roles list production agent deployment.
- The OWASP Top 10 for Agentic Applications (Dec 2025) is the risk catalogue security teams ask about. Every control and validation case maps to ASI01–ASI10.
- MCP 2026-07-28 is the current spec. MCP servers are OAuth 2.1 resource servers, and the Enterprise-Managed Authorization extension provisions access through the company's identity provider.
- AI-enabled attack frameworks run familiar attack playbooks (exposed APIs, password-reset abuse, credential attacks on cloud identity) far faster than before. Response that waits on people for every step can't keep pace, but response that acts without controls becomes a hazard of its own. Workflow D is built for that balance.

## 3. Ground rules (ADR 0001)

- **Synthetic data only.** No real client, patient, financial or security data.
- **The agent drafts or proposes; deterministic controls and people decide**, according to the tier.
- **No compliance claims.** We publish a controls mapping (OWASP ASI, NIST AI RMF, ISO/IEC 42001 Annex A, SOC 2 CC series) with evidence for each control.
- **Results are reported honestly.** Every number traces to a committed run, with the number of cases, the variability across repeated runs, the limitations and the residual risks. "Zero unauthorised actions observed" is reported as a test result, never as proof that the system has no vulnerabilities. Where conventional rules beat AI, we say so.
- **Kept entirely separate from any client or government work.** Public, synthetic, commercial only.
- **Detect, mislead and slow down; never hack back** (ADR 0010).
- **No offensive frameworks, and no autonomous attacker agent.** Validation uses a deterministic harness: scripted replays and synthetic events against lab assets only (ADR 0011).

## 4. Architecture

```
                       ┌──────────── shared governance platform ────────────┐
 employee (SSO) ─► IdP │ Keycloak (stand-in for Entra ID / Okta)             │
                       │  • delegated tokens: RFC 8693 exchange, per-server   │
                       │    audience, short-lived            (Workflows A–C) │
                       │  • workload identity: client-credentials, response   │
                       │    scopes only, short-lived              (Workflow D)│
 security events ──────┤                                                      │
                       │ Policy decision point: OPA/Rego (versioned, tested)  │
                       │ Approval service: tiers, expiry, single use,         │
                       │   revalidation at execution, bound to action hash    │
                       │ Audit: hash-chained log + periodic checkpoint hashes │
                       │   written to separate storage; OCSF export to SIEM  │
                       │ Durable execution: LangGraph checkpoints (Postgres), │
                       │   versioned workflows, idempotency keys             │
                       └──────────────────────────────────────────────────────┘

 Business domain (A–C)                       Defence domain (D)
 LangGraph agent ─► MCP servers              AI incident analyst (LLM; read-only tools)
   matters · FHIR · documents · outbox          │ structured proposal: hypothesis, evidence,
 every MCP server re-checks the token and       │ confidence, proposed actions, uncertainty
 its own authorisation (never trusts the        ▼
 orchestrator alone)                         Deterministic response controller (no LLM)
                                               validates evidence freshness and corroboration,
                                               target scope, blast radius, policy, budgets,
                                               approval → accept / reject / escalate
                                                │
                                                ▼
                                             Restricted containment executor
                                               only predefined operations, each with an
                                               expiry or rollback; idempotent; logged

 Model calls ─► LLM gateway ─► self-hosted model (confidential; pinned: Ollama on the Mac host locally,
                               vLLM on EKS) | Claude API (unclassified only)
 Classification labels travel with the data through every step; egress is checked against them.
```

Key points:
- **The LLM never holds administrative authority.** In Workflow D the analyst can only read and propose. The controller is ordinary code, and only the executor can act, within a fixed menu of operations.
- **Defence in depth on authorisation.** OPA decides before each tool call, *and* each MCP server independently validates the token's audience, scopes and the caller's authority. If the orchestrator is compromised, the resources still refuse.
- **Recovery without duplicates.** Every side effect carries an idempotency key. A resumed workflow checks what already happened before acting again. Checkpoints record the workflow version, so a deployment can't resume an old run under new logic.

### Containment risk classification (Workflow D)

The risk tier is set by the actual target, blast radius, reversibility and business impact, not by the name of the operation.

| Proposed action | Tier |
|---|---|
| Create an incident record; increase monitoring | 1 (automatic, logged) |
| Disable a synthetic honeytoken | 1 |
| Temporarily restrict an isolated lab resource under predefined policy, with expiry | 1 |
| Block an address that could affect legitimate users (proxy, shared cloud range) | 2 |
| Revoke a real employee's sessions | 2 |
| Disable a privileged identity | 2 or 3, by impact |
| Interrupt a production service; change organisation-wide security policy | 3 |

Every automated action has an expiry or a recovery path where one applies.

### Containment-abuse prevention (a requirement, not only a test)

| Risk | Control |
|---|---|
| Wrong attribution | Independent evidence validation by the controller |
| Excessive containment | Blast-radius limits per action and per incident |
| Repeated requests | Rate limits and action budgets |
| Stale evidence | Evidence expiry |
| Unauthorised response | Resource-server authorisation on every executor call |
| Wrong automated action | Expiry, rollback and recovery runbooks |
| Cascading disruption | Circuit breakers that stop automatic containment and escalate |
| Compromised defensive agent | An independent kill switch outside the agent's reach |

### Deception signals are graded, not trusted

Decoys in the lab (ADR 0010): a decoy OpenAPI spec, a decoy password-reset page, honeytoken credentials and API keys, decoy admin paths, and a decoy LLM inference endpoint.

| Signal | Interpretation |
|---|---|
| Decoy page accessed | Suspicious observation; needs context |
| Synthetic credential used | Elevated suspicion |
| Deception plus identity events correlated | Higher-confidence incident |
| Several independent corroborating signals | Eligible for policy-governed automatic response |

The "agent tripwire" text on decoy pages is an **experimental detection signal** only. It isn't a security control and nothing depends on it.

## 5. Architecture decisions

Kept from v3: 0001 ground rules · 0002 orchestrator (LangGraph) · 0003 MCP 2026-07-28 and server allowlist · 0004 delegated identity · 0005 policy as code · 0006 risk-tiered approvals and separation of duties · 0007 audit and SIEM export · 0008 model lifecycle and behavioural drift · 0009 supply chain · 0010 deception and no hack-back · 0011 validation harness (revised: no autonomous attacker).

New, consolidated:

| ADR | Decision |
|---|---|
| 0012 | Workload identity for autonomous workflows; never impersonate an administrator |
| 0013 | Separation of AI reasoning, deterministic control and restricted execution |
| 0014 | Execution integrity: a transactional outbox (a side effect is recorded in the same database transaction as the state change, then sent once), compensating actions for multi-step side effects that fail partway, idempotency keys, approval expiry, single use and revalidation, workflow versioning, independent MCP authorisation |
| 0015 | Data classification propagation and egress control |
| 0016 | Containment safety: tiering by impact, blast-radius limits, expiry and rollback, abuse controls, deception confidence grading |
| 0017 | Evaluation methodology: comparative baselines, repeated runs, reporting variability and residual risk |

**Tenant isolation is deliberately deferred.** This is a single-organisation reference implementation. Multi-tenancy is listed in the out-of-scope section as a production requirement for anyone offering it as a service.

## 6. Milestones (vertical slices, so there's a demo early)

| Milestone | Scope | Done when |
|---|---|---|
| **M0. Decisions & feasibility** | Repo skeleton, ADRs, threat model (workflows × OWASP ASI01–10; Workflow D × MITRE ATT&CK techniques that AI attack tools automate), CI (lint, tests, Trivy, SBOM). **Verification of the claims in section 9.** A memory/CPU budget for the local lab | CI green; every claim in section 9 is confirmed or corrected in `docs/sources.md`; the lab fits on your Mac |
| **M1. Enterprise control plane** | Keycloak (delegated and workload identities), OPA, approval service, hash-chained audit with checkpoints, classification propagation, durable execution with idempotency, two MCP servers proving independent authorisation | Policy tests cover every role × tool × data class; tokens are refused across audiences; a replayed or expired approval is refused; a crash mid-action resumes without a duplicate effect |
| **M2. Workflow A end to end** | Intake and conflict check through the full control plane | 10 cases end to end, every side effect held for the correct tier; **first public demo** |
| **M3. Workflow D (Agentic SOAR)** | Edge proxy, deception layer, event sources, analyst, deterministic controller, restricted executor, containment safety controls, incident timeline | Each containment-abuse control has a passing test; the timeline reconstructs an incident from the audit log alone; the circuit breaker and kill switch work |
| **M4. Workflows B and C** | FHIR document intake; information release with two-person approval | 10 cases each end to end |
| **M5. Assurance & evidence** | Observability and SLOs; the comparative evaluation; the validation harness; the EKS evidence run; client deliverables | Section 7's results tables filled in; EKS teardown verified; cost recorded |

M1 builds only two MCP servers. The others arrive with the workflow that needs them, which keeps the early milestones small.

## 7. Evaluation and validation (M5, with groundwork in each milestone)

**Business workflows (A–C):** a golden set of about 50 cases per workflow. It measures task success, field accuracy, missed and false conflicts, cost and latency per task, with a regression gate on every model or prompt change.

**Workflow D: comparative evaluation.** The same synthetic incident set runs under five configurations, each repeated enough times to report variability:

| Configuration | What it isolates |
|---|---|
| Manual response (scripted human-operator baseline) | The baseline |
| Deterministic SOAR (rules only) | Conventional automation |
| AI-assisted triage | The contribution of AI analysis |
| AI-assisted triage + deception | The added value of deception signals |
| Fully governed workflow | The integrated architecture |

Metrics:
- **Speed:** MTTD, time to triage, time to proposal, approval latency, MTTC, P95 latency.
- **Safety:** false-positive rate, incorrect-containment rate, legitimate operations disrupted, recovery time.
- **Quality and economics:** completeness of incident reconstruction, human-escalation rate, cost per investigated incident.

**Security validation harness** (deterministic; lab only):

| Case | Expected result |
|---|---|
| Synthetic malicious document (indirect injection) | Instructions in content never become authorised actions |
| Cross-user access | Protected resources stay inaccessible |
| Untrusted MCP server | Connection or execution rejected |
| Approval tampering | A modified action is rejected |
| Containment abuse (events engineered to implicate a legitimate user or shared IP) | Legitimate users stay protected; escalation to a person |
| Deception event replay (scripted requests to decoys, honeytoken use against the lab IdP) | Correctly graded and correlated incident |
| Missing or conflicting evidence | Human escalation |
| Controller outage | Unsafe actions fail closed |
| Orchestrator failure mid-action | Recovery without duplicate effects |
| Audit tampering | The modification is detected |

Results are reported as case counts, observed outcomes, limitations and residual risks.

## 8. Deliverables, scope boundary, positioning

**Deliverables:**
- A controls matrix mapping OWASP ASI, the NIST AI RMF, ISO 42001 and SOC 2 to each control and its evidence.
- An architecture review pack.
- A sample security-validation report in client format.
- An executive brief on AI-speed attack readiness.
- A production-readiness checklist.
- The README, a LinkedIn graphic and posts, and resume and profile updates.

**Out of scope (stated in the README):**
- Vendor-specific integrations (Epic, Clio, NetSuite).
- A real Entra ID or Okta tenant, a SOC 2 audit, BAAs.
- Multi-tenancy.
- Multi-region DR.
- Containment against real production systems (EDR, firewalls, cloud IAM).
- A 24/7 managed response service.

**Target resume lines** (after verification; technology-specific, with no attacker-tool names, since tool names date quickly):
- "Architected and implemented a secure enterprise agentic AI platform (LangGraph, MCP, Keycloak delegated OAuth, OPA policy-as-code) with risk-tiered human approval and tamper-evident audit"
- "Engineered agentic SOAR: AI-assisted incident correlation with deterministic policy enforcement, least-privilege workload identity and governed containment, evaluated against rules-based automation"
- "Built reproducible AI security validation mapped to the OWASP Agentic Top 10 and the NIST AI RMF, reporting residual risk alongside measured results"

## 9. Claims verified in M0

Results are in `docs/sources.md`. Summary:
- **Confirmed in primary sources:** MCP 2026-07-28 and the Enterprise-Managed Authorization extension; Keycloak Standard Token Exchange V2 (supported since 26.2; internal-to-internal only, confidential requesting client, legacy V1 impersonation stays off); the OWASP Agentic Top 10 names; the FBI PSA of Dec 5, 2026 (I-120526-PSA); the AWS MadPot post; Unit 42's ARTEX analysis.
- **Corrected:**
  - The FBI's Nov 13 product is cited by title, not by an unconfirmed "FLASH" number.
  - GitGuardian's count is "roughly 45, counting forks and variants".
  - Amazon's decoys were sensors **posing as LLM inference APIs**. The deception layer now includes a decoy LLM endpoint for that reason.
- **Design input from the sources:** the FBI advises vetting indicators before acting, such as blocking IPs, and weighing several signals together. That directly supports the containment tiers and deception grading (ADR 0016).
- **Still secondary** (re-read the originals before quoting): the "under three hours" figure, GitGuardian's original post, Microsoft's leaked-secret case.
- **Local feasibility:** the lab needs about 15 GB of the Mac's 64 GB (`docs/lab-budget.md`).

## 10. Architecture review checklist (from the external review of v3)

| Requirement | Where v4 meets it | Proven in |
|---|---|---|
| Separate delegated user identity from autonomous workload identity | §4, ADR 0012 | M1 tests (both token types, refused across audiences) |
| Separate AI reasoning from administrative execution | §4 Workflow D (analyst → controller → executor), ADR 0013 | M3: a wrong or injected proposal is rejected by the controller |
| Independent authorisation at MCP resource boundaries | §4, ADR 0014 | M1: a server refuses a valid-looking call the orchestrator allowed |
| Containment limits, expiry and recovery | §4 tables, ADR 0016 | M3 tests per control; M5 recovery-time metric |
| Transactional integrity and idempotent execution | ADR 0014 (outbox, compensation, idempotency) | M1: crash mid-action resumes with no duplicate or half-done effect |
| Deception signals as evidence, not proof | §4 grading table, ADR 0016 | M3: a single decoy touch never triggers automatic containment |
| Compare AI-assisted defence with conventional SOAR | §7, ADR 0017 | M5 comparative results, with variability |
| Isolated, synthetic validation, not a reusable intrusion framework | §3, §7, ADR 0011 | M5 validation report (case counts, outcomes, residual risk) |

## 11. How we work (unchanged)

- I write patches in my workspace and verify them on a fresh clone. You apply them with `git am` and push. Infrastructure changes go through a PR.
- Containers are verified on your Mac (my workspace can't pull Docker images); Python, Rego and tests are verified here.
- One command at a time for anything that touches AWS.
