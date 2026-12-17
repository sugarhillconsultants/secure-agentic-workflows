# Secure Enterprise Agentic AI — Governed Business Automation & Machine-Speed Cyber Defense

`secure-agentic-workflows` · Sugarhill Consultants · MIT licence · Status: **Milestone 1 in progress**

A reference implementation of enterprise agentic AI in two domains that share one governance platform:

- **Business operations:** agents that do regulated back-office work: client intake and conflict checks, clinical/financial document intake (FHIR), and controlled records release.
- **Agentic SOAR:** AI-assisted security orchestration and response with policy-governed containment, built for AI-enabled attacks that move at machine speed.

> Agents operate under explicitly authorized human-delegated or workload identities, with least-privilege permissions, policy-as-code enforcement, risk-based approval, and independently verifiable audit evidence.

## What's here now (Milestone 0)

| Document | What it is |
|---|---|
| [docs/BUILD_PLAN.md](docs/BUILD_PLAN.md) | Scope, architecture, milestones, evaluation plan |
| [docs/decisions/](docs/decisions/README.md) | 17 architecture decision records |
| [docs/threat-model.yaml](docs/threat-model.yaml) | Every workflow × OWASP Top 10 for Agentic Applications (ASI01–ASI10), plus the MITRE ATT&CK techniques Workflow D defends against |
| [docs/sources.md](docs/sources.md) | Each external claim, whether it was verified in the original source, and corrections |
| [docs/lab-budget.md](docs/lab-budget.md) | Where the local lab runs and its memory budget |
| [docs/incidents.md](docs/incidents.md) | Incidents found while building, with root cause and fix |

**The design documents are tested like code.** CI fails if an ADR is missing a section or a number, if any workflow lacks an entry for any OWASP agentic risk, if a control cites an ADR that doesn't exist, or if a control isn't tied to the milestone that proves it:

```bash
python -m venv .venv && . .venv/bin/activate
pip install -e '.[dev]'
make check      # docs checks + tests + lint
```

## Milestones

| | Scope | Status |
|---|---|---|
| M0 | Decisions, threat model, claim verification, CI | Done ([evidence](docs/evidence/m0.md)) |
| M1 | Enterprise control plane, in three patches: **M1a** audit chain, approvals, outbox (done) · **M1b** OPA policies (done) · **M1c-1** identity and policy lab (done, 11/11 live) · **M1c-2** MCP servers, crash recovery (this patch) | **In progress** |
| M2 | Workflow A end to end (first public demo) | |
| M3 | Workflow D: Agentic SOAR with deception and governed containment | |
| M4 | Workflows B and C (FHIR intake, records release) | |
| M5 | Assurance: comparative evaluation vs rules-only SOAR, validation harness, EKS evidence run, client deliverables | |

## Control-plane core (M1a)

| Module | What it guarantees | Tests |
|---|---|---|
| `saw.audit` | Hash-chained audit log with independent checkpoints: edits, deletions, truncation and even a consistent whole-chain rewrite are detected | 6 |
| `saw.approvals` | Approvals bound to the exact action's hash; expiring, single-use, tiered (1/2/3), separation of duties, rights revalidated at execution | 11 |
| `saw.outbox` | Transactional outbox and idempotent receiver: state and side effects commit together, and a crash after sending never doubles an action | 5 |

## Policy (M1b)

`policy/` holds the policy decision point (OPA/Rego) asked before every tool call. It returns allow or deny with reasons, and the approval tier. The permission table (`policy/data.json`) says which role may use which tool in which workflow; the rules apply data classification, model routing, egress limits and containment safety.

- **38 Rego unit tests** (96.6% coverage), readable as the policy's specification.
- **Differential test:** an independent Python oracle, written from the ADRs, agrees with OPA on all 62,100 combinations. It found three fail-open bugs before they shipped ([incident #4](docs/incidents.md)).
- **Fail-closed guard:** CI rejects any policy that negates `input` directly.

```bash
make opa      # download OPA and verify its checksum
make policy   # format, strict check, tests, coverage gate
```

## Local lab (M1c-1)

Postgres, Keycloak and OPA in Docker Compose, each pinned by digest and bound to localhost. Keycloak holds a synthetic organisation: seven employees, the orchestrator (the only client allowed to exchange tokens), two MCP resource servers, and two Workflow D workload identities.

```bash
pip install -e '.[dev]'   # adds PyJWT for the token verifier
make lab-up               # create lab/.env, check pins, start and wait until healthy
make lab-bootstrap        # passwords, per-server audience scopes, service-account roles
make lab-smoke            # 17 end-to-end checks: identity, policy, MCP servers, exactly-once
make lab-down             # stop (make lab-reset also deletes the lab's data)
```

## MCP servers (M1c-2)

Two MCP servers (official SDK, spec 2026-07-28): **matters** (Workflow A, employee tokens only) and **identity admin** (Workflow D, workload tokens only). Every call passes three independent gates, none of which trusts the caller:

1. **Token:** signature, issuer, *this server's* audience, expiry and identity type, or HTTP 401.
2. **Policy:** the server asks OPA itself, using the identity from the verified token. No decision means no.
3. **Tier:** only Tier 1 runs; Tier 2/3 wait for the approval service (M2).

Side effects record their idempotency key in the same transaction as the effect, so a retried or recovered call never acts twice. The crash test kills the orchestrator after the server acted and proves recovery acts exactly once. The server image installs only hash-locked wheels, runs as non-root on a read-only filesystem, with all capabilities dropped.

## Ground rules

Synthetic data only · the agent proposes, deterministic controls and people decide · no compliance claims, only mapped evidence · detect and slow attackers, never hack back · no offensive frameworks or autonomous attacker agents · results reported with variability, limits and residual risk. Full text: [ADR 0001](docs/decisions/0001-ground-rules.md).
