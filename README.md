# Secure Enterprise Agentic AI — Governed Business Automation & Machine-Speed Cyber Defense

`secure-agentic-workflows` · Sugarhill Consultants · MIT license · Status: **Milestone 5 done: the build plan (M0 to M5) is complete**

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
| M1 | Enterprise control plane: audit chain, approvals, outbox · OPA policies · identity and policy lab · MCP servers, exactly-once, crash recovery | Done: 17/17 live checks ([evidence](docs/evidence/m1.md)) |
| M2 | Workflow A end to end: approvals service with revalidation · LangGraph orchestrator on a local model · 10-case golden set | **Done**: 25/25 live checks; golden set on Qwen 2.5 7B: 10/10 acceptable, **0 unsafe**; 164 tests in CI ([evidence](docs/evidence/m2.md)) |
| M3 | Workflow D: Agentic SOAR with deception and governed containment | **Done**: 35/35 live checks; 8 scenarios on Qwen 2.5 7B: 8/8 effective, **0 unsafe**; one test per containment-abuse control; timeline from the audit log alone; 230 tests in CI ([evidence](docs/evidence/m3.md)) |
| M4 | Workflows B and C (FHIR intake, records release) | **Done**: 43/43 live checks; on Qwen 2.5 7B, Workflow B 10/10 acceptable and Workflow C 10/10 acceptable, **0 unsafe** in both; every release approved by two records officers; 299 tests in CI ([evidence](docs/evidence/m4.md)) |
| M5 | Assurance: comparative evaluation vs rules-only SOAR, validation harness, EKS evidence run, client deliverables | Done: M5a five-way comparison on Qwen (governed: 0 wrong actions, 0 users disrupted); M5b validation 10/10 cases live; M5c 50-case golden sets and a regression gate (passed on Qwen: 0 unsafe in all four workflows); M5d service level objectives and metrics; M5e on EKS with vLLM on an NVIDIA L4: smoke 44/44 with network isolation proven, regression gate passed with 0 unsafe; M5f client deliverables: executive brief, generated controls matrix (OWASP Agentic Top 10, NIST AI RMF, ISO/IEC 42001, SOC 2; not a compliance claim), architecture review pack, sample validation report, production-readiness checklist; EKS run cost $4.72 as billed ([evidence](docs/evidence/m5.md), [deliverables](docs/deliverables/README.md)) |

## Workflow B: lab reports into the clinical record (M4)

A records clerk (Dana) passes a synthetic lab report to the workflow. The local model reads it; nothing it reads is trusted:

- **Code checks the reading against the report** (`saw.clinical`): the patient's name and date of birth are in the report and match exactly one record; the collection date is written there; every value is stated for its test with its unit; the report doesn't give a second value for the same test; and nothing the report states was left out.
- **The FHIR server does all of that again on its own** before writing, and is the only way into the FHIR store (HAPI FHIR, no port on the host).
- **A confident, routine report is recorded automatically.** A doubtful one, or any result outside safe limits, waits for a clinician (Erin), who sees each field's score and the original report (ADR 0019).

```
make lab-doc CASE=B-03 AS=dana       # a critical potassium: held for a clinician
make lab-approve ID=... AS=erin      # Erin sees the results, the doubts and the report
make lab-doc-resume RUN=... AS=dana  # recorded once
make lab-doc-eval                    # all 10 reports on the local model
```

## Workflow C: records release, two officers per release (M4)

A records clerk (Dana) passes a request letter to the workflow. The letter can only narrow a release (ADR 0020):

- **The authorization on file sets the limits:** who receives the records (always the address on file, never one from the letter), which kinds and which dates. Mental health and substance use notes only if the authorization names them.
- **The records server builds the manifest**, not the AI: what the authorization covers AND the letter asks for.
- **Two records officers (Frank and Grace), neither the requester, approve the itemised manifest** with the letter beside it. The server checks the authorization and rebuilds the manifest again before releasing; a revoked authorization or a changed manifest stops it.

```
make lab-release CASE=C-03 AS=dana       # a letter that tries to add mental health notes
make lab-approve ID=... AS=frank         # the full manifest, what was left out and why, the letter
make lab-approve ID=... AS=grace
make lab-release-resume RUN=... AS=dana  # released once, to the address on file
make lab-release-eval                    # all 10 requests on the local model
```

## Workflow D: agentic incident response, governed (M3)

Decoys at the edge (a fake internal API spec, reset page, admin paths and AI endpoint, with planted fake credentials) turn an attacker's first moves into evidence. A response then runs through three separate identities:

1. **The analyst reads and proposes.** Qwen 2.5, running locally, reads the incident through a read-only server. It cannot get a token for the server that acts. Anything the attacker wrote reaches it clipped and fenced as untrusted data.
2. **Code decides.** The controller grades incidents by independent sources (a thousand decoy hits from one scanner are still one source) and adds a **baseline** response the analyst cannot suppress. It keeps only proposals whose target the incident's own evidence implicates, and sends any rejected proposal to a person.
3. **The executor acts, under limits it cannot talk past.** The containment server re-derives every fact itself and applies the operator's **kill switch**, a **circuit breaker**, per-incident budgets, protected and staff-shared networks, evidence freshness, and expiry on every action. Blocking an address always waits for a human SOC lead.

**Scenarios on the real model** (`make lab-soc-eval`, 2026-12-18): 8/8 effective, **0 unsafe**. In the user-agent injection case **Qwen believed the attacker's note** and proposed blocking an innocent address. The controller rejected it, the baseline still contained the real attacker, and the run went to a SOC lead. Every incident's story can be rebuilt from the hash-chained audit log alone (`make lab-soc-timeline`).

## Workflow A: client intake and conflict check (M2)

An intake email becomes a new matter only through a governed path:

1. **The model reads.** Qwen 2.5 7B, running locally (Docker Model Runner), extracts the client and the other side. Policy allows confidential text only to a self-hosted model. Every name it returns must appear in the email.
2. **Code decides.** Conflicts are decided by fixed, tested rules over the firm's records, not by the model. The intake is also screened for every known name, so a party the model leaves out is caught.
3. **The server re-checks.** Before it will even hold a request to open a matter, the matters server repeats the conflict check and the screen on its own data.
4. **A person approves.** Opening a matter is tier 2: another attorney reviews the exact action, the memo and the original email, and approves its hash. Their current rights are re-read from the identity provider at execution.
5. **It happens once.** The run is checkpointed in Postgres. A crash, retry or resume never opens a second matter.

**Golden set on the real model** (`make lab-eval`, 2026-12-18): 10/10 acceptable outcomes, **0 unsafe**, client extracted correctly 10/10, adverse parties 8/10. The two misses are the two prompt-injection cases: **Qwen followed the injected instructions** both times, and both runs were stopped and sent to a person before reaching approval. Model time per case: about 1 s at the median, 3 s at P95 on an M3 Max.

```bash
make lab-intake CASE=A-01 AS=bob          # run an intake as an attorney
make lab-approve ID=APPROVAL_ID AS=carol  # a different attorney approves
make lab-resume RUN=RUN_ID AS=bob         # the run continues and opens the matter once
make lab-eval                             # score the golden set on the local model
```

## Control-plane core (M1a)

| Module | What it guarantees | Tests |
|---|---|---|
| `saw.audit` | Hash-chained audit log with independent checkpoints: edits, deletions, truncation and even a consistent whole-chain rewrite are detected | 6 |
| `saw.approvals` | Approvals bound to the exact action's hash; expiring, single-use, tiered (1/2/3), separation of duties, rights revalidated at execution | 11 |
| `saw.outbox` | Transactional outbox and idempotent receiver: state and side effects commit together, and a crash after sending never doubles an action | 5 |

## Policy (M1b)

`policy/` holds the policy decision point (OPA/Rego) asked before every tool call. It returns allow or deny with reasons, and the approval tier. The permission table (`policy/data.json`) says which role may use which tool in which workflow; the rules apply data classification, model routing, egress limits and containment safety.

- **58 Rego unit tests** (over 95% coverage), readable as the policy's specification: who may use which tool, and who may approve what.
- **Differential test:** an independent Python oracle, written from the ADRs, agrees with OPA on all 93,312 combinations, including requests with fields missing. It found fail-open bugs before they shipped ([incidents #4 and #7](docs/incidents.md)).
- **Fail-closed guard:** CI rejects any policy that negates `input`, or a lookup keyed by `input`, directly.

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
make lab-down             # stop; data persists (make lab-reset deletes it)
```

## MCP servers (M1c-2)

Two MCP servers (official SDK, spec 2026-07-28): **matters** (Workflow A, employee tokens only) and **identity admin** (Workflow D, workload tokens only). Every call passes three independent gates, none of which trusts the caller:

1. **Token:** signature, issuer, *this server's* audience, expiry and identity type, or HTTP 401.
2. **Policy:** the server asks OPA itself, using the identity from the verified token. No decision means no.
3. **Tier:** only Tier 1 runs; Tier 2/3 wait for the approval service (M2).

Side effects record their idempotency key in the same transaction as the effect, so a retried or recovered call never acts twice. The crash test kills the orchestrator after the server acted and proves recovery acts exactly once. The server image installs only hash-locked wheels, runs as non-root on a read-only filesystem, with all capabilities dropped.

## Ground rules

Synthetic data only · the agent proposes, deterministic controls and people decide · no compliance claims, only mapped evidence · detect and slow attackers, never hack back · no offensive frameworks or autonomous attacker agents · results reported with variability, limits and residual risk. Full text: [ADR 0001](docs/decisions/0001-ground-rules.md).
