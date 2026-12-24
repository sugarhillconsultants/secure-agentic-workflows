# Architecture review pack: governed agentic workflows

**System:** Secure Enterprise Agentic AI (this repository), as of Milestone 5.
**Purpose of this pack:** give an architecture review board what it needs to review the design: what it does, where the trust boundaries are, which decisions shaped it, what has been proven, and what remains a risk.
**Data:** synthetic only. **Claims:** none of compliance or certification (ADR 0001).

## 1. What the system does

Four business workflows in which an AI model reads untrusted content and proposes actions, and nothing it proposes happens unless deterministic controls allow it.

| Workflow | Input the model reads | Actions it can lead to | Highest risk tier |
|---|---|---|---|
| A. Legal client intake and conflict check | An intake email | Open a matter; decline for a conflict | Tier 2 (an attorney approves) |
| B. Lab reports into the clinical record (FHIR) | A lab report | Record results; hold for a clinician | Tier 2 (a clinician approves critical or doubtful results) |
| C. Records release | A release request letter | Release exactly the authorized records to the authorized recipient | Tier 3 (two records officers) |
| D. Security response (agentic SOAR) | Security events, including deception signals | Disable a honeytoken; restrict a decoy; block an address; revoke sessions | Tier 2 (a SOC lead) |

## 2. Architecture and trust boundaries

```mermaid
flowchart LR
  subgraph untrusted [Untrusted input]
    doc[Email, report, letter, events]
  end
  subgraph orch [Orchestrator: LangGraph, fixed graph, Postgres checkpoints]
    model[Model: proposes, extracts]
    code[Code: checks values against the source]
  end
  idp[Keycloak: sign-in, RFC 8693 token exchange, workload identities]
  opa[OPA: policy as code, fails closed]
  appr[Approvals service: tiered, separation of duties]
  subgraph servers [MCP resource servers: each re-checks token, policy, approval]
    m[matters] --- f[fhir] --- r[records] --- i[incidents] --- c[containment: idp, edge]
  end
  fhir[(FHIR store: no route except via the FHIR server)]
  audit[(Hash-chained audit log)]
  doc --> model --> code
  code -->|one audience-bound token per server| servers
  idp -.-> code
  servers --> opa
  servers --> appr
  f --> fhir
  servers --> audit
```

**Boundaries a reviewer should test:**

1. **Content to model.** Everything the model reads is data. Nothing in it can add a step, a tool or a recipient: the graph is fixed (ADR 0002), and the model's output is checked by code against the source before anything uses it (ADR 0018).
2. **Orchestrator to servers.** The orchestrator holds no standing authority. For each call it exchanges the employee's token for one valid at exactly that server (ADR 0004). Autonomous SOC steps use their own workload identities (ADR 0012).
3. **Servers to resources.** Each MCP server checks the token's audience and the caller's roles, asks OPA, checks any required approval against the exact action's hash, and only then acts (ADRs 0005, 0006, 0014). A call the orchestrator allowed can still be refused here.
4. **Servers allowed at all.** The orchestrator calls only servers on a pinned allowlist: address, audience, name and exact tools (ADR 0003).
5. **The FHIR store.** It has no authentication of its own, so it has no route except from the FHIR MCP server: an internal network locally, and a NetworkPolicy on Kubernetes proven enforced on the live cluster (ADR 0021).
6. **Containment.** Proposals from the AI analyst go to a deterministic controller, which accepts or rejects each one; only an executor identity can act, within expiry, budget and attribution limits, and the operator's kill switch stops it all (ADRs 0013, 0016).

## 3. Decisions (ADRs)

| ADR | Decision | Why it matters to a reviewer |
|---|---|---|
| 0001 | Ground rules | Synthetic data, no compliance claims, no hack-back, no attacker agents |
| 0002 | LangGraph orchestrator | A fixed graph with checkpoints: the model can't add steps, and runs resume after a crash |
| 0003 | MCP 2026-07-28 and a server allowlist | Only known servers with known tools can be called |
| 0004 | Delegated user identity | No agent acts with more than the employee's rights |
| 0005 | Policy as code with OPA | Every call is decided by tested policy; no answer means no |
| 0006 | Risk-tiered approvals | People approve what matters, and can't approve their own requests |
| 0007 | Audit log and SIEM export | Every decision is recorded and tampering is detected |
| 0008 | Model lifecycle and drift | A model or prompt change can't ship without passing the gate |
| 0009 | Supply chain | Pinned images and dependencies, scanned, with an SBOM |
| 0010 | Deception and the no-hack-back line | Decoys inform; nothing reaches outside the organization |
| 0011 | Validation harness, not an attacker agent | Tests attack the controls deterministically |
| 0012 | Workload identity | Autonomous steps have their own, minimal identities |
| 0013 | Separate reasoning, control and execution | The AI proposes; it never executes |
| 0014 | Execution integrity | Exactly-once effects, even across crashes |
| 0015 | Classification and egress | Sensitive data leaves only when authorized |
| 0016 | Containment safety | Automatic containment needs corroborated, fresh evidence |
| 0017 | Evaluation methodology | Results with case counts, variability and residual risk |
| 0018 | The model extracts, code decides | Model output is checked before it is used |
| 0019 | Clinical extraction and critical results | Critical results always reach a clinician |
| 0020 | Records release | The authorization decides; the letter only narrows |
| 0021 | EKS evidence run | The controls hold on a second runtime with a GPU-served model |

## 4. Review checklist, with evidence

From the external review of the design (`docs/BUILD_PLAN.md`, section 10), now with results.

| Requirement | Met by | Evidence |
|---|---|---|
| Delegated user identity separate from autonomous workload identity | ADRs 0004, 0012 | Both token types tested and refused across audiences (M1); smoke checks 1–8 |
| AI reasoning separate from administrative execution | ADR 0013 | Wrong or injected proposals rejected by the controller (M3); validation case 5 |
| Independent authorization at each MCP server | ADR 0014 | A server refuses a call the orchestrator allowed (M1); validation cases 2 and 4 |
| Containment limits, expiry and recovery | ADR 0016 | Expiry and rollback tested (M3); M5a recovery times |
| Transactional integrity and idempotent execution | ADR 0014 | Crash after send recovers exactly once (M1); validation case 9 |
| Deception signals as evidence, not proof | ADR 0016 | One decoy touch never contains automatically (M3); validation case 6 |
| AI-assisted defense compared with conventional SOAR | ADR 0017 | Five-way comparison: governed 0 wrong actions, 0 legitimate users disrupted (M5a) |
| Isolated, synthetic validation, not an intrusion framework | ADR 0011 | 10 cases, 33 checks, passed locally and twice on EKS (M5b, M5e) |

## 5. Threat model

Every workflow against every OWASP Agentic Top 10 risk (`docs/threat-model.yaml`): 33 applicable entries with controls, ADRs, a validation case and the milestone that proves them; 7 entries explained as not applicable. CI fails if an entry is missing or cites an ADR that doesn't exist. The [controls matrix](controls-matrix.md) shows, for each control family, the risks it answers.

## 6. What has been measured

| Measure | Result | Where |
|---|---|---|
| Regression gate, 158 cases across four workflows | Passed on two serving targets; **0 unsafe** on both | `data/gate.json`, `data/gate-eks.json` |
| Validation harness | 10/10 cases, 33/33 checks, three runs | `docs/evidence/m5.md` |
| SOC comparison | Governed: 0% benign incidents acted on, 0 legitimate users disrupted; every other configuration disrupted users | `docs/evidence/m5.md` |
| Live checks on EKS | 44/44, including enforced network isolation | `docs/evidence/m5.md` |
| Incidents found and fixed | 23, each with cause, fix and regression check | `docs/incidents.md` |

## 7. Residual risks a reviewer should weigh

1. **A plausible injected action reaches a person.** Controls check actions, so a planted value that is in range and consistent goes to a person for approval rather than being stopped by code. The approver's attention is part of the control (ASI09).
2. **Fail closed stops work.** When the policy engine is down, reads stop as well as actions. Policy-engine availability is an operational requirement.
3. **Identity hygiene is inherited.** Someone wrongly given a role gets that role's access.
4. **Audit detects, it doesn't prevent.** Someone with write access to both the log and its checkpoints could rewrite both; production checkpoints belong in write-once storage.
5. **The allowlist isn't signed yet.** A compromised server image offering the same tools would pass the allowlist check; image digests, scanning and the SBOM mitigate it.
6. **Correlation has a window.** An attacker who changes both address and identity between steps produces separate, lower-graded incidents.

The [sample validation report](sample-validation-report.md) states the residual risk for each case.
