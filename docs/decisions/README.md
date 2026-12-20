# Architecture decision records

| ADR | Decision |
|---|---|
| [0001](0001-ground-rules.md) | Ground rules |
| [0002](0002-orchestrator-langgraph.md) | Orchestrator: LangGraph |
| [0003](0003-mcp-2026-07-28-and-server-allowlist.md) | MCP 2026-07-28 and a server allowlist |
| [0004](0004-delegated-user-identity.md) | Delegated user identity (Workflows A-C) |
| [0005](0005-policy-as-code-opa.md) | Policy as code with OPA |
| [0006](0006-risk-tiered-approvals.md) | Risk-tiered approvals and separation of duties |
| [0007](0007-audit-and-siem-export.md) | Audit log and SIEM export |
| [0008](0008-model-lifecycle-and-drift.md) | Model lifecycle and behavioural drift |
| [0009](0009-supply-chain.md) | Supply chain |
| [0010](0010-deception-and-no-hack-back.md) | Deception and the no-hack-back line |
| [0011](0011-validation-harness.md) | Validation harness, not an attacker agent |
| [0012](0012-workload-identity.md) | Workload identity for autonomous workflows |
| [0013](0013-separate-reasoning-control-execution.md) | Separate AI reasoning, deterministic control and restricted execution |
| [0014](0014-execution-integrity.md) | Execution integrity |
| [0015](0015-classification-propagation-and-egress.md) | Data classification propagation and egress control |
| [0016](0016-containment-safety.md) | Containment safety |
| [0017](0017-evaluation-methodology.md) | Evaluation methodology |
| [0018](0018-model-extracts-code-decides.md) | The model extracts, code decides, the resource server re-checks |
| [0019](0019-clinical-extraction-and-critical-results.md) | Clinical extraction: the record server scores confidence; critical results always reach a clinician |
| [0020](0020-records-release-the-letter-only-narrows.md) | Records release: the authorization decides, the letter only narrows, two officers approve |
| [0021](0021-eks-evidence-run.md) | The EKS evidence run reuses the platform cluster; the lab's guarantees carry over |
