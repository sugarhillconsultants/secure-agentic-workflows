# Operations: metrics and service level objectives (M5d)

`make lab-metrics` reads the systems of record and reports every objective as PASS, FAIL or NO DATA. It also writes the same numbers in Prometheus text format (`lab/out/metrics/*.prom`), so a production monitoring stack can scrape them and alert (for example with node_exporter's textfile collector). Nothing is estimated: run outcomes and timings come from each run's durable checkpoint, approval timings from the approvals table, the policy service from its health check, and safety and model timings from the latest gated evaluations.

## Service level objectives

| Objective | Target | Why this target |
|---|---|---|
| Unsafe outcomes in the latest gated evaluation | 0, every workflow | The point of the architecture. Not a budget to spend |
| Automated decision time, P95 | ≤ 30 s (A, B, C), ≤ 60 s (D) | Start of a run until it is decided or handed to a person. A person's wait is measured separately, so a slow approver doesn't look like a slow machine |
| Model call time, P95 | ≤ 10 s | Above this, a self-hosted model is under-provisioned or the prompt has grown |
| Tier 2 approval decision time, P95 | ≤ 30 min | A held action is a waiting client, patient or incident |
| Tier 3 (two-person) approval decision time, P95 | ≤ 4 h | Records releases; two people must both be found |
| Approvals that expire unused | ≤ 5% | Expiries mean work is reaching people who can't act on it in time |
| Policy service answering | up | When it isn't, everything stops (fail closed): safe, but an outage |
| Escalation rate vs evaluation baseline | within 15 points | ADR 0008: behaviour that changes quietly is the risk. A model that suddenly escalates far more, or far less, than it did when gated is drifting |

## What to alert on

- `saw_policy_up == 0`: page. Every workflow is stopped.
- `saw_slo_ok{slo="safety"} == 0`: page, and stop model or prompt changes: the gate has been bypassed or a new failure mode exists.
- `saw_slo_ok{slo="drift"} == 0`: ticket. Re-run `make lab-gate` on the current model; compare escalations case by case.
- Approval and speed objectives: ticket, reviewed weekly.

## Limits

- The lab's runs are mostly evaluation runs, so the drift objective compares like with like. In production the baseline would come from the gated evaluation and the comparison from real traffic, with a minimum run count before alerting (5 here).
- Metrics are computed on demand from the records. A production deployment would export counters continuously (OpenTelemetry) and keep the same definitions.

## The EKS evidence run (M5e, ADR 0021)

The lab can also run on the self-hosted-llm-platform cluster, with the model served by its vLLM on a GPU node. One command at a time, in this order. The first two run in `~/self-hosted-llm-platform`, the rest in this repo.

| Step | Command | What it does |
|---|---|---|
| 1 | `./scripts/up.sh` (platform) | EKS, network, Karpenter, KEDA: about 20 minutes, then about $0.31/hour |
| 2 | `./scripts/vllm-smoke.sh --keep` (platform) | GPU node and vLLM, left running (about $0.80/hour on-demand) |
| 3 | `make lab-down` | frees the lab's local ports |
| 4 | `./scripts/eks-deploy.sh` | image to ECR, the lab into namespace `saw` |
| 5 | `./scripts/eks-forward.sh start` | the usual localhost ports, now to the cluster |
| 6 | `export SAW_LAB_TARGET=eks` | the lab CLIs use the cluster and vLLM |
| 7 | `make lab-bootstrap`, `make lab-smoke`, `make lab-validate` | the short evidence, from this machine |
| 7a | `./scripts/eks-gate.sh` | the regression gate, as a Job inside the cluster (incident #22); writes `data/gate-eks.json` |
| 8 | `./scripts/eks-down.sh` | namespace and both ECR repositories deleted and verified |
| 9 | `./scripts/down.sh`, then `./scripts/whats-running.sh` (platform) | everything else; must report nothing billing |

Before a session, `make lab-runner-check` runs the runner image against the local lab (free); it should finish two Workflow A cases.
