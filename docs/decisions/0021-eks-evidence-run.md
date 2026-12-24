# ADR 0021: The EKS evidence run reuses the platform cluster; the lab's guarantees carry over

## Status

Accepted (Milestone 5, 2026-12-20)

## Context

Milestones 1 to 5 ran on a laptop: Docker Compose and Docker Model Runner. M5 closes with an evidence run on AWS with a GPU, to show the controls don't depend on the laptop. The companion project self-hosted-llm-platform already builds an EKS cluster with Karpenter GPU nodes and serves the same model (Qwen2.5-7B-Instruct, pinned by commit) with vLLM, loaded from S3, with a tested teardown. A second cluster would cost more and prove less.

Moving the lab must not quietly drop a guarantee the local lab gives: the FHIR store reachable only through the FHIR MCP server, images pinned by digest, secrets kept out of the repo, a kill switch only the operator can set, and no AWS account ID in committed files.

## Decision

- **Reuse the platform's cluster.** Bring it up with its own scripts (`up.sh`, then `vllm-smoke.sh --keep` for the model) and tear it down with them (`down.sh`, `whats-running.sh`). The platform turns on the VPC CNI's network policy agent, so NetworkPolicies are enforced.
- **The lab runs in its own namespace, `saw`** (`k8s/saw`), with the same services, environment and hardening as `lab/compose.yaml`. `tests/test_eks_static.py` keeps the two in step. No pod gets a service account token, and none needs AWS access.
- **Isolation as NetworkPolicy, proven, not declared.** Only the FHIR MCP server may reach the FHIR store, and the store may reach nothing. Only the lab's servers may reach Postgres. Nothing outside the namespace may reach the rest. Each pod is selected by exactly one ingress policy, because policies add up. Smoke check E1 proves enforcement on the running cluster. No port-forward is ever opened to the FHIR store.
- **The server image is built from one commit** for linux/amd64 and pushed to an ECR repository with immutable tags and scan on push. It is deployed by digest. The deploy refuses uncommitted changes and records the commit; the gate refuses to run if the running image isn't that commit's.
- **The kill switch** is a file in a volume the containment server mounts read-only. Only a sidecar with no ports can write it, so engaging it takes `kubectl exec` rights: an operator's, not the lab's.
- **The lab CLIs run unchanged** from the operator's machine through port-forwards bound to 127.0.0.1 on the usual ports, with `SAW_LAB_TARGET=eks` (`lab/target.py`). The EKS Keycloak's client secrets go to their own file, so the local lab's are never overwritten.
- **vLLM on EKS is a different serving target** from Docker Model Runner, even with the same model. Its results go to `data/gate-eks.json`, fingerprinted with `k8s/eks.lock.json`. They never replace `data/gate.json`, which CI enforces.
- **The run is one session.** State is in emptyDir volumes and is gone when the namespace is deleted. `scripts/eks-down.sh` deletes the namespace and the ECR repository and verifies both are gone; the platform's `whats-running.sh` must then report nothing billing. The cost is recorded in the M5 evidence.

## Consequences

- The evidence shows the same controls on a second runtime with a GPU-served model, for about $3–5 a session, using a teardown already proven in the platform project.
- Port-forwards bypass NetworkPolicy, as everywhere in Kubernetes. That is acceptable for an operator's lab session and is why the FHIR store gets none. A production deployment would put the orchestrator in the cluster, behind its own policies, with no port-forwards at all.
- Every pod meets the restricted Pod Security profile, which the namespace enforces. Postgres and the FHIR store now run non-root with read-only root filesystems, locally too (`lab/compose.yaml`), so a local `make lab-up` exercises the same hardening before any money is spent. Keycloak's root filesystem stays writable: dev mode rebuilds its classes at start. That is the one Trivy exception, scoped to its manifest and explained in `.trivyignore.yaml`.
- Keycloak runs in dev mode with an in-memory realm, as locally. This is a lab, not a reference production identity deployment.

## Addendum: the gate runs inside the cluster (incident #22)

The first EKS session showed that a long evaluation can't depend on port-forwards: they run through the cluster's API endpoint and dropped every few minutes, so the gate never finished, though smoke (44/44), validation (10/10) and a comparison round did.

- **The gate runs as a Job in the `saw` namespace** (`k8s/runner/job.yaml`), started, followed and collected by `scripts/eks-gate.sh`, which deletes it afterwards.
- **Same tools, same commit.** The runner image (`lab/runner.Dockerfile`) holds `lab/`, `src/` and `data/` from the commit the servers were built from. Its dependencies come from `lab/runner.lock.txt`, hashes enforced, wheels only. The gate inside checks the commit it was built from against the deploy record; the script has already checked the running server image against it.
- **A relay sidecar instead of tunnels.** It listens on 127.0.0.1 inside the pod and gives the runner the same localhost addresses the operator's machine has, so the allowlist's URLs and Keycloak's issuer are unchanged. It has no route to the FHIR store.
- **Least privilege.** No service account token, no AWS access, the restricted Pod Security profile, read-only root filesystems. Secrets are mounted from a Kubernetes Secret created for the run and deleted after it; `.dockerignore` keeps them out of every image. Without API access the runner can't read the kill switch, so the script checks it is released before starting.
- **Tried locally first, for free.** `make lab-runner-check` runs the same image and relay against the local lab.
