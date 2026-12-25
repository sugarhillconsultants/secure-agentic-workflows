# ADR 0008: Model lifecycle and behavioural drift

## Status

Accepted (Milestone 0, 2026-12-15); amended 2026-12-16 (local serving)

## Context

Agents are not deterministic, and a model or prompt change can silently break a workflow.

## Decision

- Pin model versions. **Local:** Qwen2.5-7B-Instruct (`ai/qwen2.5`, 4-bit, 4.68 GB) served by **Docker Model Runner** on the Mac host with Metal GPU; containers reach it at `model-runner.docker.internal`. (Amended 2026-12-16: replaces Ollama. Model Runner is already part of Docker Desktop, integrates with Compose, and offers a vLLM-on-Metal backend that may give parity with the EKS engine; tested in M1c.) **EKS:** Qwen2.5-7B on vLLM, as in the LLM platform. Baselines are recorded per serving target, since quantisation changes results.
- Models are pulled by digest and verified on download; a digest mismatch is a failed pull, never retried around (incident #3).
- **Pinned local model** (verified 2026-12-17): `ai/qwen2.5`, model ID `sha256:d23f1d398f07505076f12ed79161f3b70ff07f020a93513e39cf1ad8ecee7113`, GGUF, Q4_K_M, 7.62 B parameters, 4.36 GiB, created 2025-03-24. The `latest` tag is mutable, so the lab checks this ID at start-up and refuses to run against any other.
- Every model, prompt or policy change runs the golden set (ADR 0017); the CI gate blocks regressions.
- In operation, track task success, escalation rate, policy-denial rate and cost per task; an alert fires when they drift from baseline.

## Consequences

- Upgrading a model is a reviewed change with evidence, not a configuration edit.

## As built (M5c, M5d; 2026-12-20)

- **Gate:** `make lab-gate` evaluates all four workflows on the pinned model; `data/gate.json` records the fingerprint of every prompt and the model, and CI fails when either changes without a new passing run (`saw.gate`).
- **Drift and operating metrics:** `make lab-metrics` computes task outcomes, escalation rate, policy denials, automated decision time and approval times from the systems of record, checks them against the objectives in `docs/operations.md` (escalation rate within 15 points of the gated baseline is the drift alert), and writes them in Prometheus format.

## Addendum: dependencies are part of the fingerprint (M5, 2026-12-24)

The gate's fingerprint now covers the pinned dependencies of the servers and of the in-cluster runner (`lab/servers.lock.txt`, `lab/runner.lock.txt`), as well as every prompt and the model. A dependency update changes what the gate measured, so it can't merge until the gate passes on it: Dependabot's updates included. The first change under this rule updated the MCP SDK to 2.4.0 and four related packages together, and aligned the two lock files, which had drifted apart; a test now fails if they disagree on any package they share.
