# ADR 0008: Model lifecycle and behavioural drift

## Status

Accepted (Milestone 0, 2026-12-15); amended 2026-12-16 (local serving)

## Context

Agents are not deterministic, and a model or prompt change can silently break a workflow.

## Decision

- Pin model versions. **Local:** Qwen2.5-7B-Instruct (`ai/qwen2.5`, 4-bit, 4.68 GB) served by **Docker Model Runner** on the Mac host with Metal GPU; containers reach it at `model-runner.docker.internal`. (Amended 2026-12-16: replaces Ollama. Model Runner is already part of Docker Desktop, integrates with Compose, and offers a vLLM-on-Metal backend that may give parity with the EKS engine; tested in M1c.) **EKS:** Qwen2.5-7B on vLLM, as in the LLM platform. Baselines are recorded per serving target, since quantisation changes results.
- Models are pulled by digest and verified on download; a digest mismatch is a failed pull, never retried around (incident #3). The pinned digest is recorded in the M1c evidence.
- Every model, prompt or policy change runs the golden set (ADR 0017); the CI gate blocks regressions.
- In operation, track task success, escalation rate, policy-denial rate and cost per task; an alert fires when they drift from baseline.

## Consequences

- Upgrading a model is a reviewed change with evidence, not a configuration edit.
