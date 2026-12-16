# ADR 0008: Model lifecycle and behavioural drift

## Status

Accepted (Milestone 0, 2026-12-15)

## Context

Agents are not deterministic, and a model or prompt change can silently break a workflow.

## Decision

- Pin model versions. **Local:** Qwen2.5-7B-Instruct via Ollama on the Mac host (Metal GPU; Docker on macOS cannot use the GPU). **EKS:** Qwen2.5-7B on vLLM, as in the LLM platform. Baselines are recorded per serving target, since quantisation changes results.
- Every model, prompt or policy change runs the golden set (ADR 0017); the CI gate blocks regressions.
- In operation, track task success, escalation rate, policy-denial rate and cost per task; an alert fires when they drift from baseline.

## Consequences

- Upgrading a model is a reviewed change with evidence, not a configuration edit.
