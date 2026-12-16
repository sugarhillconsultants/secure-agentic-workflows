# ADR 0002: Orchestrator: LangGraph

## Status

Accepted (Milestone 0, 2026-12-15)

## Context

Workflows pause for human approval (sometimes for hours), must survive crashes and redeployments, and need step-level audit. The orchestrator must support interrupts, durable checkpoints and explicit graphs that a reviewer can read.

## Decision

Use **LangGraph** with its Postgres checkpointer. Each workflow is an explicit graph; approvals are interrupts; every node boundary is a checkpoint. The Claude Agent SDK was considered: strong for open-ended agents, but our workflows are deliberately constrained graphs, and LangGraph's interrupt and checkpoint model fits approval-gated work directly.

## Consequences

- Workflows are versioned graphs (ADR 0014 covers resuming across versions).
- LangGraph is not trusted for security decisions: policy (ADR 0005), resource authorisation (ADR 0014) and containment control (ADR 0013) sit outside it.
