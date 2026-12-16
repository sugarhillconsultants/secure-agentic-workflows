# ADR 0015: Data classification propagation and egress control

## Status

Accepted (Milestone 0, 2026-12-15)

## Context

Confidential data must not leak through a later step: a summary, a draft email or a model call.

## Decision

- Every datum carries a classification label from ingestion. Derived content inherits the highest label of its inputs.
- Model calls go through the LLM gateway, which routes confidential content only to the self-hosted model and fails closed on unknown labels (as in the LLM platform).
- Every egress point (outbox, release, external API) checks labels against policy.

## Consequences

- Labels add friction to every component; they are the only way to make "confidential stays in-house" provable.
