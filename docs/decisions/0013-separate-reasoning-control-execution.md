# ADR 0013: Separate AI reasoning, deterministic control and restricted execution

## Status

Accepted (Milestone 0, 2026-12-15)

## Context

An LLM can be wrong or manipulated (OWASP ASI01, ASI09). It must not hold administrative authority, and prompt instructions are not a control.

## Decision

Workflow D has three components:
1. **AI incident analyst (LLM):** read-only tools. Produces a structured proposal: hypothesis, evidence references, confidence, proposed actions from a fixed menu, and stated uncertainty.
2. **Deterministic response controller (no LLM):** validates evidence freshness and corroboration, target scope, blast radius, policy, budgets and approval; returns accept, reject or escalate.
3. **Restricted containment executor:** performs only accepted, predefined operations, each idempotent and with an expiry or rollback; records the outcome.

## Consequences

- A wrong or injected proposal is stopped by code. This is a named validation case.
- The same separation is available to Workflows A-C for any future high-impact action.
