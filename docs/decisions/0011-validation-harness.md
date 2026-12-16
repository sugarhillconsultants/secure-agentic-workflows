# ADR 0011: Validation harness, not an attacker agent

## Status

Accepted (Milestone 0, 2026-12-15)

## Context

We must test detection and containment against realistic behaviour, without publishing a reusable intrusion tool or depending on unvetted offensive frameworks (ARTEX forks are code from an abused tool).

## Decision

- A **deterministic harness** drives validation: (1) synthetic security events injected into the event sources, and (2) **scripted, non-AI replays** of reconnaissance and credential patterns against lab assets only (requests to decoys, honeytoken logins at the lab IdP, enumeration of auth endpoints).
- The harness can reach only the lab network; every action is logged; it has a kill switch.
- No LLM-driven attacker, and no third-party offensive framework.

## Consequences

- Results show how the defence responds to known patterns, not to an adaptive adversary. That limit is stated in every report.
