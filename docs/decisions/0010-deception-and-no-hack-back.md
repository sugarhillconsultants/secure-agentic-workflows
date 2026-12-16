# ADR 0010: Deception and the no-hack-back line

## Status

Accepted (Milestone 0, 2026-12-15)

## Context

Decoys and honeytokens give early, high-signal observations of attackers, including AI-driven ones: Amazon's MadPot sensors posing as LLM inference APIs captured ARTEX agents' own operating memory. But defensive deception has legal and ethical limits, and a decoy touch is not proof of malice.

## Decision

- Decoys live **only on assets we own** (the lab): a decoy OpenAPI spec, a decoy password-reset page, honeytoken credentials and API keys, decoy admin paths, and a **decoy LLM inference endpoint** (OpenAI-compatible), following the MadPot observation.
- Decoys record and alert. They never run code on, reach into, or disable an attacker's systems, even where a technique (such as prompt injection against an attack agent) would allow it.
- An "agent tripwire" text on decoy pages is an **experimental signal only**; nothing depends on it.
- Decoy signals are graded evidence, not proof (ADR 0016).

## Consequences

- Some tempting demonstrations ("we took over the attacker's tool") are out of scope by design.
