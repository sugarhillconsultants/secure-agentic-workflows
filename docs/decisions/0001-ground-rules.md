# ADR 0001: Ground rules

## Status

Accepted (Milestone 0, 2026-12-15)

## Context

This is a public reference implementation that touches regulated data patterns (legal, clinical, financial) and security response. It must be safe to publish, honest about its results, and completely separate from any client or government work.

## Decision

- **Synthetic data only.** No real client, patient, financial or security data, ever. A generator creates every record, document and event.
- **The agent drafts or proposes; deterministic controls and people decide**, according to the risk tier (ADR 0006, ADR 0016).
- **No compliance claims.** We publish a controls mapping (OWASP Agentic Top 10, NIST AI RMF, ISO/IEC 42001 Annex A, SOC 2 CC series) with evidence per control. We never say "compliant" or "certified".
- **Honest results.** Every number traces to a committed run under `docs/evidence/`, with case counts, variability, limitations and residual risk. "Zero unauthorised actions observed" is a test result, not proof of no vulnerabilities. Where rules beat AI, we say so (ADR 0017).
- **Detect, mislead and slow down; never hack back** (ADR 0010).
- **No offensive frameworks and no autonomous attacker agent** (ADR 0011).
- **Separation.** Nothing from any employer, client or government programme enters this repository: no code, data, names, architecture or lessons that are not public.
- Account IDs are trimmed to the last four digits in evidence; no secrets are committed.

## Consequences

Some demonstrations are less dramatic than they could be. That is the price of a project an enterprise security team can trust and a hiring manager can read without concern.
