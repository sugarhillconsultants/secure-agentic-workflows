# ADR 0007: Audit log and SIEM export

## Status

Accepted (Milestone 0, 2026-12-15)

## Context

Enterprises need to answer: who did what, on whose authority, based on which agent output, and who approved it. The answer must be tamper-evident and land in their SIEM.

## Decision

- Every plan, tool call, policy decision, approval and side effect is appended to a **hash-chained** log (each record includes the previous record's hash).
- At fixed intervals the current head hash is written to **separate storage** the orchestrator cannot modify (independent checkpoints), so rewriting history is detectable even by someone who controls the log.
- Records are exported in **OCSF** JSON to the SIEM; OpenTelemetry traces go to Tempo, joined by trace ID.

## Consequences

- Audit integrity has its own validation case (deliberate tampering is detected).
- The incident timeline for Workflow D is rebuilt from the audit log alone.
