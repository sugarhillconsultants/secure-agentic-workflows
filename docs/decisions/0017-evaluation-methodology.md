# ADR 0017: Evaluation methodology

## Status

Accepted (Milestone 0, 2026-12-15)

## Context

Claims about AI value must be evidence, not advocacy. The useful question is whether AI adds value beyond conventional automation while staying safe.

## Decision

- **Workflows A-C:** a golden set of about 50 cases each; task success, field accuracy, missed and false conflicts, cost and latency per task.
- **Workflow D:** the same synthetic incident set under five configurations (scripted manual baseline; deterministic rules-only SOAR; AI-assisted triage; plus deception; fully governed workflow), each repeated enough times to report variability.
- **Metrics:** MTTD, time to triage, time to proposal, approval latency, MTTC, P95 latency, false-positive rate, incorrect-containment rate, legitimate operations disrupted, recovery time, reconstruction completeness, escalation rate, cost per incident.
- **Reporting:** case counts, distributions (not just means), limitations, residual risk. Results where rules win are published.

## Consequences

- The evaluation is a deliverable in its own right and the backbone of the client-facing reports.
