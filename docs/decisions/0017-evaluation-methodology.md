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

## As built for Workflow D (M5a, 2026-12-20)

- **One harness, five configurations** (`saw.compare`, `make lab-soc-compare`), on 12 incidents: the 8 Workflow D scenarios and 4 benign ones (a staff member's typos from the shared office address; an employee travelling; an administrator's typos at home, which looks exactly like D-05's account takeover; the authorised internal scanner touching the decoys).
- **Truth per incident** (`data/compare/truth.json`): which responses stop the attacker, which are harmless, and which hurt a legitimate user. Every action is scored against it.
- **Real where it can be:** correlation, grading, the controller's checks and budget plan, the policy (the lab's OPA), and the analyst (Qwen 2.5 in the lab; a scripted analyst in CI). **Modelled where it must be:** the clock and the people. Human queue, triage, approval and verification times are lognormal draws around stated medians (`Params`); they are assumptions, printed with every report, and every configuration in a repeat gets the same draws.
- **Baselines are written out**, so they can be argued with: the operator's runbook and the playbook's two rules are in the code. The playbook does not allow-list the shared office range by default (`rules_allowlist_office`); a test shows what changes when it does.
- **Limitation:** effects are recorded, not applied to a network; the AI configurations analyse when an incident's evidence is complete, not event by event.
