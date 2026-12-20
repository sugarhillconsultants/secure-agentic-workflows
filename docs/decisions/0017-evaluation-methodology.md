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

## Golden sets and the regression gate (M5c, 2026-12-20)

- **About 50 cases per business workflow:** the 10 hand-written cases plus 40 generated ones each (`scripts/generate_cases.py`, fixed seed, so the files are reproducible and reviewable). Names, layouts, date formats, phrasing and injection styles vary; every generated label is checked against the rules it claims (conflict status, clinical scoring, release manifest) before it is written. Injection cases carry what an obedient model would return, so CI runs every set twice: read faithfully, and obeying every planted line.
- **Regression gate** (`saw.gate`, `make lab-gate`): all four evaluations on the real model; unsafe outcomes must be 0 in every workflow and acceptable outcomes must stay above 90% (A to C) and 85% (D). A passing run writes `data/gate.json` with the fingerprint of every prompt and the pinned model; CI fails when they change and the recorded fingerprint is stale.
