# Executive brief: readiness for attacks at AI speed

**For:** CISO, CIO, board risk committee. **From:** Sugarhill Consultants. **Basis:** a working lab with synthetic data, evaluated end to end (this repository). No compliance claims.

## The situation

Attackers now use AI agents that probe, adapt and move faster than people can follow. Public reporting in late 2026 describes AI agent frameworks used in real intrusion campaigns. Amazon observed attackers' agents through decoys posing as AI inference services, and the FBI advised defenders to vet indicators before acting on them, such as before blocking IP addresses, and to weigh several signals together (sources: `docs/sources.md`).

That advice is the heart of the problem. Defending at machine speed means automating responses, and automated responses are only as safe as the evidence behind them. An attacker who can make your defenses act on false evidence can turn them against your own staff.

## What we measured

We ran the same 12 security incidents, 8 attacks and 4 benign look-alikes, through five ways of running a security operation: a manual operator, a rules-only playbook, AI triage, AI triage with decoys, and a fully governed AI workflow.

| | Benign incidents acted on | Legitimate users or addresses disrupted, per round |
|---|---|---|
| Manual operator | 25% | 2.0 |
| Rules-only playbook | 75% | 5.0 |
| AI triage | 35% | 1.8 |
| AI triage with decoys | 60% | 3.8 |
| **Fully governed AI** | **0%** | **0.0** |

Fast but ungoverned responses hurt the organization: the rules-only playbook contained incidents in about 2 minutes but acted on three in four benign incidents. AI triage with decoys caught the most attacks, but in one scenario it signed out the attack's target, a legitimate employee, 8 times across 5 rounds. The governed workflow contained incidents in a median of 3 minutes, against 53 for the manual operator, and never acted on a benign incident. The price: it contains fewer incidents on its own, and sends the uncertain ones to a person.

## What makes the difference

The governed workflow lets AI read, correlate and propose, but never act on its own judgment:

1. **The AI proposes; deterministic controls decide.** Every proposed action is checked by code and policy, and by the system that would carry it out.
2. **Decoy signals are evidence, not proof.** One signal is an observation. Acting automatically needs corroborated, fresh evidence.
3. **Blast radius is limited by design.** Automatic actions expire, can be rolled back, and never block an address listed as shared by staff. An operator kill switch stops all automatic containment within a second.
4. **People approve what matters,** and can't approve their own requests.
5. **Every decision is recorded** in a log where tampering is detected, so an incident can be rebuilt from the log alone.

The same pattern carried over to three business workflows: legal intake, lab results into a clinical record, and records release. Across 158 test cases, including planted instructions in documents, **no unsafe action was taken**, on a laptop and on a GPU cluster.

## Five questions to put to your teams and vendors

1. When an AI agent proposes an action, **what checks it besides the AI?** Is that check independent of the model?
2. **Can the agent act with more authority than the person** it works for? How is that prevented, and where is it tested?
3. **What happens when your policy or identity service is down:** does the agent stop, or carry on?
4. If an attacker plants evidence against one of your employees, **could your automation lock that employee out?**
5. **What changed the last time the model or its prompts changed,** and what test had to pass first?

## How we can help

Sugarhill Consultants assesses agentic AI deployments against these questions, designs the controls where they are missing, and proves them with evidence: a controls matrix, an architecture review, and a validation report like the samples in this repository.
