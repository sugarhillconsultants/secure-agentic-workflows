# Client deliverables (Milestone 5)

The documents Sugarhill Consultants would hand a client after an engagement like this one, written from this project's own evidence. Every number traces to `docs/evidence/`. All data in the lab is synthetic, and nothing here claims compliance, conformity or certification with any framework (ADR 0001).

| Document | For | What it answers |
|---|---|---|
| [Executive brief](executive-brief.md) | CISO, CIO, board | Are we ready for attacks that run at AI speed, and what should we ask before letting AI agents act? |
| [Controls matrix](controls-matrix.md) | Security architects, GRC, auditors | Which controls answer which risks (OWASP Agentic Top 10), what they relate to in the NIST AI RMF, ISO/IEC 42001 and SOC 2, and where the evidence is |
| [Architecture review pack](architecture-review-pack.md) | Architecture review board, security engineering | How the system is built, where its trust boundaries are, which decisions shaped it, and what a reviewer should check |
| [Sample security validation report](sample-validation-report.md) | Security leadership, risk owners | What was tested against the controls, what happened, and what risk remains |
| [Production-readiness checklist](production-readiness-checklist.md) | Platform owners, engineering leads | What this lab proves, and what an organization must still add before running it on real data |

The controls matrix is generated: `python scripts/controls_matrix.py` writes it from `framework-map.yaml` and `docs/threat-model.yaml`, and CI fails when it is stale.
