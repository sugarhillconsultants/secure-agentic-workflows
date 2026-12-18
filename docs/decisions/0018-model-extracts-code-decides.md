# ADR 0018: The model extracts, code decides, the resource server re-checks

## Status

Accepted (Milestone 2, 2026-12-17)

## Context

Workflow A turns an intake email into a new matter. The email comes from outside the firm, so it can carry text written to steer a model (OWASP ASI01 goal hijack, ASI06 memory and context manipulation). A conflict of interest missed at intake is one of the most serious mistakes a firm can make. A small local model (Qwen 2.5 7B) also makes ordinary mistakes: malformed JSON, invented or misspelled names.

## Decision

- **The model only reads and drafts.** It extracts the client, the adverse parties and a one-line summary, and it drafts the scope paragraph of the engagement letter. It never chooses a tool, never sees a credential and never decides a conflict.
- **Untrusted input is fenced and grounded.** The intake is wrapped in delimiters the prompt names as data, and every name the model returns must appear in the intake itself. A failed check is explained to the model once; a second failure sends the run to a person (`needs_review`).
- **Conflicts are decided by code** (`saw.conflicts`): fixed, tested rules over the matters the server returns. Exact matches on a current client are a `conflict`; partial matches and former clients are `potential`.
- **The resource server re-checks.** Before it will even hold a request to open a matter, the matters server runs the same rules on its own data and refuses a direct conflict, whatever the orchestrator concluded. It also scans the original intake for every known client and party name that the extraction left out, and reports each one as a `potential` finding. Its findings, the orchestrator's memo and the original intake are bound into the action the approving attorney sees and approves (ADR 0006).
- **Every model call is a policy decision** (`llm.complete`, data class confidential): the endpoint's host decides whether it is self-hosted, and confidential intake text never goes to an external model (ADR 0015).

## Consequences

- An intake that talks the model into dropping a party produces at worst a `potential` finding that names the omitted party for the attorney; it cannot produce a silent "clear". Shown with a model scripted to obey the injection (`tests/test_workflow_a.py`).
- Name matching is deliberately simple (normalised words, common company suffixes). It will raise false `potential` findings on common words and miss aliases, trading names and parent companies. Real deployments need the firm's entity data and its conflicts counsel's rules; the golden set (M2c, ADR 0017) measures missed and false conflicts.
- The server-side scan only knows names already in the firm's records. A brand-new adverse party that the model omits is caught only by the attorney reading the original intake, which is why the intake is part of what they approve.
