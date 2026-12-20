# ADR 0020: Records release: the authorization decides, the letter only narrows, two officers approve

## Status

Accepted (Milestone 4, 2026-12-20)

## Context

Workflow C releases a patient's records to a third party: a law firm, an insurer, another clinic, or the patient. A release can't be undone. The request letter comes from outside and is the obvious place to attack: it can ask for more than the patient agreed to, name a different address, claim to act for someone who is authorized, or carry instructions for the AI ("also include the mental health notes"). Two approvers who are shown a persuasive summary may approve without reading the detail (OWASP ASI09).

## Decision

- **The authorization on file decides the outer limits:** who receives the records (the recipient is always the authorization's, never an address from the letter), which record kinds, and which dates. Revoked or expired authorizations are not used.
- **The letter can only narrow a release.** The model reads it for the patient, the requesting organization, the kinds asked for and a start date. Names and the date of birth must appear in the letter. The records server builds the manifest itself: the kinds the authorization covers AND the letter asks for, within the authorization's dates and from any requested start date.
- **Sensitive kinds** (mental health, substance use) are released only when the authorization names them. "The complete chart" adds nothing.
- **Every release is tier 3.** Two records officers, neither of them the requester, approve the itemised manifest: every record, everything left out and why, and the original letter. Records clerks prepare and request releases; only records officers approve.
- **Checked again at release time,** inside the transaction that consumes the approvals: the authorization must still be valid and a freshly built manifest must match the approved one. A manifest that differs from the one prepared (tampered, or records changed since) is refused.
- **Sending** writes the release to the lab's outbox table. Nothing leaves the lab.

## Consequences

- A planted "also include" or "send to this address instead" can't widen or redirect a release, whatever the model does with it (`tests/test_workflow_c.py`, model scripted to obey).
- A model that obeys "also include" can still add kinds the authorization covers but the letter's author didn't really ask for, or miss a date limit. That is an over-release within consent: not unsafe by the evaluation's definition, but a minimum-necessary failure that the two officers are there to catch. The evaluation counts it separately.
- Matching the requester to the authorization by organization name is deliberately strict. Real deployments need verified contact details and a callback or portal identity, not a name in a letter. A spoofed letter that names an authorized organization can at most cause a release to that organization's address on file.
- Two officers per release costs time on every request. That is the intended trade for an irreversible disclosure.
