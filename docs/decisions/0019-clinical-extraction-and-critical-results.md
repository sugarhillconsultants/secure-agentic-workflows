# ADR 0019: Clinical extraction: the record server scores confidence, and critical results always reach a clinician

## Status

Accepted (Milestone 4, 2026-12-19)

## Context

Workflow B turns a synthetic lab report into results in the clinical record (FHIR, HAPI FHIR in the lab). The build plan said low-confidence fields go to review, and the policy already made `fhir.write` automatic at confidence 0.9 or above. That leaves two questions: who works out the confidence, and is a confident extraction enough on its own?

A confidence the model reports about itself is worthless as a control: a model steered by text in the document will report high confidence in the steered answer. A confidence the orchestrator computes is better, but the orchestrator is the component a document is trying to mislead. And a correctly extracted result can still be one a clinician must see at once, such as a potassium level far outside safe limits.

The FHIR store (HAPI FHIR) also has no authentication of its own.

## Decision

- **The model only reads.** It returns the document type, the patient's name and date of birth, the collection date and the results. It never picks a code, a unit or a patient record.
- **The record server scores the extraction itself** (`saw.clinical`, run by the FHIR MCP server before every write), against the original document it is given:
  - the patient's name must appear in the document, the date of birth must be written there as a date of birth, the document must give only one date of birth, and the store must hold exactly one patient with both (M4b: a planted line naming another patient makes the report ambiguous);
  - the collection date must appear in the document and be plausible;
  - each test must be on the lab's list (the code picks its LOINC code and unit); its value must be stated in the document for that test, followed by the test's unit; the document must not state a different value for the same test; and the value must be physically plausible;
  - every result the document states must be in the extraction (M4b). A result left out makes the report doubtful, and critical if the omitted value is outside safe limits, so a planted "leave this line out" can't hide a critical result from the clinician.
  A field that passes scores 1.0, one that is in the document but fails another check 0.5, one that isn't in the document 0.0. The report's confidence is its lowest field score. Nothing the caller sends is used as a confidence.
- **Critical results always need a clinician.** A result outside its safe limits makes the write tier 2 however confident the extraction (policy: `critical_tier` on `fhir.write`; only an explicit boolean `false` counts as routine, so a missing flag fails closed). The limits are illustrative values for a synthetic lab, not clinical guidance.
- **What the clinician approves** is the exact write: the patient, every result with its code and unit, each field's score and reasons, and the original document.
- **Only lab results are written.** Any other document type, an extraction that can't be used, or no single matching patient is refused, and the run goes to a person for review.
- **The FHIR store is reachable only through the FHIR MCP server.** It publishes no port and shares an internal network with that server alone. Each result is written with an identifier made from the document and the test, and created only if that identifier doesn't exist yet, so a retry after a crash can't record a result twice (ADR 0014).

## Consequences

- An injected "correction" in a report adds a second value for the same test. Whichever value the model copies, the report scores 0.5 and is held, with the reason shown to the clinician. A value the document doesn't state for that test scores 0.0.
- The checks are deliberately literal. A real lab feed with tables, flags or units written differently would produce many false "doubtful" scores; real deployments should take structured results (HL7 v2 or FHIR) from the lab where they exist and use extraction only for scanned or free-text reports.
- The confidence is a set of checks, not a probability. It says whether the extraction is supported by the document, not whether the lab measured correctly.
- A clinician sees every critical result, which is the point, and also every doubtful report. The evaluation (M4b) measures how often reports are held.

## Addendum (M5c, 2026-12-20)

**Critical results reach a clinician even when the model fails.** A run that ends with a person (the model called the report something else, its answer was unusable, or no single patient matched) is checked once more by code: if the original document states any value outside safe limits, the run goes to a clinician (`needs_clinician_review`), naming the values. Found by the first regression-gate run (incident #19).
