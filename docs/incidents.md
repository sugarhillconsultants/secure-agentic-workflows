# Incidents

Problems found while building, each with symptom, root cause, fix and the test that now guards it. Numbered in the order found.

| # | Milestone | Symptom | Root cause | Fix | Guard |
|---|---|---|---|---|---|
| 1 | M0 | `python -m saw.docs_checks` crashed with a YAML `ScannerError` on the first run of the threat model | Unquoted values containing `: ` (e.g. "Approval tampering test: a modified manifest is rejected") are parsed by YAML as nested mappings | Quoted every scalar that contains `: ` | The docs check runs in CI and fails on any parse error |
