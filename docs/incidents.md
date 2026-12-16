# Incidents

Problems found while building, each with symptom, root cause, fix and the test that now guards it. Numbered in the order found.

| # | Milestone | Symptom | Root cause | Fix | Guard |
|---|---|---|---|---|---|
| 1 | M0 | `python -m saw.docs_checks` crashed with a YAML `ScannerError` on the first run of the threat model | Unquoted values containing `: ` (e.g. "Approval tampering test: a modified manifest is rejected") are parsed by YAML as nested mappings | Quoted every scalar that contains `: ` | The docs check runs in CI and fails on any parse error |
| 2 | M0 | First CI run failed before starting: `Unable to resolve action aquasecurity/trivy-action@0.28.0, unable to find version 0.28.0` | After the March 19, 2026 supply-chain attack on trivy-action (tags force-pushed to an infostealer; GHSA-69fq-xp46-6x23), Aqua deleted the unprefixed tags and republished them with a `v` prefix. The plan pinned an unprefixed tag from memory without checking it existed | All four actions pinned to commit SHAs resolved from the publishers' repositories (`git ls-remote`), with version comments; trivy-action moved to v0.36.0 (post-incident); `persist-credentials: false` on checkout; ADR 0009 amended | SHA pins cannot be repointed; Dependabot proposes updates as reviewable PRs; a CI failure to resolve an action fails the run before any step executes |
