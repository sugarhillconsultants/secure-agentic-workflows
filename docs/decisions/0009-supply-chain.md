# ADR 0009: Supply chain

## Status

Accepted (Milestone 0, 2026-12-15); amended 2026-12-16 (incident #2)

## Context

Containers, Python packages, GitHub Actions and MCP servers are all code we trust.

## Decision

- CI scans the repository and images with **Trivy** and produces an **SBOM** (Syft, SPDX) per build.
- Images are signed with **cosign** from M1; the MCP allowlist (ADR 0003) pins image digests.
- **Every GitHub Action is pinned to a full commit SHA**, with the version in a comment (`uses: owner/action@<sha> # vX.Y.Z`). Tags can be moved or deleted; a commit SHA cannot be silently repointed. Dependabot proposes SHA updates as reviewed pull requests.
- Checkout steps set `persist-credentials: false`, so no step after checkout can read the workflow's Git token from disk.
- Lesson applied (incident #2): on March 19, 2026, attackers used compromised credentials to force-push 76 of 77 version tags of `aquasecurity/trivy-action` to credential-stealing code (GHSA-69fq-xp46-6x23, CVE-2026-33634). The original unprefixed tags were deleted in remediation, which is why a tag-pinned reference here failed to resolve. A security scanner is itself supply chain.

## Consequences

- A rogue MCP server is a validation case (ADR 0011).
