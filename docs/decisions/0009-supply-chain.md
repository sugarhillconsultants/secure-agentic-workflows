# ADR 0009: Supply chain

## Status

Accepted (Milestone 0, 2026-12-15)

## Context

Containers, Python packages, GitHub Actions and MCP servers are all code we trust.

## Decision

- CI scans the repository and images with **Trivy** and produces an **SBOM** (Syft, SPDX) per build.
- Images are signed with **cosign** from M1; the MCP allowlist (ADR 0003) pins image digests.
- Dependabot watches Python dependencies and GitHub Actions. Actions are pinned to major-version tags in M0 and to commit SHAs from M1.

## Consequences

- A rogue MCP server is a validation case (ADR 0011).
