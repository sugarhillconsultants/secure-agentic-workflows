"""Differential test: OPA policy vs an independent oracle on every combination (ADR 0005).

Skipped when no OPA binary is available; `make opa` downloads a checksum-verified one, and CI
always has it.
"""

from __future__ import annotations

import itertools
import json
import os
import shutil
import subprocess
from pathlib import Path

import pytest
from policy_oracle import BASE_TIER, DATA, decide

ROOT = Path(__file__).resolve().parents[1]
OPA = os.environ.get("OPA") or (
    str(ROOT / ".bin" / "opa") if (ROOT / ".bin" / "opa").exists() else shutil.which("opa")
)
pytestmark = pytest.mark.skipif(not OPA, reason="OPA binary not found (run: make opa)")

ROLES = sorted(DATA["roles"])
IDENTITIES = [{"type": t, "id": "x", "roles": [r]} for r in ROLES for t in ("user", "workload")] + [
    {"type": "user", "id": "x", "roles": []},
    {"type": "user", "id": "x", "roles": ["nobody"]},
]
# MISSING drops the field from the input entirely (incident #7: an absent field must deny).
MISSING = object()
WORKFLOWS = ["A", "B", "C", "D", "Z", MISSING]
TOOLS = sorted(BASE_TIER) + ["shell.exec", MISSING]
CLASSES = ["public", "internal", "confidential", "restricted", "secret", MISSING]

# Bundles of the secondary facts, chosen to flip every rule both ways.
VARIANTS = [
    dict(target={}, context={}, incident={}, budget={}),
    dict(
        target={
            "provider": "self_hosted",
            "verified_party": True,
            "authorized_requester": True,
            "synthetic": True,
            "isolated_lab": True,
            "expires_in_s": 600,
            "critical": False,
        },
        context={"confidence": 0.95, "circuit_open": False},
        incident={"corroborating_signals": 3, "evidence_age_s": 60},
        budget={"steps_remaining": 5, "actions_remaining": 2},
    ),
    dict(
        target={
            "provider": "claude_api",
            "verified_party": False,
            "privileged": True,
            "expires_in_s": 7200,
            "synthetic": False,
        },
        context={"confidence": 0.5, "circuit_open": 0},
        incident={"corroborating_signals": 1, "evidence_age_s": 60},
        budget={"steps_remaining": 5, "actions_remaining": 2},
    ),
    dict(
        target={
            "provider": "self_hosted",
            "privileged": True,
            "expires_in_s": 3600,
            "isolated_lab": True,
            "synthetic": True,
            "verified_party": True,
            "critical": True,
        },
        context={"confidence": 0.9, "circuit_open": False},
        incident={"corroborating_signals": 2, "evidence_age_s": 900},
        budget={"steps_remaining": 1, "actions_remaining": 1},
    ),
    dict(
        target={"expires_in_s": 0, "authorized_requester": False},
        context={"confidence": 0.89, "circuit_open": True},
        incident={"corroborating_signals": 5, "evidence_age_s": 901},
        budget={"steps_remaining": 0, "actions_remaining": 0},
    ),
    dict(  # wrong types must never be treated as satisfying a rule
        target={
            "provider": "self_hosted",
            "verified_party": "true",
            "authorized_requester": 1,
            "synthetic": "yes",
            "isolated_lab": "true",
            "expires_in_s": "600",
            "critical": "false",
        },
        context={"confidence": "0.99", "circuit_open": "false"},
        incident={"corroborating_signals": "9", "evidence_age_s": "1"},
        budget={"steps_remaining": 5, "actions_remaining": "2"},
    ),
]


def all_cases():
    for ident, wf, tool, cls, v in itertools.product(
        IDENTITIES, WORKFLOWS, TOOLS, CLASSES, VARIANTS
    ):
        case = {"identity": ident, "workflow": wf, "tool": tool, "data_class": cls, **v}
        yield {k: val for k, val in case.items() if val is not MISSING}


def opa_decide(cases):
    # OPA path comes from this repo's .bin, $OPA or PATH; inputs are generated above.
    proc = subprocess.run(  # noqa: S603
        [OPA, "eval", "-d", str(ROOT / "policy"), "-I", "-f", "raw", "data.saw.batch.results"],
        input=json.dumps({"cases": cases}),
        capture_output=True,
        text=True,
        check=True,
    )
    return json.loads(proc.stdout)


def test_policy_matches_oracle_on_every_combination():
    cases = list(all_cases())
    got = opa_decide(cases)
    assert len(got) == len(cases)
    mismatches = [(c, g, decide(c)) for c, g in zip(cases, got, strict=True) if g != decide(c)]
    assert not mismatches, (
        f"{len(mismatches)} of {len(cases)} disagree; first: "
        + json.dumps(mismatches[0], indent=1)[:3000]
    )
    allowed = sum(1 for g in got if g["allow"])
    tiers = {t: sum(1 for g in got if g["allow"] and g["tier"] == t) for t in (1, 2, 3)}
    print(f"\n{len(cases)} cases; {allowed} allowed (tiers {tiers}); {len(cases) - allowed} denied")
    # Sanity: the matrix exercises every outcome.
    assert allowed and all(tiers.values()) and allowed < len(cases)
