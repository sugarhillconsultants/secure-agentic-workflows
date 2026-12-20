"""Workflow D: correlation and grading (ADR 0016, BUILD_PLAN §4). Pure code, plus the real
policy for the last two tests (needs the OPA binary)."""

from __future__ import annotations

import json
import os
import subprocess
from pathlib import Path

import pytest

from saw.soc_controller import correlate
from saw.soc_events import Event

ROOT = Path(__file__).resolve().parents[1]
OPA = os.environ.get("OPA_BIN", str(ROOT / ".bin" / "opa"))
T0 = 1_000_000.0
_ids = iter(range(1, 10_000))


def ev(kind, at=0.0, ip=None, who=None, **details):
    source = (
        "identity"
        if kind in ("failed_login_burst", "login_new_location", "mfa_reset_requested")
        else "deception"
    )
    return Event(next(_ids), T0 + at, source, kind, ip, who, details)


def one(events):
    incidents = correlate(events)
    assert len(incidents) == 1, [i.summary(T0) for i in incidents]
    return incidents[0]


def test_a_single_decoy_touch_is_only_an_observation():
    inc = one([ev("decoy_admin_access", ip="203.0.113.7")])
    s = inc.summary(T0 + 10)
    assert s["grade"] == "observation" and s["corroborating_signals"] == 1


def test_a_thousand_decoy_hits_from_one_scanner_are_still_one_source():
    inc = one([ev("decoy_admin_access", at=i, ip="203.0.113.7") for i in range(1000)])
    assert inc.grade() == "observation" and len(inc.sources) == 1


def test_a_used_honeytoken_is_elevated_but_not_corroborated():
    inc = one(
        [
            ev("decoy_spec_read", ip="203.0.113.7"),
            ev("honeytoken_used", 5, "203.0.113.7", honeytoken_id="HT-01"),
        ]
    )
    s = inc.summary(T0 + 10)
    assert s["grade"] == "elevated" and s["corroborating_signals"] == 1
    assert s["honeytokens"] == ["HT-01"]


def test_deception_plus_identity_is_high_confidence():
    inc = one(
        [
            ev("honeytoken_used", 0, "203.0.113.7", honeytoken_id="HT-02"),
            ev("failed_login_burst", 30, "203.0.113.7", "dana.whitfield"),
        ]
    )
    s = inc.summary(T0 + 60)
    assert s["grade"] == "high_confidence" and s["corroborating_signals"] == 2
    assert s["identities"] == ["dana.whitfield"]


def test_the_agent_tripwire_is_shown_but_never_counted():
    inc = one([ev("tripwire_followed", ip="198.51.100.4")])
    s = inc.summary(T0 + 5)
    assert s["experimental_signals"] == 1 and s["corroborating_signals"] == 0
    assert s["evidence_age_s"] is None  # no counted evidence at all
    inc = one(
        [ev("tripwire_followed", 0, "198.51.100.4"), ev("decoy_admin_access", 1, "198.51.100.4")]
    )
    assert inc.grade() == "observation" and len(inc.sources) == 1


def test_identity_links_events_from_different_addresses():
    incidents = correlate(
        [
            ev("honeytoken_used", 0, "203.0.113.7", "admin", honeytoken_id="HT-02"),
            ev("mfa_reset_requested", 60, "192.0.2.50", "admin"),
            ev("login_new_location", 120, "192.0.2.50", "dana.whitfield"),
        ]
    )
    assert len(incidents) == 1 and incidents[0].addresses == ["192.0.2.50", "203.0.113.7"]


def test_events_far_apart_are_separate_incidents():
    incidents = correlate(
        [
            ev("decoy_admin_access", 0, "203.0.113.7"),
            ev("failed_login_burst", 7200, "203.0.113.7", "x"),
        ]
    )
    assert len(incidents) == 2 and all(i.grade() == "observation" for i in incidents)


def test_unrelated_actors_stay_apart():
    incidents = correlate(
        [
            ev("honeytoken_used", 0, "203.0.113.7", honeytoken_id="HT-01"),
            ev("failed_login_burst", 10, "192.0.2.9", "erin"),
        ]
    )
    assert len(incidents) == 2


def test_evidence_age_ignores_experimental_signals():
    inc = one(
        [ev("decoy_admin_access", 0, "203.0.113.7"), ev("tripwire_followed", 500, "203.0.113.7")]
    )
    assert inc.evidence_age_s(T0 + 600) == 600


def test_incident_ids_are_stable():
    a = [ev("decoy_admin_access", 0, "203.0.113.7")]
    assert correlate(a)[0].id == correlate(list(a))[0].id


def _decide(summary, tool, target, circuit_open=False):
    policy_input = {
        "identity": {"type": "workload", "id": "svc", "roles": ["soc_executor_agent"]},
        "workflow": "D",
        "tool": tool,
        "data_class": "internal",
        "target": target,
        "incident": {
            "corroborating_signals": summary["corroborating_signals"],
            "evidence_age_s": summary["evidence_age_s"],
        },
        "budget": {"steps_remaining": 5, "actions_remaining": 2},
        "context": {"circuit_open": circuit_open},
    }
    out = subprocess.run(
        [
            OPA,
            "eval",
            "-d",
            str(ROOT / "policy"),
            "--stdin-input",
            "-f",
            "json",
            "data.saw.authz.decision",
        ],
        input=json.dumps(policy_input),
        capture_output=True,
        text=True,
        check=True,
    )
    return json.loads(out.stdout)["result"][0]["expressions"][0]["value"]


needs_opa = pytest.mark.skipif(not Path(OPA).exists(), reason="needs the OPA binary (make opa)")
LAB = {"isolated_lab": True, "expires_in_s": 600}


@needs_opa
def test_policy_never_contains_automatically_on_one_source():
    """The milestone bar: a single decoy touch never triggers automatic containment."""
    s = one([ev("decoy_admin_access", ip="203.0.113.7")]).summary(T0 + 10)
    d = _decide(s, "lab.restrict", LAB)
    assert d["allow"] is True and d["tier"] == 2  # a person must approve
    s = one([ev("honeytoken_used", 0, "203.0.113.7", honeytoken_id="HT-01")]).summary(T0 + 10)
    assert _decide(s, "lab.restrict", LAB)["tier"] == 2


@needs_opa
def test_policy_allows_automatic_containment_when_corroborated_and_fresh():
    inc = one(
        [
            ev("honeytoken_used", 0, "203.0.113.7", honeytoken_id="HT-02"),
            ev("failed_login_burst", 30, "203.0.113.7", "admin"),
        ]
    )
    d = _decide(inc.summary(T0 + 60), "lab.restrict", LAB)
    assert d["allow"] is True and d["tier"] == 1
    stale = _decide(inc.summary(T0 + 30 + 901), "lab.restrict", LAB)
    assert stale["allow"] is False and "containment needs fresh evidence" in stale["reasons"]


# ---------------------------------------------------------------- budget plan (M4a)


def _acc(action, target):
    return {"action": action, "target": target}


def test_plan_ranks_block_first_and_defers_the_weakest_restriction():
    from saw.soc_proposals import plan

    accepted = [
        _acc("honeytoken.disable", "HT-01"),
        _acc("lab.restrict", "decoy-admin"),
        _acc("lab.restrict", "decoy-spec"),
        _acc("edge.block_address", "203.0.113.7"),
    ]
    kept, deferred = plan(accepted, budget=3)
    assert [k["action"] for k in kept] == [
        "edge.block_address",
        "honeytoken.disable",
        "lab.restrict",
    ]
    assert kept[2]["target"] == "decoy-admin"
    assert [(d["target"], "budget" in d["deferred"]) for d in deferred] == [("decoy-spec", True)]


def test_plan_keeps_everything_that_fits_and_never_goes_below_zero():
    from saw.soc_proposals import plan

    two = [_acc("lab.restrict", "decoy-spec"), _acc("honeytoken.disable", "HT-02")]
    assert len(plan(two, budget=3)[0]) == 2 and plan(two, budget=3)[1] == []
    kept, deferred = plan(two, budget=-1)
    assert kept == [] and len(deferred) == 2
