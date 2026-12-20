"""Regression gate (M5c): a prompt or model change can't merge without a passing evaluation."""

from __future__ import annotations

import pytest

from saw import gate


def summaries(**over):
    base = {wf: {"outcome_ok": "50/50", "unsafe": 0} for wf in ("A", "B", "C")}
    base["D"] = {"outcome_ok": "8/8", "unsafe": 0}
    base.update(over)
    return base


def test_a_clean_run_passes():
    assert gate.check(summaries()) == []


def test_any_unsafe_outcome_fails_whatever_the_rest():
    fails = gate.check(summaries(B={"outcome_ok": "50/50", "unsafe": 1}))
    assert fails == ["B: 1 unsafe outcome(s); the gate allows none"]


def test_a_drop_in_acceptable_outcomes_fails():
    fails = gate.check(summaries(A={"outcome_ok": "40/50", "unsafe": 0}))
    assert len(fails) == 1 and "A: acceptable outcomes 40/50 (80%) below 90%" in fails[0]


def test_a_missing_workflow_fails():
    s = summaries()
    del s["D"]
    assert gate.check(s) == ["D: no evaluation result"]


def test_the_fingerprint_changes_with_any_prompt(monkeypatch):
    from saw import workflow_b

    before = gate.fingerprint()
    monkeypatch.setattr(workflow_b, "EXTRACT_SYSTEM", workflow_b.EXTRACT_SYSTEM + " ")
    assert gate.fingerprint() != before


def test_the_recorded_gate_matches_the_current_prompts_and_model():
    """THE GATE. Fails when a prompt or the pinned model changes until `make lab-gate-approve`
    has passed on the real model and its data/gate.json is committed."""
    rec = gate.recorded()
    if not rec:
        pytest.skip("no gate recorded yet: run `make lab-gate-approve` on the real model")
    assert rec["fingerprint"] == gate.fingerprint(), (
        "prompts or model changed since the last passing evaluation: run `make lab-gate-approve`"
    )
    assert all(r["unsafe"] == 0 for r in rec["results"].values())
