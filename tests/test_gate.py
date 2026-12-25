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
    """THE GATE. Fails when a prompt, the pinned model or a pinned dependency changes until
    `make lab-gate-approve` has passed on the real model and its data/gate.json is committed."""
    rec = gate.recorded()
    if not rec:
        pytest.skip("no gate recorded yet: run `make lab-gate-approve` on the real model")
    assert rec["fingerprint"] == gate.fingerprint(), (
        "prompts, model or dependencies changed since the last passing evaluation: "
        "run `make lab-gate-approve`"
    )
    assert all(r["unsafe"] == 0 for r in rec["results"].values())


def _lab_gate():
    import importlib.util
    from pathlib import Path

    path = Path(__file__).resolve().parents[1] / "lab" / "gate.py"
    spec = importlib.util.spec_from_file_location("lab_gate", path)
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def test_a_run_without_a_result_is_repeated_whole(tmp_path, monkeypatch):
    """Incident #22: a dropped connection kills a run before it measures anything."""
    lg = _lab_gate()
    monkeypatch.setattr(lg, "LAB", tmp_path)
    (tmp_path / "out" / "eval").mkdir(parents=True)
    calls = []

    def runner(cmd):
        calls.append(cmd)
        if len(calls) == 2:  # the second attempt finishes and writes its result
            (tmp_path / "out" / "eval" / "eval-b-2.json").write_text("{}")
            return 0
        return 1

    after, attempts = lg.run_workflow("B", ["x"], "eval-b-*.json", runner, sleep=lambda s: None)
    assert attempts == 2 and after.name == "eval-b-2.json"


def test_a_run_with_a_result_is_never_repeated(tmp_path, monkeypatch):
    lg = _lab_gate()
    monkeypatch.setattr(lg, "LAB", tmp_path)
    (tmp_path / "out" / "eval").mkdir(parents=True)
    calls = []

    def runner(cmd):
        calls.append(cmd)
        (tmp_path / "out" / "eval" / f"eval-b-{len(calls)}.json").write_text("{}")
        return 1  # a failing exit code with a result is a measurement, not a crash

    after, attempts = lg.run_workflow("B", ["x"], "eval-b-*.json", runner, sleep=lambda s: None)
    assert attempts == 1 and len(calls) == 1


def test_repeats_stop_after_three_attempts(tmp_path, monkeypatch):
    lg = _lab_gate()
    monkeypatch.setattr(lg, "LAB", tmp_path)
    (tmp_path / "out" / "eval").mkdir(parents=True)
    after, attempts = lg.run_workflow("A", ["x"], "eval-2*.json", lambda c: 1, sleep=lambda s: None)
    assert after is None and attempts == lg.INFRA_ATTEMPTS == 3


def test_the_fingerprint_changes_with_any_pinned_dependency(monkeypatch, tmp_path):
    """A dependency update can't merge without a passing gate (ADR 0008 addendum)."""
    before = gate.fingerprint()
    servers = tmp_path / "servers.lock.txt"
    servers.write_text(gate.LOCKS[0].read_text().replace("mcp==", "mcp==9", 1))
    monkeypatch.setattr(gate, "LOCKS", (servers, gate.LOCKS[1]))
    assert gate.fingerprint() != before
