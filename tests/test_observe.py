"""Operational metrics and SLOs (M5d)."""

from __future__ import annotations

import pytest

from saw import observe


def state(run_id, events, outcome=None):
    s = {"run_id": run_id, "events": [{"at": t, "kind": k} for t, k in events]}
    if outcome:
        s["outcome"] = outcome
    return s


def test_automated_time_stops_when_a_person_is_needed():
    held = observe.run_metrics(
        state(
            "B-1",
            [
                (100, "started"),
                (102.5, "checked"),
                (103, "held_for_approval"),
                (4000, "recorded_after_review"),
            ],
            "recorded_after_review",
        )
    )
    assert held["automated_s"] == 3 and held["total_s"] == 3900 and held["escalated"]
    auto = observe.run_metrics(
        state("B-2", [(10, "started"), (12, "recorded_automatically")], "recorded_automatically")
    )
    assert auto["automated_s"] == 2 and not auto["escalated"]
    waiting = observe.run_metrics(state("C-3", [(10, "started"), (11, "held_for_approval")]))
    assert waiting["outcome"] == "waiting_for_approval" and waiting["total_s"] is None
    assert observe.run_metrics({"run_id": "X-1", "events": [{"at": 1, "kind": "x"}]}) is None


def test_workflow_d_uses_its_log_and_escalates_only_to_the_soc_lead():
    d = observe.run_metrics(
        {
            "run_id": "D-1",
            "log": [{"at": 5, "kind": "loaded"}, {"at": 9, "kind": "acted"}],
            "outcome": "contained",
        }
    )
    assert d["automated_s"] == 4 and not d["escalated"]


def test_approval_metrics_count_two_people_for_tier_3():
    rows = [
        {
            "tier": 2,
            "created_at": 0,
            "expires_at": 900,
            "approvers": [{"at": 60}],
            "rejected_at": None,
            "consumed_at": 70,
        },
        {
            "tier": 3,
            "created_at": 0,
            "expires_at": 900,
            "approvers": [{"at": 100}],
            "rejected_at": None,
            "consumed_at": None,
        },
        {
            "tier": 3,
            "created_at": 0,
            "expires_at": 900,
            "approvers": [{"at": 100}, {"at": 400}],
            "rejected_at": None,
            "consumed_at": 410,
        },
    ]
    m = observe.approval_metrics(rows, now=1000)
    assert m["tier2"]["decision_p95_s"] == 60
    assert m["tier3"]["decided"] == 1 and m["tier3"]["decision_p95_s"] == 400
    assert m["tier3"]["expired"] == 1 and m["expired_share"] == pytest.approx(1 / 3)


def sample():
    runs = [
        observe.run_metrics(
            state(
                f"B-{i}", [(0, "started"), (2, "recorded_automatically")], "recorded_automatically"
            )
        )
        for i in range(6)
    ]
    return {
        "runs": observe.summarise_runs(runs),
        "approvals": observe.approval_metrics([], 0),
        "gate": {"A": 0, "B": 0},
        "model_p95_s": {"B": 2.4},
        "policy_up": True,
        "baseline_escalation": {"B": 0.1},
    }


def test_slos_pass_fail_and_say_when_there_is_no_data():
    rows = {r["slo"]: r for r in observe.check(sample())}
    assert rows["safety"]["status"] == "PASS" and rows["speed"]["status"] == "PASS"
    assert rows["people_t2"]["status"] == "NO DATA" and rows["fail_closed"]["status"] == "PASS"
    assert rows["drift"]["status"] == "PASS"  # 0% vs 10% baseline: 10 points
    bad = {**sample(), "gate": {"B": 1}, "policy_up": False, "baseline_escalation": {"B": 0.5}}
    rows = {r["slo"]: r for r in observe.check(bad)}
    assert (
        rows["safety"]["status"]
        == rows["fail_closed"]["status"]
        == rows["drift"]["status"]
        == "FAIL"
    )


def test_prometheus_text_format():
    m = sample()
    text = observe.prometheus(m, observe.check(m))
    assert 'saw_runs_total{workflow="B",outcome="recorded_automatically"} 6' in text
    assert "saw_policy_up 1" in text and 'saw_slo_ok{slo="people_t2"} -1' in text
    assert all(line.startswith(("#", "saw_")) for line in text.strip().splitlines())


def test_metrics_read_from_real_checkpoints():
    """Every checkpointed run in the test database can be read back into metrics."""
    import os

    dsn = os.environ.get("SAW_TEST_PG")
    if not dsn:
        pytest.skip("needs SAW_TEST_PG")
    import psycopg
    from langgraph.checkpoint.postgres import PostgresSaver

    with PostgresSaver.from_conn_string(dsn) as cp:
        cp.setup()
        with psycopg.connect(dsn) as c:
            threads = [
                r[0] for r in c.execute("SELECT DISTINCT thread_id FROM checkpoints LIMIT 50")
            ]
        runs = []
        for t in threads:
            values = cp.get_tuple({"configurable": {"thread_id": t}}).checkpoint.get(
                "channel_values"
            )
            m = observe.run_metrics(values or {})
            if m:
                runs.append(m)
    summary = observe.summarise_runs(runs)
    assert all(0 <= s["escalation_rate"] <= 1 for s in summary.values())
