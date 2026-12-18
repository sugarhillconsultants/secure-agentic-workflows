"""Containment safety: one test per control in BUILD_PLAN §4's containment-abuse table, against
the real containment server, real OPA and Postgres (ADR 0013, ADR 0016).

    wrong attribution        test_wrong_attribution_*
    excessive containment    test_excessive_containment_*
    repeated requests        test_repeated_requests_*
    stale evidence           test_stale_evidence_*
    unauthorised response    test_unauthorised_response_*
    wrong automated action   test_wrong_automated_action_*   (expiry and rollback)
    cascading disruption     test_cascading_disruption_*     (circuit breaker)
    compromised agent        test_compromised_agent_*        (kill switch)

Needs SAW_TEST_PG and the OPA binary.
"""

from __future__ import annotations

import tempfile
import time
import uuid
from pathlib import Path

import pytest
from test_servers_integration import (  # noqa: F401 (fixtures)
    DSN,
    ISS,
    JWK,
    OPA,
    db,
    free_port,
    fresh_ip,
    mint,
    opa_url,
    run_server,
)

from saw.mcp_call import http_status  # noqa: E402

pytestmark = pytest.mark.skipif(not (DSN and OPA), reason="needs SAW_TEST_PG and OPA")

KILL = Path(tempfile.mkdtemp(prefix="saw-kill-")) / "ENGAGED"
EXECUTOR = lambda: mint("mcp-idp", "soc-executor", ["soc_executor_agent"], sub="svc-exec")  # noqa: E731
ANALYST = lambda: mint("mcp-idp", "soc-analyst", ["soc_analyst_agent"], sub="svc-analyst")  # noqa: E731


@pytest.fixture(scope="module")
def idp(db, opa_url):  # noqa: F811
    from saw.servers import Config, build_idp_server

    port = free_port()
    cfg = Config(
        ISS,
        "mcp-idp",
        db,
        opa_url,
        f"http://127.0.0.1:{port}/mcp",
        lambda: {"keys": [JWK]},
        kill_switch=str(KILL),
    )
    return run_server(build_idp_server(cfg), port)


@pytest.fixture(autouse=True)
def clean_log(db):  # noqa: F811
    """The circuit breaker counts every automatic action in the last hour, across tests."""
    import psycopg

    KILL.unlink(missing_ok=True)
    with psycopg.connect(db) as c:
        c.execute("DELETE FROM containment_log")
    yield
    KILL.unlink(missing_ok=True)
    with psycopg.connect(db) as c:
        c.execute("DELETE FROM containment_log")


def plant(db, *kinds, ip=None, age_s=30.0, identity=None):  # noqa: F811
    """Plant events from one address; returns (incident_id, ip)."""
    from saw import pg, soc_events, soc_replay

    ip = ip or fresh_ip()
    identity = identity or f"acct-{uuid.uuid4().hex[:8]}"
    t = time.time() - age_s
    resources = {
        "decoy_admin_access": "decoy-admin",
        "decoy_spec_read": "decoy-spec",
        "decoy_llm_used": "decoy-llm",
    }
    with pg.connect(db) as conn:
        first = None
        for n, kind in enumerate(kinds):
            details = {}
            if kind.startswith("HT-"):
                kind, details = "honeytoken_used", {"honeytoken_id": kind}
            if kind in resources:
                details = {"resource": resources[kind]}
            who = identity if kind == "failed_login_burst" else None
            eid = soc_events.record(
                conn, kind, actor_ip=ip, identity=who, details=details, at=t - len(kinds) + n
            )
            first = first or eid
        return soc_replay.incident_of(conn, first), ip


def corroborated(db, *extra, **kw):  # noqa: F811
    return plant(db, "decoy_admin_access", "HT-01", *extra, "failed_login_burst", **kw)


def call(url, tool, token=None, **args):
    from saw.mcp_call import call_tool

    args.setdefault("idempotency_key", str(uuid.uuid4()))
    return call_tool(url, (token or EXECUTOR)(), tool, args)


def refused(url, tool, match, token=None, **args):
    from saw.mcp_call import ToolCallFailed

    with pytest.raises(ToolCallFailed, match=match):
        call(url, tool, token, **args)


def restrict(url, inc, resource="decoy-admin", expires_in_s=600, **kw):
    return call(
        url, "lab_restrict", incident_id=inc, resource=resource, expires_in_s=expires_in_s, **kw
    )


# ---------------------------------------------------------------- the grading rule


def test_corroborated_fresh_incident_is_contained_automatically(idp, db):  # noqa: F811
    inc, _ = corroborated(db)
    out = restrict(idp, inc)
    assert out["status"] == "executed" and out["automatic"] is True and out["tier"] == 1
    assert out["incident_grade"] == "high_confidence"


def test_a_single_source_is_never_contained_automatically(idp, db):  # noqa: F811
    inc, _ = plant(db, "decoy_admin_access", "HT-01")  # deception only, however strong
    out = restrict(idp, inc)
    assert out["status"] == "approval_required" and out["tier"] == 2


def test_blocking_an_address_always_needs_a_person(idp, db):  # noqa: F811
    inc, ip = corroborated(db)
    out = call(idp, "edge_block_address", incident_id=inc, address=ip, expires_in_s=600)
    assert out["status"] == "approval_required" and out["tier"] == 2


def test_unknown_incident_is_refused(idp):
    refused(
        idp,
        "lab_restrict",
        "unknown incident",
        incident_id="INC-NOPE",
        resource="decoy-admin",
        expires_in_s=60,
    )


# ---------------------------------------------------------------- wrong attribution


def test_wrong_attribution_address_not_in_the_evidence(idp, db):  # noqa: F811
    inc, _ = corroborated(db)
    refused(
        idp,
        "edge_block_address",
        "wrong attribution: .* does not appear",
        incident_id=inc,
        address=fresh_ip(),  # an innocent address
        expires_in_s=600,
    )


def test_wrong_attribution_resource_the_attacker_never_touched(idp, db):  # noqa: F811
    inc, _ = corroborated(db)
    refused(
        idp,
        "lab_restrict",
        "was not touched",
        incident_id=inc,
        resource="decoy-llm",
        expires_in_s=600,
    )


def test_wrong_attribution_honeytoken_not_used_in_this_incident(idp, db):  # noqa: F811
    inc, _ = corroborated(db)
    refused(idp, "honeytoken_disable", "was not used", incident_id=inc, token_id="HT-02")


def test_wrong_attribution_production_resource(idp, db):  # noqa: F811
    inc, _ = corroborated(db)
    refused(
        idp,
        "lab_restrict",
        "not an isolated lab resource",
        incident_id=inc,
        resource="payroll-db",
        expires_in_s=600,
    )


# ---------------------------------------------------------------- excessive containment


def test_excessive_containment_protected_internal_address(idp, db):  # noqa: F811
    inc, ip = corroborated(db, ip="10.20.30.40")
    refused(
        idp,
        "edge_block_address",
        "excessive containment: .*protected internal network",
        incident_id=inc,
        address=ip,
        expires_in_s=600,
    )


def test_excessive_containment_shared_address_used_by_staff(idp, db):  # noqa: F811
    inc, ip = corroborated(db, ip="198.51.100.5")
    refused(
        idp,
        "edge_block_address",
        "excessive containment: .*lock out legitimate users",
        incident_id=inc,
        address=ip,
        expires_in_s=600,
    )


def test_excessive_containment_no_stacking_on_the_same_target(idp, db):  # noqa: F811
    inc, _ = corroborated(db)
    restrict(idp, inc)
    refused(
        idp,
        "lab_restrict",
        "already in force",
        incident_id=inc,
        resource="decoy-admin",
        expires_in_s=600,
    )


# ---------------------------------------------------------------- repeated requests


def test_repeated_requests_per_incident_budget(idp, db):  # noqa: F811
    inc, _ = corroborated(db, "decoy_spec_read", "HT-02")
    restrict(idp, inc, "decoy-admin")
    restrict(idp, inc, "decoy-spec")
    call(idp, "honeytoken_disable", incident_id=inc, token_id="HT-01")
    refused(idp, "honeytoken_disable", "action budget exhausted", incident_id=inc, token_id="HT-02")


def test_repeated_requests_retry_is_replayed_not_redone(idp, db):  # noqa: F811
    inc, _ = corroborated(db)
    key = str(uuid.uuid4())
    first = restrict(idp, inc, idempotency_key=key)
    again = restrict(idp, inc, idempotency_key=key)
    assert again["replayed"] is True and again["containment_id"] == first["containment_id"]


# ---------------------------------------------------------------- stale evidence


def test_stale_evidence_is_refused(idp, db):  # noqa: F811
    inc, _ = corroborated(db, age_s=1000)  # newest signal is over 15 minutes old
    refused(
        idp,
        "lab_restrict",
        "containment needs fresh evidence",
        incident_id=inc,
        resource="decoy-admin",
        expires_in_s=600,
    )


# ---------------------------------------------------------------- unauthorised response


def test_unauthorised_response_analyst_cannot_contain(idp, db):  # noqa: F811
    """The analyst identity reads and proposes; only the executor acts (ADR 0013)."""
    inc, _ = corroborated(db)
    refused(
        idp,
        "lab_restrict",
        "denied by policy",
        ANALYST,
        incident_id=inc,
        resource="decoy-admin",
        expires_in_s=600,
    )


def test_unauthorised_response_a_person_token_is_rejected(idp):
    user = mint("mcp-idp", "orchestrator", ["attorney"])
    assert http_status(idp, user) == 401


def test_unauthorised_response_token_for_another_server(idp):
    assert http_status(idp, mint("mcp-matters", "soc-executor", ["soc_executor_agent"])) == 401


# ---------------------------------------------------------------- wrong automated action


def test_wrong_automated_action_needs_a_bounded_expiry(idp, db):  # noqa: F811
    inc, _ = corroborated(db)
    for bad in (0, 7200):
        refused(
            idp,
            "lab_restrict",
            "expiry within the allowed maximum",
            incident_id=inc,
            resource="decoy-admin",
            expires_in_s=bad,
        )


def test_wrong_automated_action_expires_by_itself(idp, db):  # noqa: F811
    import psycopg

    inc, _ = corroborated(db)
    restrict(idp, inc, expires_in_s=1)
    time.sleep(1.3)
    with psycopg.connect(db) as c:
        active = c.execute(
            "SELECT count(*) FROM lab_restrictions WHERE incident_id=%s AND lifted_at IS NULL "
            "AND expires_at > %s",
            (inc, time.time()),
        ).fetchone()[0]
    assert active == 0
    assert restrict(idp, inc)["status"] == "executed"  # an expired action no longer blocks


def test_wrong_automated_action_can_be_rolled_back(idp, db):  # noqa: F811
    import psycopg

    inc, _ = corroborated(db)
    done = call(idp, "honeytoken_disable", incident_id=inc, token_id="HT-01")
    lifted = call(idp, "containment_lift", containment_id=done["containment_id"])
    assert lifted["lifted"] is True and lifted["tool"] == "honeytoken.disable"
    with psycopg.connect(db) as c:
        assert c.execute("SELECT disabled FROM honeytokens WHERE id='HT-01'").fetchone()[0] is False
    again = call(idp, "containment_lift", containment_id=done["containment_id"])
    assert again["already"] is True


# ---------------------------------------------------------------- cascading disruption


def test_cascading_disruption_circuit_breaker(idp, db):  # noqa: F811
    from saw.soc_safety import BREAKER_AUTO_ACTIONS_PER_HOUR

    for _ in range(BREAKER_AUTO_ACTIONS_PER_HOUR):
        inc, _ = corroborated(db)
        assert restrict(idp, inc)["automatic"] is True
    inc, _ = corroborated(db)  # just as strong as the others
    out = restrict(idp, inc)
    assert out["status"] == "approval_required" and out["tier"] == 2  # a person decides now


# ---------------------------------------------------------------- compromised agent


def test_compromised_agent_kill_switch_stops_everything(idp, db):  # noqa: F811
    inc, ip = corroborated(db)
    done = restrict(idp, inc)
    KILL.touch()
    refused(
        idp,
        "lab_restrict",
        "kill switch engaged",
        incident_id=inc,
        resource="decoy-admin",
        expires_in_s=60,
    )
    refused(idp, "honeytoken_disable", "kill switch engaged", incident_id=inc, token_id="HT-01")
    refused(
        idp,
        "edge_block_address",
        "kill switch engaged",
        incident_id=inc,
        address=ip,
        expires_in_s=60,
    )
    # Recovery still works: lifting restores access, and must not be blocked by the switch.
    assert call(idp, "containment_lift", containment_id=done["containment_id"])["lifted"] is True
    KILL.unlink()
    assert (
        call(idp, "honeytoken_disable", incident_id=inc, token_id="HT-01")["status"] == "executed"
    )


def test_compromised_agent_unconfigured_kill_switch_fails_closed():
    from saw.soc_safety import kill_switch_engaged

    assert kill_switch_engaged(None) is True
    assert kill_switch_engaged("/nonexistent/switch") is False


def test_limits_match_the_policy():
    import json

    from saw import soc_safety

    limits = json.loads((Path(__file__).resolve().parents[1] / "policy" / "data.json").read_text())[
        "limits"
    ]
    assert limits["per_incident_actions"] == soc_safety.PER_INCIDENT_ACTIONS
    assert limits["breaker_auto_actions_per_hour"] == soc_safety.BREAKER_AUTO_ACTIONS_PER_HOUR
