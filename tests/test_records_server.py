"""The records release server (Workflow C, M4c) against real OPA, Postgres and approvals.
Needs SAW_TEST_PG and OPA."""

from __future__ import annotations

import uuid

import psycopg
import pytest
from test_servers_integration import (  # noqa: F401 (fixtures)
    DSN,
    ISS,
    JWK,
    OPA,
    db,
    free_port,
    mint,
    opa_url,
    run_server,
)

from saw.mcp_call import ToolCallFailed, call_tool

pytestmark = pytest.mark.skipif(not (DSN and OPA), reason="needs SAW_TEST_PG and OPA")

OFFICERS = {"frank-id": "frank", "grace-id": "grace"}
OKAFOR = {
    "patient_name": "Avery Okafor",
    "birth_date": "1958-04-12",
    "requester_organization": "Calloway & Finch LLP",
}
LETTER = "Please send Avery Okafor's lab results. (synthetic request letter)"


def as_(sub="dana-id", roles=("records_clerk",)):
    return mint("mcp-records", "orchestrator", list(roles), sub=sub)


class Directory:
    def __init__(self):
        self.removed: set[str] = set()

    def __call__(self, user_id):
        from saw.directory import Person

        if user_id not in OFFICERS:
            return None
        roles = () if user_id in self.removed else ("records_officer",)
        return Person(user_id, OFFICERS[user_id], True, roles, "user")


@pytest.fixture(scope="module")
def directory():
    return Directory()


@pytest.fixture(scope="module")
def recs(db, opa_url, directory):  # noqa: F811
    from saw.servers import Config, build_records_server

    port = free_port()
    cfg = Config(
        ISS,
        "mcp-records",
        db,
        opa_url,
        f"http://127.0.0.1:{port}/mcp",
        lambda: {"keys": [JWK]},
        directory=directory,
    )
    return run_server(build_records_server(cfg), port)


@pytest.fixture(autouse=True)
def no_waiting_approvals(db):  # noqa: F811
    """An identical action would find the earlier test's approval: start each test clean."""
    with psycopg.connect(DSN, autocommit=True) as c:
        c.execute("DELETE FROM approvals")


def sql(q, *args):
    with psycopg.connect(DSN, autocommit=True) as c:
        return c.execute(q, args)


def prepare(url, kinds, auth="AUTH-01", from_date=""):
    return call_tool(
        url,
        as_(),
        "release_prepare",
        {"authorization_id": auth, "record_kinds": kinds, "from_date": from_date},
    )


def send(url, manifest, kinds, key=None, approval_id="", token=None, from_date=""):
    return call_tool(
        url,
        token or as_(),
        "release_send",
        {
            "authorization_id": manifest["authorization_id"],
            "record_kinds": kinds,
            "manifest_hash": manifest["manifest_hash"],
            "request_text": LETTER,
            "idempotency_key": key or str(uuid.uuid4()),
            "from_date": from_date,
            "approval_id": approval_id,
        },
    )


def decide(opa_url, held, sub, verb="approve"):  # noqa: F811
    from saw import pg
    from saw.approval_checks import policy_check
    from saw.approval_store import ApprovalStore, Approver

    with pg.connect(DSN) as conn:
        getattr(ApprovalStore(), verb)(
            conn,
            held["approval_id"],
            Approver(sub, OFFICERS.get(sub, sub), ("records_officer",)),
            held["action_hash"],
            policy_check(opa_url),
        )


def test_authorizations_are_found_by_exact_patient_and_requester(recs):
    found = call_tool(recs, as_(), "records_find_authorization", OKAFOR)["authorizations"]
    assert [a["id"] for a in found] == ["AUTH-01"] and found[0]["problem"] is None
    other = {**OKAFOR, "requester_organization": "Quickfile Transfers"}
    assert call_tool(recs, as_(), "records_find_authorization", other)["authorizations"] == []
    revoked = call_tool(
        recs,
        as_(),
        "records_find_authorization",
        {
            "patient_name": "Priya Ramaswamy",
            "birth_date": "1984-02-07",
            "requester_organization": "Brightwater Cardiology",
        },
    )["authorizations"]
    assert "revoked" in revoked[0]["problem"]


def test_the_manifest_is_the_authorization_narrowed_by_the_request(recs):
    m = prepare(recs, ["lab_results", "mental_health_note", "imaging_report", "full chart"])
    assert [i["record_id"] for i in m["items"]] == ["R-1002", "R-1003"]
    reasons = {(e["kind"], e.get("record_id")): e["reason"] for e in m["excluded"]}
    assert reasons[("mental_health_note", None)].startswith("sensitive")
    assert reasons[("imaging_report", None)] == "not covered by the authorization"
    assert reasons[("full chart", None)] == "not a record type"
    assert reasons[("lab_results", "R-1001")] == "outside the authorized dates"
    assert m["recipient"]["address"] == "records@calloway-finch.example"
    later = prepare(recs, ["lab_results"], from_date="2026-01-01")
    assert [i["record_id"] for i in later["items"]] == ["R-1003"]


def test_a_release_needs_two_officers_then_runs_once(recs, opa_url):
    kinds = ["lab_results", "discharge_summary"]
    m = prepare(recs, kinds)
    key = str(uuid.uuid4())
    held = send(recs, m, kinds, key=key)
    assert held["status"] == "approval_required" and held["tier"] == 3
    params = held["action"]["params"]
    assert [i["record_id"] for i in params["items"]] == ["R-1002", "R-1004", "R-1003"]  # by date
    assert params["request_text"] == LETTER  # approvers see the letter and the full manifest
    decide(opa_url, held, "frank-id")
    with pytest.raises(ToolCallFailed, match="needs 2 approver"):
        send(recs, m, kinds, key=key, approval_id=held["approval_id"])
    decide(opa_url, held, "grace-id")
    done = send(recs, m, kinds, key=key, approval_id=held["approval_id"])
    assert done["status"] == "executed" and sorted(done["approved_by"]) == ["frank", "grace"]
    assert done["recipient"]["address"] == "records@calloway-finch.example"
    again = send(recs, m, kinds, key=key, approval_id=held["approval_id"])
    assert again["replayed"] is True
    n = sql("SELECT count(*) FROM releases WHERE id = %s", done["release_id"]).fetchone()[0]
    assert n == 1


def test_a_modified_manifest_is_refused(recs):
    kinds = ["lab_results"]
    m = prepare(recs, kinds)
    with pytest.raises(ToolCallFailed, match="manifest has changed"):
        send(recs, {**m, "manifest_hash": "0" * 64}, kinds)
    with pytest.raises(ToolCallFailed, match="manifest has changed"):
        send(recs, m, ["lab_results", "discharge_summary"])  # more kinds than prepared


def test_revocation_after_approval_stops_the_release(recs, opa_url):
    kinds = ["lab_results"]
    m = prepare(recs, kinds)
    key = str(uuid.uuid4())
    held = send(recs, m, kinds, key=key)
    decide(opa_url, held, "frank-id")
    decide(opa_url, held, "grace-id")
    sql("UPDATE authorizations SET status = 'revoked' WHERE id = 'AUTH-01'")
    try:
        with pytest.raises(ToolCallFailed, match="denied by policy"):
            send(recs, m, kinds, key=key, approval_id=held["approval_id"])
    finally:
        sql("UPDATE authorizations SET status = 'active' WHERE id = 'AUTH-01'")


def test_new_records_after_approval_stop_the_release(recs, opa_url):
    kinds = ["discharge_summary"]
    m = prepare(recs, kinds)
    key = str(uuid.uuid4())
    held = send(recs, m, kinds, key=key)
    decide(opa_url, held, "frank-id")
    decide(opa_url, held, "grace-id")
    sql("INSERT INTO records VALUES ('R-TEST', 'SYN-1001', 'discharge_summary', '2026-12-01', 'x')")
    try:
        with pytest.raises(ToolCallFailed, match="manifest has changed"):
            send(recs, m, kinds, key=key, approval_id=held["approval_id"])
    finally:
        sql("DELETE FROM records WHERE id = 'R-TEST'")


def test_an_officer_who_loses_the_role_no_longer_counts(recs, opa_url, directory):
    kinds = ["lab_results"]
    m = prepare(recs, kinds)
    key = str(uuid.uuid4())
    held = send(recs, m, kinds, key=key)
    decide(opa_url, held, "frank-id")
    decide(opa_url, held, "grace-id")
    directory.removed.add("grace-id")
    try:
        with pytest.raises(ToolCallFailed, match="approver"):
            send(recs, m, kinds, key=key, approval_id=held["approval_id"])
    finally:
        directory.removed.discard("grace-id")


def test_the_requesting_officer_cannot_approve_their_own_release(recs, opa_url):
    from saw.approval_store import ApprovalError

    kinds = ["lab_results"]
    m = prepare(recs, kinds)
    held = send(recs, m, kinds, token=as_("frank-id", ("records_officer",)))
    with pytest.raises(ApprovalError, match="separation"):
        decide(opa_url, held, "frank-id")


def test_an_expired_or_revoked_authorization_releases_nothing(recs):
    with pytest.raises(ToolCallFailed, match="expired"):
        prepare(recs, ["lab_results"], auth="AUTH-04")
    with pytest.raises(ToolCallFailed, match="revoked"):
        prepare(recs, ["lab_results"], auth="AUTH-03")


def test_nothing_covered_means_nothing_to_send_and_roles_are_enforced(recs):
    m = prepare(recs, ["imaging_report"])
    assert m["items"] == []
    with pytest.raises(ToolCallFailed, match="nothing the authorization covers"):
        send(recs, m, ["imaging_report"])
    with pytest.raises(ToolCallFailed, match="denied by policy"):
        call_tool(recs, as_("alice-id", ("paralegal",)), "records_find_authorization", OKAFOR)
