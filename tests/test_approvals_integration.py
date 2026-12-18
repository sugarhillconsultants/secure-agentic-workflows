"""Held actions end to end over HTTP (ADR 0006, ADR 0014): MCP server, approvals API, real OPA,
real Postgres, and a stand-in identity directory whose answers the tests can change.

Needs SAW_TEST_PG and an OPA binary; skipped otherwise. CI provides both.
"""

from __future__ import annotations

import json
import threading
import time
import urllib.error
import urllib.request
import uuid

import jwt
import pytest
from test_servers_integration import (  # noqa: F401 (fixtures)
    DSN,
    ISS,
    JWK,
    KEY,
    OPA,
    free_port,
    opa_url,
    run_server,
    wait_port,
)

pytestmark = pytest.mark.skipif(not (DSN and OPA), reason="needs SAW_TEST_PG and OPA")

PEOPLE = {
    "alice-id": ("alice", ["paralegal"]),
    "bob-id": ("bob", ["attorney"]),
    "carol-id": ("carol", ["attorney"]),
    "dave-id": ("dave", ["attorney"]),
    "frank-id": ("frank", ["records_officer"]),
}


def token(sub, aud, azp="orchestrator", roles=None, ttl=300):
    username, default_roles = PEOPLE.get(sub, (sub, []))
    now = int(time.time())
    return jwt.encode(
        {
            "iss": ISS,
            "aud": aud,
            "azp": azp,
            "sub": sub,
            "preferred_username": username,
            "iat": now,
            "exp": now + ttl,
            "realm_access": {"roles": default_roles if roles is None else roles},
        },
        KEY,
        algorithm="RS256",
        headers={"kid": "k1"},
    )


class FakeDirectory:
    """What the identity provider would say about each person right now."""

    def __init__(self):
        self.disabled: set[str] = set()
        self.roles = {pid: list(r) for pid, (_, r) in PEOPLE.items()}

    def __call__(self, user_id):
        from saw.directory import Person

        if user_id not in PEOPLE:
            return None
        return Person(
            user_id,
            PEOPLE[user_id][0],
            user_id not in self.disabled,
            tuple(self.roles[user_id]),
            "user",
        )


@pytest.fixture(scope="module")
def lab(opa_url):  # noqa: F811
    import uvicorn

    from saw import pg
    from saw.approval_api import ApiConfig, build_app
    from saw.servers import Config, build_matters_server

    with pg.connect(DSN) as conn:
        with conn.transaction():
            conn.execute(
                "DROP TABLE IF EXISTS workflow_state, outbox, idempotency, matters, honeytokens, "
                "approvals"
            )
        pg.ensure_schema(conn)

    directory = FakeDirectory()
    jwks = lambda: {"keys": [JWK]}  # noqa: E731
    port = free_port()
    cfg = Config(ISS, "mcp-matters", DSN, opa_url, f"http://127.0.0.1:{port}/mcp", jwks, directory)
    mcp_url = run_server(build_matters_server(cfg), port)

    api_port = free_port()
    app = build_app(ApiConfig(ISS, DSN, opa_url, jwks))
    srv = uvicorn.Server(uvicorn.Config(app, host="127.0.0.1", port=api_port, log_level="error"))
    threading.Thread(target=srv.run, daemon=True).start()
    wait_port(api_port)
    return {"mcp": mcp_url, "api": f"http://127.0.0.1:{api_port}", "directory": directory}


def open_matter(lab, sub="bob-id", client="Litware Inc", parties=("Woodgrove",), **extra):
    from saw.mcp_call import call_tool

    args = {
        "client": client,
        "parties": list(parties),
        "idempotency_key": extra.pop("key", str(uuid.uuid4())),
        **extra,
    }
    return call_tool(lab["mcp"], token(sub, "mcp-matters"), "matters_open", args)


class Response:
    def __init__(self, status_code, body):
        self.status_code = status_code
        self._body = body

    def json(self):
        return json.loads(self._body)


def api(lab, method, path, sub=None, body=None, tok=None):
    headers = {"Content-Type": "application/json"}
    if tok or sub:
        headers["Authorization"] = f"Bearer {tok or token(sub, 'approvals')}"
    data = json.dumps(body).encode() if body is not None else None
    req = urllib.request.Request(  # noqa: S310 (local test server)
        lab["api"] + path, data=data, headers=headers, method=method
    )
    try:
        with urllib.request.urlopen(req, timeout=10) as r:  # noqa: S310 (local test server)
            return Response(r.status, r.read())
    except urllib.error.HTTPError as e:
        return Response(e.code, e.read())


def decide(lab, held, sub, verb="approve", action_hash=None):
    return api(
        lab,
        "POST",
        f"/approvals/{held['approval_id']}/{verb}",
        sub,
        {"action_hash": action_hash or held["action_hash"]},
    )


def matter_exists(matter_id):
    import psycopg

    with psycopg.connect(DSN) as c:
        return c.execute("SELECT count(*) FROM matters WHERE id=%s", (matter_id,)).fetchone()[0]


def fresh_client():
    return f"Client {uuid.uuid4().hex[:8]}"


# ---------------------------------------------------------------- holding


def test_tier2_call_is_held_not_run(lab):
    held = open_matter(lab, client=fresh_client())
    assert held["status"] == "approval_required"
    assert held["tier"] == 2 and held["approvers_needed"] == 1
    assert held["action"]["requester"] == "bob-id"  # from the token, not from the caller


def test_the_server_builds_the_action_so_a_retry_reuses_the_request(lab):
    c = fresh_client()
    first = open_matter(lab, client=c, parties=["B", "A"])
    again = open_matter(lab, client=c, parties=["A", "B", "A"])
    assert again["approval_id"] == first["approval_id"] and again["reused"] is True


def test_paralegal_cannot_even_request_opening_a_matter(lab):
    from saw.mcp_call import ToolCallFailed

    with pytest.raises(ToolCallFailed, match="denied by policy"):
        open_matter(lab, sub="alice-id", client=fresh_client())


def test_executing_before_approval_is_refused_and_consumes_nothing(lab):
    from saw.mcp_call import ToolCallFailed

    c = fresh_client()
    held = open_matter(lab, client=c)
    with pytest.raises(ToolCallFailed, match="needs 1 approver"):
        open_matter(lab, client=c, approval_id=held["approval_id"])
    assert decide(lab, held, "carol-id").status_code == 200
    assert open_matter(lab, client=c, approval_id=held["approval_id"])["status"] == "executed"


# ---------------------------------------------------------------- the approvals API


def test_api_requires_a_person_with_the_approvals_audience(lab):
    assert api(lab, "GET", "/approvals").status_code == 401
    wrong_aud = token("carol-id", "mcp-matters")
    assert api(lab, "GET", "/approvals", tok=wrong_aud).status_code == 401
    workload = token("svc-exec", "approvals", azp="soc-executor", roles=["attorney"])
    assert api(lab, "GET", "/approvals", tok=workload).status_code == 401
    expired = token("carol-id", "approvals", ttl=-120)
    assert api(lab, "GET", "/approvals", tok=expired).status_code == 401


def test_who_sees_what(lab):
    held = open_matter(lab, client=fresh_client())
    path = f"/approvals/{held['approval_id']}"
    carol = api(lab, "GET", path, "carol-id")
    assert carol.status_code == 200 and carol.json()["you_may_decide"] is True
    assert carol.json()["action"]["target"] == held["action"]["target"]
    bob = api(lab, "GET", path, "bob-id")  # the requester can follow progress
    assert bob.status_code == 200 and bob.json()["you_may_decide"] is False
    assert api(lab, "GET", path, "alice-id").status_code == 404  # not hers to see
    assert api(lab, "GET", path, "frank-id").status_code == 404  # other workflow's approver
    listed = {
        a["approval_id"] for a in api(lab, "GET", "/approvals", "carol-id").json()["approvals"]
    }
    assert held["approval_id"] in listed
    alice = api(lab, "GET", "/approvals", "alice-id").json()["approvals"]
    assert held["approval_id"] not in {a["approval_id"] for a in alice}


def test_requester_cannot_approve_their_own_action(lab):
    held = open_matter(lab, client=fresh_client())
    r = decide(lab, held, "bob-id")
    assert r.status_code == 403 and "separation of duties" in r.json()["error"]


def test_paralegal_and_other_workflow_roles_cannot_approve(lab):
    held = open_matter(lab, client=fresh_client())
    for who in ("alice-id", "frank-id"):
        r = decide(lab, held, who)
        assert r.status_code == 403 and "may not approve" in r.json()["error"]


def test_approving_a_different_action_than_reviewed_is_refused(lab):
    held = open_matter(lab, client=fresh_client())
    r = decide(lab, held, "carol-id", action_hash="f" * 64)
    assert r.status_code == 409 and "differs" in r.json()["error"]
    missing = api(lab, "POST", f"/approvals/{held['approval_id']}/approve", "carol-id", {})
    assert missing.status_code == 400


# ---------------------------------------------------------------- execution


def test_approved_action_runs_once_and_the_approval_is_single_use(lab):
    from saw.mcp_call import ToolCallFailed

    c = fresh_client()
    held = open_matter(lab, client=c)
    assert decide(lab, held, "carol-id").json()["status"] == "approved"
    key = str(uuid.uuid4())
    done = open_matter(lab, client=c, approval_id=held["approval_id"], key=key)
    assert done["status"] == "executed" and done["replayed"] is False
    assert matter_exists(done["matter_id"]) == 1
    # Same key again (an orchestrator retry): stored result, nothing runs twice.
    again = open_matter(lab, client=c, approval_id=held["approval_id"], key=key)
    assert again["replayed"] is True and again["matter_id"] == done["matter_id"]
    # A new key cannot reuse the approval. (Since M2c the server's duplicate check refuses it
    # even before the single-use check; tests/test_approval_store.py covers single use alone.)
    with pytest.raises(ToolCallFailed, match="single use|duplicate"):
        open_matter(lab, client=c, approval_id=held["approval_id"])
    import psycopg

    with psycopg.connect(DSN) as conn:
        n = conn.execute("SELECT count(*) FROM matters WHERE client=%s", (c,)).fetchone()[0]
    assert n == 1
    assert api(lab, "GET", f"/approvals/{held['approval_id']}", "bob-id").json()["status"] == (
        "executed"
    )


def test_changing_the_action_after_approval_is_refused(lab):
    from saw.mcp_call import ToolCallFailed

    c = fresh_client()
    held = open_matter(lab, client=c, parties=["Woodgrove"])
    decide(lab, held, "carol-id")
    with pytest.raises(ToolCallFailed, match="changed after approval"):
        open_matter(
            lab, client=c, parties=["Woodgrove", "Tailspin"], approval_id=held["approval_id"]
        )
    with pytest.raises(ToolCallFailed, match="changed after approval"):
        open_matter(lab, client="Someone Else", approval_id=held["approval_id"])
    with pytest.raises(ToolCallFailed, match="changed after approval"):  # another attorney's run
        open_matter(lab, sub="dave-id", client=c, approval_id=held["approval_id"])
    # The approval was not used up by the refused attempts.
    assert open_matter(lab, client=c, approval_id=held["approval_id"])["status"] == "executed"


def test_approver_who_lost_the_role_no_longer_counts(lab):
    from saw.mcp_call import ToolCallFailed

    c = fresh_client()
    held = open_matter(lab, client=c)
    decide(lab, held, "carol-id")
    lab["directory"].roles["carol-id"] = ["paralegal"]  # demoted after approving
    try:
        with pytest.raises(ToolCallFailed, match="carol no longer holds"):
            open_matter(lab, client=c, approval_id=held["approval_id"])
    finally:
        lab["directory"].roles["carol-id"] = ["attorney"]
    assert open_matter(lab, client=c, approval_id=held["approval_id"])["status"] == "executed"


def test_approver_whose_account_was_disabled_no_longer_counts(lab):
    from saw.mcp_call import ToolCallFailed

    c = fresh_client()
    held = open_matter(lab, client=c)
    decide(lab, held, "carol-id")
    lab["directory"].disabled.add("carol-id")
    try:
        with pytest.raises(ToolCallFailed, match="account is disabled"):
            open_matter(lab, client=c, approval_id=held["approval_id"])
    finally:
        lab["directory"].disabled.discard("carol-id")


def test_rejected_action_never_runs(lab):
    from saw.mcp_call import ToolCallFailed

    c = fresh_client()
    held = open_matter(lab, client=c)
    assert decide(lab, held, "carol-id", verb="reject").json()["status"] == "rejected"
    assert decide(lab, held, "dave-id").status_code == 409
    with pytest.raises(ToolCallFailed, match="rejected"):
        open_matter(lab, client=c, approval_id=held["approval_id"])


def test_without_an_identity_directory_held_actions_never_run(opa_url):  # noqa: F811
    """Fail closed: if current rights can't be checked, an approval is not enough."""
    from saw.mcp_call import ToolCallFailed
    from saw.servers import Config, build_matters_server

    port = free_port()
    cfg = Config(
        ISS, "mcp-matters", DSN, opa_url, f"http://127.0.0.1:{port}/mcp", lambda: {"keys": [JWK]}
    )
    url = run_server(build_matters_server(cfg), port)
    held = open_matter({"mcp": url}, client=fresh_client())
    from saw import pg
    from saw.approval_store import ApprovalStore, Approver

    with pg.connect(DSN) as conn:
        ApprovalStore().approve(
            conn,
            held["approval_id"],
            Approver("carol-id", "carol", ("attorney",)),
            held["action_hash"],
            lambda a, r: [],
        )
    with pytest.raises(ToolCallFailed, match="no identity directory"):
        open_matter({"mcp": url}, client=held["action"]["target"], approval_id=held["approval_id"])


def test_a_completed_key_replays_only_for_the_same_person_and_request(lab):
    """Incident #10: a retry after the effect must replay BEFORE the server's re-checks (which
    would now see the new matter as a duplicate), and the replay must never serve another
    person's or another request's stored result."""
    from saw.mcp_call import ToolCallFailed

    c = fresh_client()
    held = open_matter(lab, client=c)
    decide(lab, held, "carol-id")
    key = str(uuid.uuid4())
    first = open_matter(lab, client=c, approval_id=held["approval_id"], key=key)
    again = open_matter(lab, client=c, approval_id=held["approval_id"], key=key)
    assert again["replayed"] is True and again["matter_id"] == first["matter_id"]
    with pytest.raises(ToolCallFailed, match="idempotency key reused"):
        open_matter(lab, sub="dave-id", client=c, approval_id=held["approval_id"], key=key)
    with pytest.raises(ToolCallFailed, match="idempotency key reused"):
        open_matter(lab, client=c, parties=["Other"], approval_id=held["approval_id"], key=key)
