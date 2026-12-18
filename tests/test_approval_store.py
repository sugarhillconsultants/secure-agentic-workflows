"""Approval rules with Postgres as the source of truth (ADR 0006, ADR 0014). Needs SAW_TEST_PG."""

from __future__ import annotations

import os

import pytest

DSN = os.environ.get("SAW_TEST_PG")
pytestmark = pytest.mark.skipif(not DSN, reason="needs SAW_TEST_PG")


class Clock:
    def __init__(self):
        self.t = 1_000_000.0

    def __call__(self):
        return self.t


ALLOW = lambda approver, rec: []  # noqa: E731
STILL_OK = lambda approver_id, rec: []  # noqa: E731


@pytest.fixture
def env():
    from saw import pg
    from saw.approval_store import ApprovalStore

    conn = pg.connect(DSN)
    with conn.transaction():
        conn.execute("DROP TABLE IF EXISTS approvals")
    pg.ensure_schema(conn)
    clock = Clock()
    yield conn, ApprovalStore(ttl_s=900, clock=clock), clock
    conn.close()


def action(tier=2, **over):
    from saw.approvals import Action

    base = dict(
        workflow="A",
        tool="matters.open",
        target="Litware Inc",
        params={"parties": ["Litware Inc", "Woodgrove"]},
        tier=tier,
        requester="bob",
    )
    return Action(**{**base, **over})


def person(pid):
    from saw.approval_store import Approver

    return Approver(pid, pid, ("attorney",))


def consume(conn, store, approval_id, act, revalidate=STILL_OK):
    with conn.transaction():
        return store.consume(conn, approval_id, act, revalidate, "key-1")


def test_same_live_action_reuses_one_request(env):
    conn, store, _ = env
    a = store.request(conn, action())
    b = store.request(conn, action())
    c = store.request(conn, action(params={"parties": ["Other"]}))
    assert a["approval_id"] == b["approval_id"] and b["reused"] is True
    assert c["approval_id"] != a["approval_id"]


def test_tier1_is_never_held(env):
    from saw.approvals import ApprovalError

    conn, store, _ = env
    with pytest.raises(ApprovalError, match="not held"):
        store.request(conn, action(tier=1))


def test_approver_must_quote_the_hash_they_reviewed(env):
    from saw.approvals import ApprovalError

    conn, store, _ = env
    held = store.request(conn, action())
    with pytest.raises(ApprovalError, match="differs"):
        store.approve(conn, held["approval_id"], person("carol"), "0" * 64, ALLOW)
    out = store.approve(conn, held["approval_id"], person("carol"), held["action_hash"], ALLOW)
    assert out["status"] == "approved" and out["approvers"] == ["carol"]


def test_policy_refusal_is_reported(env):
    from saw.approvals import ApprovalError

    conn, store, _ = env
    held = store.request(conn, action())
    with pytest.raises(ApprovalError, match="not permitted to approve: nope"):
        store.approve(
            conn, held["approval_id"], person("carol"), held["action_hash"], lambda a, r: ["nope"]
        )


def test_tier3_needs_two_different_people_and_no_more(env):
    from saw.approvals import ApprovalError

    conn, store, _ = env
    held = store.request(conn, action(tier=3))
    i, h = held["approval_id"], held["action_hash"]
    store.approve(conn, i, person("carol"), h, ALLOW)
    with pytest.raises(ApprovalError, match="already approved"):
        store.approve(conn, i, person("carol"), h, ALLOW)
    with pytest.raises(ApprovalError, match="needs 2 approver"):
        consume(conn, store, i, action(tier=3))
    assert store.approve(conn, i, person("dave"), h, ALLOW)["status"] == "approved"
    with pytest.raises(ApprovalError, match="already has the approvals"):
        store.approve(conn, i, person("erin"), h, ALLOW)
    assert consume(conn, store, i, action(tier=3))["consumed_by"] == "key-1"


def test_requester_cannot_approve_or_reject_their_own(env):
    from saw.approvals import ApprovalError

    conn, store, _ = env
    held = store.request(conn, action())
    for method in (store.approve, store.reject):
        with pytest.raises(ApprovalError, match="separation of duties"):
            method(conn, held["approval_id"], person("bob"), held["action_hash"], ALLOW)


def test_expired_approval_cannot_be_approved_or_used(env):
    from saw.approvals import ApprovalError

    conn, store, clock = env
    held = store.request(conn, action())
    store.approve(conn, held["approval_id"], person("carol"), held["action_hash"], ALLOW)
    clock.t += 900
    with pytest.raises(ApprovalError, match="expired"):
        consume(conn, store, held["approval_id"], action())
    with pytest.raises(ApprovalError, match="expired"):
        store.approve(conn, held["approval_id"], person("dave"), held["action_hash"], ALLOW)
    # A new request for the same action is a new approval, not the expired one revived.
    assert store.request(conn, action())["approval_id"] != held["approval_id"]


def test_single_use(env):
    from saw.approvals import ApprovalError

    conn, store, _ = env
    held = store.request(conn, action())
    store.approve(conn, held["approval_id"], person("carol"), held["action_hash"], ALLOW)
    consume(conn, store, held["approval_id"], action())
    with pytest.raises(ApprovalError, match="single use"):
        consume(conn, store, held["approval_id"], action())


def test_changed_action_is_refused(env):
    from saw.approvals import ApprovalError

    conn, store, _ = env
    held = store.request(conn, action())
    store.approve(conn, held["approval_id"], person("carol"), held["action_hash"], ALLOW)
    for changed in (
        action(target="Someone Else"),
        action(params={"parties": ["Litware Inc"]}),
        action(requester="alice"),
        action(tier=3),
    ):
        with pytest.raises(ApprovalError, match="changed after approval"):
            consume(conn, store, held["approval_id"], changed)


def test_rejection_is_final(env):
    from saw.approvals import ApprovalError

    conn, store, _ = env
    held = store.request(conn, action())
    out = store.reject(conn, held["approval_id"], person("carol"), held["action_hash"], ALLOW)
    assert out["status"] == "rejected"
    with pytest.raises(ApprovalError, match="rejected"):
        store.approve(conn, held["approval_id"], person("dave"), held["action_hash"], ALLOW)
    with pytest.raises(ApprovalError, match="rejected"):
        consume(conn, store, held["approval_id"], action())


def test_revalidation_failure_blocks_execution(env):
    from saw.approvals import ApprovalError

    conn, store, _ = env
    held = store.request(conn, action())
    store.approve(conn, held["approval_id"], person("carol"), held["action_hash"], ALLOW)
    with pytest.raises(ApprovalError, match="carol no longer holds .*account is disabled"):
        consume(conn, store, held["approval_id"], action(), lambda a, r: ["account is disabled"])
    assert consume(conn, store, held["approval_id"], action())["consumed_at"] is not None


def test_failed_side_effect_leaves_the_approval_unused(env):
    """Consume and effect share one transaction: if the effect fails, the approval survives."""
    conn, store, _ = env
    held = store.request(conn, action())
    store.approve(conn, held["approval_id"], person("carol"), held["action_hash"], ALLOW)
    with pytest.raises(RuntimeError, match="effect failed"):
        with conn.transaction():
            store.consume(conn, held["approval_id"], action(), STILL_OK, "key-1")
            raise RuntimeError("effect failed")
    assert store.get(conn, held["approval_id"])["consumed_at"] is None
    consume(conn, store, held["approval_id"], action())


def test_unknown_approval(env):
    from saw.approvals import ApprovalError

    conn, store, _ = env
    with pytest.raises(ApprovalError, match="unknown approval"):
        consume(conn, store, "nope", action())
