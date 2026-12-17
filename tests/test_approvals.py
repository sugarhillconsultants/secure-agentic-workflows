"""ADR 0006 and 0014: approvals are tiered, bound, single-use, expiring and revalidated."""

import pytest

from saw.approvals import Action, ApprovalError, ApprovalService


class Clock:
    def __init__(self):
        self.t = 1000.0

    def __call__(self):
        return self.t


def send_letter(tier=2, to="client@example.test", requester="alice"):
    return Action(
        "A", "outbox.send", to, {"template": "engagement", "matter": "M-1"}, tier, requester
    )


def always(*_):
    return True


@pytest.fixture
def svc():
    return ApprovalService(ttl_seconds=600, clock=Clock())


def test_tier2_happy_path(svc):
    act = send_letter()
    a = svc.request(act)
    svc.approve(a.id, "bob", act)
    assert svc.consume(a.id, act, always).consumed


def test_requester_cannot_approve_own_action(svc):
    act = send_letter()
    a = svc.request(act)
    with pytest.raises(ApprovalError, match="separation of duties"):
        svc.approve(a.id, "alice", act)


def test_action_swapped_after_approval_is_rejected(svc):
    act = send_letter(to="client@example.test")
    a = svc.request(act)
    svc.approve(a.id, "bob", act)
    swapped = send_letter(to="attacker@example.test")
    with pytest.raises(ApprovalError, match="changed after approval"):
        svc.consume(a.id, swapped, always)


def test_approver_shown_a_different_action_is_rejected(svc):
    act = send_letter(to="client@example.test")
    a = svc.request(act)
    with pytest.raises(ApprovalError, match="differs"):
        svc.approve(a.id, "bob", send_letter(to="other@example.test"))


def test_single_use(svc):
    act = send_letter()
    a = svc.request(act)
    svc.approve(a.id, "bob", act)
    svc.consume(a.id, act, always)
    with pytest.raises(ApprovalError, match="already used"):
        svc.consume(a.id, act, always)


def test_expired_approval_is_rejected(svc):
    act = send_letter()
    a = svc.request(act)
    svc.approve(a.id, "bob", act)
    svc.clock.t += 601
    with pytest.raises(ApprovalError, match="expired"):
        svc.consume(a.id, act, always)


def test_tier3_needs_two_distinct_approvers(svc):
    act = send_letter(tier=3)
    a = svc.request(act)
    svc.approve(a.id, "bob", act)
    with pytest.raises(ApprovalError, match="already approved"):
        svc.approve(a.id, "bob", act)
    with pytest.raises(ApprovalError, match="needs 2"):
        svc.consume(a.id, act, always)
    svc.approve(a.id, "carol", act)
    assert svc.consume(a.id, act, always).consumed


def test_revoked_approver_rights_are_caught_at_execution(svc):
    act = send_letter()
    a = svc.request(act)
    svc.approve(a.id, "bob", act)

    def bob_lost_access(principal, _action, role):
        return not (principal == "bob" and role == "approver")

    with pytest.raises(ApprovalError, match="approver bob no longer"):
        svc.consume(a.id, act, bob_lost_access)
    # Revalidation failure must not burn the approval silently.
    assert not svc._approvals[a.id].consumed


def test_revoked_requester_rights_are_caught_at_execution(svc):
    act = send_letter()
    a = svc.request(act)
    svc.approve(a.id, "bob", act)
    with pytest.raises(ApprovalError, match="requester alice"):
        svc.consume(a.id, act, lambda p, _a, role: not (p == "alice" and role == "requester"))


def test_tier1_needs_no_approver_but_still_goes_through_consume(svc):
    act = send_letter(tier=1)
    a = svc.request(act)
    with pytest.raises(ApprovalError, match="automatic"):
        svc.approve(a.id, "bob", act)
    assert svc.consume(a.id, act, always).consumed


def test_unknown_approval_id(svc):
    with pytest.raises(ApprovalError, match="unknown"):
        svc.consume("guessed-id", send_letter(), always)
