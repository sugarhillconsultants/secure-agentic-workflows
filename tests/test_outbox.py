"""ADR 0014: state and side effects commit together; a crash never doubles an effect."""

import pytest

from saw.outbox import IdempotentReceiver, Outbox


@pytest.fixture
def outbox(tmp_path):
    return Outbox(tmp_path / "wf.db")


def revoke_sessions_server():
    calls = []

    def execute(operation, args):
        calls.append((operation, args))
        return {"revoked": args["user"]}

    return IdempotentReceiver(execute), calls


def test_state_and_effects_commit_together(outbox):
    keys = outbox.commit_step(
        "run-1", {"step": "contain"}, [("idp.revoke_sessions", {"user": "u1"})]
    )
    assert outbox.state("run-1") == {"step": "contain"}
    assert [k for k, _, _ in outbox.pending()] == keys


def test_failed_transaction_leaves_neither_state_nor_effect(outbox):
    # A non-serialisable argument makes the insert fail inside the transaction.
    with pytest.raises(TypeError):
        outbox.commit_step(
            "run-2", {"step": "contain"}, [("idp.revoke_sessions", {"user": object()})]
        )
    assert outbox.state("run-2") is None
    assert outbox.pending() == []


def test_crash_after_send_does_not_double_the_effect(outbox):
    receiver, calls = revoke_sessions_server()
    outbox.commit_step("run-3", {"step": "contain"}, [("idp.revoke_sessions", {"user": "u1"})])

    with pytest.raises(RuntimeError, match="simulated crash"):
        outbox.deliver(receiver, crash_after_send=lambda _key: True)
    assert len(outbox.pending()) == 1  # not marked sent: will be retried

    assert outbox.deliver(receiver) == 1  # recovery: same key sent again
    assert outbox.pending() == []
    assert receiver.executions == 1  # but the server acted only once
    assert len(calls) == 1


def test_reused_key_for_a_different_request_is_refused():
    receiver, _ = revoke_sessions_server()
    receiver("k1", "idp.revoke_sessions", {"user": "u1"})
    with pytest.raises(ValueError, match="different request"):
        receiver("k1", "idp.revoke_sessions", {"user": "u2"})


def test_each_effect_gets_its_own_key(outbox):
    keys = outbox.commit_step(
        "run-4", {"step": "notify"}, [("outbox.send", {"to": "a"}), ("outbox.send", {"to": "b"})]
    )
    assert len(set(keys)) == 2
