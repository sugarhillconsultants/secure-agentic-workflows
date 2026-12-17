"""ADR 0007: edits, deletions and whole-chain rewrites are all detectable."""

import sqlite3

import pytest

from saw.audit import AuditLog, CheckpointStore, _record_hash


@pytest.fixture
def log(tmp_path):
    lg = AuditLog(
        tmp_path / "audit.db", CheckpointStore(tmp_path / "checkpoints.txt"), checkpoint_every=5
    )
    for i in range(12):
        lg.append("agent:intake", "tool_call", {"i": i, "tool": "matters.search"}, ts=1000.0 + i)
    return lg


def test_untouched_chain_verifies(log):
    assert log.verify() == []
    assert [s for s, _ in log.checkpoints.read()] == [5, 10]


def test_edited_record_is_detected(log):
    log.db.execute("""UPDATE audit SET payload = '{"i":3,"tool":"outbox.send"}' WHERE seq = 4""")
    log.db.commit()
    assert any("seq 4" in p and "edited" in p for p in log.verify())


def test_deleted_record_is_detected(log):
    log.db.execute("DELETE FROM audit WHERE seq = 7")
    log.db.commit()
    problems = log.verify()
    assert any("gap" in p for p in problems)


def test_truncated_tail_is_detected_by_checkpoint(log):
    log.db.execute("DELETE FROM audit WHERE seq >= 10")
    log.db.commit()
    assert any("checkpoint at seq 10" in p for p in log.verify())


def test_consistent_rewrite_is_caught_only_by_checkpoints(log):
    """An attacker with database access rewrites record 2 AND recomputes every later hash."""
    rows = log.db.execute("SELECT seq, ts, actor, kind, payload FROM audit ORDER BY seq").fetchall()
    prev = "0" * 64
    import json

    for seq, ts, actor, kind, payload in rows:
        p = json.loads(payload)
        if seq == 2:
            p["tool"] = "outbox.send"  # the forged history
        h = _record_hash(seq, ts, actor, kind, p, prev)
        log.db.execute(
            "UPDATE audit SET payload = ?, prev = ?, hash = ? WHERE seq = ?",
            (json.dumps(p, sort_keys=True, separators=(",", ":")), prev, h, seq),
        )
        prev = h
    log.db.commit()
    problems = log.verify()
    # The chain itself is internally consistent again...
    assert not any("edited" in p or "prev hash" in p for p in problems)
    # ...but it no longer matches the independent checkpoints.
    assert any("chain was rewritten" in p for p in problems)


def test_append_is_atomic_across_connections(tmp_path):
    """Two writers can't both claim the same sequence number."""
    cp = CheckpointStore(tmp_path / "cp.txt")
    a = AuditLog(tmp_path / "audit.db", cp)
    b = AuditLog(tmp_path / "audit.db", cp)
    a.append("x", "k", {}, ts=1.0)
    b.append("y", "k", {}, ts=2.0)
    assert [r.seq for r in a.records()] == [1, 2]
    assert a.verify() == []
    with pytest.raises(sqlite3.IntegrityError):
        a.db.execute("INSERT INTO audit VALUES (2, 0, 'z', 'k', '{}', '', '')")
