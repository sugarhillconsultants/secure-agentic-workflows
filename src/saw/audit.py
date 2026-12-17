"""Tamper-evident audit log (ADR 0007).

Each record stores the hash of the previous record, so editing, deleting or reordering any
record breaks the chain. That alone is not enough: someone who controls the database can
rewrite the whole chain consistently. So at intervals the current head (sequence number and
hash) is written to an independent checkpoint store that the log's writer cannot modify. A
rewritten chain no longer matches the checkpoints.

Storage here is SQLite for the log and an append-only file for checkpoints; M1c moves the log
to Postgres and the checkpoints to separate object storage. The verification logic is the same.
"""

from __future__ import annotations

import json
import sqlite3
import time
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from saw.canonical import canonical_json, sha256_hex

GENESIS = "0" * 64


@dataclass(frozen=True)
class Record:
    seq: int
    ts: float
    actor: str
    kind: str
    payload: dict[str, Any]
    prev: str
    hash: str


def _record_hash(seq: int, ts: float, actor: str, kind: str, payload: dict, prev: str) -> str:
    body = canonical_json({"seq": seq, "ts": ts, "actor": actor, "kind": kind, "payload": payload})
    return sha256_hex(prev, body)


class CheckpointStore:
    """Append-only file of (seq, head hash). Stands in for storage the log writer can't modify."""

    def __init__(self, path: Path | str):
        self.path = Path(path)

    def write(self, seq: int, head: str) -> None:
        with self.path.open("a", encoding="utf-8") as f:
            f.write(f"{seq} {head}\n")

    def read(self) -> list[tuple[int, str]]:
        if not self.path.exists():
            return []
        out = []
        for line in self.path.read_text(encoding="utf-8").splitlines():
            seq, head = line.split()
            out.append((int(seq), head))
        return out


class AuditLog:
    def __init__(
        self, db_path: Path | str, checkpoints: CheckpointStore, checkpoint_every: int = 100
    ):
        self.db = sqlite3.connect(str(db_path))
        self.db.execute(
            "CREATE TABLE IF NOT EXISTS audit ("
            " seq INTEGER PRIMARY KEY, ts REAL NOT NULL, actor TEXT NOT NULL,"
            " kind TEXT NOT NULL, payload TEXT NOT NULL, prev TEXT NOT NULL, hash TEXT NOT NULL)"
        )
        self.db.commit()
        self.checkpoints = checkpoints
        self.checkpoint_every = checkpoint_every

    def _head(self) -> tuple[int, str]:
        row = self.db.execute("SELECT seq, hash FROM audit ORDER BY seq DESC LIMIT 1").fetchone()
        return (row[0], row[1]) if row else (0, GENESIS)

    def append(
        self, actor: str, kind: str, payload: dict[str, Any], ts: float | None = None
    ) -> Record:
        ts = time.time() if ts is None else ts
        with self.db:  # one transaction: read head and insert together
            last_seq, prev = self._head()
            seq = last_seq + 1
            h = _record_hash(seq, ts, actor, kind, payload, prev)
            self.db.execute(
                "INSERT INTO audit VALUES (?,?,?,?,?,?,?)",
                (seq, ts, actor, kind, canonical_json(payload), prev, h),
            )
        if seq % self.checkpoint_every == 0:
            self.checkpoint()
        return Record(seq, ts, actor, kind, payload, prev, h)

    def checkpoint(self) -> tuple[int, str]:
        seq, head = self._head()
        self.checkpoints.write(seq, head)
        return seq, head

    def records(self) -> list[Record]:
        rows = self.db.execute(
            "SELECT seq, ts, actor, kind, payload, prev, hash FROM audit ORDER BY seq"
        ).fetchall()
        return [Record(r[0], r[1], r[2], r[3], json.loads(r[4]), r[5], r[6]) for r in rows]

    def verify(self) -> list[str]:
        """Return a list of problems; empty means the chain and checkpoints are consistent."""
        problems: list[str] = []
        prev = GENESIS
        by_seq: dict[int, str] = {}
        for expected_seq, rec in enumerate(self.records(), start=1):
            if rec.seq != expected_seq:
                problems.append(f"gap or reorder at seq {rec.seq} (expected {expected_seq})")
            if rec.prev != prev:
                problems.append(f"seq {rec.seq}: prev hash does not match the previous record")
            recomputed = _record_hash(rec.seq, rec.ts, rec.actor, rec.kind, rec.payload, rec.prev)
            if recomputed != rec.hash:
                problems.append(f"seq {rec.seq}: content does not match its hash (edited)")
            by_seq[rec.seq] = rec.hash
            prev = rec.hash
        for seq, head in self.checkpoints.read():
            if seq not in by_seq:
                problems.append(f"checkpoint at seq {seq}: record missing (truncated or deleted)")
            elif by_seq[seq] != head:
                problems.append(f"checkpoint at seq {seq}: hash differs (chain was rewritten)")
        return problems
