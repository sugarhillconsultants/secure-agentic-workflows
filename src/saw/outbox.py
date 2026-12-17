"""Transactional outbox and idempotent delivery (ADR 0014).

The problem: a workflow updates its state and must cause a side effect (send an email, revoke a
session). If it crashes between the two, the side effect is either lost or, after a retry,
done twice.

The pattern:
1. The state change and an outbox row describing the side effect are written in ONE database
   transaction. Either both happen or neither does.
2. A deliverer sends pending rows, each carrying a unique idempotency key, then marks them sent.
3. If the deliverer crashes after sending but before marking, the row is sent again with the
   SAME key, and the receiver (an MCP server) recognises the key and returns the earlier result
   instead of acting twice.

SQLite here for tests; Postgres in M1c with the same SQL.
"""

from __future__ import annotations

import json
import sqlite3
import uuid
from collections.abc import Callable
from pathlib import Path
from typing import Any

from saw.canonical import canonical_json

Sender = Callable[[str, str, dict[str, Any]], dict[str, Any]]  # (key, operation, args) -> result


class Outbox:
    def __init__(self, db_path: Path | str):
        self.db = sqlite3.connect(str(db_path))
        self.db.executescript(
            "CREATE TABLE IF NOT EXISTS workflow_state ("
            " run_id TEXT PRIMARY KEY, state TEXT NOT NULL);"
            "CREATE TABLE IF NOT EXISTS outbox ("
            " key TEXT PRIMARY KEY, run_id TEXT NOT NULL, operation TEXT NOT NULL,"
            " args TEXT NOT NULL, status TEXT NOT NULL DEFAULT 'pending', result TEXT);"
        )
        self.db.commit()

    def commit_step(
        self, run_id: str, new_state: dict[str, Any], effects: list[tuple[str, dict[str, Any]]]
    ) -> list[str]:
        """Atomically save the workflow's new state and queue its side effects."""
        keys = [str(uuid.uuid4()) for _ in effects]
        with self.db:
            self.db.execute(
                "INSERT INTO workflow_state VALUES (?, ?) "
                "ON CONFLICT(run_id) DO UPDATE SET state = excluded.state",
                (run_id, canonical_json(new_state)),
            )
            for key, (operation, args) in zip(keys, effects, strict=True):
                self.db.execute(
                    "INSERT INTO outbox (key, run_id, operation, args) VALUES (?,?,?,?)",
                    (key, run_id, operation, canonical_json(args)),
                )
        return keys

    def state(self, run_id: str) -> dict[str, Any] | None:
        row = self.db.execute(
            "SELECT state FROM workflow_state WHERE run_id = ?", (run_id,)
        ).fetchone()
        return json.loads(row[0]) if row else None

    def pending(self) -> list[tuple[str, str, dict[str, Any]]]:
        rows = self.db.execute(
            "SELECT key, operation, args FROM outbox WHERE status = 'pending' ORDER BY rowid"
        ).fetchall()
        return [(k, op, json.loads(a)) for k, op, a in rows]

    def deliver(self, send: Sender, crash_after_send: Callable[[str], bool] | None = None) -> int:
        """Send every pending effect. `crash_after_send` lets tests simulate a crash."""
        sent = 0
        for key, operation, args in self.pending():
            result = send(key, operation, args)
            if crash_after_send and crash_after_send(key):
                raise RuntimeError("simulated crash after send, before marking delivered")
            with self.db:
                self.db.execute(
                    "UPDATE outbox SET status = 'sent', result = ? WHERE key = ?",
                    (canonical_json(result), key),
                )
            sent += 1
        return sent


class IdempotentReceiver:
    """Receiver side: execute each idempotency key at most once and replay its result."""

    def __init__(self, execute: Callable[[str, dict[str, Any]], dict[str, Any]]):
        self._execute = execute
        self._results: dict[str, tuple[str, str, dict[str, Any]]] = {}
        self.executions = 0

    def __call__(self, key: str, operation: str, args: dict[str, Any]) -> dict[str, Any]:
        if key in self._results:
            op0, args0, result = self._results[key]
            if (op0, args0) != (operation, canonical_json(args)):
                # Same key, different request: refuse rather than guess.
                raise ValueError("idempotency key reused for a different request")
            return result
        result = self._execute(operation, args)
        self.executions += 1
        self._results[key] = (operation, canonical_json(args), result)
        return result
