"""Postgres-backed execution integrity (ADR 0014): outbox, exactly-once effects, lab data.

Same guarantees as saw.outbox, now across processes and crashes:

* PgOutbox.commit_step writes the workflow's new state and its pending side effects in ONE
  transaction.
* execute_once runs a side effect and records its idempotency key in the SAME transaction as
  the effect itself. If the effect fails, neither is kept and a retry runs it again. If the key
  was already used, the stored result is returned and nothing runs twice. Two concurrent calls
  with the same key serialise on the key's unique index.
"""

from __future__ import annotations

import json
import uuid
from collections.abc import Callable
from typing import Any

import psycopg

from saw import approval_store, records, soc_events, soc_safety
from saw.canonical import canonical_json

SCHEMA = """
CREATE TABLE IF NOT EXISTS workflow_state (
    run_id text PRIMARY KEY, state jsonb NOT NULL, updated_at timestamptz NOT NULL DEFAULT now());
CREATE TABLE IF NOT EXISTS outbox (
    key text PRIMARY KEY, run_id text NOT NULL, operation text NOT NULL, args jsonb NOT NULL,
    status text NOT NULL DEFAULT 'pending', result jsonb,
    created_at timestamptz NOT NULL DEFAULT now(), sent_at timestamptz);
CREATE TABLE IF NOT EXISTS idempotency (
    key text PRIMARY KEY, operation text NOT NULL, request text NOT NULL, result jsonb,
    principal text NOT NULL, created_at timestamptz NOT NULL DEFAULT now());
CREATE TABLE IF NOT EXISTS matters (
    id text PRIMARY KEY, client text NOT NULL, parties text[] NOT NULL, status text NOT NULL);
CREATE TABLE IF NOT EXISTS honeytokens (
    id text PRIMARY KEY, label text NOT NULL, disabled boolean NOT NULL DEFAULT false,
    times_disabled integer NOT NULL DEFAULT 0);
"""

# Synthetic data only (ADR 0001).
SEED_MATTERS = [
    ("M-1001", "Northwind Holdings", ["Northwind Holdings", "Contoso Bank"], "open"),
    ("M-1002", "Fabrikam Clinic", ["Fabrikam Clinic", "A. Patient (synthetic)"], "open"),
    ("M-1003", "Contoso Bank", ["Contoso Bank", "Tailspin Air"], "closed"),
]
SEED_HONEYTOKENS = [("HT-01", "decoy AWS key in decoy repo"), ("HT-02", "decoy admin password")]


class IdempotencyConflict(Exception):
    """An idempotency key was reused for a different request."""


def connect(dsn: str) -> psycopg.Connection:
    return psycopg.connect(dsn, autocommit=False)


def ensure_schema(conn: psycopg.Connection) -> None:
    """Create tables and seed synthetic rows. Safe to run from several servers at once."""
    with conn.transaction():
        conn.execute("SELECT pg_advisory_xact_lock(424242)")  # serialise concurrent start-ups
        conn.execute(SCHEMA)
        conn.execute(approval_store.SCHEMA)
        conn.execute(soc_events.SCHEMA)
        conn.execute(soc_safety.SCHEMA)
        records.ensure(conn)  # Workflow C (M4c): records, authorizations, releases
        if conn.execute("SELECT count(*) FROM matters").fetchone()[0] == 0:
            for row in SEED_MATTERS:
                conn.execute("INSERT INTO matters VALUES (%s,%s,%s,%s)", row)
        if conn.execute("SELECT count(*) FROM honeytokens").fetchone()[0] == 0:
            for hid, label in SEED_HONEYTOKENS:
                conn.execute("INSERT INTO honeytokens (id, label) VALUES (%s,%s)", (hid, label))


def execute_once(
    conn: psycopg.Connection,
    key: str,
    operation: str,
    args: dict[str, Any],
    principal: str,
    effect: Callable[[psycopg.Connection], dict[str, Any]],
) -> tuple[dict[str, Any], bool]:
    """Run `effect` at most once per key. Returns (result, replayed)."""
    request = canonical_json({"operation": operation, "args": args, "principal": principal})
    with conn.transaction():
        inserted = conn.execute(
            "INSERT INTO idempotency (key, operation, request, principal) VALUES (%s,%s,%s,%s) "
            "ON CONFLICT (key) DO NOTHING RETURNING key",
            (key, operation, request, principal),
        ).fetchone()
        if inserted is None:
            stored_request, stored_result = conn.execute(
                "SELECT request, result FROM idempotency WHERE key = %s", (key,)
            ).fetchone()
            if stored_request != request:
                raise IdempotencyConflict("idempotency key reused for a different request")
            return stored_result, True
        result = effect(conn)  # same transaction as the key: both commit or neither
        conn.execute("UPDATE idempotency SET result = %s WHERE key = %s", (json.dumps(result), key))
    return result, False


def prior_result(
    conn: psycopg.Connection, key: str, operation: str, principal: str
) -> tuple[dict[str, Any], dict[str, Any]] | None:
    """(stored request args, stored result) if `key` already completed this operation for this
    principal; None if the key is unused. A key used by someone else or for another operation
    is a conflict, never a replay."""
    with conn.transaction():
        row = conn.execute(
            "SELECT request, result FROM idempotency WHERE key = %s", (key,)
        ).fetchone()
    if row is None or row[1] is None:
        return None
    request = json.loads(row[0])
    if request["operation"] != operation or request["principal"] != principal:
        raise IdempotencyConflict("idempotency key reused for a different request")
    return request["args"], row[1]


class PgOutbox:
    def __init__(self, conn: psycopg.Connection):
        self.conn = conn

    def commit_step(
        self, run_id: str, new_state: dict[str, Any], effects: list[tuple[str, dict[str, Any]]]
    ) -> list[str]:
        keys = [str(uuid.uuid4()) for _ in effects]
        with self.conn.transaction():
            self.conn.execute(
                "INSERT INTO workflow_state (run_id, state) VALUES (%s,%s) ON CONFLICT (run_id) "
                "DO UPDATE SET state = excluded.state, updated_at = now()",
                (run_id, canonical_json(new_state)),
            )
            for key, (operation, args) in zip(keys, effects, strict=True):
                self.conn.execute(
                    "INSERT INTO outbox (key, run_id, operation, args) VALUES (%s,%s,%s,%s)",
                    (key, run_id, operation, canonical_json(args)),
                )
        return keys

    def pending(self, run_id: str | None = None) -> list[tuple[str, str, dict[str, Any]]]:
        q = "SELECT key, operation, args FROM outbox WHERE status = 'pending'"
        params: tuple = ()
        if run_id:
            q += " AND run_id = %s"
            params = (run_id,)
        with self.conn.transaction():
            rows = self.conn.execute(q + " ORDER BY created_at, key", params).fetchall()
        return [(k, op, a) for k, op, a in rows]

    def mark_sent(self, key: str, result: dict[str, Any]) -> None:
        with self.conn.transaction():
            self.conn.execute(
                "UPDATE outbox SET status = 'sent', result = %s, sent_at = now() WHERE key = %s",
                (json.dumps(result), key),
            )

    def deliver(
        self,
        send: Callable[[str, str, dict[str, Any]], dict[str, Any]],
        run_id: str | None = None,
        crash_after_send: Callable[[str], bool] | None = None,
    ) -> int:
        sent = 0
        for key, operation, args in self.pending(run_id):
            result = send(key, operation, args)
            if crash_after_send and crash_after_send(key):
                raise RuntimeError("simulated crash after send, before marking delivered")
            self.mark_sent(key, result)
            sent += 1
        return sent
