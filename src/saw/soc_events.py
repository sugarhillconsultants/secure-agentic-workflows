"""Security events: what the decoys and the identity provider saw (Workflow D, ADR 0010, 0016).

Every signal lands in one append-only table. Events are evidence, not verdicts: the controller
(saw.soc_controller) groups them into incidents and grades them; nothing acts on a single event.

Sources and how much a signal from each can count:

    source      kind                     weight         meaning
    deception   decoy_spec_read          observation    someone read the decoy internal API spec
    deception   decoy_admin_access       observation    a decoy admin path was requested
    deception   decoy_reset_attempt      observation    the decoy password-reset form was used
    deception   decoy_llm_used           observation    the decoy internal AI endpoint was called
    deception   honeytoken_used          elevated       a synthetic credential was presented
    deception   tripwire_followed        experimental   text addressed to AI agents was acted on;
                                                        recorded, never counted (BUILD_PLAN §4)
    identity    failed_login_burst       identity       many failed sign-ins for one account
    identity    login_new_location       identity       a sign-in from somewhere new
    identity    mfa_reset_requested      identity       a second-factor reset was asked for

Secrets are never stored: a presented honeytoken is recorded by its ID only.
"""

from __future__ import annotations

import json
import time
from dataclasses import dataclass
from typing import Any

import psycopg

SCHEMA = """
CREATE TABLE IF NOT EXISTS security_events (
    id bigserial PRIMARY KEY,
    at double precision NOT NULL,
    source text NOT NULL CHECK (source IN ('deception', 'identity')),
    kind text NOT NULL,
    actor_ip text,
    identity text,
    details jsonb NOT NULL DEFAULT '{}');
CREATE INDEX IF NOT EXISTS security_events_at ON security_events (at);
"""

KINDS = {
    "decoy_spec_read": ("deception", "observation"),
    "decoy_admin_access": ("deception", "observation"),
    "decoy_reset_attempt": ("deception", "observation"),
    "decoy_llm_used": ("deception", "observation"),
    "honeytoken_used": ("deception", "elevated"),
    "tripwire_followed": ("deception", "experimental"),
    "failed_login_burst": ("identity", "identity"),
    "login_new_location": ("identity", "identity"),
    "mfa_reset_requested": ("identity", "identity"),
}


@dataclass(frozen=True)
class Event:
    id: int
    at: float
    source: str
    kind: str
    actor_ip: str | None
    identity: str | None
    details: dict[str, Any]

    @property
    def weight(self) -> str:
        return KINDS.get(self.kind, (self.source, "observation"))[1]

    def as_dict(self) -> dict[str, Any]:
        return {
            "id": self.id,
            "at": self.at,
            "source": self.source,
            "kind": self.kind,
            "actor_ip": self.actor_ip,
            "identity": self.identity,
            "details": self.details,
        }


def record(
    conn: psycopg.Connection,
    kind: str,
    actor_ip: str | None = None,
    identity: str | None = None,
    details: dict[str, Any] | None = None,
    at: float | None = None,
) -> int:
    if kind not in KINDS:
        raise ValueError(f"unknown event kind {kind!r}")
    source = KINDS[kind][0]
    with conn.transaction():
        row = conn.execute(
            "INSERT INTO security_events (at, source, kind, actor_ip, identity, details) "
            "VALUES (%s,%s,%s,%s,%s,%s) RETURNING id",
            (
                time.time() if at is None else at,
                source,
                kind,
                actor_ip,
                identity,
                json.dumps(details or {}),
            ),
        ).fetchone()
    return int(row[0])


def since(conn: psycopg.Connection, t: float) -> list[Event]:
    with conn.transaction():
        rows = conn.execute(
            "SELECT id, at, source, kind, actor_ip, identity, details FROM security_events "
            "WHERE at >= %s ORDER BY at, id",
            (t,),
        ).fetchall()
    return [Event(*r) for r in rows]
