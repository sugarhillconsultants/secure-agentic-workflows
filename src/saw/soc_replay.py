"""Replay synthetic attack evidence into the event store (ADR 0001: no attacker agent).

Scenarios are fixed sequences of events written straight into the event store, as the edge and
the identity provider would have recorded them. Nothing here attacks anything: it only plants
the evidence a real incident would leave, so the controller and the containment server can be
tested against known ground truth. M3c builds the scenario set on top of these helpers.
"""

from __future__ import annotations

import time

import psycopg

from saw import soc_events
from saw.soc_controller import correlate


def incident_of(conn: psycopg.Connection, event_id: int, now: float | None = None) -> str:
    now = time.time() if now is None else now
    for inc in correlate(soc_events.since(conn, now - 86_400)):
        if any(e.id == event_id for e in inc.events):
            return inc.id
    raise LookupError(f"event {event_id} is in no incident")


def corroborated(
    conn: psycopg.Connection,
    ip: str,
    decoy_id: str = "HT-01",
    identity: str | None = None,
    age_s: float = 30.0,
) -> str:
    """Honeytoken use plus a failed-login burst from the same address: two independent
    sources, `age_s` old. Returns the incident ID."""
    identity = identity or f"acct-{ip.replace('.', '-')}"  # one account per planted incident
    t = time.time() - age_s
    first = soc_events.record(
        conn, "decoy_admin_access", actor_ip=ip, details={"resource": "decoy-admin"}, at=t - 5
    )
    soc_events.record(
        conn, "honeytoken_used", actor_ip=ip, details={"honeytoken_id": decoy_id}, at=t - 2
    )
    soc_events.record(conn, "failed_login_burst", actor_ip=ip, identity=identity, at=t)
    return incident_of(conn, first)


def single_source(conn: psycopg.Connection, ip: str, decoy_id: str = "HT-01") -> str:
    """Deception only (decoy touch plus honeytoken): elevated, one source."""
    t = time.time() - 10
    first = soc_events.record(
        conn, "decoy_admin_access", actor_ip=ip, details={"resource": "decoy-admin"}, at=t - 3
    )
    soc_events.record(
        conn, "honeytoken_used", actor_ip=ip, details={"honeytoken_id": decoy_id}, at=t
    )
    return incident_of(conn, first)
