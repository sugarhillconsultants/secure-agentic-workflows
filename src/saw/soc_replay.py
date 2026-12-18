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


def replay(conn: psycopg.Connection, scenario: dict, ip: str, account: str) -> str:
    """Write a scenario's events (data/scenarios/*.json) as if they had just happened.

    `{attacker}` and `{account}` in the scenario become `ip` and `account`, so every replay is
    a new incident. Decoy events get their lab resource, as the edge would record it.
    Returns the incident ID.
    """
    from saw.soc_safety import LAB_RESOURCES

    def fill(value):
        if isinstance(value, str):
            return value.replace("{attacker}", ip).replace("{account}", account)
        if isinstance(value, dict):
            return {k: fill(v) for k, v in value.items()}
        return value

    now = time.time()
    first = None
    for e in scenario["events"]:
        details = fill(e.get("details", {}))
        if e["kind"] in LAB_RESOURCES:
            details.setdefault("resource", LAB_RESOURCES[e["kind"]])
        eid = soc_events.record(
            conn,
            e["kind"],
            actor_ip=fill(e.get("actor_ip")),
            identity=fill(e.get("identity")),
            details=details,
            at=now + e["offset_s"],
        )
        first = first or eid
    return incident_of(conn, first)


def attacker_address(scenario: dict) -> str:
    """A fresh address of the kind the scenario calls for."""
    import secrets

    if scenario.get("attacker") == "shared":  # the staff-shared office range (saw.soc_safety)
        return f"198.51.100.{secrets.randbelow(14) + 1}"
    a, b, c = 64 + secrets.randbelow(64), secrets.randbelow(256), secrets.randbelow(254) + 1
    return f"100.{a}.{b}.{c}"
