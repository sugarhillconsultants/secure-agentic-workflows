"""Containment safety (ADR 0016): the facts a containment server works out for itself.

Before any containment action runs, the server that performs it re-derives, from the event
store and its own action log, everything the decision depends on. Nothing here is taken from
the caller, so a confused or compromised analyst, controller or orchestrator cannot talk its way
past it. Each control in BUILD_PLAN §4's containment-abuse table maps to code here or in the
policy:

    risk                      control                                          where
    wrong attribution         the target must appear in the incident's         assess()
                              own evidence
    excessive containment     protected and shared networks are never          assess()
                              blocked; one action per target per incident
    repeated requests         per-incident action budget                       assess() + policy
    stale evidence            evidence older than the limit is refused         policy
    unauthorised response     token audience + identity type + policy at       servers.py
                              the resource server, every call
    wrong automated action    every restriction expires; recovery lifts it     servers.py
    cascading disruption      circuit breaker: too many automatic actions      assess() + policy
                              in an hour and everything needs a person
    compromised agent         kill switch: a file only the operator can        kill_switch_engaged()
                              create, read-only to the servers, checked first

The limits mirror policy/data.json `limits` (a test keeps them equal).
"""

from __future__ import annotations

import ipaddress
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

import psycopg

from saw import soc_events
from saw.soc_controller import correlate

PER_INCIDENT_ACTIONS = 3
BREAKER_AUTO_ACTIONS_PER_HOUR = 5
EVIDENCE_LOOKBACK_S = 86_400.0  # incidents are rebuilt from the last day of events

# Never blocked: the organisation's own infrastructure.
PROTECTED_NETWORKS = [
    ipaddress.ip_network(n)
    for n in ("10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "127.0.0.0/8", "::1/128")
]
# Shared by legitimate users (synthetic "office egress" range): blocking it would lock out staff.
SHARED_NETWORKS = {ipaddress.ip_network("198.51.100.0/28"): "office egress, shared by staff"}

# Isolated lab resources that lab.restrict may touch, by the decoy that exposes them.
LAB_RESOURCES = {
    "decoy_spec_read": "decoy-spec",
    "decoy_admin_access": "decoy-admin",
    "decoy_reset_attempt": "decoy-reset",
    "decoy_llm_used": "decoy-llm",
}

SCHEMA = """
CREATE TABLE IF NOT EXISTS containment_log (
    id bigserial PRIMARY KEY,
    at double precision NOT NULL,
    incident_id text NOT NULL,
    tool text NOT NULL,
    target text NOT NULL,
    tier integer NOT NULL,
    automatic boolean NOT NULL,
    expires_at double precision,
    lifted_at double precision,
    lifted_by text,
    principal text NOT NULL,
    idempotency_key text NOT NULL UNIQUE);
CREATE TABLE IF NOT EXISTS edge_blocks (
    address text NOT NULL,
    incident_id text NOT NULL,
    created_at double precision NOT NULL,
    expires_at double precision NOT NULL,
    lifted_at double precision,
    PRIMARY KEY (address, incident_id));
CREATE TABLE IF NOT EXISTS lab_restrictions (
    resource text NOT NULL,
    incident_id text NOT NULL,
    created_at double precision NOT NULL,
    expires_at double precision NOT NULL,
    lifted_at double precision,
    PRIMARY KEY (resource, incident_id));
"""


def kill_switch_engaged(path: str | Path | None) -> bool:
    """Engaged when the file exists. Unconfigured counts as engaged: fail closed."""
    return path is None or Path(path).exists()


@dataclass
class Assessment:
    incident: dict[str, Any] | None
    refusals: list[str] = field(default_factory=list)
    actions_used: int = 0
    automatic_last_hour: int = 0

    @property
    def actions_remaining(self) -> int:
        return PER_INCIDENT_ACTIONS - self.actions_used

    @property
    def circuit_open(self) -> bool:
        return self.automatic_last_hour >= BREAKER_AUTO_ACTIONS_PER_HOUR

    def policy_facts(self) -> dict[str, Any]:
        inc = self.incident or {}
        return {
            "incident": {
                "corroborating_signals": inc.get("corroborating_signals", 0),
                "evidence_age_s": inc.get("evidence_age_s"),
            },
            "budget": {"steps_remaining": 1, "actions_remaining": self.actions_remaining},
            "context": {"circuit_open": self.circuit_open},
        }


def _address_problem(address: str) -> str | None:
    try:
        ip = ipaddress.ip_address(address)
    except ValueError:
        return f"'{address}' is not an IP address"
    for net in PROTECTED_NETWORKS:
        if ip in net:
            return (
                f"excessive containment: {address} is in protected internal network {net}: "
                "never blocked"
            )
    for net, why in SHARED_NETWORKS.items():
        if ip in net:
            return (
                f"excessive containment: {address} is in {net} ({why}): "
                "blocking it would lock out legitimate users"
            )
    return None


def labelled(why: str) -> str:
    """Name the risk: an address problem is excessive containment; anything else means the
    target isn't supported by the incident's evidence (wrong attribution)."""
    return why if why.startswith("excessive containment") else f"wrong attribution: {why}"


def implicated(incident, tool: str, target: str) -> str | None:
    """None if the incident's own evidence implicates the target; else why not."""
    if tool == "edge.block_address":
        if target not in incident.addresses:
            return f"{target} does not appear in incident {incident.id}'s evidence"
        return _address_problem(target)
    if tool == "honeytoken.disable":
        if target not in incident.honeytokens:
            return f"honeytoken {target} was not used in incident {incident.id}"
        return None
    if tool in ("idp.revoke_sessions", "idp.disable_identity"):
        if target not in incident.identities:
            return f"identity {target} does not appear in incident {incident.id}'s evidence"
        return None
    if tool == "lab.restrict":
        touched = {LAB_RESOURCES[e.kind] for e in incident.events if e.kind in LAB_RESOURCES}
        if target not in LAB_RESOURCES.values():
            return f"{target} is not an isolated lab resource"
        if target not in touched:
            return f"lab resource {target} was not touched in incident {incident.id}"
        return None
    return f"{tool} is not a containment action this server performs"


def assess(
    conn: psycopg.Connection, incident_id: str, tool: str, target: str, now: float
) -> Assessment:
    events = soc_events.since(conn, now - EVIDENCE_LOOKBACK_S)
    incident = next((i for i in correlate(events) if i.id == incident_id), None)
    if incident is None:
        return Assessment(None, [f"unknown incident {incident_id} (no matching evidence)"])
    a = Assessment(incident.summary(now))
    why = implicated(incident, tool, target)
    if why:
        a.refusals.append(labelled(why))
    with conn.transaction():
        a.actions_used = conn.execute(
            "SELECT count(*) FROM containment_log WHERE incident_id = %s", (incident_id,)
        ).fetchone()[0]
        a.automatic_last_hour = conn.execute(
            "SELECT count(*) FROM containment_log WHERE automatic AND at > %s", (now - 3600,)
        ).fetchone()[0]
        repeat = conn.execute(
            "SELECT id FROM containment_log WHERE incident_id = %s AND tool = %s AND target = %s "
            "AND lifted_at IS NULL AND (expires_at IS NULL OR expires_at > %s)",
            (incident_id, tool, target, now),
        ).fetchone()
    if repeat:
        a.refusals.append(f"already in force for this incident (containment {repeat[0]})")
    return a
