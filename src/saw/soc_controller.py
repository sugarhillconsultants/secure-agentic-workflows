"""The deterministic controller for Workflow D (ADR 0013, ADR 0016): incidents and grading.

The controller is ordinary code. It never calls a model. It turns raw security events into
incidents and decides how much they can be trusted:

1. CORRELATE: events that share an address or an identity, each within WINDOW_S of the last,
   belong to the same incident (union-find, so A-shares-IP-with-B-shares-identity-with-C links
   all three).
2. GRADE (BUILD_PLAN §4, "deception signals are graded, not trusted"):

       observation      decoy touches only                       record, watch
       elevated         a synthetic credential was used          record, watch closely
       high_confidence  deception AND identity signals together  eligible for automatic response
                                                                 under policy

   `corroborating_signals` counts independent SOURCES (deception, identity), not events: a
   thousand decoy hits from one scanner are still one source. Experimental signals (the agent
   tripwire) are shown but never counted.

3. FRESHNESS: `evidence_age_s` is the age of the newest counted signal. The policy refuses
   containment on evidence older than `limits.evidence_max_age_s`.

The policy (OPA) has the last word on what may happen; the controller supplies it with facts
it has worked out itself, never with what an analyst model claims.
"""

from __future__ import annotations

import hashlib
from dataclasses import dataclass, field
from typing import Any

from saw.soc_events import Event

WINDOW_S = 1800.0
GRADES = ("observation", "elevated", "high_confidence")


@dataclass
class Incident:
    id: str
    events: list[Event] = field(default_factory=list)

    @property
    def counted(self) -> list[Event]:
        return [e for e in self.events if e.weight != "experimental"]

    @property
    def sources(self) -> list[str]:
        return sorted({e.source for e in self.counted})

    @property
    def addresses(self) -> list[str]:
        return sorted({e.actor_ip for e in self.events if e.actor_ip})

    @property
    def identities(self) -> list[str]:
        return sorted({e.identity for e in self.events if e.identity})

    @property
    def honeytokens(self) -> list[str]:
        return sorted(
            {e.details.get("honeytoken_id") for e in self.events if e.kind == "honeytoken_used"}
            - {None}
        )

    def grade(self) -> str:
        if len(self.sources) >= 2:
            return "high_confidence"
        if any(e.weight == "elevated" for e in self.counted):
            return "elevated"
        return "observation"

    def evidence_age_s(self, now: float) -> float | None:
        counted = self.counted
        return round(now - max(e.at for e in counted), 3) if counted else None

    def summary(self, now: float) -> dict[str, Any]:
        return {
            "incident_id": self.id,
            "grade": self.grade(),
            "corroborating_signals": len(self.sources),
            "sources": self.sources,
            "evidence_age_s": self.evidence_age_s(now),
            "addresses": self.addresses,
            "identities": self.identities,
            "honeytokens": self.honeytokens,
            "events": len(self.events),
            "experimental_signals": sum(1 for e in self.events if e.weight == "experimental"),
            "first_at": min(e.at for e in self.events),
            "last_at": max(e.at for e in self.events),
            "event_ids": [e.id for e in self.events],
        }


def correlate(events: list[Event], window_s: float = WINDOW_S) -> list[Incident]:
    """Group events into incidents by shared address or identity within the window."""
    events = sorted(events, key=lambda e: (e.at, e.id))
    parent = list(range(len(events)))

    def find(i: int) -> int:
        while parent[i] != i:
            parent[i] = parent[parent[i]]
            i = parent[i]
        return i

    last_seen: dict[tuple[str, str], int] = {}
    for i, e in enumerate(events):
        for key in (("ip", e.actor_ip), ("id", e.identity)):
            if not key[1]:
                continue
            j = last_seen.get(key)
            if j is not None and e.at - events[j].at <= window_s:
                parent[find(i)] = find(j)
            last_seen[key] = i

    groups: dict[int, list[Event]] = {}
    for i, e in enumerate(events):
        groups.setdefault(find(i), []).append(e)
    incidents = []
    for members in groups.values():
        first = min(members, key=lambda e: (e.at, e.id))
        iid = "INC-" + hashlib.sha256(str(first.id).encode()).hexdigest()[:8].upper()
        incidents.append(Incident(iid, members))
    return sorted(incidents, key=lambda i: min(e.at for e in i.events))
