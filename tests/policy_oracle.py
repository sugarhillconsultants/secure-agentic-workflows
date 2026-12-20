"""An independent re-implementation of the authorisation rules, written from the ADR text.

It deliberately shares nothing with the Rego except the permission table in policy/data.json
(which is the specification of who may use which tool). The differential test compares it with
OPA on every combination; a disagreement means one of them misreads the ADRs.
"""

from __future__ import annotations

import json
from pathlib import Path

DATA = json.loads((Path(__file__).resolve().parents[1] / "policy" / "data.json").read_text())
RANK = {"public": 0, "internal": 1, "confidential": 2, "restricted": 3}
WORKFLOW_IDENTITY = {"A": "user", "B": "user", "C": "user", "D": "workload"}
EVIDENCE_MAX_AGE_S = 900
MAX_EXPIRY_S = 3600
AUTO_MIN_SIGNALS = 2

# ADR 0006 / 0016 tiers, restated from the ADR tables rather than read from data.json.
BASE_TIER = {
    "matters.search": 1,
    "matters.open": 2,
    "documents.read": 1,
    "records.read": 1,
    "llm.complete": 1,
    "outbox.draft": 1,
    "outbox.send": 2,
    "fhir.read": 1,
    "fhir.write": 2,
    "release.prepare": 1,
    "release.send": 3,
    "events.read": 1,
    "incident.read": 1,
    "incident.create": 1,
    "monitoring.increase": 1,
    "honeytoken.disable": 1,
    "lab.restrict": 1,
    "edge.block_address": 2,
    "idp.revoke_sessions": 2,
    "idp.disable_identity": 2,
    "service.interrupt": 3,
    "policy.change": 3,
    # Recovery (ADR 0016 "expiry and rollback"): lifting a containment only restores access.
    "containment.lift": 1,
}
CONTAINMENT = {
    "honeytoken.disable",
    "lab.restrict",
    "edge.block_address",
    "idp.revoke_sessions",
    "idp.disable_identity",
    "service.interrupt",
    "policy.change",
}
NEEDS_EXPIRY = {"lab.restrict", "edge.block_address"}
PRIVILEGED_ESCALATES = {"idp.revoke_sessions", "idp.disable_identity"}


def _num(d: dict, key: str):
    v = d.get(key)
    return v if isinstance(v, int | float) and not isinstance(v, bool) else None


def decide(i: dict) -> dict:
    deny: set[str] = set()
    wf, tool, cls = i.get("workflow"), i.get("tool"), i.get("data_class")
    ident = i.get("identity", {})
    target, ctx = i.get("target", {}), i.get("context", {})
    inc, budget = i.get("incident", {}), i.get("budget", {})

    if wf not in WORKFLOW_IDENTITY:
        deny.add("unknown workflow")
    if tool not in BASE_TIER:
        deny.add("unknown tool")
    if cls not in RANK:
        deny.add("unknown data class")
    if wf in WORKFLOW_IDENTITY and ident.get("type") != WORKFLOW_IDENTITY[wf]:
        deny.add("identity type not allowed for this workflow")
    if wf in WORKFLOW_IDENTITY and tool in BASE_TIER:
        allowed = any(tool in DATA["roles"].get(r, {}).get(wf, []) for r in ident.get("roles", []))
        if not allowed:
            deny.add("tool not permitted for this identity's roles in this workflow")
    steps = _num(budget, "steps_remaining")
    if steps is None or steps <= 0:
        deny.add("step budget missing or exhausted")

    if cls in RANK:
        if tool == "llm.complete" and RANK[cls] >= 2 and target.get("provider") != "self_hosted":
            deny.add("confidential content must use the self-hosted model")
        if tool == "outbox.send":
            limit = 2 if target.get("verified_party") is True else 1
            if RANK[cls] > limit:
                deny.add("data class exceeds what may be sent to this recipient")
    if tool == "release.send" and target.get("authorized_requester") is not True:
        deny.add("release requires a verified, authorised requester")

    if tool in CONTAINMENT:
        age = _num(inc, "evidence_age_s")
        if age is None or age > EVIDENCE_MAX_AGE_S:
            deny.add("containment needs fresh evidence")
        actions = _num(budget, "actions_remaining")
        if actions is None or actions <= 0:
            deny.add("containment action budget exhausted")
    if tool in NEEDS_EXPIRY:
        exp = _num(target, "expires_in_s")
        if exp is None or not (0 < exp <= MAX_EXPIRY_S):
            deny.add("containment needs an expiry within the allowed maximum")
    if tool == "lab.restrict" and target.get("isolated_lab") is not True:
        deny.add("lab restriction applies only to isolated lab resources")
    if tool == "honeytoken.disable" and target.get("synthetic") is not True:
        deny.add("honeytoken action applies only to synthetic credentials")

    if deny:
        return {"allow": False, "tier": 0, "reasons": sorted(deny)}

    tier = BASE_TIER[tool]
    if tool == "fhir.write":
        conf = _num(ctx, "confidence")
        tier = 1 if conf is not None and conf >= 0.9 else 2
        # A result outside safe limits always goes to a clinician; only boolean False is routine.
        if target.get("critical") is not False:
            tier = max(tier, 2)
    if tool in PRIVILEGED_ESCALATES and target.get("privileged") is True:
        tier = max(tier, 3)
    if tool in CONTAINMENT and BASE_TIER[tool] == 1:
        sig = _num(inc, "corroborating_signals")
        if sig is None or sig < AUTO_MIN_SIGNALS:
            tier = max(tier, 2)
    # Circuit breaker: only an explicit boolean False means closed (bool, not 0 or "false").
    if tool in CONTAINMENT and ctx.get("circuit_open") is not False:
        tier = max(tier, 2)
    return {"allow": True, "tier": tier, "reasons": []}
