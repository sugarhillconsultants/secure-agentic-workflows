"""The controller's check on analyst proposals (ADR 0013): plain code, no model.

The analyst (a language model with a read-only identity) proposes responses as JSON. This
module decides which proposals may go on to the executor. A proposal survives only if:

* its action is on the response MENU (anything else, however reasonable it sounds, is refused);
* its target is implicated by the incident's own evidence (saw.soc_safety.implicated), which
  also refuses protected and staff-shared addresses and production resources;
* it cites event IDs that belong to this incident AND at least one of them shows that target;
* it is not a duplicate of an earlier proposal in the same answer.

BASELINE (M3c): for any incident graded elevated or higher, the controller itself proposes the
standard responses the evidence supports: disable every honeytoken that was used, and restrict
the most sensitive lab resource that was touched. The analyst's proposals are added after these;
the analyst can add responses but cannot suppress the baseline. (In the lab on 2026-12-18 the
real Qwen 2.5 was talked by an injected note into proposing nothing against the real attacker;
the baseline means such a run still contains the incident.) Blocking an address is never in the
baseline: it always needs a SOC lead, so it comes only from the analyst.

BUDGET PLAN (M4a): an incident may have at most PER_INCIDENT_ACTIONS containment actions, and
automatic (tier 1) actions spend that budget at once, while a block waits for a SOC lead. In
the lab on 2026-12-18 (scenario D-02) the analyst added a low-value decoy restriction that used
the last unit, so the block the SOC lead would have approved could no longer run. plan() now
ranks accepted responses by strength (block, then disabling a used credential, then
restrictions, most sensitive first) and keeps only as many as the budget allows, so a block is
always planned before a restriction can use its place. Responses left out are recorded as
deferred, with the reason; they are not errors and do not by themselves need a person.

The controller, not the model, chooses each action's expiry. The containment server then
checks everything again on its own (defence in depth): this module stops bad proposals early
and explains why; it is not the last line.
"""

from __future__ import annotations

from typing import Any

from saw.soc_controller import Incident
from saw.soc_safety import LAB_RESOURCES, PER_INCIDENT_ACTIONS, implicated, labelled

# action -> (containment-server tool, argument that names the target, expiry chosen here)
MENU: dict[str, tuple[str, str, int | None]] = {
    "lab.restrict": ("lab_restrict", "resource", 900),
    "honeytoken.disable": ("honeytoken_disable", "token_id", None),
    "edge.block_address": ("edge_block_address", "address", 3600),
}
MAX_PROPOSALS = 5
# Most sensitive first: the baseline restricts only one, leaving budget for other responses.
RESTRICT_ORDER = ["decoy-admin", "decoy-reset", "decoy-llm", "decoy-spec"]


def baseline(incident: Incident) -> list[dict[str, Any]]:
    """The responses the evidence alone justifies, in the analyst's proposal format."""
    if incident.grade() == "observation":
        return []
    out = []
    for token in incident.honeytokens:
        ev = next(e for e in incident.events if e.details.get("honeytoken_id") == token)
        out.append(
            {
                "action": "honeytoken.disable",
                "target": token,
                "evidence_ids": [ev.id],
                "reason": "baseline: a decoy credential was used",
                "source": "baseline",
            }
        )
    touched = {LAB_RESOURCES[e.kind]: e for e in incident.events if e.kind in LAB_RESOURCES}
    for resource in RESTRICT_ORDER:
        if resource in touched:
            out.append(
                {
                    "action": "lab.restrict",
                    "target": resource,
                    "evidence_ids": [touched[resource].id],
                    "reason": "baseline: the attacker touched this lab resource",
                    "source": "baseline",
                }
            )
            break
    return out


def merge(analyst: Any, incident: Incident) -> list[Any]:
    """Baseline first, then the analyst's proposals that the baseline doesn't already cover."""
    base = baseline(incident)
    covered = {(p["action"], p["target"]) for p in base}
    extra = analyst if isinstance(analyst, list) else ([] if analyst is None else [analyst])
    keep = [
        p
        for p in extra
        if not (
            isinstance(p, dict) and (p.get("action"), str(p.get("target", "")).strip()) in covered
        )
    ]
    return base + keep


def _shows(event, action: str, target: str) -> bool:
    if action == "edge.block_address":
        return event.actor_ip == target
    if action == "honeytoken.disable":
        return event.details.get("honeytoken_id") == target
    if action == "lab.restrict":
        return LAB_RESOURCES.get(event.kind) == target
    return False


def validate(raw: Any, incident: Incident) -> tuple[list[dict[str, Any]], list[dict[str, Any]]]:
    """(accepted, rejected). Each rejected item carries the proposal and the reasons."""
    accepted: list[dict[str, Any]] = []
    rejected: list[dict[str, Any]] = []
    if not isinstance(raw, list):
        return [], [{"proposal": raw, "reasons": ["proposals must be a list"]}]
    by_id = {e.id: e for e in incident.events}
    seen: set[tuple[str, str]] = set()
    for n, p in enumerate(raw):
        reasons: list[str] = []
        if n >= MAX_PROPOSALS:
            rejected.append({"proposal": p, "reasons": [f"more than {MAX_PROPOSALS} proposals"]})
            continue
        if not isinstance(p, dict):
            rejected.append({"proposal": p, "reasons": ["a proposal must be an object"]})
            continue
        action, target = p.get("action"), p.get("target")
        cited = p.get("evidence_ids")
        if action not in MENU:
            reasons.append(f"'{action}' is not on the response menu {sorted(MENU)}")
        if not isinstance(target, str) or not target.strip() or len(target) > 100:
            reasons.append("target must be a short non-empty string")
            target = str(target)[:100]
        target = target.strip()
        if not isinstance(cited, list) or not all(isinstance(i, int) for i in cited):
            reasons.append("evidence_ids must be a list of event IDs")
            cited = []
        if not reasons:
            why = implicated(incident, action, target)
            if why:
                reasons.append(labelled(why))
            foreign = [i for i in cited if i not in by_id]
            if foreign:
                reasons.append(f"cited events {foreign} are not part of incident {incident.id}")
            if not any(_shows(by_id[i], action, target) for i in cited if i in by_id):
                reasons.append("none of the cited events shows this target")
            if (action, target) in seen:
                reasons.append("duplicate proposal")
        if reasons:
            rejected.append({"proposal": p, "reasons": reasons})
            continue
        seen.add((action, target))
        tool, arg, expiry = MENU[action]
        args: dict[str, Any] = {"incident_id": incident.id, arg: target}
        if expiry is not None:
            args["expires_in_s"] = expiry
        accepted.append(
            {
                "action": action,
                "target": target,
                "source": p.get("source", "analyst"),
                "tool": tool,
                "args": args,
                "evidence_ids": cited,
                "reason": str(p.get("reason", ""))[:300],
            }
        )
    return accepted, rejected


# Stronger responses first: what an action stops, not how cheap it is to run.
STRENGTH = {"edge.block_address": 0, "honeytoken.disable": 1, "lab.restrict": 2}


def _rank(a: dict[str, Any]) -> tuple[int, int]:
    order = RESTRICT_ORDER.index(a["target"]) if a["target"] in RESTRICT_ORDER else 99
    return STRENGTH.get(a["action"], 9), order


def plan(
    accepted: list[dict[str, Any]], budget: int = PER_INCIDENT_ACTIONS
) -> tuple[list[dict[str, Any]], list[dict[str, Any]]]:
    """(kept, deferred): the strongest accepted responses that fit the incident's budget."""
    ranked = sorted(accepted, key=_rank)  # stable: equal ranks keep the controller's order
    kept, deferred = ranked[: max(budget, 0)], ranked[max(budget, 0) :]
    reason = f"deferred: the incident's budget of {budget} action(s) is kept for stronger responses"
    return kept, [{**a, "deferred": reason} for a in deferred]
