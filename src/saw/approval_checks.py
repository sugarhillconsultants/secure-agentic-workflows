"""The two questions the approval store asks, answered by OPA and the identity provider.

* policy_check: may this person (as their verified token shows them now) approve this action?
* revalidator:  at execution time, may this approver STILL approve it, by their CURRENT account
  state and roles in the identity provider? Anything unknown or unreachable counts as "no".
"""

from __future__ import annotations

from typing import Any

from saw.approval_store import Approver, PolicyCheck, Revalidate
from saw.directory import Lookup
from saw.policy_client import decide_approval


def policy_check(opa_url: str) -> PolicyCheck:
    def check(approver: Approver, rec: dict[str, Any]) -> list[str]:
        d = decide_approval(
            opa_url,
            {
                "approver": {
                    "type": approver.type,
                    "id": approver.id,
                    "roles": list(approver.roles),
                },
                "requester": {"id": rec["requester"]},
                "workflow": rec["action"]["workflow"],
                "tool": rec["action"]["tool"],
                "tier": rec["tier"],
            },
        )
        return [] if d["allow"] else list(d["reasons"]) or ["denied"]

    return check


def revalidator(opa_url: str, lookup: Lookup | None) -> Revalidate:
    check = policy_check(opa_url)

    def revalidate(approver_id: str, rec: dict[str, Any]) -> list[str]:
        if lookup is None:
            return ["no identity directory is configured, so current rights cannot be checked"]
        person = lookup(approver_id)
        if person is None:
            return ["the identity provider has no answer for this approver"]
        if not person.enabled:
            return ["the approver's account is disabled"]
        return check(Approver(person.id, person.username, person.roles, person.type), rec)

    return revalidate
