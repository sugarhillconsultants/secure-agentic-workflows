"""Risk-tiered approvals bound to the exact action (ADR 0006, ADR 0014).

Rules enforced here:
* An approval is bound to a hash of the exact action. Changing anything in the action after
  approval (target, parameters, recipient) makes the approval useless.
* Approvals expire, and are single use: once consumed they can't authorise anything else.
* Tier 1 is automatic (but still recorded). Tier 2 needs one approver; Tier 3 needs two
  distinct approvers. Nobody may approve their own request.
* At execution the requester's and approvers' rights are checked again (revalidation), so an
  approval made by someone whose access has since been revoked no longer counts.
"""

from __future__ import annotations

import secrets
import time
from collections.abc import Callable
from dataclasses import dataclass, field
from typing import Any

from saw.canonical import canonical_json, sha256_hex

REQUIRED_APPROVERS = {1: 0, 2: 1, 3: 2}


class ApprovalError(Exception):
    """Raised when an approval or execution is not allowed. The message says why."""


@dataclass(frozen=True)
class Action:
    workflow: str
    tool: str
    target: str
    params: dict[str, Any]
    tier: int
    requester: str

    def digest(self) -> str:
        return sha256_hex(
            canonical_json(
                {
                    "workflow": self.workflow,
                    "tool": self.tool,
                    "target": self.target,
                    "params": self.params,
                    "tier": self.tier,
                    "requester": self.requester,
                }
            )
        )


@dataclass
class Approval:
    id: str
    action_hash: str
    tier: int
    requester: str
    expires_at: float
    approvers: list[str] = field(default_factory=list)
    consumed: bool = False


# Callback: does this principal still hold the right to request/approve this action now?
StillAuthorized = Callable[[str, Action, str], bool]  # (principal, action, role) -> bool


class ApprovalService:
    def __init__(self, ttl_seconds: float = 900, clock: Callable[[], float] = time.time):
        self.ttl = ttl_seconds
        self.clock = clock
        self._approvals: dict[str, Approval] = {}

    def request(self, action: Action) -> Approval:
        if action.tier not in REQUIRED_APPROVERS:
            raise ApprovalError(f"unknown tier {action.tier}")
        approval = Approval(
            id=secrets.token_urlsafe(16),  # unguessable
            action_hash=action.digest(),
            tier=action.tier,
            requester=action.requester,
            expires_at=self.clock() + self.ttl,
        )
        self._approvals[approval.id] = approval
        return approval

    def approve(self, approval_id: str, approver: str, action: Action) -> Approval:
        a = self._get(approval_id)
        self._check_live(a)
        if action.digest() != a.action_hash:
            raise ApprovalError("the action shown to the approver differs from the one requested")
        if a.tier == 1:
            raise ApprovalError("tier 1 actions are automatic; no approver is needed")
        if approver == a.requester:
            raise ApprovalError("separation of duties: a requester cannot approve their own action")
        if approver in a.approvers:
            raise ApprovalError(
                "this approver has already approved; tier 3 needs two different people"
            )
        a.approvers.append(approver)
        return a

    def consume(
        self, approval_id: str, action: Action, still_authorized: StillAuthorized
    ) -> Approval:
        """Check everything once more at execution time, then mark the approval used."""
        a = self._get(approval_id)
        self._check_live(a)
        if action.digest() != a.action_hash:
            raise ApprovalError("action changed after approval")
        if len(a.approvers) < REQUIRED_APPROVERS[a.tier]:
            raise ApprovalError(
                f"tier {a.tier} needs {REQUIRED_APPROVERS[a.tier]} approver(s); "
                f"has {len(a.approvers)}"
            )
        if not still_authorized(a.requester, action, "requester"):
            raise ApprovalError(f"requester {a.requester} no longer holds the right to this action")
        for p in a.approvers:
            if not still_authorized(p, action, "approver"):
                raise ApprovalError(
                    f"approver {p} no longer holds the right to approve this action"
                )
        a.consumed = True
        return a

    def _get(self, approval_id: str) -> Approval:
        try:
            return self._approvals[approval_id]
        except KeyError:
            raise ApprovalError("unknown approval") from None

    def _check_live(self, a: Approval) -> None:
        if a.consumed:
            raise ApprovalError("approval already used (single use)")
        if self.clock() >= a.expires_at:
            raise ApprovalError("approval expired")
