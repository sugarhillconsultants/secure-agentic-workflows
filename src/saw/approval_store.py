"""Approvals in Postgres (ADR 0006, ADR 0014): the M1 rules, shared across processes.

saw.approvals is the in-memory reference for the rules; this module enforces the same rules
with Postgres as the single source of truth, so an approval survives restarts and two services
(the approvals API and an MCP server) see the same state.

Who does what:

* The RESOURCE SERVER creates a request. It builds the exact action itself, from the verified
  token and the tool's arguments, and takes the tier from the policy decision, so neither the
  action nor the tier comes from the orchestrator.
* A PERSON approves or rejects through the approvals API, quoting the hash of the action they
  were shown. A different hash means they reviewed something else, and the approval is refused.
* The RESOURCE SERVER consumes the approval inside the same database transaction as the side
  effect and its idempotency key (saw.pg.execute_once). Either all three commit or none do.

Rules: bound to the action hash; expires; single use; tier 2 needs one approver and tier 3 two
different ones; nobody approves their own request; a rejection is final; and every approver is
checked again at execution time against their CURRENT rights (revalidation).
"""

from __future__ import annotations

import json
import secrets
import time
from collections.abc import Callable
from dataclasses import dataclass, field
from typing import Any

import psycopg

from saw.approvals import REQUIRED_APPROVERS, Action, ApprovalError

DEFAULT_TTL_S = 900.0

SCHEMA = """
CREATE TABLE IF NOT EXISTS approvals (
    id text PRIMARY KEY,
    action_hash text NOT NULL,
    action jsonb NOT NULL,
    tier integer NOT NULL CHECK (tier IN (2, 3)),
    requester text NOT NULL,
    created_at double precision NOT NULL,
    expires_at double precision NOT NULL,
    approvers jsonb NOT NULL DEFAULT '[]',
    rejected_by text,
    rejected_at double precision,
    consumed_at double precision,
    consumed_by text);
CREATE INDEX IF NOT EXISTS approvals_action_hash ON approvals (action_hash);
"""


@dataclass(frozen=True)
class Approver:
    """A person, as established from a verified token (never from a request body)."""

    id: str
    username: str
    roles: tuple[str, ...] = field(default_factory=tuple)
    type: str = "user"


# (approver as stored, the approval record) -> reasons the approver may NOT approve ([] = may)
PolicyCheck = Callable[[Approver, dict[str, Any]], list[str]]
# (approver id, the approval record) -> reasons that approver's approval no longer counts
Revalidate = Callable[[str, dict[str, Any]], list[str]]


def action_from_record(rec: dict[str, Any]) -> Action:
    a = rec["action"]
    return Action(a["workflow"], a["tool"], a["target"], a["params"], a["tier"], a["requester"])


def _record(row) -> dict[str, Any]:
    cols = (
        "id action_hash action tier requester created_at expires_at approvers "
        "rejected_by rejected_at consumed_at consumed_by"
    ).split()
    return dict(zip(cols, row, strict=True))


_SELECT = (
    "SELECT id, action_hash, action, tier, requester, created_at, expires_at, approvers, "
    "rejected_by, rejected_at, consumed_at, consumed_by FROM approvals"
)


def view(rec: dict[str, Any], now: float) -> dict[str, Any]:
    """What an approver is shown. Includes the hash they must quote back to approve."""
    needed = REQUIRED_APPROVERS[rec["tier"]]
    if rec["consumed_at"] is not None:
        status = "executed"
    elif rec["rejected_at"] is not None:
        status = "rejected"
    elif now >= rec["expires_at"]:
        status = "expired"
    elif len(rec["approvers"]) >= needed:
        status = "approved"
    else:
        status = "pending"
    return {
        "approval_id": rec["id"],
        "status": status,
        "tier": rec["tier"],
        "approvers_needed": needed,
        "approvers": [a["username"] for a in rec["approvers"]],
        "action": rec["action"],
        "action_hash": rec["action_hash"],
        "expires_in_s": max(0, int(rec["expires_at"] - now)),
    }


class ApprovalStore:
    def __init__(self, ttl_s: float = DEFAULT_TTL_S, clock: Callable[[], float] = time.time):
        self.ttl_s = ttl_s
        self.clock = clock

    # ------------------------------------------------------------ requests (resource server)

    def request(self, conn: psycopg.Connection, action: Action) -> dict[str, Any]:
        """Hold an action for approval. Asking again for the same live action returns the same
        request, so a retrying orchestrator can't flood approvers with duplicates."""
        if action.tier not in (2, 3):
            raise ApprovalError(f"tier {action.tier} actions are not held for approval")
        h = action.digest()
        now = self.clock()
        with conn.transaction():
            conn.execute("SELECT pg_advisory_xact_lock(hashtext(%s))", (h,))
            row = conn.execute(
                _SELECT + " WHERE action_hash = %s AND consumed_at IS NULL AND rejected_at IS NULL "
                "AND expires_at > %s ORDER BY created_at DESC LIMIT 1",
                (h, now),
            ).fetchone()
            if row:
                return {**view(_record(row), now), "reused": True}
            rec = {
                "id": secrets.token_urlsafe(16),  # unguessable
                "action_hash": h,
                "action": {
                    "workflow": action.workflow,
                    "tool": action.tool,
                    "target": action.target,
                    "params": action.params,
                    "tier": action.tier,
                    "requester": action.requester,
                },
                "tier": action.tier,
                "requester": action.requester,
                "created_at": now,
                "expires_at": now + self.ttl_s,
                "approvers": [],
                "rejected_by": None,
                "rejected_at": None,
                "consumed_at": None,
                "consumed_by": None,
            }
            conn.execute(
                "INSERT INTO approvals (id, action_hash, action, tier, requester, created_at, "
                "expires_at) VALUES (%s,%s,%s,%s,%s,%s,%s)",
                (
                    rec["id"],
                    h,
                    json.dumps(rec["action"]),
                    action.tier,
                    action.requester,
                    now,
                    rec["expires_at"],
                ),
            )
        return {**view(rec, now), "reused": False}

    def get(self, conn: psycopg.Connection, approval_id: str) -> dict[str, Any] | None:
        with conn.transaction():
            row = conn.execute(_SELECT + " WHERE id = %s", (approval_id,)).fetchone()
        return _record(row) if row else None

    def open_requests(self, conn: psycopg.Connection) -> list[dict[str, Any]]:
        with conn.transaction():
            rows = conn.execute(
                _SELECT + " WHERE consumed_at IS NULL AND rejected_at IS NULL AND expires_at > %s "
                "ORDER BY created_at",
                (self.clock(),),
            ).fetchall()
        return [_record(r) for r in rows]

    # ------------------------------------------------------------ decisions (people)

    def approve(
        self,
        conn: psycopg.Connection,
        approval_id: str,
        approver: Approver,
        shown_hash: str,
        policy: PolicyCheck,
    ) -> dict[str, Any]:
        with conn.transaction():
            rec = self._lock(conn, approval_id)
            self._check_open(rec)
            if shown_hash != rec["action_hash"]:
                raise ApprovalError("the action you reviewed differs from the one held")
            if approver.id == rec["requester"]:
                raise ApprovalError(
                    "separation of duties: a requester cannot approve their own action"
                )
            if any(a["id"] == approver.id for a in rec["approvers"]):
                raise ApprovalError(
                    "this approver has already approved; tier 3 needs two different people"
                )
            if len(rec["approvers"]) >= REQUIRED_APPROVERS[rec["tier"]]:
                raise ApprovalError("this action already has the approvals it needs")
            reasons = policy(approver, rec)
            if reasons:
                raise ApprovalError("not permitted to approve: " + "; ".join(reasons))
            rec["approvers"].append(
                {"id": approver.id, "username": approver.username, "at": self.clock()}
            )
            conn.execute(
                "UPDATE approvals SET approvers = %s WHERE id = %s",
                (json.dumps(rec["approvers"]), approval_id),
            )
        return view(rec, self.clock())

    def reject(
        self,
        conn: psycopg.Connection,
        approval_id: str,
        approver: Approver,
        shown_hash: str,
        policy: PolicyCheck,
    ) -> dict[str, Any]:
        """Any eligible approver may stop an action. A rejection is final."""
        with conn.transaction():
            rec = self._lock(conn, approval_id)
            self._check_open(rec)
            if shown_hash != rec["action_hash"]:
                raise ApprovalError("the action you reviewed differs from the one held")
            if approver.id == rec["requester"]:
                raise ApprovalError(
                    "separation of duties: a requester cannot decide their own action"
                )
            reasons = policy(approver, rec)
            if reasons:
                raise ApprovalError("not permitted to decide: " + "; ".join(reasons))
            now = self.clock()
            conn.execute(
                "UPDATE approvals SET rejected_by = %s, rejected_at = %s WHERE id = %s",
                (approver.username, now, approval_id),
            )
            rec["rejected_by"], rec["rejected_at"] = approver.username, now
        return view(rec, self.clock())

    # ------------------------------------------------------------ execution (resource server)

    def consume(
        self,
        conn: psycopg.Connection,
        approval_id: str,
        action: Action,
        revalidate: Revalidate,
        consumed_by: str,
    ) -> dict[str, Any]:
        """Check everything again and mark the approval used. Call it INSIDE the transaction
        that performs the side effect, so a failed effect leaves the approval unused."""
        if not conn.info.transaction_status:  # pragma: no cover - programming error guard
            raise RuntimeError("consume must run inside the side effect's transaction")
        rec = self._lock(conn, approval_id)
        if rec["consumed_at"] is not None:
            raise ApprovalError("approval already used (single use)")
        if rec["rejected_at"] is not None:
            raise ApprovalError("this action was rejected")
        if self.clock() >= rec["expires_at"]:
            raise ApprovalError("approval expired")
        if action.digest() != rec["action_hash"]:
            raise ApprovalError("action changed after approval")
        needed = REQUIRED_APPROVERS[rec["tier"]]
        if len(rec["approvers"]) < needed:
            have = len(rec["approvers"])
            raise ApprovalError(f"tier {rec['tier']} needs {needed} approver(s); has {have}")
        for a in rec["approvers"]:
            reasons = revalidate(a["id"], rec)
            if reasons:
                raise ApprovalError(
                    f"approver {a['username']} no longer holds the right to approve this: "
                    + "; ".join(reasons)
                )
        now = self.clock()
        conn.execute(
            "UPDATE approvals SET consumed_at = %s, consumed_by = %s WHERE id = %s",
            (now, consumed_by, approval_id),
        )
        rec["consumed_at"], rec["consumed_by"] = now, consumed_by
        return rec

    # ------------------------------------------------------------ helpers

    def _lock(self, conn: psycopg.Connection, approval_id: str) -> dict[str, Any]:
        row = conn.execute(_SELECT + " WHERE id = %s FOR UPDATE", (approval_id,)).fetchone()
        if row is None:
            raise ApprovalError("unknown approval")
        return _record(row)

    def _check_open(self, rec: dict[str, Any]) -> None:
        if rec["consumed_at"] is not None:
            raise ApprovalError("approval already used (single use)")
        if rec["rejected_at"] is not None:
            raise ApprovalError("this action was rejected")
        if self.clock() >= rec["expires_at"]:
            raise ApprovalError("approval expired")
