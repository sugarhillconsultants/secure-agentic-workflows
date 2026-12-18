"""Approvals API: where people review and decide held actions (ADR 0006).

    GET  /approvals                     open requests this person may decide (or that they made)
    GET  /approvals/{id}                one request: the exact action, its hash, its status
    POST /approvals/{id}/approve        body {"action_hash": "..."}: the hash of what was reviewed
    POST /approvals/{id}/reject         body {"action_hash": "..."}

Every call needs a token for the `approvals` audience that belongs to a PERSON (delegated user
identity): workloads cannot approve anything. Who the approver is comes from the verified token
only. Policy (data.saw.approve) decides whether their roles may approve the action's workflow,
and separation of duties is enforced both here and in the policy.

This service never performs an action. It only records decisions; the resource server that holds
the action checks them again, against the approver's current rights, when it runs.

Run:  python -m saw.approval_api    (configuration from environment variables)
"""

from __future__ import annotations

import json
import os
import sys
from dataclasses import dataclass, field

import anyio
from starlette.applications import Starlette
from starlette.requests import Request
from starlette.responses import JSONResponse
from starlette.routing import Route

from saw import pg
from saw.approval_checks import policy_check
from saw.approval_store import ApprovalStore, Approver, view
from saw.approvals import ApprovalError
from saw.tokens import JwksFetcher, Principal, TokenRejected, TokenVerifier, http_jwks_fetcher

AUDIENCE = "approvals"
WORKLOAD_CLIENTS = frozenset({"soc-analyst", "soc-executor"})


@dataclass(frozen=True)
class ApiConfig:
    issuer: str
    dsn: str
    opa_url: str
    jwks: JwksFetcher
    store: ApprovalStore = field(default_factory=ApprovalStore)

    @classmethod
    def from_env(cls) -> ApiConfig:
        return cls(
            issuer=os.environ["SAW_ISSUER"],
            dsn=os.environ["SAW_DSN"],
            opa_url=os.environ["SAW_OPA_URL"],
            jwks=http_jwks_fetcher(os.environ["SAW_JWKS_URL"]),
        )


def _error(status: int, message: str) -> JSONResponse:
    return JSONResponse({"error": message}, status_code=status)


def build_app(cfg: ApiConfig) -> Starlette:
    verifier = TokenVerifier(cfg.issuer, AUDIENCE, cfg.jwks, ("user",), WORKLOAD_CLIENTS)
    check = policy_check(cfg.opa_url)

    async def person(request: Request) -> Principal | None:
        auth = request.headers.get("authorization", "")
        if not auth.lower().startswith("bearer "):
            return None
        try:
            return await anyio.to_thread.run_sync(verifier.verify, auth[7:].strip())
        except TokenRejected:
            return None  # never echo why

    def approver_of(p: Principal) -> Approver:
        return Approver(p.subject, p.username or p.subject, tuple(p.roles), p.identity_type)

    async def db(fn):
        def run():
            with pg.connect(cfg.dsn) as conn:
                return fn(conn)

        return await anyio.to_thread.run_sync(run)

    async def list_open(request: Request):
        p = await person(request)
        if p is None:
            return _error(401, "unauthenticated")
        me = approver_of(p)
        recs = await db(cfg.store.open_requests)
        now = cfg.store.clock()
        visible = []
        for rec in recs:
            mine = rec["requester"] == me.id
            may_decide = not mine and not await anyio.to_thread.run_sync(check, me, rec)
            if mine or may_decide:
                visible.append({**view(rec, now), "you_may_decide": may_decide})
        return JSONResponse({"approvals": visible})

    async def get_one(request: Request):
        p = await person(request)
        if p is None:
            return _error(401, "unauthenticated")
        me = approver_of(p)
        rec = await db(lambda c: cfg.store.get(c, request.path_params["approval_id"]))
        # Unknown and not-yours look the same, so IDs can't be probed.
        if rec is None:
            return _error(404, "unknown approval")
        mine = rec["requester"] == me.id
        reasons = [] if mine else await anyio.to_thread.run_sync(check, me, rec)
        if not mine and reasons:
            return _error(404, "unknown approval")
        return JSONResponse({**view(rec, cfg.store.clock()), "you_may_decide": not mine})

    async def decide(request: Request, approve: bool):
        p = await person(request)
        if p is None:
            return _error(401, "unauthenticated")
        try:
            body = json.loads(await request.body() or b"{}")
        except ValueError:
            return _error(400, "body must be JSON")
        shown = body.get("action_hash") if isinstance(body, dict) else None
        if not isinstance(shown, str) or not shown:
            return _error(400, "action_hash (the hash of the action you reviewed) is required")
        me = approver_of(p)
        approval_id = request.path_params["approval_id"]
        method = cfg.store.approve if approve else cfg.store.reject
        try:
            result = await db(lambda c: method(c, approval_id, me, shown, check))
        except ApprovalError as e:
            msg = str(e)
            if msg == "unknown approval":
                return _error(404, msg)
            status = 403 if ("not permitted" in msg or "separation of duties" in msg) else 409
            return _error(status, msg)
        return JSONResponse(result)

    async def approve(request: Request):
        return await decide(request, True)

    async def reject(request: Request):
        return await decide(request, False)

    return Starlette(
        routes=[
            Route("/approvals", list_open, methods=["GET"]),
            Route("/approvals/{approval_id}", get_one, methods=["GET"]),
            Route("/approvals/{approval_id}/approve", approve, methods=["POST"]),
            Route("/approvals/{approval_id}/reject", reject, methods=["POST"]),
        ]
    )


def main() -> int:
    import uvicorn

    cfg = ApiConfig.from_env()
    with pg.connect(cfg.dsn) as conn:
        pg.ensure_schema(conn)
    port = int(os.environ.get("PORT", "8000"))
    uvicorn.run(build_app(cfg), host="0.0.0.0", port=port, log_level="warning")  # noqa: S104
    return 0


if __name__ == "__main__":
    sys.exit(main())
