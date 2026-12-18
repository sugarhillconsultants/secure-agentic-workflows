"""The two M1c-2 MCP servers (MCP 2026-07-28, Streamable HTTP, official Python SDK).

Every call passes three independent gates, none of which trusts the caller or the orchestrator:

1. Token (ADR 0014): the SDK's bearer middleware calls our verifier (saw.tokens). Wrong
   audience, wrong identity type, bad signature or expired: HTTP 401 before any tool runs.
2. Policy (ADR 0005): the server asks OPA itself, with the identity from the verified token, not
   from anything the caller claims. Any failure to get a decision is a denial.
3. Tier (ADR 0006): Tier 1 runs at once. A Tier 2/3 call without an approval is HELD: the
   server records the exact action it would perform (built here, from the verified token and
   the arguments) and returns an approval ID. Called again with that ID once people have
   approved, it consumes the approval in the same transaction as the effect (M2a). Tools whose
   approvals aren't wired yet (Workflow D, M3) still refuse Tier 2/3 outright.

Side effects run through saw.pg.execute_once, so a retried call never acts twice.

Run:  python -m saw.servers matters|idp      (configuration from environment variables)
"""

from __future__ import annotations

import os
import secrets
import sys
from dataclasses import dataclass
from typing import Any

import anyio
from mcp.server.auth.middleware.auth_context import get_access_token
from mcp.server.auth.provider import AccessToken
from mcp.server.auth.settings import AuthSettings
from mcp.server.mcpserver import MCPServer
from mcp.server.mcpserver.exceptions import ToolError

from saw import conflicts, pg
from saw.approval_checks import revalidator
from saw.approval_store import ApprovalStore
from saw.approvals import Action, ApprovalError
from saw.directory import KeycloakDirectory, Lookup
from saw.policy_client import decide
from saw.tokens import JwksFetcher, TokenRejected, TokenVerifier, http_jwks_fetcher

WORKLOAD_CLIENTS = frozenset({"soc-analyst", "soc-executor"})
MAX_MEMO_CHARS = 4000


@dataclass(frozen=True)
class Config:
    issuer: str
    audience: str
    dsn: str
    opa_url: str
    public_url: str
    jwks: JwksFetcher
    # Current rights of approvers, read at execution time. None: every held action is refused.
    directory: Lookup | None = None
    approvals: ApprovalStore = ApprovalStore()

    @classmethod
    def from_env(cls, audience: str) -> Config:
        return cls(
            issuer=os.environ["SAW_ISSUER"],
            audience=audience,
            dsn=os.environ["SAW_DSN"],
            opa_url=os.environ["SAW_OPA_URL"],
            public_url=os.environ.get("SAW_PUBLIC_URL", ""),
            jwks=http_jwks_fetcher(os.environ["SAW_JWKS_URL"]),
            directory=directory_from_env(),
        )


def directory_from_env() -> Lookup | None:
    secret = os.environ.get("SAW_DIRECTORY_SECRET")
    if not secret:
        return None
    return KeycloakDirectory(
        os.environ["SAW_DIRECTORY_URL"],
        os.environ.get("SAW_DIRECTORY_REALM", "saw"),
        os.environ.get("SAW_DIRECTORY_CLIENT", "approval-verifier"),
        secret,
    )


class SawTokenVerifier:
    """Adapter: the SDK's TokenVerifier protocol over saw.tokens.TokenVerifier."""

    def __init__(self, verifier: TokenVerifier):
        self.verifier = verifier

    async def verify_token(self, token: str) -> AccessToken | None:
        try:
            p = await anyio.to_thread.run_sync(self.verifier.verify, token)
        except TokenRejected:
            return None  # the SDK answers 401; the reason is never echoed to the caller
        return AccessToken(
            token=token,
            client_id=p.client,
            scopes=[],
            expires_at=p.expires_at,
            resource=self.verifier.audience,
            subject=p.subject,
            claims={
                "iss": self.verifier.issuer,
                "identity_type": p.identity_type,
                "roles": list(p.roles),
                "username": p.username,
            },
        )


def _caller() -> dict[str, Any]:
    tok = get_access_token()
    if tok is None or not tok.claims:
        raise ToolError("unauthenticated")  # defence in depth; the middleware runs first
    return {
        "type": tok.claims["identity_type"],
        "id": tok.subject,
        "roles": tok.claims["roles"],
        "client": tok.client_id,
    }


async def _authorise(
    cfg: Config,
    workflow: str,
    tool: str,
    data_class: str,
    target: dict | None = None,
    incident: dict | None = None,
    budget: dict | None = None,
    held: bool = False,
) -> tuple[dict[str, Any], int]:
    """Token identity + policy decision. Returns (caller, tier). `held` tools accept tier 2/3
    (the caller then goes through the approval flow); the others refuse it."""
    caller = _caller()
    decision = await anyio.to_thread.run_sync(
        decide,
        cfg.opa_url,
        {
            "identity": {"type": caller["type"], "id": caller["id"], "roles": caller["roles"]},
            "workflow": workflow,
            "tool": tool,
            "data_class": data_class,
            "target": target or {},
            "incident": incident or {},
            # Each server call is one step; the orchestrator tracks the run's overall budget.
            "budget": {"steps_remaining": 1, **(budget or {})},
        },
    )
    if not decision.get("allow"):
        raise ToolError("denied by policy: " + "; ".join(decision.get("reasons", [])))
    if decision["tier"] != 1 and not held:
        raise ToolError(
            f"approval required (tier {decision['tier']}); approvals for this tool are not wired "
            "yet, so this server refuses tier 2/3 actions"
        )
    return caller, decision["tier"]


def _all_matters(conn) -> list[dict[str, Any]]:
    rows = conn.execute("SELECT id, client, parties, status FROM matters").fetchall()
    return [{"id": r[0], "client": r[1], "parties": r[2], "status": r[3]} for r in rows]


def _principal(caller: dict[str, Any]) -> str:
    return f"{caller['client']}:{caller['id']}"


async def _run_held(
    cfg: Config,
    action: Action,
    caller: dict[str, Any],
    idempotency_key: str,
    approval_id: str,
    effect,
) -> dict:
    """Run a side effect that may need approval (ADR 0006, ADR 0014).

    No approval ID and tier 2/3: hold the action and return its approval ID (nothing runs).
    With an approval ID: consume it, run the effect and record the idempotency key, all in one
    transaction. A retry with the same key returns the stored result and consumes nothing.
    """
    revalidate = revalidator(cfg.opa_url, cfg.directory)

    def run():
        with _db(cfg) as conn:
            if action.tier >= 2 and not approval_id:
                held = cfg.approvals.request(conn, action)
                return {**held, "status": "approval_required", "approval_status": held["status"]}

            def guarded(c):
                if action.tier >= 2:
                    cfg.approvals.consume(c, approval_id, action, revalidate, idempotency_key)
                return effect(c)

            try:
                result, replayed = pg.execute_once(
                    conn,
                    idempotency_key,
                    action.tool,
                    {"params": action.params, "target": action.target, "approval_id": approval_id},
                    _principal(caller),
                    guarded,
                )
            except (ApprovalError, pg.IdempotencyConflict) as e:
                raise ToolError(str(e)) from None
        return {"status": "executed", **result, "replayed": replayed}

    return await anyio.to_thread.run_sync(run)


def _server(cfg: Config, name: str, accepted: tuple[str, ...]) -> MCPServer:
    verifier = TokenVerifier(cfg.issuer, cfg.audience, cfg.jwks, accepted, WORKLOAD_CLIENTS)
    return MCPServer(
        name=name,
        version="0.1.0",
        token_verifier=SawTokenVerifier(verifier),
        auth=AuthSettings(
            issuer_url=cfg.issuer,
            resource_server_url=cfg.public_url,
            # Audiences are Keycloak client IDs, not URLs: saw.tokens checks the audience.
            validate_token_resource=False,
        ),
    )


def _db(cfg: Config):
    return pg.connect(cfg.dsn)


def build_matters_server(cfg: Config) -> MCPServer:
    """Workflow A resource server. Accepts only delegated employee tokens."""
    server = _server(cfg, "saw-mcp-matters", ("user",))

    @server.tool(name="matters_search", description="Search matters by party name (synthetic).")
    async def matters_search(party: str) -> dict:
        await _authorise(cfg, "A", "matters.search", "confidential")

        def run():
            with _db(cfg) as conn:
                rows = conn.execute(
                    "SELECT id, client, parties, status FROM matters "
                    "WHERE EXISTS (SELECT 1 FROM unnest(parties) p WHERE p ILIKE %s) ORDER BY id",
                    (f"%{party}%",),
                ).fetchall()
            return {
                "matches": [
                    {"id": r[0], "client": r[1], "parties": r[2], "status": r[3]} for r in rows
                ]
            }

        return await anyio.to_thread.run_sync(run)

    @server.tool(
        name="matters_screen",
        description=(
            "List clients and parties in the firm's records whose names appear in a text "
            "(e.g. an intake email). Read-only; same permission as matters_search."
        ),
    )
    async def matters_screen(text: str) -> dict:
        await _authorise(cfg, "A", "matters.search", "confidential")
        if len(text) > MAX_MEMO_CHARS:
            raise ToolError(f"text: at most {MAX_MEMO_CHARS} characters")

        def run():
            with _db(cfg) as conn:
                return conflicts.known_mentions(text, _all_matters(conn))

        return {"mentioned": await anyio.to_thread.run_sync(run)}

    @server.tool(
        name="matters_open",
        description=(
            "Open a new matter for a client (tier 2). The server runs its own conflict check "
            "first and refuses a direct conflict. Without approval_id the action is held and an "
            "approval ID is returned; call again with it once an attorney has approved. "
            "conflict_memo is shown to the approver and bound into what they approve."
        ),
    )
    async def matters_open(
        client: str,
        parties: list[str],
        idempotency_key: str,
        approval_id: str = "",
        conflict_memo: str = "",
        intake_text: str = "",
    ) -> dict:
        caller, tier = await _authorise(cfg, "A", "matters.open", "internal", held=True)
        client = client.strip()
        adverse = sorted({p.strip() for p in parties if p.strip() and p.strip() != client})
        if not client:
            raise ToolError("client name is required")
        if len(conflict_memo) > MAX_MEMO_CHARS or len(intake_text) > MAX_MEMO_CHARS:
            raise ToolError(f"conflict_memo and intake_text: at most {MAX_MEMO_CHARS} characters")

        # A retry of a request that already ran (e.g. the orchestrator crashed after we acted)
        # gets the stored result BEFORE any re-check: the checks below would now see the matter
        # this very request opened and refuse it as a duplicate (incident #10).
        if approval_id:

            def replay():
                with _db(cfg) as conn:
                    return pg.prior_result(
                        conn, idempotency_key, "matters.open", _principal(caller)
                    )

            try:
                prior = await anyio.to_thread.run_sync(replay)
            except pg.IdempotencyConflict as e:
                raise ToolError(str(e)) from None
            if prior is not None:
                args, result = prior
                same = (
                    args.get("approval_id") == approval_id
                    and args.get("target") == client
                    and args.get("params", {}).get("adverse_parties") == adverse
                )
                if not same:
                    raise ToolError("idempotency key reused for a different request")
                return {"status": "executed", **result, "replayed": True}

        def own_conflict_check():
            with _db(cfg) as conn:
                matters = _all_matters(conn)
            dupes = conflicts.duplicates(client, adverse, matters)
            if dupes:
                return "duplicate", dupes
            status, findings = conflicts.classify(client, adverse, matters)
            # Names in the intake that the extraction left out (an injected intake can steer a
            # model into omitting a party; the server can only catch that if it sees the text).
            omitted = conflicts.mentioned_but_not_listed(intake_text, [client, *adverse], matters)
            if omitted and status == "clear":
                status = "potential"
            return status, findings + omitted

        # Independent of whatever the orchestrator concluded (the model may have been misled).
        status, findings = await anyio.to_thread.run_sync(own_conflict_check)
        if status == "duplicate":
            raise ToolError(
                f"refused: duplicate: matter {', '.join(findings)} is already open for this "
                "client against the same parties"
            )
        if status == "conflict":
            raise ToolError(
                "refused: the server's own conflict check found a direct conflict: "
                + "; ".join(f.reason for f in findings if f.status == "conflict")
            )
        params = {
            "adverse_parties": adverse,
            "conflict_check": {
                "status": status,
                "findings": [f.as_dict() for f in findings],
                "memo": conflict_memo,
            },
            "intake_text": intake_text,
        }
        action = Action("A", "matters.open", client, params, tier, caller["id"])

        def effect(conn):
            matter_id = "M-" + secrets.token_hex(3).upper()
            conn.execute(
                "INSERT INTO matters (id, client, parties, status) VALUES (%s,%s,%s,'open')",
                (matter_id, client, [client, *adverse]),
            )
            return {"matter_id": matter_id, "client": client, "adverse_parties": adverse}

        return await _run_held(cfg, action, caller, idempotency_key, approval_id, effect)

    return server


def build_idp_server(cfg: Config) -> MCPServer:
    """Workflow D identity-admin resource server. Accepts only workload tokens."""
    server = _server(cfg, "saw-mcp-idp", ("workload",))

    @server.tool(
        name="honeytoken_disable",
        description="Disable a synthetic honeytoken credential (containment).",
    )
    async def honeytoken_disable(
        token_id: str,
        idempotency_key: str,
        corroborating_signals: int,
        evidence_age_s: int,
        actions_remaining: int,
    ) -> dict:
        caller, _ = await _authorise(
            cfg,
            "D",
            "honeytoken.disable",
            "internal",
            target={"synthetic": token_id.startswith("HT-")},
            incident={
                "corroborating_signals": corroborating_signals,
                "evidence_age_s": evidence_age_s,
            },
            budget={"actions_remaining": actions_remaining},
        )
        args = {"token_id": token_id}

        def effect(conn):
            row = conn.execute(
                "UPDATE honeytokens SET disabled = true, times_disabled = times_disabled + 1 "
                "WHERE id = %s RETURNING times_disabled",
                (token_id,),
            ).fetchone()
            if row is None:
                raise ToolError(f"unknown honeytoken {token_id}")
            return {"token_id": token_id, "disabled": True}

        def run():
            with _db(cfg) as conn:
                try:
                    result, replayed = pg.execute_once(
                        conn,
                        idempotency_key,
                        "honeytoken.disable",
                        args,
                        _principal(caller),
                        effect,
                    )
                except pg.IdempotencyConflict as e:
                    raise ToolError(str(e)) from None
            return {**result, "replayed": replayed}

        return await anyio.to_thread.run_sync(run)

    @server.tool(
        name="idp_revoke_sessions", description="Revoke a user's sessions (tier 2: needs approval)."
    )
    async def idp_revoke_sessions(
        user: str, idempotency_key: str, evidence_age_s: int, actions_remaining: int
    ) -> dict:
        await _authorise(
            cfg,
            "D",
            "idp.revoke_sessions",
            "internal",
            incident={"corroborating_signals": 0, "evidence_age_s": evidence_age_s},
            budget={"actions_remaining": actions_remaining},
        )
        raise ToolError("unreachable: tier 2 is refused above")  # pragma: no cover

    return server


def main() -> int:
    if len(sys.argv) != 2 or sys.argv[1] not in ("matters", "idp"):
        print(__doc__)
        return 2
    import uvicorn

    which = sys.argv[1]
    cfg = Config.from_env("mcp-matters" if which == "matters" else "mcp-idp")
    with pg.connect(cfg.dsn) as conn:
        pg.ensure_schema(conn)
    server = build_matters_server(cfg) if which == "matters" else build_idp_server(cfg)
    app = server.streamable_http_app(host="0.0.0.0", stateless_http=True)  # noqa: S104 (in container)
    uvicorn.run(app, host="0.0.0.0", port=int(os.environ.get("PORT", "8000")), log_level="warning")  # noqa: S104
    return 0


if __name__ == "__main__":
    sys.exit(main())
