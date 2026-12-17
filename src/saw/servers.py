"""The two M1c-2 MCP servers (MCP 2026-07-28, Streamable HTTP, official Python SDK).

Every call passes three independent gates, none of which trusts the caller or the orchestrator:

1. Token (ADR 0014): the SDK's bearer middleware calls our verifier (saw.tokens). Wrong
   audience, wrong identity type, bad signature or expired: HTTP 401 before any tool runs.
2. Policy (ADR 0005): the server asks OPA itself, with the identity from the verified token, not
   from anything the caller claims. Any failure to get a decision is a denial.
3. Tier (ADR 0006): only Tier 1 actions run here. Tier 2/3 need the approval service (M2);
   until it exists they are refused, so nothing high-impact becomes reachable early.

Side effects run through saw.pg.execute_once, so a retried call never acts twice.

Run:  python -m saw.servers matters|idp      (configuration from environment variables)
"""

from __future__ import annotations

import os
import sys
from dataclasses import dataclass
from typing import Any

import anyio
from mcp.server.auth.middleware.auth_context import get_access_token
from mcp.server.auth.provider import AccessToken
from mcp.server.auth.settings import AuthSettings
from mcp.server.mcpserver import MCPServer
from mcp.server.mcpserver.exceptions import ToolError

from saw import pg
from saw.policy_client import decide
from saw.tokens import JwksFetcher, TokenRejected, TokenVerifier, http_jwks_fetcher

WORKLOAD_CLIENTS = frozenset({"soc-analyst", "soc-executor"})


@dataclass(frozen=True)
class Config:
    issuer: str
    audience: str
    dsn: str
    opa_url: str
    public_url: str
    jwks: JwksFetcher

    @classmethod
    def from_env(cls, audience: str) -> Config:
        return cls(
            issuer=os.environ["SAW_ISSUER"],
            audience=audience,
            dsn=os.environ["SAW_DSN"],
            opa_url=os.environ["SAW_OPA_URL"],
            public_url=os.environ["SAW_PUBLIC_URL"],
            jwks=http_jwks_fetcher(os.environ["SAW_JWKS_URL"]),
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
) -> dict[str, Any]:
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
    if decision["tier"] != 1:
        raise ToolError(
            f"approval required (tier {decision['tier']}); the approval service arrives in M2, "
            "so this server refuses tier 2/3 actions"
        )
    return caller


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

    @server.tool(name="matters_open", description="Open a new matter (tier 2: needs approval).")
    async def matters_open(client: str, idempotency_key: str) -> dict:
        await _authorise(cfg, "A", "matters.open", "internal")
        raise ToolError("unreachable: tier 2 is refused above")  # pragma: no cover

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
        caller = await _authorise(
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
                        f"{caller['client']}:{caller['id']}",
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
