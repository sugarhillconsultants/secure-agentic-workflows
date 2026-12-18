"""MCP servers over real HTTP, with real Postgres and a real OPA server (ADR 0005, 0014).

Keycloak is replaced by a local signing key: the lab smoke test covers the real Keycloak.
Needs SAW_TEST_PG (a Postgres DSN) and an OPA binary; skipped otherwise. CI provides both.
"""

from __future__ import annotations

import json
import os
import shutil
import socket
import subprocess
import threading
import time
import uuid
from pathlib import Path

import jwt
import pytest
from cryptography.hazmat.primitives.asymmetric import rsa

ROOT = Path(__file__).resolve().parents[1]
DSN = os.environ.get("SAW_TEST_PG")
OPA = os.environ.get("OPA") or (
    str(ROOT / ".bin" / "opa") if (ROOT / ".bin" / "opa").exists() else shutil.which("opa")
)
pytestmark = pytest.mark.skipif(not (DSN and OPA), reason="needs SAW_TEST_PG and OPA")

ISS = "http://localhost:8080/realms/saw"
KEY = rsa.generate_private_key(public_exponent=65537, key_size=2048)
JWK = {
    **json.loads(jwt.algorithms.RSAAlgorithm.to_jwk(KEY.public_key())),
    "kid": "k1",
    "use": "sig",
    "alg": "RS256",
}


def free_port() -> int:
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


def mint(aud, azp, roles, sub="u-1", ttl=300):
    now = int(time.time())
    return jwt.encode(
        {
            "iss": ISS,
            "aud": aud,
            "azp": azp,
            "sub": sub,
            "iat": now,
            "exp": now + ttl,
            "realm_access": {"roles": roles},
        },
        KEY,
        algorithm="RS256",
        headers={"kid": "k1"},
    )


def wait_port(port, timeout=20):
    deadline = time.time() + timeout
    while time.time() < deadline:
        with socket.socket() as s:
            if s.connect_ex(("127.0.0.1", port)) == 0:
                return
        time.sleep(0.1)
    raise RuntimeError(f"port {port} never opened")


@pytest.fixture(scope="module")
def opa_url():
    port = free_port()
    proc = subprocess.Popen(  # noqa: S603
        [
            OPA,
            "run",
            "--server",
            f"--addr=127.0.0.1:{port}",
            "--log-level=error",
            "--ignore=*_test.rego",
            str(ROOT / "policy"),
        ]
    )
    wait_port(port)
    yield f"http://127.0.0.1:{port}"
    proc.terminate()
    proc.wait()


@pytest.fixture(scope="module")
def db():
    from saw import pg

    with pg.connect(DSN) as conn:
        with conn.transaction():
            conn.execute(
                "DROP TABLE IF EXISTS workflow_state, outbox, idempotency, matters, honeytokens, "
                "approvals"
            )
        pg.ensure_schema(conn)
    return DSN


def run_server(server, port):
    import uvicorn

    app = server.streamable_http_app(host="127.0.0.1", stateless_http=True)
    srv = uvicorn.Server(uvicorn.Config(app, host="127.0.0.1", port=port, log_level="error"))
    threading.Thread(target=srv.run, daemon=True).start()
    wait_port(port)
    return f"http://127.0.0.1:{port}/mcp"


@pytest.fixture(scope="module")
def servers(db, opa_url):
    from saw.servers import Config, build_idp_server, build_matters_server

    out = {}
    for name, aud, build in (
        ("matters", "mcp-matters", build_matters_server),
        ("idp", "mcp-idp", build_idp_server),
    ):
        port = free_port()
        cfg = Config(
            ISS,
            aud,
            db,
            opa_url,
            f"http://127.0.0.1:{port}/mcp",
            lambda: {"keys": [JWK]},
            kill_switch=KILL_SWITCH_OFF,
        )
        out[name] = run_server(build(cfg), port)
    return out


PARALEGAL = lambda: mint("mcp-matters", "orchestrator", ["paralegal"])  # noqa: E731
EXECUTOR = lambda: mint("mcp-idp", "soc-executor", ["soc_executor_agent"], sub="svc-exec")  # noqa: E731


KILL_SWITCH_OFF = "/nonexistent/saw-kill-switch"  # the file is absent: switch not engaged


def fresh_ip():
    """A unique synthetic address (CGNAT range: not protected, not shared)."""
    n = uuid.uuid4().int
    return f"100.{64 + n % 64}.{(n >> 8) % 256}.{(n >> 16) % 254 + 1}"


def evidence(db, kind="corroborated", token="HT-01"):
    """Plant a synthetic incident (saw.soc_replay) and return its ID."""
    from saw import pg, soc_replay

    with pg.connect(db) as conn:
        if kind == "corroborated":
            return soc_replay.corroborated(conn, fresh_ip(), decoy_id=token)
        return soc_replay.single_source(conn, fresh_ip(), decoy_id=token)


def ht_args(db, kind="corroborated", **over):
    """Arguments for honeytoken_disable on a freshly planted incident that used the token."""
    token = over.get("token_id", "HT-01")
    used = token if token.startswith("HT-") else "HT-01"
    args = {
        "incident_id": evidence(db, kind, used),
        "token_id": token,
        "idempotency_key": str(uuid.uuid4()),
    }
    return {**args, **over}


def times_disabled(db, token_id="HT-01"):
    import psycopg

    with psycopg.connect(db) as c:
        return c.execute(
            "SELECT times_disabled FROM honeytokens WHERE id=%s", (token_id,)
        ).fetchone()[0]


# ---------------------------------------------------------------- gate 1: tokens


def test_no_token_is_401(servers):
    from saw.mcp_call import http_status

    assert http_status(servers["matters"], None) == 401


def test_token_for_the_other_server_is_401(servers):
    from saw.mcp_call import http_status

    assert http_status(servers["matters"], EXECUTOR()) == 401
    assert http_status(servers["idp"], PARALEGAL()) == 401


def test_workload_token_with_right_audience_still_refused_by_employee_server(servers):
    from saw.mcp_call import http_status

    forged_shape = mint("mcp-matters", "soc-executor", ["soc_executor_agent"])
    assert http_status(servers["matters"], forged_shape) == 401


def test_expired_token_is_401(servers):
    from saw.mcp_call import http_status

    assert (
        http_status(
            servers["matters"], mint("mcp-matters", "orchestrator", ["paralegal"], ttl=-120)
        )
        == 401
    )


# ---------------------------------------------------------------- gate 2: policy


def test_paralegal_can_search_matters(servers):
    from saw.mcp_call import call_tool

    out = call_tool(servers["matters"], PARALEGAL(), "matters_search", {"party": "contoso"})
    assert [m["id"] for m in out["matches"]] == ["M-1001", "M-1003"]


def test_role_without_permission_is_denied_by_the_server_itself(servers):
    from saw.mcp_call import ToolCallFailed, call_tool

    clerk = mint("mcp-matters", "orchestrator", ["records_clerk"])
    with pytest.raises(ToolCallFailed, match="denied by policy"):
        call_tool(servers["matters"], clerk, "matters_search", {"party": "x"})


def test_policy_outage_fails_closed(db):
    from saw.mcp_call import ToolCallFailed, call_tool
    from saw.servers import Config, build_matters_server

    port = free_port()
    dead_opa = f"http://127.0.0.1:{free_port()}"
    cfg = Config(
        ISS, "mcp-matters", db, dead_opa, f"http://127.0.0.1:{port}/mcp", lambda: {"keys": [JWK]}
    )
    url = run_server(build_matters_server(cfg), port)
    with pytest.raises(ToolCallFailed, match="policy decision point unavailable"):
        call_tool(url, PARALEGAL(), "matters_search", {"party": "contoso"})


# ---------------------------------------------------------------- gate 3: tiers


def test_tier2_matter_opening_is_held_for_approval(servers):
    from saw.mcp_call import call_tool

    attorney = mint("mcp-matters", "orchestrator", ["attorney"], sub="att-1")
    held = call_tool(
        servers["matters"],
        attorney,
        "matters_open",
        {"client": "X", "parties": ["Y"], "idempotency_key": "k"},
    )
    assert held["status"] == "approval_required" and held["tier"] == 2


def test_tier2_containment_still_refused_until_workflow_d_approvals(servers):
    from saw.mcp_call import ToolCallFailed, call_tool

    with pytest.raises(ToolCallFailed, match="approval required \\(tier 2\\)"):
        call_tool(
            servers["idp"],
            EXECUTOR(),
            "idp_revoke_sessions",
            {"incident_id": "INC-X", "user": "alice", "idempotency_key": "k"},
        )


def test_single_source_containment_is_held_not_run(servers, db):
    """One independent source (deception only) never contains automatically (ADR 0016)."""
    from saw.mcp_call import call_tool

    before = times_disabled(db)
    out = call_tool(servers["idp"], EXECUTOR(), "honeytoken_disable", ht_args(db, "single"))
    assert out["status"] == "approval_required" and out["tier"] == 2
    assert times_disabled(db) == before


def test_target_not_in_the_evidence_is_refused(servers, db):
    from saw.mcp_call import ToolCallFailed, call_tool

    with pytest.raises(ToolCallFailed, match="wrong attribution"):
        call_tool(servers["idp"], EXECUTOR(), "honeytoken_disable", ht_args(db, token_id="REAL-1"))


# ---------------------------------------------------------------- exactly once


def test_same_key_twice_acts_once(servers, db):
    from saw.mcp_call import call_tool

    before = times_disabled(db, "HT-02")
    args = ht_args(db, token_id="HT-02")
    first = call_tool(servers["idp"], EXECUTOR(), "honeytoken_disable", args)
    second = call_tool(servers["idp"], EXECUTOR(), "honeytoken_disable", args)
    assert (first["replayed"], second["replayed"]) == (False, True)
    assert times_disabled(db, "HT-02") == before + 1


def test_reused_key_for_different_request_refused(servers, db):
    from saw.mcp_call import ToolCallFailed, call_tool

    key = str(uuid.uuid4())
    call_tool(servers["idp"], EXECUTOR(), "honeytoken_disable", ht_args(db, idempotency_key=key))
    with pytest.raises(ToolCallFailed, match="different request"):
        call_tool(
            servers["idp"],
            EXECUTOR(),
            "honeytoken_disable",
            ht_args(db, idempotency_key=key, token_id="HT-02"),
        )


def test_crash_after_send_then_recovery_acts_exactly_once(servers, db):
    """The orchestrator dies after the server acted but before recording it (ADR 0014)."""
    from saw import pg
    from saw.mcp_call import call_tool

    before = times_disabled(db)
    run_id = f"run-{uuid.uuid4()}"
    with pg.connect(db) as conn:
        outbox = pg.PgOutbox(conn)
        outbox.commit_step(
            run_id,
            {"step": "contain"},
            [
                (
                    "honeytoken_disable",
                    {"incident_id": evidence(db), "token_id": "HT-01"},
                )
            ],
        )

        def send(key, op, args):
            return call_tool(servers["idp"], EXECUTOR(), op, {**args, "idempotency_key": key})

        with pytest.raises(RuntimeError, match="simulated crash"):
            outbox.deliver(send, run_id, crash_after_send=lambda _k: True)

    with pg.connect(db) as conn:  # a fresh process would reconnect like this
        outbox = pg.PgOutbox(conn)
        assert len(outbox.pending(run_id)) == 1
        assert outbox.deliver(send, run_id) == 1
        assert outbox.pending(run_id) == []
        result = conn.execute("SELECT result FROM outbox WHERE run_id=%s", (run_id,)).fetchone()[0]
    assert result["replayed"] is True  # the server recognised the key
    assert times_disabled(db) == before + 1  # and acted exactly once
