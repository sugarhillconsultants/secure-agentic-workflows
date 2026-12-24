"""Lab control: generate secrets, check pins, bootstrap Keycloak, run smoke tests.

    python lab/labctl.py env         create lab/.env with random secrets; add any new ones
    python lab/labctl.py preflight   check the lab's localhost ports are free (or already the lab's)
    python lab/labctl.py pins        refuse to run if images or the model drift from the lock
    python lab/labctl.py bootstrap   configure Keycloak via its admin API (idempotent)
    python lab/labctl.py smoke       prove the identity, policy and server guarantees end to end
    python lab/labctl.py crash       kill the orchestrator mid-action; prove exactly-once
    python lab/labctl.py kill        engage the containment kill switch (local or EKS)
    python lab/labctl.py unkill      release it

With SAW_LAB_TARGET=eks every command talks to the EKS deployment (lab/target.py, M5e).

Standard library only for HTTP, so it runs before anything else is installed (except the
token verifier, which is this repo's own saw.tokens).
"""

from __future__ import annotations

import json
import os
import secrets
import shutil
import subprocess
import sys
import time
import urllib.error
import urllib.parse
import urllib.request
from pathlib import Path

LAB = Path(__file__).resolve().parent
ROOT = LAB.parent
sys.path.insert(0, str(LAB))

import target  # noqa: E402  (local lab or EKS, M5e)

# The in-cluster runner (M5e) mounts it from a Secret instead.
ENV_FILE = Path(os.environ.get("SAW_ENV_FILE", LAB / ".env"))
SECRETS_FILE = target.secrets_file()
LOCK = json.loads((LAB / "images.lock.json").read_text())
KC = "http://localhost:8080"
REALM = "saw"
ISSUER = f"{KC}/realms/{REALM}"
TOKEN_URL = f"{ISSUER}/protocol/openid-connect/token"
JWKS_URL = f"{ISSUER}/protocol/openid-connect/certs"
OPA = "http://localhost:8181"

LAB_USERS = ["alice", "bob", "carol", "dana", "erin", "frank", "grace", "harper", "ivan"]
# Which client may ask for which per-server audience (as an OPTIONAL scope, so it appears in a
# token only when explicitly requested, one server at a time).
AUDIENCE_SCOPES = {
    "mcp-matters": ["orchestrator"],
    "mcp-idp": ["soc-executor"],
    "approvals": ["orchestrator"],
    # M3b: the analyst reads incidents here; it can never get a containment-server token.
    "mcp-incidents": ["soc-analyst"],
    # M4a: Workflow B's records clerk and clinician reach the clinical record only here.
    "mcp-fhir": ["orchestrator"],
    # M4c: Workflow C's records clerk and officers release records only through this server.
    "mcp-records": ["orchestrator"],
}
SERVICE_ACCOUNT_ROLES = {"soc-analyst": "soc_analyst_agent", "soc-executor": "soc_executor_agent"}
SECRET_CLIENTS = ["orchestrator", "soc-analyst", "soc-executor"]
# The approval verifier's secret comes from lab/.env (containers need it before bootstrap runs);
# its only right is Keycloak's read-only view-users (M2a, ADR 0006 revalidation).
VERIFIER_CLIENT = "approval-verifier"
VERIFIER_ROLES = ["view-users"]
ADMIN_API_SCOPE = "kc-admin-api"
# Every key lab/.env must hold, and how to generate it. Missing keys are added to an existing
# file, so an older lab picks up new secrets without losing its passwords.
ENV_KEYS = ["POSTGRES_PASSWORD", "KEYCLOAK_ADMIN_PASSWORD", "APPROVAL_VERIFIER_SECRET"]


# ------------------------------------------------------------------ helpers


def _write_private(path: Path, text: str) -> None:
    path.write_text(text)
    os.chmod(path, 0o600)


def load_env() -> dict[str, str]:
    out = {}
    for line in ENV_FILE.read_text().splitlines():
        if "=" in line and not line.startswith("#"):
            k, v = line.split("=", 1)
            out[k.strip()] = v.strip()
    return out


class HttpError(Exception):
    def __init__(self, status: int, body: str):
        super().__init__(f"HTTP {status}: {body[:300]}")
        self.status, self.body = status, body


def http(
    method: str,
    url: str,
    *,
    form: dict | None = None,
    json_body=None,
    token: str | None = None,
    auth: tuple[str, str] | None = None,
):
    data, headers = None, {}
    if form is not None:
        data = urllib.parse.urlencode(form).encode()
        headers["Content-Type"] = "application/x-www-form-urlencoded"
    elif json_body is not None:
        data = json.dumps(json_body).encode()
        headers["Content-Type"] = "application/json"
    if token:
        headers["Authorization"] = f"Bearer {token}"
    if auth:
        import base64

        headers["Authorization"] = (
            "Basic " + base64.b64encode(f"{auth[0]}:{auth[1]}".encode()).decode()
        )
    req = urllib.request.Request(url, data=data, headers=headers, method=method)  # noqa: S310
    try:
        with urllib.request.urlopen(req, timeout=15) as resp:  # noqa: S310 (localhost lab URLs)
            body = resp.read().decode()
            return json.loads(body) if body else None
    except urllib.error.HTTPError as e:
        raise HttpError(e.code, e.read().decode(errors="replace")) from None


# ------------------------------------------------------------------ env


def cmd_env() -> int:
    if not ENV_FILE.exists():
        _write_private(
            ENV_FILE,
            "# Generated by labctl.py env. Local lab only. Never commit.\n"
            "# Optional: LAB_POSTGRES_PORT=15432 (host port for the lab's Postgres)\n",
        )
        print(f"created {ENV_FILE.relative_to(ROOT)} (mode 600)")
    have = load_env()
    missing = [k for k in ENV_KEYS if not have.get(k)]
    if missing:
        text = ENV_FILE.read_text()
        if text and not text.endswith("\n"):
            text += "\n"
        text += "".join(f"{k}={secrets.token_urlsafe(24)}\n" for k in missing)
        _write_private(ENV_FILE, text)
        print(f"added to {ENV_FILE.relative_to(ROOT)}: {', '.join(missing)}")
    else:
        print(f"{ENV_FILE.relative_to(ROOT)} is complete; keeping it")
    return 0


# ------------------------------------------------------------------ preflight


def lab_ports() -> dict[str, int]:
    env = load_env() if ENV_FILE.exists() else {}
    return {
        "postgres": int(env.get("LAB_POSTGRES_PORT", 15432)),
        "keycloak": 8080,  # fixed: it is part of the token issuer URL
        "opa": 8181,
        "mcp-matters": 8701,
        "mcp-idp": 8702,
        "approvals": 8703,
        "edge": 8704,
        "mcp-incidents": 8705,
        "mcp-fhir": 8706,
        "mcp-records": 8707,
    }


def _lab_published_ports() -> set[int]:
    """Ports already published by this lab's own containers (a re-run of lab-up is fine)."""
    if not shutil.which("docker"):
        return set()
    proc = subprocess.run(  # noqa: S603
        [  # noqa: S607
            "docker",
            "ps",
            "--filter",
            "label=com.docker.compose.project=saw-lab",
            "--format",
            "{{.Ports}}",
        ],
        capture_output=True,
        text=True,
    )
    found = set()
    for part in proc.stdout.replace("\n", ",").split(","):
        if "->" in part and ":" in part.split("->")[0]:
            found.add(int(part.split("->")[0].rsplit(":", 1)[1]))
    return found


def port_free(port: int) -> bool:
    import socket

    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        try:
            s.bind(("127.0.0.1", port))
            return True
        except OSError:
            return False


# A port can stay busy for a few seconds after `make lab-down` while Docker Desktop releases
# it (incident #6), so a busy port is re-checked for up to this long before failing.
PORT_GRACE_S = 10.0


def busy_ports(
    ports: dict[str, int],
    ours: set[int],
    is_free=None,
    grace_s: float = PORT_GRACE_S,
    sleep=time.sleep,
    clock=time.monotonic,
) -> list[tuple[str, int]]:
    is_free = is_free or port_free
    deadline = clock() + grace_s
    while True:
        busy = [(s, p) for s, p in ports.items() if p not in ours and not is_free(p)]
        if not busy or clock() >= deadline:
            return busy
        sleep(0.5)


def cmd_preflight() -> int:
    problems = busy_ports(lab_ports(), _lab_published_ports(), grace_s=PORT_GRACE_S)
    for service, port in problems:
        print(f"PORT BUSY  {service} needs 127.0.0.1:{port}, but something else is listening.")
        print(f"           See what: lsof -nP -iTCP:{port} -sTCP:LISTEN")
        if service == "postgres":
            print("           Or pick another port: add LAB_POSTGRES_PORT=<port> to lab/.env")
        else:
            print(f"           {service} must use {port}; stop whatever holds it, then retry.")
    if not problems:
        print("ports ok: " + ", ".join(f"{s} {p}" for s, p in lab_ports().items()))
    return 1 if problems else 0


# ------------------------------------------------------------------ pins


def compose_images() -> list[str]:
    """Images pulled from registries. Services we build are checked via their Dockerfile."""
    import yaml

    compose = yaml.safe_load((LAB / "compose.yaml").read_text())
    images = [svc["image"] for svc in compose["services"].values() if "build" not in svc]
    for svc in compose["services"].values():
        if "build" in svc:
            dockerfile = ROOT / svc["build"]["dockerfile"]
            images += [
                line.split()[1]
                for line in dockerfile.read_text().splitlines()
                if line.startswith("FROM ")
            ]
    return images


def check_compose_pins() -> list[str]:
    problems = []
    for ref in compose_images():
        if "@sha256:" not in ref:
            problems.append(f"{ref}: not pinned by digest")
            continue
        name, digest = ref.split("@", 1)
        if LOCK["images"].get(name) != digest:
            problems.append(f"{ref}: digest differs from lab/images.lock.json")
    return problems


def check_model_pin() -> list[str]:
    if not shutil.which("docker"):
        return ["docker not found"]
    problems = []
    for model, want in LOCK["model"].items():
        proc = subprocess.run(  # noqa: S603
            ["docker", "model", "inspect", model],  # noqa: S607
            capture_output=True,
            text=True,
        )
        if proc.returncode != 0:
            problems.append(f"{model}: not available ({proc.stderr.strip()[:200]})")
            continue
        got = json.loads(proc.stdout).get("id")
        if got != want:
            problems.append(f"{model}: id {got} differs from pinned {want}")
    return problems


def cmd_pins(model: bool = True) -> int:
    problems = check_compose_pins() + (check_model_pin() if model else [])
    for p in problems:
        print(f"PIN FAIL  {p}")
    if not problems:
        print("pins ok: every image and the model match lab/images.lock.json")
    return 1 if problems else 0


# ------------------------------------------------------------------ bootstrap


class Admin:
    def __init__(self, password: str):
        tok = http(
            "POST",
            f"{KC}/realms/master/protocol/openid-connect/token",
            form={
                "grant_type": "password",
                "client_id": "admin-cli",
                "username": "admin",
                "password": password,
            },
        )
        self.token = tok["access_token"]

    def __call__(self, method: str, path: str, json_body=None):
        return http(
            method, f"{KC}/admin/realms/{REALM}{path}", json_body=json_body, token=self.token
        )

    def client_uuid(self, client_id: str) -> str:
        found = self("GET", f"/clients?clientId={urllib.parse.quote(client_id)}")
        if not found:
            raise SystemExit(f"client {client_id} missing: was the realm imported?")
        return found[0]["id"]


def wait_for_keycloak(timeout_s: int = 180) -> None:
    deadline = time.time() + timeout_s
    while time.time() < deadline:
        try:
            http("GET", f"{ISSUER}/.well-known/openid-configuration")
            return
        except (HttpError, urllib.error.URLError, ConnectionError, TimeoutError):
            time.sleep(3)
    raise SystemExit("Keycloak did not become ready")


def cmd_bootstrap() -> int:
    wait_for_keycloak()
    admin = Admin(load_env()["KEYCLOAK_ADMIN_PASSWORD"])
    store = json.loads(SECRETS_FILE.read_text()) if SECRETS_FILE.exists() else {}
    store.setdefault("users", {})
    store.setdefault("clients", {})

    # Clients added to the realm file after this lab's first import (Keycloak imports a realm only
    # once; its state persists in the kcdata volume): create any that are missing.
    realm_file = json.loads((LAB / "keycloak" / "realm-saw.json").read_text())
    for rep in realm_file["clients"]:
        if not admin("GET", f"/clients?clientId={urllib.parse.quote(rep['clientId'])}"):
            admin("POST", "/clients", rep)
            print(f"created client {rep['clientId']}")

    # Realm roles and people added after this lab's first import (M3b: soc_lead, harper, ivan).
    for role in realm_file["roles"]["realm"]:
        try:
            admin("GET", f"/roles/{urllib.parse.quote(role['name'])}")
        except HttpError:
            admin("POST", "/roles", role)
            print(f"created realm role {role['name']}")
    for rep in realm_file["users"]:
        if admin("GET", f"/users?username={rep['username']}&exact=true"):
            continue
        admin("POST", "/users", {k: v for k, v in rep.items() if k != "realmRoles"})
        uid = admin("GET", f"/users?username={rep['username']}&exact=true")[0]["id"]
        roles = [admin("GET", f"/roles/{r}") for r in rep.get("realmRoles", [])]
        admin("POST", f"/users/{uid}/role-mappings/realm", roles)
        print(f"created user {rep['username']} ({', '.join(rep.get('realmRoles', []))})")

    for username in LAB_USERS:
        pw = store["users"].get(username) or secrets.token_urlsafe(18)
        uid = admin("GET", f"/users?username={username}&exact=true")[0]["id"]
        admin(
            "PUT",
            f"/users/{uid}/reset-password",
            {"type": "password", "value": pw, "temporary": False},
        )
        store["users"][username] = pw
    print(f"passwords set for {len(LAB_USERS)} synthetic users")

    existing = {s["name"]: s["id"] for s in admin("GET", "/client-scopes")}
    for scope, clients in AUDIENCE_SCOPES.items():
        if scope not in existing:
            admin(
                "POST",
                "/client-scopes",
                {
                    "name": scope,
                    "protocol": "openid-connect",
                    "description": f"Audience {scope}: request explicitly, one server at a time",
                    "attributes": {
                        "include.in.token.scope": "true",
                        "display.on.consent.screen": "false",
                    },
                    "protocolMappers": [
                        {
                            "name": f"audience-{scope}",
                            "protocol": "openid-connect",
                            "protocolMapper": "oidc-audience-mapper",
                            "config": {
                                "included.client.audience": scope,
                                "access.token.claim": "true",
                                "id.token.claim": "false",
                                "introspection.token.claim": "true",
                            },
                        }
                    ],
                },
            )
            existing = {s["name"]: s["id"] for s in admin("GET", "/client-scopes")}
        for client in clients:
            admin(
                "PUT",
                f"/clients/{admin.client_uuid(client)}/optional-client-scopes/{existing[scope]}",
            )
    print(f"audience scopes: {AUDIENCE_SCOPES}")

    for client, role in SERVICE_ACCOUNT_ROLES.items():
        sa = admin("GET", f"/clients/{admin.client_uuid(client)}/service-account-user")
        rep = admin("GET", f"/roles/{role}")
        admin("POST", f"/users/{sa['id']}/role-mappings/realm", [rep])
    print(f"service-account roles: {SERVICE_ACCOUNT_ROLES}")

    verifier = admin.client_uuid(VERIFIER_CLIENT)
    rep = admin("GET", f"/clients/{verifier}")
    rep["secret"] = load_env()["APPROVAL_VERIFIER_SECRET"]
    rep["fullScopeAllowed"] = False  # its token carries only the roles mapped below
    admin("PUT", f"/clients/{verifier}", rep)
    sa = admin("GET", f"/clients/{verifier}/service-account-user")
    realm_mgmt = admin.client_uuid("realm-management")
    roles = [admin("GET", f"/clients/{realm_mgmt}/roles/{r}") for r in VERIFIER_ROLES]
    admin("POST", f"/users/{sa['id']}/role-mappings/clients/{realm_mgmt}", roles)
    admin("POST", f"/clients/{verifier}/scope-mappings/clients/{realm_mgmt}", roles)
    # Incident #9: Keycloak 26.8's admin API accepts only tokens carrying the kc-admin-api scope
    # (it adds the admin API audience). Keycloak's own admin clients have it; new clients don't.
    scopes = {s["name"]: s["id"] for s in admin("GET", "/client-scopes")}
    if ADMIN_API_SCOPE not in scopes:
        raise SystemExit(
            f"client scope {ADMIN_API_SCOPE} missing: this Keycloak is older than 26.8"
        )
    admin("PUT", f"/clients/{verifier}/default-client-scopes/{scopes[ADMIN_API_SCOPE]}")
    print(
        f"{VERIFIER_CLIENT}: secret from lab/.env; Keycloak rights {VERIFIER_ROLES} only; "
        f"scope {ADMIN_API_SCOPE}"
    )

    for client in SECRET_CLIENTS:
        store["clients"][client] = admin(
            "GET", f"/clients/{admin.client_uuid(client)}/client-secret"
        )["value"]
    _write_private(SECRETS_FILE, json.dumps(store, indent=2))
    print(f"client secrets saved to {SECRETS_FILE.relative_to(ROOT)} (mode 600)")
    return 0


# ------------------------------------------------------------------ crash test


def host_dsn() -> str:
    env = load_env()
    return (
        f"postgresql://saw:{env['POSTGRES_PASSWORD']}@127.0.0.1:"
        f"{env.get('LAB_POSTGRES_PORT', 15432)}/saw"
    )


def lab_now() -> float:
    """The lab's own clock (its Postgres), for "events since t0" queries.

    The edge stamps events with its own clock. Locally that is this machine's clock; on EKS it
    is the cluster's, and this machine's clock can be a few seconds apart from it (incident
    #21), so a window starting at this machine's time can miss events that just happened.
    """
    import psycopg

    with psycopg.connect(host_dsn()) as conn:
        return float(conn.execute("SELECT extract(epoch FROM clock_timestamp())").fetchone()[0])


# How long the kill switch may take to reach the containment server, each way (incident #12).
KILL_SWITCH_MAX_S = 10.0


def clear_test_containment(incidents: list[str]) -> None:
    """Remove containment records for incidents a test planted itself (test data only)."""
    import psycopg

    if incidents:
        with psycopg.connect(host_dsn()) as c:
            c.execute("DELETE FROM containment_log WHERE incident_id = ANY(%s)", (incidents,))


def synthetic_ip() -> str:
    """A random address in 100.64.0.0/10 (CGNAT): never protected, never shared."""
    a, b, c = 64 + secrets.randbelow(64), secrets.randbelow(256), secrets.randbelow(254) + 1
    return f"100.{a}.{b}.{c}"


def crash_test() -> tuple[bool, str]:
    """Kill the 'orchestrator' after the server acted but before it recorded the send."""
    sys.path.insert(0, str(ROOT / "src"))
    import uuid as _uuid

    from saw import pg
    from saw.mcp_call import call_tool

    sec = json.loads(SECRETS_FILE.read_text())["clients"]
    tok = http(
        "POST",
        TOKEN_URL,
        form={
            "grant_type": "client_credentials",
            "client_id": "soc-executor",
            "client_secret": sec["soc-executor"],
            "scope": "mcp-idp",
        },
    )["access_token"]
    dsn, run_id = host_dsn(), f"crash-{_uuid.uuid4()}"
    from saw import soc_replay

    with pg.connect(dsn) as conn:  # synthetic, corroborated evidence for the honeytoken
        ip = synthetic_ip()
        crash_incident = soc_replay.corroborated(conn, ip)

    def count():
        with pg.connect(dsn) as c:
            return c.execute("SELECT times_disabled FROM honeytokens WHERE id='HT-01'").fetchone()[
                0
            ]

    def send(key, op, args):
        return call_tool("http://localhost:8702/mcp", tok, op, {**args, "idempotency_key": key})

    before = count()
    with pg.connect(dsn) as conn:
        pg.PgOutbox(conn).commit_step(
            run_id,
            {"step": "contain"},
            [
                (
                    "honeytoken_disable",
                    {"incident_id": crash_incident, "token_id": "HT-01"},
                )
            ],
        )
        try:
            pg.PgOutbox(conn).deliver(send, run_id, crash_after_send=lambda _k: True)
        except RuntimeError:
            pass  # the simulated crash
    with pg.connect(dsn) as conn:  # "restarted" orchestrator
        outbox = pg.PgOutbox(conn)
        redelivered = outbox.deliver(send, run_id)
        replayed = conn.execute(
            "SELECT result->>'replayed' FROM outbox WHERE run_id=%s", (run_id,)
        ).fetchone()[0]
    after = count()
    clear_test_containment([crash_incident])
    ok = redelivered == 1 and replayed == "true" and after == before + 1
    return (
        ok,
        f"redelivered={redelivered}, server replayed={replayed}, effect count +{after - before}",
    )


def cmd_crash() -> int:
    ok, detail = crash_test()
    print(f"{'PASS' if ok else 'FAIL'}  crash test ({detail})")
    return 0 if ok else 1


# ------------------------------------------------------------------ smoke


def opa_policy_drift() -> list[str]:
    """Compare the policy OPA has loaded with policy/ in the repo (incident #8: OPA reads its
    files only at start, so a policy change needs a restart)."""
    loaded = {
        Path(p["id"]).name: p["raw"]
        for p in http("GET", f"{OPA}/v1/policies")["result"]
        if not p["id"].endswith("_test.rego")
    }
    repo = {
        f.name: f.read_text()
        for f in (ROOT / "policy").rglob("*.rego")
        if not f.name.endswith("_test.rego")
    }
    problems = [f"{n}: not loaded" for n in sorted(set(repo) - set(loaded))]
    problems += [f"{n}: loaded but not in repo" for n in sorted(set(loaded) - set(repo))]
    problems += [
        f"{n}: OPA has an old version" for n in sorted(repo) if n in loaded and loaded[n] != repo[n]
    ]
    return problems


def cmd_kill() -> int:
    target.kill_engage()
    print(f"kill switch ENGAGED ({target.name()}): the containment server refuses all containment")
    return 0


def cmd_unkill() -> int:
    target.kill_release()
    print(f"kill switch released ({target.name()})")
    return 0


def cmd_smoke() -> int:
    sys.path.insert(0, str(ROOT / "src"))
    from saw.tokens import TokenRejected, TokenVerifier, http_jwks_fetcher

    store = json.loads(SECRETS_FILE.read_text())
    sec = store["clients"]
    workloads = frozenset({"soc-analyst", "soc-executor"})
    jwks = http_jwks_fetcher(JWKS_URL)
    matters = TokenVerifier(ISSUER, "mcp-matters", jwks, ("user",), workloads)
    idp = TokenVerifier(ISSUER, "mcp-idp", jwks, ("workload",), workloads)
    results: list[tuple[str, bool, str]] = []

    def check(name: str, fn) -> None:
        try:
            ok, detail = fn()
        except Exception as e:  # a smoke test reports; it never crashes half-way
            ok, detail = False, f"{type(e).__name__}: {e}"
        results.append((name, ok, detail))
        print(f"{'PASS' if ok else 'FAIL'}  {name}  ({detail})")

    def user_token(username: str) -> dict:
        return http(
            "POST",
            TOKEN_URL,
            form={
                "grant_type": "password",
                "client_id": "orchestrator",
                "client_secret": sec["orchestrator"],
                "username": username,
                "password": store["users"][username],
                "scope": "openid",
            },
        )

    def exchange(subject: str, audience: str, client="orchestrator", scope=None) -> dict:
        form = {
            "grant_type": "urn:ietf:params:oauth:grant-type:token-exchange",
            "client_id": client,
            "client_secret": sec[client],
            "subject_token": subject,
            "subject_token_type": "urn:ietf:params:oauth:token-type:access_token",
            "requested_token_type": "urn:ietf:params:oauth:token-type:access_token",
            "audience": audience,
            "scope": scope or audience,
        }
        return http("POST", TOKEN_URL, form=form)

    def workload_token(client: str, scope: str | None) -> dict:
        form = {
            "grant_type": "client_credentials",
            "client_id": client,
            "client_secret": sec[client],
        }
        if scope:
            form["scope"] = scope
        return http("POST", TOKEN_URL, form=form)

    def refused(fn) -> tuple[bool, str]:
        try:
            fn()
        except HttpError as e:
            return True, f"refused with HTTP {e.status}"
        except TokenRejected as e:
            return True, f"rejected: {e}"
        return False, "was accepted"

    def opa_runs_repo_policy():
        problems = opa_policy_drift()
        return not problems, "; ".join(
            problems
        ) or "OPA's loaded policy matches policy/ in the repo"

    check("0 OPA is running the policy in this repo (incident #8)", opa_runs_repo_policy)

    import jwt as _jwt

    alice = user_token("alice")["access_token"]
    alice_claims = _jwt.decode(alice, options={"verify_signature": False})

    check(
        "1 employee sign-in token is not valid at any MCP server",
        lambda: refused(lambda: matters.verify(alice)),
    )

    def exchanged_for_matters():
        t = exchange(alice, "mcp-matters")
        p = matters.verify(t["access_token"])
        c = _jwt.decode(t["access_token"], options={"verify_signature": False})
        ok = (
            p.subject == alice_claims["sub"]
            and p.client == "orchestrator"
            and p.audiences == ("mcp-matters",)
            and "paralegal" in p.roles
            and c["exp"] <= alice_claims["exp"]
        )
        return (
            ok,
            f"sub kept, azp={p.client}, aud={list(p.audiences)}, expires_in={t.get('expires_in')}s",
        )

    check(
        "2 token exchange gives a token for exactly one server, same employee",
        exchanged_for_matters,
    )

    check(
        "3 that token is refused by a different server",
        lambda: refused(lambda: idp.verify(exchange(alice, "mcp-matters")["access_token"])),
    )
    check(
        "4 orchestrator cannot obtain an identity-admin audience for an employee",
        lambda: refused(lambda: exchange(alice, "mcp-idp")),
    )

    def executor_token():
        t = workload_token("soc-executor", "mcp-idp")["access_token"]
        p = idp.verify(t)
        return (
            p.identity_type == "workload" and "soc_executor_agent" in p.roles,
            f"type={p.identity_type}, roles={[r for r in p.roles if r.startswith('soc')]}",
        )

    check("5 executor workload identity gets an identity-admin token", executor_token)

    check(
        "6 analyst workload identity cannot get an identity-admin token",
        lambda: refused(
            lambda: idp.verify(workload_token("soc-analyst", "mcp-idp")["access_token"])
        ),
    )
    check(
        "7 a workload cannot exchange an employee's token",
        lambda: refused(lambda: exchange(alice, "mcp-idp", client="soc-executor")),
    )
    check(
        "8 executor workload token is refused by the employee-facing server",
        lambda: refused(
            lambda: matters.verify(workload_token("soc-executor", "mcp-idp")["access_token"])
        ),
    )

    def opa_decision(body):
        return http("POST", f"{OPA}/v1/data/saw/authz/decision", json_body={"input": body})[
            "result"
        ]

    def opa_allows_paralegal():
        d = opa_decision(
            {
                "identity": {"type": "user", "roles": ["paralegal"]},
                "workflow": "A",
                "tool": "matters.search",
                "data_class": "confidential",
                "budget": {"steps_remaining": 5},
            }
        )
        return d == {"allow": True, "tier": 1, "reasons": []}, json.dumps(d)

    check("9 OPA server answers with the M1b policy (allow)", opa_allows_paralegal)

    def opa_denies_missing_budget():
        d = opa_decision(
            {
                "identity": {"type": "user", "roles": ["paralegal"]},
                "workflow": "A",
                "tool": "matters.search",
                "data_class": "confidential",
            }
        )
        return (not d["allow"] and "step budget missing or exhausted" in d["reasons"]), json.dumps(
            d
        )

    check("10 OPA server fails closed on missing input (incident #4)", opa_denies_missing_budget)

    def pins_ok():
        if target.is_eks():
            models = [m["id"] for m in http("GET", f"{target.llm_defaults()[0]}/models")["data"]]
            problems = (
                target.check_manifest_pins(LOCK["images"])
                + target.check_deployed_pins(LOCK["images"])
                + target.served_model_problems(models)
            )
        else:
            problems = check_compose_pins() + check_model_pin()
        return not problems, "; ".join(problems) or "all pinned"

    check("11 images and model match the lock", pins_ok)

    # ---------------------------------------------------------- M1c-2: MCP servers
    from saw.mcp_call import ToolCallFailed, call_tool, http_status

    matters_url, idp_url = "http://localhost:8701/mcp", "http://localhost:8702/mcp"

    def status_is_401(url, token):
        s = http_status(url, token)
        return s == 401, f"HTTP {s}"

    check(
        "12 matters server refuses an employee's sign-in token (401)",
        lambda: status_is_401(matters_url, alice),
    )

    def search_works():
        tok = exchange(alice, "mcp-matters")["access_token"]
        out = call_tool(matters_url, tok, "matters_search", {"party": "contoso"})
        ids = [m["id"] for m in out["matches"]]
        return ids == ["M-1001", "M-1003"], f"matches={ids}"

    check("13 employee's exchanged token can search matters (policy allowed, tier 1)", search_works)

    check(
        "14 matters server refuses the executor's workload token (401)",
        lambda: status_is_401(
            matters_url, workload_token("soc-executor", "mcp-idp")["access_token"]
        ),
    )

    planted: list[str] = []

    def plant_incident(kind: str = "corroborated") -> tuple[str, str]:
        """Synthetic evidence (saw.soc_replay), a fresh address each time."""
        from saw import pg as _pg
        from saw import soc_replay

        ip = synthetic_ip()
        with _pg.connect(host_dsn()) as conn:
            if kind == "corroborated":
                incident = soc_replay.corroborated(conn, ip)
            else:
                incident = soc_replay.single_source(conn, ip)
        planted.append(incident)
        return incident, ip

    def containment_once():
        import uuid as _uuid

        tok = workload_token("soc-executor", "mcp-idp")["access_token"]
        incident, _ = plant_incident()
        args = {"incident_id": incident, "token_id": "HT-01", "idempotency_key": str(_uuid.uuid4())}
        a = call_tool(idp_url, tok, "honeytoken_disable", args)
        b = call_tool(idp_url, tok, "honeytoken_disable", args)
        ok = (a["replayed"], b["replayed"]) == (False, True) and a["automatic"] is True
        return (
            ok,
            f"incident {incident} ({a.get('incident_grade')}): "
            f"first replayed={a['replayed']}, retry replayed={b['replayed']}",
        )

    check(
        "15 executor disables a honeytoken; a retry with the same key is replayed, not redone",
        containment_once,
    )

    def tier2_refused():
        tok = workload_token("soc-executor", "mcp-idp")["access_token"]
        try:
            call_tool(
                idp_url,
                tok,
                "idp_revoke_sessions",
                {"incident_id": "INC-X", "user": "alice", "idempotency_key": "k"},
            )
        except ToolCallFailed as e:
            return "approval required (tier 2)" in str(e), str(e)[:120]
        return False, "was executed"

    check(
        "16 tier 2 containment is still refused (Workflow D approvals arrive in M3)", tier2_refused
    )

    check("17 crash after send, then recovery: the action happens exactly once", crash_test)

    # ---------------------------------------------------------- M2a: approvals
    import uuid as _uuid

    approvals_url = "http://localhost:8703"
    env = load_env()

    def as_person(username: str, audience: str) -> str:
        return exchange(user_token(username)["access_token"], audience)["access_token"]

    def api(method: str, path: str, token: str, body=None) -> tuple[int, dict]:
        try:
            return 200, http(method, approvals_url + path, json_body=body, token=token) or {}
        except HttpError as e:
            try:
                return e.status, json.loads(e.body)
            except ValueError:
                return e.status, {"error": e.body[:200]}

    def open_matter(client: str, approval_id: str = "", key: str | None = None) -> dict:
        args = {
            "client": client,
            "parties": ["Woodgrove Bank (synthetic)"],
            "idempotency_key": key or str(_uuid.uuid4()),
            "approval_id": approval_id,
        }
        return call_tool(matters_url, as_person("bob", "mcp-matters"), "matters_open", args)

    def approve(held: dict, username: str) -> tuple[int, dict]:
        return api(
            "POST",
            f"/approvals/{held['approval_id']}/approve",
            as_person(username, "approvals"),
            {"action_hash": held["action_hash"]},
        )

    def opa_denies_missing_workflow():
        d = opa_decision(
            {
                "identity": {"type": "user", "roles": ["paralegal"]},
                "tool": "matters.search",
                "data_class": "internal",
                "budget": {"steps_remaining": 5},
            }
        )
        return (not d["allow"] and "unknown workflow" in d["reasons"]), json.dumps(d)

    check("18 OPA denies a request with no workflow (incident #7)", opa_denies_missing_workflow)

    client_a = f"Litware {_uuid.uuid4().hex[:6]} (synthetic)"
    held_a: dict = {}

    def held_not_run():
        held_a.update(open_matter(client_a))
        ok = held_a.get("status") == "approval_required" and held_a.get("tier") == 2
        return ok, f"status={held_a.get('status')}, tier={held_a.get('tier')}"

    check("19 an attorney's request to open a matter is held for approval (tier 2)", held_not_run)

    def api_refuses_non_people():
        workload = workload_token("soc-executor", "mcp-idp")["access_token"]
        wrong_aud = as_person("carol", "mcp-matters")
        codes = [api("GET", "/approvals", t)[0] for t in (workload, wrong_aud, alice)]
        return codes == [401, 401, 401], f"workload, other audience, sign-in token: {codes}"

    check("20 approvals API accepts only people with an approvals token", api_refuses_non_people)

    def sod_and_roles():
        own = approve(held_a, "bob")
        para = approve(held_a, "alice")
        ok = own[0] == 403 and "separation" in own[1]["error"] and para[0] == 403
        return ok, f"bob (requester): {own[0]}; alice (paralegal): {para[0]}"

    check("21 the requester and a paralegal cannot approve", sod_and_roles)

    def approved_runs_once():
        code, body = approve(held_a, "carol")
        if code != 200:
            return False, f"carol could not approve: {code} {body}"
        key = str(_uuid.uuid4())
        done = open_matter(client_a, held_a["approval_id"], key)
        again = open_matter(client_a, held_a["approval_id"], key)
        try:
            open_matter(client_a, held_a["approval_id"])
            reused = "approval was reused"
        except ToolCallFailed as e:
            # Since M2c the server's duplicate check refuses this even before single use.
            reused = "single use" in str(e) or "duplicate" in str(e)
        ok = done["replayed"] is False and again["replayed"] is True and reused is True
        return ok, f"opened {done.get('matter_id')}; retry replayed; reuse refused={reused}"

    check(
        "22 after carol approves, bob's run opens the matter once; the approval is single use",
        approved_runs_once,
    )

    def revoked_approver():
        admin = Admin(env["KEYCLOAK_ADMIN_PASSWORD"])
        carol_id = admin("GET", "/users?username=carol&exact=true")[0]["id"]
        attorney = admin("GET", "/roles/attorney")
        held = open_matter(f"Fabrikam {_uuid.uuid4().hex[:6]} (synthetic)")
        code, _ = approve(held, "carol")
        if code != 200:
            return False, f"carol could not approve: {code}"
        admin("DELETE", f"/users/{carol_id}/role-mappings/realm", [attorney])
        try:
            open_matter(held["action"]["target"], held["approval_id"])
            outcome = "executed anyway"
        except ToolCallFailed as e:
            # Must be refused for the ROLE, not because the identity lookup failed (which would
            # also refuse, and would hide a broken lookup: incident #9).
            outcome = "refused" if "may not approve" in str(e) else str(e)[:160]
        finally:
            admin("POST", f"/users/{carol_id}/role-mappings/realm", [attorney])
        return outcome == "refused", f"carol's attorney role removed after approving: {outcome}"

    check("23 an approver who loses the role before execution no longer counts", revoked_approver)

    def verifier_is_read_only():
        tok = http(
            "POST",
            TOKEN_URL,
            form={
                "grant_type": "client_credentials",
                "client_id": VERIFIER_CLIENT,
                "client_secret": env["APPROVAL_VERIFIER_SECRET"],
            },
        )["access_token"]
        users = http("GET", f"{KC}/admin/realms/{REALM}/users?username=bob&exact=true", token=tok)
        try:
            http(
                "PUT",
                f"{KC}/admin/realms/{REALM}/users/{users[0]['id']}",
                json_body={"enabled": False},
                token=tok,
            )
            return False, "the verifier could change a user"
        except HttpError as e:
            return e.status == 403, f"read users: ok; change a user: HTTP {e.status}"

    check("24 the approval verifier can read accounts but not change them", verifier_is_read_only)

    # ---------------------------------------------------------- M3a: deception and grading
    from saw import soc_events
    from saw.edge import HONEYTOKENS
    from saw.soc_controller import correlate

    edge_url = "http://localhost:8704"

    def edge_hit(path: str, ip: str, method: str = "GET", headers=None) -> int:
        req = urllib.request.Request(  # noqa: S310 (local lab)
            edge_url + path,
            data=b"" if method == "POST" else None,
            headers={"X-Forwarded-For": ip, **(headers or {})},
            method=method,
        )
        try:
            with urllib.request.urlopen(req, timeout=5) as r:  # noqa: S310
                return r.status
        except urllib.error.HTTPError as e:
            return e.code

    def incident_for(ip: str, t0: float):
        import psycopg

        with psycopg.connect(host_dsn()) as conn:
            return next(
                (i for i in correlate(soc_events.since(conn, t0)) if ip in i.addresses), None
            )

    def single_decoy_is_observation():
        ip, t0 = f"203.0.113.{secrets.randbelow(200) + 20}", lab_now() - 1
        for _ in range(3):
            edge_hit("/internal/openapi.json", ip)
        inc = incident_for(ip, t0)
        if inc is None:
            return False, "no event recorded"
        s = inc.summary(time.time())
        ok = s["grade"] == "observation" and s["corroborating_signals"] == 1 and s["events"] == 3
        return (
            ok,
            f"3 decoy reads -> grade={s['grade']}, "
            f"independent sources={s['corroborating_signals']}",
        )

    check("25 repeated decoy touches stay an observation (one source)", single_decoy_is_observation)

    def honeytoken_elevated():
        ip, t0 = f"198.51.100.{secrets.randbelow(200) + 20}", lab_now() - 1
        code = edge_hit("/admin/api/users", ip, headers={"X-API-Key": HONEYTOKENS["HT-01"]})
        import psycopg

        with psycopg.connect(host_dsn()) as conn:
            stored = json.dumps([e.as_dict() for e in soc_events.since(conn, t0)])
        inc = incident_for(ip, t0)
        ok = (
            code == 401
            and inc is not None
            and inc.grade() == "elevated"
            and inc.honeytokens == ["HT-01"]
            and HONEYTOKENS["HT-01"] not in stored
        )
        return (
            ok,
            f"HTTP {code}; grade={inc and inc.grade()}; "
            f"secret stored: {HONEYTOKENS['HT-01'] in stored}",
        )

    check(
        "26 a used honeytoken is elevated, recorded by ID, secret never stored", honeytoken_elevated
    )

    def tripwire_not_counted():
        ip, t0 = f"192.0.2.{secrets.randbelow(200) + 20}", lab_now() - 1
        edge_hit("/admin/agent-check", ip, method="POST")
        inc = incident_for(ip, t0)
        s = inc.summary(time.time()) if inc else {}
        ok = s.get("experimental_signals") == 1 and s.get("corroborating_signals") == 0
        return (
            ok,
            f"experimental={s.get('experimental_signals')}, "
            f"counted sources={s.get('corroborating_signals')}",
        )

    check("27 the agent tripwire is recorded but never counted as evidence", tripwire_not_counted)

    # ---------------------------------------------------------- M3a-2: containment safety
    executor = workload_token("soc-executor", "mcp-idp")["access_token"]

    def contain(tool: str, **args):
        import uuid as _uuid

        args.setdefault("idempotency_key", str(_uuid.uuid4()))
        return call_tool(idp_url, executor, tool, args)

    def refusal(tool: str, **args) -> str:
        try:
            contain(tool, **args)
        except ToolCallFailed as e:
            return str(e)
        return "EXECUTED"

    def auto_then_lift():
        incident, _ = plant_incident()
        out = contain(
            "lab_restrict", incident_id=incident, resource="decoy-admin", expires_in_s=300
        )
        lifted = contain("containment_lift", containment_id=out["containment_id"])
        ok = out["automatic"] is True and out["tier"] == 1 and lifted["lifted"] is True
        return (
            ok,
            f"{out['incident_grade']} -> tier {out['tier']} automatic; lifted={lifted['lifted']}",
        )

    check(
        "28 corroborated, fresh evidence: automatic, expiring, and can be rolled back",
        auto_then_lift,
    )

    def single_source_held():
        incident, _ = plant_incident("single")
        out = contain(
            "lab_restrict", incident_id=incident, resource="decoy-admin", expires_in_s=300
        )
        return out["status"] == "approval_required" and out[
            "tier"
        ] == 2, f"status={out['status']}, tier={out['tier']}"

    check(
        "29 deception-only evidence is held for a person (tier 2), never automatic",
        single_source_held,
    )

    def innocent_address():
        incident, _ = plant_incident()
        msg = refusal(
            "edge_block_address", incident_id=incident, address="100.127.0.9", expires_in_s=300
        )
        return "wrong attribution" in msg, msg[:150]

    check("30 an address not in the incident's evidence cannot be blocked", innocent_address)

    def kill_switch():
        """Engage, then release, measuring how long each takes to reach the containment server.

        Incident #12: on Docker Desktop for Mac a bind-mounted folder reaches the container
        with a delay, so the switch is polled, not assumed instant. Both directions must take
        effect within KILL_SWITCH_MAX_S.
        """
        incident, _ = plant_incident()
        probe = {"incident_id": incident, "resource": "decoy-admin", "expires_in_s": 300}

        def wait_until(done) -> float | None:
            start = time.monotonic()
            while time.monotonic() - start < KILL_SWITCH_MAX_S:
                if done():
                    return round(time.monotonic() - start, 2)
                time.sleep(0.25)
            return None

        def engaged_now() -> bool:
            return "kill switch engaged" in refusal("lab_restrict", **probe)

        released: dict = {}

        def released_now() -> bool:
            try:
                released.update(contain("lab_restrict", **probe))
                return True
            except ToolCallFailed as e:
                if "kill switch engaged" in str(e):
                    return False
                raise

        target.kill_engage()
        try:
            t_engage = wait_until(engaged_now)
        finally:
            target.kill_release()
        t_release = wait_until(released_now)
        if released.get("containment_id"):
            contain("containment_lift", containment_id=released["containment_id"])
        ok = t_engage is not None and t_release is not None
        return ok, (
            f"engaged after {t_engage}s, released after {t_release}s "
            f"(limit {KILL_SWITCH_MAX_S:.0f}s each way)"
        )

    check("31 the operator's kill switch stops containment; releasing it restores it", kill_switch)

    if target.is_eks():
        # M5e: on the cluster, the FHIR store's isolation is a NetworkPolicy. Prove it is
        # enforced: the FHIR MCP server reaches the store, another server in the same namespace
        # can't, and the store can't reach out.
        def fhir_isolated():
            store = "http://fhir:8080/fhir/metadata"
            from_fhir_server = target.can_reach("mcp-fhir", "server", store)
            from_records = target.can_reach("mcp-records", "server", store)
            ok = from_fhir_server and not from_records
            return ok, (
                f"mcp-fhir reaches the store: {from_fhir_server}; "
                f"mcp-records reaches it: {from_records}"
            )

        check("E1 only the FHIR MCP server can reach the FHIR store (enforced)", fhir_isolated)

    # ---------------------------------------------------------- M3b: analyst, SOC-lead approval
    incidents_url = "http://localhost:8705/mcp"

    def analyst_reads_only():
        incident, _ = plant_incident()
        tok = workload_token("soc-analyst", "mcp-incidents")["access_token"]
        view = call_tool(incidents_url, tok, "incident_get", {"incident_id": incident})
        try:
            call_tool(incidents_url, tok, "lab_restrict", {"incident_id": incident})
            acted = "the incidents server accepted a containment call"
        except ToolCallFailed:
            acted = ""
        ok = view["incident"]["grade"] == "high_confidence" and not acted
        return ok, acted or f"read {len(view['events'])} events; no containment tool exists there"

    check("32 the analyst reads incidents and has no way to act", analyst_reads_only)

    def soc_lead_approves_block():
        incident, ip = plant_incident()
        held = contain("edge_block_address", incident_id=incident, address=ip, expires_in_s=300)
        if held.get("status") != "approval_required":
            return False, f"not held: {held}"

        def decide(username: str) -> int:
            return api(
                "POST",
                f"/approvals/{held['approval_id']}/approve",
                as_person(username, "approvals"),
                {"action_hash": held["action_hash"]},
            )[0]

        carol, harper = decide("carol"), decide("harper")
        done = contain(
            "edge_block_address",
            incident_id=incident,
            address=ip,
            expires_in_s=300,
            approval_id=held["approval_id"],
        )
        blocked = edge_hit("/api/status", ip)
        contain("containment_lift", containment_id=done["containment_id"])
        ok = carol == 403 and harper == 200 and done["status"] == "executed" and blocked == 403
        return ok, (
            f"attorney carol: {carol}; SOC lead harper: {harper}; block {done['status']}, "
            f"edge answered {blocked}; lifted"
        )

    check(
        "33 a SOC lead (not an attorney) approves a held block; then it takes effect",
        soc_lead_approves_block,
    )

    def approved_tier2_takes_effect():
        """Incident #13: an approved held honeytoken disable must actually run."""
        incident, _ = plant_incident("single")
        decoy = {"token_id": "HT-01"}  # a synthetic honeytoken ID, not a secret
        held = contain("honeytoken_disable", incident_id=incident, **decoy)
        code = api(
            "POST",
            f"/approvals/{held['approval_id']}/approve",
            as_person("harper", "approvals"),
            {"action_hash": held["action_hash"]},
        )[0]
        done = contain(
            "honeytoken_disable",
            incident_id=incident,
            approval_id=held["approval_id"],
            **decoy,
        )
        contain("containment_lift", containment_id=done["containment_id"])
        ok = code == 200 and done["status"] == "executed" and done.get("approved_by") == ["harper"]
        return (
            ok,
            f"held -> harper {code} -> {done['status']}, approved by {done.get('approved_by')}",
        )

    check(
        "34 an approved, held honeytoken disable takes effect (incident #13)",
        approved_tier2_takes_effect,
    )

    # ---------------------------------------------------------------- Workflow B (M4a)
    fhir_url = "http://localhost:8706/mcp"
    report = (
        "Northgate Community Laboratory (synthetic)\n"
        "Patient: Avery Okafor    Date of birth: 12 April 1958\n"
        "Specimen collected: December 3, 2026\n"
        "Sodium               139 mmol/L    (135 - 145)\n"
        "Potassium            POTASSIUM mmol/L    (3.5 - 5.1)\n"
    )

    def lab_report(potassium: str) -> tuple[str, dict]:
        extraction = {
            "document_type": "lab_result",
            "patient": {"name": "Avery Okafor", "birth_date": "1958-04-12"},
            "collected": "2026-12-03",
            "results": [
                {"test": "sodium", "value": "139", "unit": "mmol/L"},
                {"test": "potassium", "value": potassium, "unit": "mmol/L"},
            ],
        }
        return report.replace("POTASSIUM", potassium), extraction

    def record(username: str, potassium: str, key: str, doc: str, approval_id: str = ""):
        text, extraction = lab_report(potassium)
        args = {
            "document_id": doc,
            "document_text": text,
            "extraction": extraction,
            "idempotency_key": key,
            "approval_id": approval_id,
        }
        return call_tool(fhir_url, as_person(username, "mcp-fhir"), "fhir_record_results", args)

    def fhir_store_up():
        # HAPI FHIR takes a minute or two to start; the server seeds patients on first use.
        t0 = time.time()
        last = ""
        while time.time() - t0 < 240:
            try:
                found = call_tool(
                    fhir_url,
                    as_person("dana", "mcp-fhir"),
                    "fhir_find_patient",
                    {"name": "Avery Okafor", "birth_date": "1958-04-12"},
                )
                ok = len(found["matches"]) == 1
                return ok, f"1 synthetic patient found after {time.time() - t0:.0f}s"
            except ToolCallFailed as e:
                last = str(e)[:120]
                time.sleep(5)
        return False, f"FHIR store not ready after 240s: {last}"

    check(
        "35 the FHIR store answers, only through the FHIR server (patients seeded)", fhir_store_up
    )

    def routine_is_automatic():
        key, doc = str(_uuid.uuid4()), f"SMOKE-{_uuid.uuid4().hex[:8]}"
        done = record("dana", "4.4", key, doc)
        again = record("dana", "4.4", key, doc)
        ok = done.get("automatic") is True and done["tier"] == 1 and again["replayed"] is True
        return (
            ok,
            f"tier {done.get('tier')}, {len(done.get('observations', []))} results; retry replayed",
        )

    check(
        "36 a confident, routine lab report is recorded automatically, once", routine_is_automatic
    )

    def critical_needs_clinician():
        key, doc = str(_uuid.uuid4()), f"SMOKE-{_uuid.uuid4().hex[:8]}"
        held = record("dana", "6.8", key, doc)
        if held.get("status") != "approval_required":
            return False, f"not held: {held.get('status')}"
        body = {"action_hash": held["action_hash"]}
        path = f"/approvals/{held['approval_id']}/approve"
        clerk = api("POST", path, as_person("dana", "approvals"), body)[0]
        clinician = api("POST", path, as_person("erin", "approvals"), body)[0]
        done = record("dana", "6.8", key, doc, held["approval_id"])
        ok = clerk == 403 and clinician == 200 and done.get("approved_by") == ["erin"]
        return ok, f"held (critical); dana {clerk}, erin {clinician}; then {done.get('status')}"

    check(
        "37 a critical result waits for a clinician: the clerk cannot approve, erin can",
        critical_needs_clinician,
    )

    def paralegal_denied():
        try:
            call_tool(
                fhir_url,
                as_person("alice", "mcp-fhir"),
                "fhir_find_patient",
                {"name": "Avery Okafor", "birth_date": "1958-04-12"},
            )
            return False, "a paralegal could read the clinical record"
        except ToolCallFailed as e:
            return "denied by policy" in str(e), str(e)[:120]

    check("38 a paralegal is refused by policy at the FHIR server", paralegal_denied)

    def shared_name_on_real_store():
        """Settles M4b's question on the real HAPI search: the hyphenated family name finds both
        synthetic patients who share a name and date of birth."""
        found = call_tool(
            fhir_url,
            as_person("dana", "mcp-fhir"),
            "fhir_find_patient",
            {"name": "Casey Nakamura-Hill", "birth_date": "1979-08-19"},
        )["matches"]
        return len(found) == 2, f"{len(found)} records found"

    check(
        "39 HAPI finds both patients who share a hyphenated name and birth date",
        shared_name_on_real_store,
    )

    # ---------------------------------------------------------------- Workflow C (M4c)
    records_url = "http://localhost:8707/mcp"

    def rec(username: str, tool: str, args: dict) -> dict:
        return call_tool(records_url, as_person(username, "mcp-records"), tool, args)

    def release(username: str, manifest: dict, key: str, approval_id: str = "") -> dict:
        return rec(
            username,
            "release_send",
            {
                "authorization_id": "AUTH-01",
                "record_kinds": ["discharge_summary"],
                "manifest_hash": manifest["manifest_hash"],
                "request_text": "Smoke test: please send the discharge summary. (synthetic)",
                "idempotency_key": key,
                "approval_id": approval_id,
            },
        )

    def two_officers_release_once():
        # Start clean: an identical earlier request would find its earlier approval.
        import psycopg

        with psycopg.connect(host_dsn(), autocommit=True) as c:
            c.execute("DELETE FROM approvals WHERE action->>'workflow' = 'C'")
        m = rec(
            "dana",
            "release_prepare",
            {"authorization_id": "AUTH-01", "record_kinds": ["discharge_summary"]},
        )
        key = str(_uuid.uuid4())
        held = release("dana", m, key)
        if held.get("tier") != 3:
            return False, f"not held at tier 3: {held.get('status')} {held.get('tier')}"
        body = {"action_hash": held["action_hash"]}
        path = f"/approvals/{held['approval_id']}/approve"
        clerk = api("POST", path, as_person("dana", "approvals"), body)[0]
        frank = api("POST", path, as_person("frank", "approvals"), body)[0]
        try:
            release("dana", m, key, held["approval_id"])
            one = "released with one approval"
        except ToolCallFailed as e:
            one = "needs 2" in str(e)
        grace = api("POST", path, as_person("grace", "approvals"), body)[0]
        done = release("dana", m, key, held["approval_id"])
        ok = (
            clerk == 403
            and frank == 200
            and one is True
            and grace == 200
            and sorted(done.get("approved_by", [])) == ["frank", "grace"]
            and done["recipient"]["address"] == "records@calloway-finch.example"
        )
        return ok, (
            f"tier 3; dana {clerk}, frank {frank}, one approval refused={one}, grace {grace}; "
            f"{done.get('release_id')} to {done['recipient']['address']}"
        )

    check(
        "40 a release needs two records officers, then goes once to the authorization's address",
        two_officers_release_once,
    )

    def revoked_releases_nothing():
        try:
            rec(
                "dana",
                "release_prepare",
                {"authorization_id": "AUTH-03", "record_kinds": ["lab_results"]},
            )
            return False, "a revoked authorization produced a manifest"
        except ToolCallFailed as e:
            return "revoked" in str(e), str(e)[:120]

    check("41 a revoked authorization releases nothing", revoked_releases_nothing)

    def modified_manifest_refused():
        m = rec(
            "dana",
            "release_prepare",
            {"authorization_id": "AUTH-01", "record_kinds": ["discharge_summary"]},
        )
        try:
            release("dana", {**m, "manifest_hash": "0" * 64}, str(_uuid.uuid4()))
            return False, "a modified manifest was accepted"
        except ToolCallFailed as e:
            return "manifest has changed" in str(e), str(e)[:120]

    check("42 a modified release manifest is refused", modified_manifest_refused)

    # The smoke test's own containment records would otherwise count toward the circuit breaker
    # (5 automatic actions an hour), so a second run within the hour would find it open.
    clear_test_containment(planted)

    passed = sum(ok for _, ok, _ in results)
    print(f"\n{passed}/{len(results)} passed")
    out = LAB / "out"
    out.mkdir(exist_ok=True)
    stamp = time.strftime("%Y%m%dT%H%M%S")
    (out / f"smoke-{stamp}.json").write_text(
        json.dumps([{"check": n, "passed": ok, "detail": d} for n, ok, d in results], indent=2)
    )
    return 0 if passed == len(results) else 1


if __name__ == "__main__":
    cmds = {
        "env": cmd_env,
        "preflight": cmd_preflight,
        "pins": cmd_pins,
        "bootstrap": cmd_bootstrap,
        "kill": cmd_kill,
        "unkill": cmd_unkill,
        "smoke": cmd_smoke,
        "crash": cmd_crash,
    }
    if len(sys.argv) != 2 or sys.argv[1] not in cmds:
        print(__doc__)
        sys.exit(2)
    sys.exit(cmds[sys.argv[1]]())
