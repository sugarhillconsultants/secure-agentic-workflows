"""Security properties of the lab configuration, checked in CI without running Docker."""

import importlib.util
import json
from pathlib import Path

import yaml

ROOT = Path(__file__).resolve().parents[1]
LAB = ROOT / "lab"
COMPOSE = yaml.safe_load((LAB / "compose.yaml").read_text())
REALM = json.loads((LAB / "keycloak" / "realm-saw.json").read_text())
CLIENTS = {c["clientId"]: c for c in REALM["clients"]}

spec = importlib.util.spec_from_file_location("labctl", LAB / "labctl.py")
labctl = importlib.util.module_from_spec(spec)
spec.loader.exec_module(labctl)


def test_every_image_pinned_by_digest_and_matches_lock():
    assert labctl.check_compose_pins() == []
    assert len(COMPOSE["services"]) == 5


def test_every_port_binds_to_localhost_only():
    for name, svc in COMPOSE["services"].items():
        for port in svc.get("ports", []):
            assert str(port).startswith("127.0.0.1:"), f"{name} exposes {port}"


def test_no_secrets_committed_in_compose_or_realm():
    for name, svc in COMPOSE["services"].items():
        for k, v in (svc.get("environment") or {}).items():
            if "PASSWORD" in k:
                assert str(v).startswith("${"), f"{name}.{k} must come from lab/.env"
    text = (LAB / "keycloak" / "realm-saw.json").read_text()
    assert '"secret"' not in text and '"credentials"' not in text


def test_only_the_orchestrator_may_exchange_tokens():
    enabled = {
        cid
        for cid, c in CLIENTS.items()
        if c.get("attributes", {}).get("standard.token.exchange.enabled") == "true"
    }
    assert enabled == {"orchestrator"}


def test_orchestrator_is_confidential_and_has_no_service_account():
    o = CLIENTS["orchestrator"]
    assert o["publicClient"] is False and o["serviceAccountsEnabled"] is False


def test_resource_servers_cannot_obtain_tokens():
    for cid in ("mcp-matters", "mcp-idp"):
        c = CLIENTS[cid]
        assert not any(
            c[f]
            for f in (
                "standardFlowEnabled",
                "implicitFlowEnabled",
                "directAccessGrantsEnabled",
                "serviceAccountsEnabled",
            )
        )


def test_workloads_use_client_credentials_only():
    for cid in ("soc-analyst", "soc-executor"):
        c = CLIENTS[cid]
        assert c["serviceAccountsEnabled"] is True
        assert not any(
            c[f]
            for f in ("standardFlowEnabled", "implicitFlowEnabled", "directAccessGrantsEnabled")
        )


def test_audience_scopes_never_let_the_orchestrator_reach_identity_admin():
    assert labctl.AUDIENCE_SCOPES["mcp-idp"] == ["soc-executor"]
    assert "orchestrator" not in labctl.AUDIENCE_SCOPES["mcp-idp"]


def test_realm_has_no_custom_client_scopes():
    """Defining clientScopes in an import can replace Keycloak's built-ins (basic, roles)."""
    assert "clientScopes" not in REALM


def test_every_lab_user_has_exactly_one_role_from_the_policy():
    policy_roles = set(json.loads((ROOT / "policy" / "data.json").read_text())["roles"])
    for u in REALM["users"]:
        assert len(u["realmRoles"]) == 1 and u["realmRoles"][0] in policy_roles
    assert set(labctl.SERVICE_ACCOUNT_ROLES.values()) <= policy_roles


def test_postgres_host_port_is_not_the_default():
    ports = COMPOSE["services"]["postgres"]["ports"]
    assert ports == ["127.0.0.1:${LAB_POSTGRES_PORT:-15432}:5432"]


def test_preflight_detects_a_busy_port_and_accepts_a_free_one():
    import socket

    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.bind(("127.0.0.1", 0))
        s.listen()
        busy = s.getsockname()[1]
        assert labctl.port_free(busy) is False
    assert labctl.port_free(busy) is True  # released


def test_preflight_ignores_ports_the_lab_already_holds(monkeypatch, capsys):
    monkeypatch.setattr(labctl, "lab_ports", lambda: {"postgres": 1, "keycloak": 2, "opa": 3})
    monkeypatch.setattr(labctl, "_lab_published_ports", lambda: {1, 2, 3})
    assert labctl.cmd_preflight() == 0
    monkeypatch.setattr(labctl, "_lab_published_ports", lambda: set())
    monkeypatch.setattr(labctl, "port_free", lambda p: p != 1)
    assert labctl.cmd_preflight() == 1
    assert "LAB_POSTGRES_PORT" in capsys.readouterr().out


MCP_SERVICES = ("mcp-matters", "mcp-idp")


def test_mcp_servers_are_hardened_containers():
    for name in MCP_SERVICES:
        svc = COMPOSE["services"][name]
        assert svc["read_only"] is True
        assert svc["cap_drop"] == ["ALL"]
        assert "no-new-privileges:true" in svc["security_opt"]
        assert "mem_limit" in svc


def test_mcp_servers_verify_tokens_against_one_fixed_issuer():
    for name in MCP_SERVICES:
        env = COMPOSE["services"][name]["environment"]
        assert env["SAW_ISSUER"] == "http://localhost:8080/realms/saw"
        assert env["SAW_JWKS_URL"].startswith("http://keycloak:8080/realms/saw/")


def test_server_image_runs_as_non_root_with_hash_locked_wheels():
    df = (LAB / "servers.Dockerfile").read_text()
    assert "--require-hashes" in df and "--only-binary=:all:" in df
    assert "\nUSER 10001" in df


def test_every_locked_package_carries_hashes():
    lines = (LAB / "servers.lock.txt").read_text().splitlines()
    pkgs = [ln for ln in lines if ln and not ln.startswith((" ", "#"))]
    assert pkgs, "lock is empty"
    # Each requirement line ends with a continuation and is followed by at least one hash.
    for i, ln in enumerate(lines):
        if ln and not ln.startswith((" ", "#")):
            assert ln.rstrip().endswith("\\"), f"no hashes for: {ln}"
            assert "--hash=sha256:" in lines[i + 1], f"no hashes for: {ln}"


def test_keycloak_state_persists_in_a_named_volume():
    vols = COMPOSE["services"]["keycloak"]["volumes"]
    assert "kcdata:/opt/keycloak/data" in vols
    assert "kcdata" in COMPOSE["volumes"]
