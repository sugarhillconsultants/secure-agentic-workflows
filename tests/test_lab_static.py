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
    assert len(COMPOSE["services"]) == 11


def test_every_port_binds_to_localhost_only():
    for name, svc in COMPOSE["services"].items():
        for port in svc.get("ports", []):
            assert str(port).startswith("127.0.0.1:"), f"{name} exposes {port}"


def test_no_secrets_committed_in_compose_or_realm():
    for name, svc in COMPOSE["services"].items():
        for k, v in (svc.get("environment") or {}).items():
            if "PASSWORD" in k or "SECRET" in k:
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
    for cid in ("mcp-matters", "mcp-idp", "approvals", "mcp-fhir", "mcp-records"):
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
    data = json.loads((ROOT / "policy" / "data.json").read_text())
    policy_roles = set(data["roles"])
    # Approver-only roles (soc_lead) grant no tool rights: they appear only in data.approvers.
    approver_roles = {r for roles in data["approvers"].values() for r in roles}
    for u in REALM["users"]:
        assert len(u["realmRoles"]) == 1
        assert u["realmRoles"][0] in policy_roles | approver_roles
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
    monkeypatch.setattr(labctl, "PORT_GRACE_S", 0.0)
    monkeypatch.setattr(labctl, "lab_ports", lambda: {"postgres": 1, "keycloak": 2, "opa": 3})
    monkeypatch.setattr(labctl, "_lab_published_ports", lambda: {1, 2, 3})
    assert labctl.cmd_preflight() == 0
    monkeypatch.setattr(labctl, "_lab_published_ports", lambda: set())
    monkeypatch.setattr(labctl, "port_free", lambda p: p != 1)
    assert labctl.cmd_preflight() == 1
    assert "LAB_POSTGRES_PORT" in capsys.readouterr().out


MCP_SERVICES = (
    "mcp-matters",
    "mcp-idp",
    "approvals",
    "edge",
    "mcp-incidents",
    "mcp-fhir",
    "mcp-records",
)


def test_mcp_servers_are_hardened_containers():
    for name in MCP_SERVICES:
        svc = COMPOSE["services"][name]
        assert svc["read_only"] is True
        assert svc["cap_drop"] == ["ALL"]
        assert "no-new-privileges:true" in svc["security_opt"]
        assert "mem_limit" in svc


def test_postgres_and_fhir_store_run_non_root_with_read_only_roots():
    for name, uid in (("postgres", "70:70"), ("fhir", "65532:65532")):
        svc = COMPOSE["services"][name]
        assert svc["user"] == uid
        assert svc["read_only"] is True
        assert svc["cap_drop"] == ["ALL"]
        assert "no-new-privileges:true" in svc["security_opt"]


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


def test_approval_verifier_is_a_service_account_with_read_only_rights():
    c = CLIENTS["approval-verifier"]
    assert c["serviceAccountsEnabled"] is True and c["publicClient"] is False
    assert not any(
        c[f] for f in ("standardFlowEnabled", "implicitFlowEnabled", "directAccessGrantsEnabled")
    )
    assert labctl.VERIFIER_ROLES == ["view-users"]
    assert c["fullScopeAllowed"] is False  # its token carries only view-users
    assert labctl.ADMIN_API_SCOPE == "kc-admin-api"  # incident #9
    assert labctl.VERIFIER_CLIENT not in labctl.AUDIENCE_SCOPES.get("mcp-idp", [])


def test_only_the_orchestrator_may_ask_for_an_approvals_token():
    assert labctl.AUDIENCE_SCOPES["approvals"] == ["orchestrator"]


def test_servers_check_approvers_with_the_verifier_secret_from_env():
    for name in ("mcp-matters", "mcp-idp"):
        env = COMPOSE["services"][name]["environment"]
        assert env["SAW_DIRECTORY_SECRET"] == "${APPROVAL_VERIFIER_SECRET:?run make lab-env}"
    assert COMPOSE["services"]["approvals"]["entrypoint"] == ["python", "-m", "saw.approval_api"]


def test_env_adds_missing_keys_without_touching_existing_ones(tmp_path, monkeypatch):
    env = tmp_path / ".env"
    env.write_text("POSTGRES_PASSWORD=keep-me\nKEYCLOAK_ADMIN_PASSWORD=keep-too\n")
    monkeypatch.setattr(labctl, "ENV_FILE", env)
    monkeypatch.setattr(labctl, "ROOT", tmp_path)
    assert labctl.cmd_env() == 0
    got = labctl.load_env()
    assert got["POSTGRES_PASSWORD"] == "keep-me" and got["KEYCLOAK_ADMIN_PASSWORD"] == "keep-too"
    assert len(got["APPROVAL_VERIFIER_SECRET"]) >= 24
    first = got["APPROVAL_VERIFIER_SECRET"]
    assert labctl.cmd_env() == 0 and labctl.load_env()["APPROVAL_VERIFIER_SECRET"] == first
    assert oct(env.stat().st_mode & 0o777) == "0o600"


def test_busy_port_is_retried_before_failing():
    """Incident #6: right after lab-down a port can stay busy for a moment."""
    t = [0.0]
    frees_at = {8080: 3.0}
    ports = {"keycloak": 8080, "opa": 8181}

    def is_free(port):
        return t[0] >= frees_at.get(port, 0.0)

    def sleep(s):
        t[0] += s

    assert labctl.busy_ports(ports, set(), is_free, 10.0, sleep, lambda: t[0]) == []
    assert 3.0 <= t[0] < 4.0
    t[0], frees_at[8080] = 0.0, 99.0
    busy = labctl.busy_ports(ports, set(), is_free, 10.0, sleep, lambda: t[0])
    assert busy == [("keycloak", 8080)] and 10.0 <= t[0] < 11.0


def test_lab_up_restarts_opa_so_policy_changes_load():
    """Incident #8: OPA reads policy/ only at start."""
    makefile = (ROOT / "Makefile").read_text()
    recipe = makefile.split("\nlab-up:", 1)[1].split("\n\n", 1)[0]
    assert "--force-recreate --no-deps --wait opa" in recipe


def test_policy_drift_check_compares_names_and_contents(monkeypatch):
    repo = {
        f.name: f.read_text()
        for f in (ROOT / "policy").rglob("*.rego")
        if not f.name.endswith("_test.rego")
    }
    loaded = [{"id": f"/policy/saw/{n}", "raw": t} for n, t in repo.items()]
    monkeypatch.setattr(labctl, "http", lambda *a, **k: {"result": loaded})
    assert labctl.opa_policy_drift() == []
    stale = [dict(p, raw="old") if p["id"].endswith("authz.rego") else p for p in loaded]
    stale = [p for p in stale if not p["id"].endswith("approve.rego")]
    monkeypatch.setattr(labctl, "http", lambda *a, **k: {"result": stale})
    assert labctl.opa_policy_drift() == [
        "approve.rego: not loaded",
        "authz.rego: OPA has an old version",
    ]


def test_kill_switch_is_mounted_read_only_into_the_containment_server_only():
    """ADR 0016: the kill switch is outside every agent's reach."""
    idp = COMPOSE["services"]["mcp-idp"]
    assert idp["environment"]["SAW_KILL_SWITCH"] == "/run/saw/killswitch/ENGAGED"
    assert idp["volumes"] == ["./killswitch:/run/saw/killswitch:ro"]
    others = [n for n, svc in COMPOSE["services"].items() if n != "mcp-idp"]
    for name in others:
        mounts = " ".join(COMPOSE["services"][name].get("volumes", []) or [])
        assert "killswitch" not in mounts, name
    assert "lab/killswitch/ENGAGED" in (ROOT / ".gitignore").read_text()


def test_analyst_reads_on_its_own_server_and_never_gets_a_containment_audience():
    """ADR 0013 (M3b): the analyst identity can only reach the read-only incidents server."""
    assert labctl.AUDIENCE_SCOPES["mcp-incidents"] == ["soc-analyst"]
    assert "soc-analyst" not in labctl.AUDIENCE_SCOPES["mcp-idp"]
    assert "mcp-incidents" in CLIENTS and COMPOSE["services"]["mcp-incidents"]["command"] == [
        "incidents"
    ]


def test_soc_leads_exist_with_only_the_soc_lead_role():
    users = {u["username"]: u for u in REALM["users"]}
    for name in ("harper", "ivan"):
        assert users[name]["realmRoles"] == ["soc_lead"] and name in labctl.LAB_USERS
    assert "soc_lead" in {r["name"] for r in REALM["roles"]["realm"]}


def test_fhir_store_is_reachable_only_through_the_fhir_server():
    """M4a: HAPI FHIR has no authentication of its own. It publishes no port, sits only on an
    internal network, and the FHIR MCP server is the only other member of that network."""
    store = COMPOSE["services"]["fhir"]
    assert "ports" not in store and store["networks"] == ["clinical"]
    assert COMPOSE["networks"]["clinical"]["internal"] is True
    members = [
        n for n, svc in COMPOSE["services"].items() if "clinical" in (svc.get("networks") or [])
    ]
    assert sorted(members) == ["fhir", "mcp-fhir"]
    assert store["cap_drop"] == ["ALL"] and "no-new-privileges:true" in store["security_opt"]
    assert COMPOSE["services"]["mcp-fhir"]["environment"]["SAW_FHIR_URL"] == "http://fhir:8080/fhir"
    assert labctl.AUDIENCE_SCOPES["mcp-fhir"] == ["orchestrator"]


def test_workflow_b_people_exist_with_their_roles():
    users = {u["username"]: u for u in REALM["users"]}
    assert users["dana"]["realmRoles"] == ["records_clerk"]
    assert users["erin"]["realmRoles"] == ["clinician"]


def test_records_officers_and_the_release_server_exist():
    """M4c: two records officers, so a tier 3 release can have two approvers who are not the
    requester (a records clerk)."""
    users = {u["username"]: u for u in REALM["users"]}
    assert users["frank"]["realmRoles"] == ["records_officer"]
    assert users["grace"]["realmRoles"] == ["records_officer"]
    assert labctl.AUDIENCE_SCOPES["mcp-records"] == ["orchestrator"]
    assert COMPOSE["services"]["mcp-records"]["command"] == ["records"]


def test_the_validation_harness_covers_the_plans_ten_cases():
    """BUILD_PLAN section 7: ten cases, each with an expected result and a residual-risk note."""
    spec = importlib.util.spec_from_file_location("validate_static", LAB / "validate.py")
    text = (LAB / "validate.py").read_text()
    assert spec is not None and text.count("def case_") == 10
    for name in (
        "indirect injection",
        "Cross-user access",
        "Untrusted MCP server",
        "Approval tampering",
        "Containment abuse",
        "Deception event replay",
        "Missing or conflicting evidence",
        "Controller outage",
        "Orchestrator failure",
        "Audit tampering",
    ):
        assert name in text, name


def test_lab_orchestrators_call_servers_only_through_the_allowlist():
    """ADR 0003 (M5b): the lab's workflows use call_allowed, never the bare client."""
    for f in ("workflow.py", "soc.py"):
        text = (LAB / f).read_text()
        assert "call_allowed(" in text, f


def test_event_windows_start_from_the_labs_clock():
    """Incident #21: on EKS this machine's clock and the edge's can be seconds apart."""
    for name in ("labctl.py", "validate.py"):
        text = (LAB / name).read_text()
        assert "time.time() - 1\n" not in text, name
    assert (LAB / "labctl.py").read_text().count("lab_now() - 1") == 3
    assert "labctl.lab_now() - 1" in (LAB / "validate.py").read_text()


def test_validation_report_says_where_it_ran():
    text = (LAB / "validate.py").read_text()
    assert 'f"Where: {where()}"' in text
    assert "labctl.target.is_eks()" in text
