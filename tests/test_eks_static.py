"""The lab on EKS (M5e, ADR 0021): the manifests keep the local lab's guarantees.

Checked in CI without a cluster: k8s/saw against lab/compose.yaml and lab/images.lock.json.
"""

from __future__ import annotations

import importlib.util
import json
from pathlib import Path

import pytest
import yaml

ROOT = Path(__file__).resolve().parents[1]
LAB = ROOT / "lab"
K8S = ROOT / "k8s" / "saw"
COMPOSE = yaml.safe_load((LAB / "compose.yaml").read_text())
LOCK = json.loads((LAB / "images.lock.json").read_text())


def _load(name: str):
    spec = importlib.util.spec_from_file_location(name, LAB / f"{name}.py")
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


target = _load("target")


def docs() -> list[dict]:
    out = []
    for f in sorted(K8S.glob("*.yaml")):
        if f.name == "kustomization.yaml":
            continue
        out += [d for d in yaml.safe_load_all(f.read_text()) if d]
    return out


def of_kind(kind: str) -> dict[str, dict]:
    return {d["metadata"]["name"]: d for d in docs() if d["kind"] == kind}


DEPLOYS = of_kind("Deployment")
POLICIES = of_kind("NetworkPolicy")
SERVERS = {
    n: d
    for n, d in DEPLOYS.items()
    if d["spec"]["template"]["spec"]["containers"][0]["image"] == target.SERVER_IMAGE_PLACEHOLDER
}


def container(name: str, which: str | None = None) -> dict:
    cs = DEPLOYS[name]["spec"]["template"]["spec"]["containers"]
    return next(c for c in cs if which is None or c["name"] == which)


def env(c: dict) -> dict[str, dict]:
    return {e["name"]: e for e in c.get("env", [])}


def test_kustomization_lists_every_file():
    k = yaml.safe_load((K8S / "kustomization.yaml").read_text())
    files = {f.name for f in K8S.glob("*.yaml")} - {"kustomization.yaml"}
    assert set(k["resources"]) == files
    assert k["namespace"] == "saw"


def test_same_services_as_the_local_lab():
    assert set(DEPLOYS) == set(COMPOSE["services"])
    assert set(of_kind("Service")) == set(COMPOSE["services"])


def test_third_party_images_pinned_as_locked_and_servers_use_the_placeholder():
    assert target.check_manifest_pins(LOCK["images"]) == []
    assert len(SERVERS) == 7


def test_server_commands_and_public_urls_match_compose():
    for name in SERVERS:
        svc = COMPOSE["services"][name]
        c = container(name, "server")
        if "entrypoint" in svc:
            assert c["command"] == svc["entrypoint"] and c["args"] == []
        else:
            assert c["args"] == svc["command"] and "command" not in c
        e = env(c)
        for key, value in svc["environment"].items():
            if "${" in str(value):
                continue  # secrets: checked below
            assert e[key]["value"] == str(value), f"{name}.{key}"


def test_secrets_only_from_the_secret():
    for name, d in DEPLOYS.items():
        for c in d["spec"]["template"]["spec"]["containers"]:
            for e in c.get("env", []):
                if "PASSWORD" in e["name"] or "SECRET" in e["name"]:
                    assert e["valueFrom"]["secretKeyRef"]["name"] == "saw-env", (
                        f"{name}.{e['name']}"
                    )
                if e["name"] == "SAW_DSN":
                    assert "$(POSTGRES_PASSWORD)" in e["value"]


def test_servers_are_hardened_as_in_compose():
    for name in SERVERS:
        pod = DEPLOYS[name]["spec"]["template"]["spec"]
        assert pod["securityContext"]["runAsNonRoot"] is True
        assert pod["automountServiceAccountToken"] is False
        for c in pod["containers"]:
            sc = c["securityContext"]
            assert sc["readOnlyRootFilesystem"] is True
            assert sc["allowPrivilegeEscalation"] is False
            assert sc["capabilities"]["drop"] == ["ALL"]
            assert "memory" in c["resources"]["limits"]


# Keycloak's dev mode rewrites its own classes at start (.trivyignore.yaml, ADR 0021).
WRITABLE_ROOT = {"keycloak"}


def test_every_pod_meets_the_restricted_profile():
    ns = yaml.safe_load((K8S / "namespace.yaml").read_text())
    assert ns["metadata"]["labels"]["pod-security.kubernetes.io/enforce"] == "restricted"
    for name, d in DEPLOYS.items():
        pod = d["spec"]["template"]["spec"]
        assert pod["securityContext"]["runAsNonRoot"] is True, name
        assert pod["securityContext"]["seccompProfile"] == {"type": "RuntimeDefault"}, name
        for c in pod["containers"]:
            sc = c["securityContext"]
            assert sc["allowPrivilegeEscalation"] is False, name
            assert sc["capabilities"]["drop"] == ["ALL"], name
            assert bool(sc.get("readOnlyRootFilesystem")) is (name not in WRITABLE_ROOT), name


def test_the_only_trivy_exception_is_keycloaks_writable_root():
    ignores = yaml.safe_load((ROOT / ".trivyignore.yaml").read_text())
    assert set(ignores) == {"misconfigurations"}
    (only,) = ignores["misconfigurations"]
    assert only["id"] == "KSV-0014" and only["paths"] == ["k8s/saw/keycloak.yaml"]
    assert only["statement"].strip()
    assert yaml.safe_load((ROOT / "trivy.yaml").read_text())["ignorefile"] == ".trivyignore.yaml"


def test_no_pod_gets_a_service_account_token():
    for name, d in DEPLOYS.items():
        assert d["spec"]["template"]["spec"]["automountServiceAccountToken"] is False, name


def test_kill_switch_read_only_for_the_server_writable_only_by_the_sidecar():
    server, sidecar = container("mcp-idp", "server"), container("mcp-idp", "killswitch")
    assert env(server)["SAW_KILL_SWITCH"]["value"] == target.KILL_FILE
    mount = next(m for m in server["volumeMounts"] if m["name"] == "killswitch")
    assert mount["readOnly"] is True
    assert not next(m for m in sidecar["volumeMounts"] if m["name"] == "killswitch").get("readOnly")
    assert "ports" not in sidecar  # nothing can reach it except kubectl exec
    for name in SERVERS:
        if name != "mcp-idp":
            assert len(DEPLOYS[name]["spec"]["template"]["spec"]["containers"]) == 1


def pod_labels(name: str) -> dict:
    return DEPLOYS[name]["spec"]["template"]["metadata"]["labels"]


def selects(policy: dict, labels: dict) -> bool:
    sel = policy["spec"]["podSelector"]
    if any(labels.get(k) != v for k, v in sel.get("matchLabels", {}).items()):
        return False
    for ex in sel.get("matchExpressions", []):
        assert ex["operator"] == "NotIn"
        if labels.get(ex["key"]) in ex["values"]:
            return False
    return True


def test_every_pod_has_exactly_one_ingress_policy():
    """Policies add up: a second, broader policy would silently undo a narrow one."""
    for name in DEPLOYS:
        ingress = [p for p in POLICIES.values() if "Ingress" in p["spec"]["policyTypes"]]
        hits = [p["metadata"]["name"] for p in ingress if selects(p, pod_labels(name))]
        assert len(hits) == 1, f"{name}: {hits}"


def test_fhir_store_only_from_the_fhir_server_and_reaches_nothing():
    p = POLICIES["fhir-only-from-mcp-fhir"]
    assert set(p["spec"]["policyTypes"]) == {"Ingress", "Egress"}
    assert p["spec"]["egress"] == []
    (rule,) = p["spec"]["ingress"]
    assert rule["from"] == [{"podSelector": {"matchLabels": {"app": "mcp-fhir"}}}]
    only = {"spec": {"podSelector": rule["from"][0]["podSelector"]}}
    allowed = [n for n in DEPLOYS if selects(only, pod_labels(n))]
    assert allowed == ["mcp-fhir"]


def test_postgres_only_from_the_servers():
    (rule,) = POLICIES["postgres-only-from-servers"]["spec"]["ingress"]
    sel = rule["from"][0]["podSelector"]["matchLabels"]
    clients = sorted(n for n in DEPLOYS if all(pod_labels(n).get(k) == v for k, v in sel.items()))
    assert clients == sorted(SERVERS)


def test_opa_skips_the_configmap_volumes_hidden_copies():
    """Incident #20: a ConfigMap volume also holds each file under ..data and ..<timestamp>."""
    args = container("opa")["args"]
    assert "--ignore=.*" in args and "--ignore=*_test.rego" in args
    assert args[-1] == "/policy"


def test_no_forward_to_the_fhir_store():
    script = (ROOT / "scripts" / "eks-forward.sh").read_text()
    assert "saw fhir " not in script
    assert "--address 127.0.0.1" in script


def test_eks_lock_and_gate_fingerprint():
    from saw import gate

    lock = target.eks_lock()
    assert {"serving", "model", "revision", "served_model_name", "local_port"} <= set(lock)
    assert len(lock["revision"]) == 40
    assert gate.fingerprint("eks") != gate.fingerprint("local")
    assert gate.gate_file("eks").name == "gate-eks.json"


@pytest.mark.parametrize(
    ("value", "url", "model"),
    [
        (None, "http://localhost:12434/engines/v1", "ai/qwen2.5"),
        ("eks", "http://localhost:18000/v1", "qwen2.5-7b-instruct"),
    ],
)
def test_target_switches_model_and_secrets(monkeypatch, value, url, model):
    if value is None:
        monkeypatch.delenv("SAW_LAB_TARGET", raising=False)
    else:
        monkeypatch.setenv("SAW_LAB_TARGET", value)
    assert target.llm_defaults() == (url, model)
    assert target.secrets_file().name == (".secrets-eks.json" if value else ".secrets.json")


def test_unknown_target_refused(monkeypatch):
    monkeypatch.setenv("SAW_LAB_TARGET", "prod")
    with pytest.raises(SystemExit):
        target.name()


def test_eks_secrets_file_is_ignored_by_git():
    assert "lab/.secrets-eks.json" in (ROOT / ".gitignore").read_text().splitlines()
