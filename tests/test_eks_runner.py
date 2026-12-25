"""The in-cluster evaluation runner (M5e, incident #22): relay, Job, image and gate checks."""

from __future__ import annotations

import asyncio
import importlib.util
import json
import re
from pathlib import Path

import pytest
import yaml

ROOT = Path(__file__).resolve().parents[1]
LAB = ROOT / "lab"
JOB = yaml.safe_load((ROOT / "k8s" / "runner" / "job.yaml").read_text())
POD = JOB["spec"]["template"]["spec"]


def _load(name: str, as_name: str | None = None):
    spec = importlib.util.spec_from_file_location(as_name or name, LAB / f"{name}.py")
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


relay = _load("relay")


def container(name: str) -> dict:
    return next(c for c in POD["initContainers"] + POD["containers"] if c["name"] == name)


def job_routes() -> dict[int, tuple[str, int]]:
    spec = container("relay")["env"][0]["value"].replace("@PGPORT@", "15432")
    return relay.parse(spec)


# ------------------------------------------------------------------ relay


def test_parse_routes():
    assert relay.parse("8080=keycloak:8080, 18000=vllm.llm:8000") == {
        8080: ("keycloak", 8080),
        18000: ("vllm.llm", 8000),
    }


@pytest.mark.parametrize("bad", ["", "8080", "8080=keycloak", "x=keycloak:1", "1=a:1,1=b:2"])
def test_bad_routes_refused(bad):
    with pytest.raises(ValueError):
        relay.parse(bad)


def test_relay_copies_bytes_both_ways():
    async def scenario():
        async def echo(r, w):
            w.write(b"echo:" + await r.read(100))
            await w.drain()
            w.close()

        upstream = await asyncio.start_server(echo, "127.0.0.1", 0)
        up_port = upstream.sockets[0].getsockname()[1]
        servers = await relay.serve({0: ("127.0.0.1", up_port)})
        local_port = servers[0].sockets[0].getsockname()[1]
        r, w = await asyncio.open_connection("127.0.0.1", local_port)
        w.write(b"hello")
        await w.drain()
        w.write_eof()
        got = await asyncio.wait_for(r.read(100), 5)
        for s in [upstream, *servers]:
            s.close()
        return got

    assert asyncio.run(scenario()) == b"echo:hello"


def test_relay_listens_on_loopback_only():
    assert 'bind: str = "127.0.0.1"' in (LAB / "relay.py").read_text()


# ------------------------------------------------------------------ the Job


def test_routes_cover_every_address_the_tools_use():
    routes = job_routes()
    allow = json.loads((LAB / "mcp-allowlist.json").read_text())
    text = json.dumps(allow)
    tool_ports = {int(p) for p in re.findall(r"localhost:(\d+)", text)}
    lock = json.loads((ROOT / "k8s" / "eks.lock.json").read_text())
    needed = tool_ports | {8080, 8181, 15432, 8703, 8704, lock["local_port"]}
    assert needed <= set(routes)
    assert routes[lock["local_port"]] == ("vllm.llm.svc.cluster.local", 8000)


def test_no_route_to_the_fhir_store():
    assert all(host != "fhir" for host, _ in job_routes().values())


def test_local_check_relays_the_same_services():
    """make lab-runner-check uses the same routes, except the model (Docker Model Runner)."""
    make = (ROOT / "Makefile").read_text()
    line = next(x for x in make.splitlines() if x.startswith("RUNNER_RELAY ="))
    local = relay.parse(line.split("=", 1)[1].replace("$${LAB_POSTGRES_PORT:-15432}", "15432"))
    cluster = job_routes()
    lock = json.loads((ROOT / "k8s" / "eks.lock.json").read_text())
    del cluster[lock["local_port"]]
    assert local.pop(12434) == ("model-runner.docker.internal", 80)
    assert local == cluster


def test_job_meets_the_restricted_profile_and_has_no_api_access():
    assert POD["automountServiceAccountToken"] is False
    assert "serviceAccountName" not in POD
    assert POD["securityContext"]["runAsNonRoot"] is True
    assert POD["securityContext"]["seccompProfile"] == {"type": "RuntimeDefault"}
    for c in POD["initContainers"] + POD["containers"]:
        sc = c["securityContext"]
        assert sc["readOnlyRootFilesystem"] is True
        assert sc["allowPrivilegeEscalation"] is False
        assert sc["capabilities"]["drop"] == ["ALL"]
        assert c["image"] == "saw/lab-runner:local"
        assert "memory" in c["resources"]["limits"]


def test_job_runs_once_with_a_deadline():
    assert JOB["spec"]["backoffLimit"] == 0
    assert JOB["spec"]["activeDeadlineSeconds"] <= 7200
    assert POD["restartPolicy"] == "Never"
    assert container("relay")["restartPolicy"] == "Always"  # a native sidecar


def test_runner_reaches_postgres_and_reads_secrets_from_a_secret():
    labels = JOB["spec"]["template"]["metadata"]["labels"]
    assert labels["saw.lab/db-client"] == "true"
    env = {e["name"]: e.get("value") for e in container("runner")["env"]}
    assert env["SAW_LAB_TARGET"] == "eks" and env["SAW_IN_CLUSTER"] == "1"
    secrets = next(v for v in POD["volumes"] if v["name"] == "secrets")
    assert secrets["secret"]["secretName"] == "saw-runner"
    assert env["SAW_ENV_FILE"].startswith("/run/saw/secrets/")
    assert env["SAW_SECRETS_FILE"].startswith("/run/saw/secrets/")
    assert "python lab/gate.py --approve" in " ".join(container("runner")["command"])


# ------------------------------------------------------------------ the image


def test_runner_image_installs_only_hashed_wheels_and_holds_no_secrets():
    df = (LAB / "runner.Dockerfile").read_text()
    assert "--require-hashes --only-binary=:all: -r /tmp/runner.lock.txt" in df
    assert "USER 10001" in df
    assert ".env" not in re.sub(r"#.*", "", df)
    ignored = (ROOT / ".dockerignore").read_text().splitlines()
    for path in ("lab/.env", "lab/.secrets.json", "lab/.secrets-eks.json", "lab/out"):
        assert path in ignored


def _pins(name: str) -> dict[str, str]:
    text = (LAB / name).read_text()
    return dict(re.findall(r"^([a-z0-9][a-z0-9._-]*)==(\S+)", text, re.M))


def test_runner_lock_pins_the_orchestrator_with_hashes():
    lock = (LAB / "runner.lock.txt").read_text()
    for pkg in ("langgraph==1.3.5", "langgraph-checkpoint-postgres==3.3.0"):
        assert pkg in lock
    assert lock.count("--hash=sha256:") > 50


def test_runner_and_servers_use_the_same_versions():
    """The runner imports the servers' code: every package both images install matches."""
    servers, runner = _pins("servers.lock.txt"), _pins("runner.lock.txt")
    assert set(servers) <= set(runner)
    assert {k: v for k, v in runner.items() if k in servers} == servers


# ------------------------------------------------------------------ gate and target in the runner


@pytest.fixture
def in_cluster(monkeypatch, tmp_path):
    monkeypatch.setenv("SAW_LAB_TARGET", "eks")
    monkeypatch.setenv("SAW_IN_CLUSTER", "1")
    monkeypatch.setenv("SAW_COMMIT", "a" * 40)
    record = tmp_path / "deploy.json"
    monkeypatch.setenv("SAW_DEPLOY_RECORD", str(record))
    return record


def test_in_cluster_gate_requires_the_runner_and_deployment_to_match(in_cluster):
    lab_gate = _load("gate", "lab_gate_runner")
    assert "no deploy record" in lab_gate.deployed_from_this_commit()
    in_cluster.write_text(json.dumps({"commit": "b" * 40}))
    assert "is not the runner's" in lab_gate.deployed_from_this_commit()
    in_cluster.write_text(json.dumps({"commit": "a" * 40}))
    assert lab_gate.deployed_from_this_commit() is None


def test_in_cluster_target(in_cluster, monkeypatch):
    target = _load("target", "target_runner")
    assert target.in_cluster()
    assert target.kill_engaged() is False  # checked by scripts/eks-gate.sh; no kubectl here
    monkeypatch.setenv("SAW_SECRETS_FILE", "/run/saw/secrets/secrets-eks.json")
    assert str(target.secrets_file()) == "/run/saw/secrets/secrets-eks.json"
    monkeypatch.setenv("SAW_IN_CLUSTER", "0")
    assert not target.in_cluster()


def test_gate_file_can_be_redirected_only_for_eks(monkeypatch, tmp_path):
    from saw import gate

    monkeypatch.setenv("SAW_GATE_EKS_FILE", str(tmp_path / "g.json"))
    assert gate.gate_file("eks") == tmp_path / "g.json"
    assert gate.gate_file("local").name == "gate.json"


def test_eks_gate_script_checks_before_it_spends_and_cleans_up():
    s = (ROOT / "scripts" / "eks-gate.sh").read_text()
    order = [
        s.index("Uncommitted changes"),
        s.index("The deployment is not this commit"),
        s.index("The running server image is not the deploy record's"),
        s.index("The kill switch is engaged"),
        s.index("docker buildx build"),
    ]
    assert order == sorted(order)
    assert "delete secret saw-runner" in s and "delete job" in s
    assert "saw/lab-runner" in (ROOT / "scripts" / "eks-down.sh").read_text()


def test_eks_gate_never_waits_on_the_log_stream():
    """Incident #23: a pipeline from `kubectl logs -f` never ends once the runner goes quiet."""
    s = (ROOT / "scripts" / "eks-gate.sh").read_text()
    loop = s[s.index("wait_for_code() {") : s.index("5. collect")]
    follow = [ln for ln in loop.splitlines() if "logs -f" in ln and not ln.lstrip().startswith("#")]
    assert len(follow) == 1
    assert follow[0].rstrip().endswith("&")  # in the background, never piped into a reader
    assert 'kill "$lp"' in loop
    assert "wait_for_code 24" in loop  # after the summary the exit code is polled, with a limit


def test_eks_gate_record_names_the_script_that_wrote_it():
    text = (LAB / "gate.py").read_text()
    assert "scripts/eks-gate.sh (the gate as a Job in the cluster)" in text
