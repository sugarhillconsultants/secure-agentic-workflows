"""Where the lab runs: on this machine under Docker Compose (the default), or on EKS (M5e).

    export SAW_LAB_TARGET=eks     the lab CLIs talk to the EKS deployment instead

On EKS the lab's services run in the `saw` namespace of the self-hosted-llm-platform cluster,
reached through `scripts/eks-forward.sh` on the same localhost ports, and the model is the
platform's vLLM (pinned in k8s/eks.lock.json). The CLIs are unchanged; the few operations that
touch the runtime itself (the kill switch, stopping OPA, checking pins) go through this module.
"""

from __future__ import annotations

import json
import os
import re
import shutil
import subprocess
import time
from pathlib import Path

LAB = Path(__file__).resolve().parent
ROOT = LAB.parent
NAMESPACE = "saw"
EKS_LOCK_FILE = ROOT / "k8s" / "eks.lock.json"
MANIFESTS = ROOT / "k8s" / "saw"
# The server image is built from this checkout by scripts/eks-deploy.sh and filled in at deploy
# time (pinned by digest); this is the stand-in the manifests carry.
SERVER_IMAGE_PLACEHOLDER = "saw/mcp-servers:local"
KILL_FILE = "/run/saw/killswitch/ENGAGED"


def name() -> str:
    t = os.environ.get("SAW_LAB_TARGET", "local").strip().lower() or "local"
    if t not in ("local", "eks"):
        raise SystemExit(f"SAW_LAB_TARGET={t!r}: use local or eks")
    return t


def is_eks() -> bool:
    return name() == "eks"


def eks_lock() -> dict:
    return json.loads(EKS_LOCK_FILE.read_text())


def llm_defaults() -> tuple[str, str]:
    """(URL, model name) the workflows use unless SAW_LLM_URL / SAW_LLM_MODEL say otherwise."""
    if is_eks():
        lock = eks_lock()
        return f"http://localhost:{lock['local_port']}/v1", lock["served_model_name"]
    return "http://localhost:12434/engines/v1", "ai/qwen2.5"


def in_cluster() -> bool:
    """True inside the in-cluster evaluation runner (k8s/runner/job.yaml, incident #22)."""
    return is_eks() and os.environ.get("SAW_IN_CLUSTER") == "1"


def secrets_file() -> Path:
    # Separate files: bootstrapping the EKS Keycloak must not overwrite the local lab's secrets.
    # The in-cluster runner reads them from a mounted Secret (SAW_SECRETS_FILE).
    if os.environ.get("SAW_SECRETS_FILE"):
        return Path(os.environ["SAW_SECRETS_FILE"])
    return LAB / (".secrets-eks.json" if is_eks() else ".secrets.json")


# ------------------------------------------------------------------ kubectl


def kubectl(*args: str, check: bool = True, timeout: float = 120) -> subprocess.CompletedProcess:
    if not shutil.which("kubectl"):
        raise RuntimeError("kubectl not found")
    return subprocess.run(  # noqa: S603
        ["kubectl", "-n", NAMESPACE, *args],  # noqa: S607
        capture_output=True,
        text=True,
        check=check,
        timeout=timeout,
    )


def exec_in(deploy: str, container: str, *cmd: str, check: bool = True):
    return kubectl("exec", f"deploy/{deploy}", "-c", container, "--", *cmd, check=check)


# ------------------------------------------------------------------ kill switch


def kill_path_local() -> Path:
    return LAB / "killswitch" / "ENGAGED"


def kill_engage() -> None:
    """Locally: a file in lab/killswitch, bind-mounted read-only into the containment server.
    On EKS: a file in a volume the containment server mounts read-only; only the `killswitch`
    sidecar can write it, and only someone allowed to `kubectl exec` can reach the sidecar."""
    if is_eks():
        exec_in("mcp-idp", "killswitch", "touch", KILL_FILE)
    else:
        kill_path_local().touch()


def kill_release() -> None:
    if is_eks():
        exec_in("mcp-idp", "killswitch", "rm", "-f", KILL_FILE)
    else:
        kill_path_local().unlink(missing_ok=True)


def kill_engaged() -> bool:
    if in_cluster():
        # The runner has no kubectl and no API access by design. scripts/eks-gate.sh checks the
        # switch is released before it starts the Job; engaged mid-run, containment is refused
        # and the evaluation records that.
        return False
    if is_eks():
        probe = exec_in("mcp-idp", "killswitch", "test", "-e", KILL_FILE, check=False)
        return probe.returncode == 0
    return kill_path_local().exists()


# ------------------------------------------------------------------ OPA outage (validation case 8)


def opa_stop() -> None:
    if is_eks():
        kubectl("scale", "deploy/opa", "--replicas=0")
        kubectl("wait", "--for=delete", "pod", "-l", "app=opa", "--timeout=60s", check=False)
    else:
        subprocess.run([*compose(), "stop", "opa"], check=True, capture_output=True)  # noqa: S603


def opa_start() -> None:
    if is_eks():
        kubectl("scale", "deploy/opa", "--replicas=1")
        kubectl("rollout", "status", "deploy/opa", "--timeout=120s")
        time.sleep(2)  # the port-forward reconnects to the new pod
    else:
        subprocess.run(  # noqa: S603
            [*compose(), "up", "-d", "--force-recreate", "--no-deps", "--wait", "opa"],
            check=True,
            capture_output=True,
        )


def compose() -> list[str]:
    return ["docker", "compose", "-f", str(LAB / "compose.yaml"), "--env-file", str(LAB / ".env")]


# ------------------------------------------------------------------ pins


IMAGE_LINE = re.compile(r"^\s*image:\s*(\S+)\s*$", re.M)


def manifest_images() -> list[str]:
    return [
        m.group(1)
        for f in sorted(MANIFESTS.glob("*.yaml"))
        for m in IMAGE_LINE.finditer(f.read_text())
    ]


def check_manifest_pins(lock_images: dict[str, str]) -> list[str]:
    """Every third-party image in k8s/saw is pinned by the same digest as lab/images.lock.json."""
    problems = []
    for ref in sorted(set(manifest_images())):
        if ref == SERVER_IMAGE_PLACEHOLDER:
            continue
        if "@sha256:" not in ref:
            problems.append(f"{ref}: not pinned by digest")
            continue
        image, digest = ref.split("@", 1)
        if lock_images.get(image) != digest:
            problems.append(f"{ref}: digest differs from lab/images.lock.json")
    return problems


def check_deployed_pins(lock_images: dict[str, str]) -> list[str]:
    """What is running in the namespace: third-party images as locked, the server image pinned
    by digest in this account's ECR, and the served model as in k8s/eks.lock.json."""
    out = json.loads(kubectl("get", "deploy", "-o", "json").stdout)
    problems = []
    for d in out["items"]:
        for c in d["spec"]["template"]["spec"]["containers"]:
            ref = c["image"]
            if "@sha256:" not in ref:
                problems.append(f"{d['metadata']['name']}/{c['name']}: {ref} not pinned by digest")
            elif ".dkr.ecr." in ref:
                if not ref.split("@")[0].endswith("/saw/mcp-servers"):
                    problems.append(f"{ref}: unexpected ECR image")
            elif lock_images.get(ref.split("@")[0]) != ref.split("@")[1]:
                problems.append(f"{ref}: digest differs from lab/images.lock.json")
    return problems


def served_model_problems(models: list[str]) -> list[str]:
    want = eks_lock()["served_model_name"]
    return [] if want in models else [f"vLLM serves {models}, not {want}"]


# ------------------------------------------------------------------ network isolation (EKS only)


def can_reach(deploy: str, container: str, url: str) -> bool:
    """Whether a pod can open `url` (any HTTP answer counts) within 5 seconds."""
    code = (
        "import sys, urllib.request, urllib.error\n"
        "try:\n"
        f"    urllib.request.urlopen({url!r}, timeout=5)\n"
        "except urllib.error.HTTPError:\n"
        "    pass\n"
        "except Exception:\n"
        "    sys.exit(1)\n"
    )
    return exec_in(deploy, container, "python", "-c", code, check=False).returncode == 0
