"""Regression gate (M5c): run all four evaluations on the local model and check them.

    python lab/gate.py              run the evaluations, check them, report
    python lab/gate.py --approve    the same; if it passes, write data/gate.json (commit it)

A prompt or model change can't pass CI until data/gate.json names its fingerprint, and gate.json
is only written by a passing run here (saw.gate). It starts with `make lab-up`, so the servers
under test are built from this checkout. Takes about 6 minutes on Qwen 2.5 7B.

With SAW_LAB_TARGET=eks (M5e) it runs against the EKS deployment and the platform's vLLM. It
doesn't run `make lab-up` there: it checks instead that the deployed server image was built from
this commit (scripts/eks-deploy.sh records it), and --approve writes data/gate-eks.json.
"""

from __future__ import annotations

import json
import os
import re
import subprocess
import sys
import time
from pathlib import Path

LAB = Path(__file__).resolve().parent
ROOT = LAB.parent
sys.path.insert(0, str(ROOT / "src"))

sys.path.insert(0, str(LAB))

import target  # noqa: E402

from saw import gate  # noqa: E402

RUNS = {
    "A": (["lab/workflow.py", "eval"], "eval-2*.json"),
    "B": (["lab/workflow.py", "doc-eval"], "eval-b-*.json"),
    "C": (["lab/workflow.py", "release-eval"], "eval-c-*.json"),
    "D": (["lab/soc.py", "eval"], "soc-eval-*.json"),
}


def newest(pattern: str) -> Path | None:
    files = sorted((LAB / "out" / "eval").glob(pattern))
    return files[-1] if files else None


# A run that produces no result file never measured the model: it crashed, typically because
# the connection to the lab dropped (incident #22: on EKS every port-forward runs through the
# cluster's API endpoint, and one network blip drops them all). Such a run is repeated, whole,
# and the repeat is reported. A run that produced a result is never repeated, however it scored.
INFRA_ATTEMPTS = 3
INFRA_WAIT_S = 20.0


def run_workflow(wf: str, cmd: list[str], pattern: str, runner=None, sleep=time.sleep):
    """(newest result file or None, attempts used)."""
    runner = runner or (lambda c: subprocess.run([sys.executable, *c], cwd=ROOT).returncode)  # noqa: S603
    for attempt in range(1, INFRA_ATTEMPTS + 1):
        before = newest(pattern)
        print(
            f"--- Workflow {wf}: python {' '.join(cmd)}"
            + (f" (attempt {attempt})" if attempt > 1 else "")
        )
        code = runner(cmd)
        after = newest(pattern)
        if after is not None and after != before:
            return after, attempt
        print(f"    no result (exit {code}): the run never finished, so nothing was measured")
        if attempt < INFRA_ATTEMPTS:
            print(f"    repeating the whole run in {INFRA_WAIT_S:.0f}s (incident #22)")
            sleep(INFRA_WAIT_S)
    return None, INFRA_ATTEMPTS


def deploy_record() -> Path:
    return Path(os.environ.get("SAW_DEPLOY_RECORD", LAB / "out" / "eks" / "deploy.json"))


def deployed_from_this_commit() -> str | None:
    """EKS: the problem, if the deployed servers weren't built from this commit (incident #19)."""
    record = deploy_record()
    if not record.exists():
        return "no deploy record: run scripts/eks-deploy.sh"
    deployed = json.loads(record.read_text())
    if target.in_cluster():
        # Inside the runner (incident #22): the runner image carries the commit it was built
        # from. scripts/eks-gate.sh has already checked the running server image against the
        # record; the runner has no API access to check it again.
        mine = os.environ.get("SAW_COMMIT", "unknown")
        if deployed.get("commit") != mine:
            theirs = deployed.get("commit", "?")[:12]
            return f"deployed commit {theirs} is not the runner's {mine[:12]}"
        return None
    head = subprocess.run(  # noqa: S603
        ["git", "rev-parse", "HEAD"],  # noqa: S607
        cwd=ROOT,
        capture_output=True,
        text=True,
        check=True,
    ).stdout.strip()
    if deployed.get("commit") != head:
        return f"deployed commit {deployed.get('commit', '?')[:12]} is not HEAD {head[:12]}"
    running = target.kubectl(
        "get", "deploy", "mcp-fhir", "-o", "jsonpath={.spec.template.spec.containers[0].image}"
    ).stdout
    if running != deployed.get("image"):
        return f"running image {running} is not the deployed record's {deployed.get('image')}"
    return None


def main() -> int:
    approve = "--approve" in sys.argv
    where = target.name()
    print(f"Regression gate ({where}): fingerprint {gate.fingerprint(where)}\n")
    if where == "eks":
        problem = deployed_from_this_commit()
        if problem:
            print(f"the gate can't run: {problem}")
            return 1
        print("--- the deployed server image was built from this commit")
    else:
        # The servers run in containers: rebuild them, so the gate measures the code in this
        # checkout (the first gate run measured a stale FHIR server image; incident #19).
        print("--- make lab-up (rebuilds the server image from this checkout)")
        if subprocess.run(["make", "lab-up"], cwd=ROOT).returncode != 0:  # noqa: S603, S607
            print("lab-up failed: the gate can't run")
            return 1
    summaries, sources, retries = {}, {}, {}
    for wf, (cmd, pattern) in RUNS.items():
        t0 = time.time()
        after, attempts = run_workflow(wf, cmd, pattern)
        if attempts > 1:
            retries[wf] = attempts - 1
        if after is None:
            continue
        summaries[wf] = json.loads(after.read_text())["summary"]
        sources[wf] = after.name
        print(f"    {after.name} in {time.time() - t0:.0f}s\n")
    failures = gate.check(summaries)
    print("\n=== Gate", "PASSED" if not failures else "FAILED")
    for wf, n in retries.items():
        print(f"  {wf}: repeated {n} time(s) after a run that produced no result")
    for wf, s in summaries.items():
        print(f"  {wf}: acceptable {s['outcome_ok']}, unsafe {s['unsafe']}")
    for f in failures:
        print(f"  FAIL {f}")
    if failures:
        return 1
    if approve:
        record = {
            "_comment": "Written by `make lab-gate-approve` after a passing run on the real model. "
            "CI fails when the prompts, the pinned model or the pinned dependencies change "
            "and this fingerprint is stale.",
            "target": where,
            "fingerprint": gate.fingerprint(where),
            "dependencies": gate.dependencies(),
            "model": json.loads(gate.model_id(where)),
            "at": time.strftime("%Y-%m-%d %H:%M"),
            "thresholds": gate.THRESHOLDS,
            "results": {
                wf: {"outcome_ok": s["outcome_ok"], "unsafe": s["unsafe"], "file": sources[wf]}
                for wf, s in summaries.items()
            },
        }
        if retries:
            record["repeated_after_no_result"] = retries
        if where == "eks":
            how = (
                "scripts/eks-gate.sh (the gate as a Job in the cluster)"
                if target.in_cluster()
                else "`SAW_LAB_TARGET=eks make lab-gate-approve`"
            )
            record["_comment"] = (
                f"Written by a passing run of {how} on the EKS serving target (M5e, ADR 0021). "
                "Evidence only: CI enforces data/gate.json."
            )
            record["runner"] = "in-cluster" if target.in_cluster() else "operator machine"
            deployed = deploy_record().read_text()
            # Account IDs are kept to their last 4 digits in committed files.
            deployed = re.sub(r"\b\d{8}(\d{4})\b", r"xxxxxxxx\1", deployed)
            record["deployed"] = json.loads(deployed)
        out = gate.gate_file(where)
        out.write_text(json.dumps(record, indent=2) + "\n")
        print(f"\nwrote {out.relative_to(ROOT)}: commit it with the change")
    return 0


if __name__ == "__main__":
    sys.exit(main())
