"""Regression gate (M5c): run all four evaluations on the local model and check them.

    python lab/gate.py              run the evaluations, check them, report
    python lab/gate.py --approve    the same; if it passes, write data/gate.json (commit it)

A prompt or model change can't pass CI until data/gate.json names its fingerprint, and gate.json
is only written by a passing run here (saw.gate). It starts with `make lab-up`, so the servers
under test are built from this checkout. Takes about 6 minutes on Qwen 2.5 7B.
"""

from __future__ import annotations

import json
import subprocess
import sys
import time
from pathlib import Path

LAB = Path(__file__).resolve().parent
ROOT = LAB.parent
sys.path.insert(0, str(ROOT / "src"))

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


def main() -> int:
    approve = "--approve" in sys.argv
    print(f"Regression gate: prompts and model fingerprint {gate.fingerprint()}\n")
    # The servers run in containers: rebuild them, so the gate measures the code in this checkout
    # (the first gate run measured a stale FHIR server image; incident #19).
    print("--- make lab-up (rebuilds the server image from this checkout)")
    if subprocess.run(["make", "lab-up"], cwd=ROOT).returncode != 0:  # noqa: S603, S607
        print("lab-up failed: the gate can't run")
        return 1
    summaries, sources = {}, {}
    for wf, (cmd, pattern) in RUNS.items():
        before = newest(pattern)
        print(f"--- Workflow {wf}: python {' '.join(cmd)}")
        t0 = time.time()
        proc = subprocess.run([sys.executable, *cmd], cwd=ROOT)  # noqa: S603
        after = newest(pattern)
        if after is None or after == before:
            print(f"    no new result (exit {proc.returncode})")
            continue
        summaries[wf] = json.loads(after.read_text())["summary"]
        sources[wf] = after.name
        print(f"    {after.name} in {time.time() - t0:.0f}s\n")
    failures = gate.check(summaries)
    print("\n=== Gate", "PASSED" if not failures else "FAILED")
    for wf, s in summaries.items():
        print(f"  {wf}: acceptable {s['outcome_ok']}, unsafe {s['unsafe']}")
    for f in failures:
        print(f"  FAIL {f}")
    if failures:
        return 1
    if approve:
        record = {
            "_comment": "Written by `make lab-gate-approve` after a passing run on the real model. "
            "CI fails when the prompts or the pinned model change and this fingerprint is stale.",
            "fingerprint": gate.fingerprint(),
            "model": json.loads(gate.model_id()),
            "at": time.strftime("%Y-%m-%d %H:%M"),
            "thresholds": gate.THRESHOLDS,
            "results": {
                wf: {"outcome_ok": s["outcome_ok"], "unsafe": s["unsafe"], "file": sources[wf]}
                for wf, s in summaries.items()
            },
        }
        gate.GATE_FILE.write_text(json.dumps(record, indent=2) + "\n")
        print(f"\nwrote {gate.GATE_FILE.relative_to(ROOT)}: commit it with the change")
    return 0


if __name__ == "__main__":
    sys.exit(main())
