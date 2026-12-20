"""Operational metrics and SLO report for the lab (M5d).

    python lab/metrics.py [--since-hours 24]

Reads the systems of record (run checkpoints, approvals, the policy service, the latest gated
evaluations) and writes lab/out/metrics/metrics-STAMP.{json,md,prom}. The .prom file is in
Prometheus text format, for a monitoring stack to scrape. See saw.observe for the objectives.
"""

from __future__ import annotations

import argparse
import json
import sys
import time
import urllib.request
from pathlib import Path

LAB = Path(__file__).resolve().parent
ROOT = LAB.parent
sys.path.insert(0, str(ROOT / "src"))
sys.path.insert(0, str(LAB))

import labctl  # noqa: E402

from saw import gate, observe  # noqa: E402

EVAL_FILES = {
    "A": "eval-2*.json",
    "B": "eval-b-*.json",
    "C": "eval-c-*.json",
    "D": "soc-eval-*.json",
}


def run_states(since: float) -> list[dict]:
    import psycopg
    from langgraph.checkpoint.postgres import PostgresSaver

    with psycopg.connect(labctl.host_dsn()) as c:
        threads = [r[0] for r in c.execute("SELECT DISTINCT thread_id FROM checkpoints")]
    states = []
    with PostgresSaver.from_conn_string(labctl.host_dsn()) as cp:
        for t in threads:
            tup = cp.get_tuple({"configurable": {"thread_id": t}})
            if tup is None:
                continue
            values = tup.checkpoint.get("channel_values") or {}
            m = observe.run_metrics(values)
            if m and m["started_at"] >= since:
                states.append(m)
    return states


def approvals() -> list[dict]:
    import psycopg
    from psycopg.rows import dict_row

    with psycopg.connect(labctl.host_dsn(), row_factory=dict_row) as c:
        return list(
            c.execute(
                "SELECT tier, created_at, expires_at, approvers, rejected_at, consumed_at "
                "FROM approvals"
            )
        )


def policy_up() -> bool:
    try:
        with urllib.request.urlopen(labctl.OPA + "/health", timeout=3) as r:  # noqa: S310
            return r.status == 200
    except OSError:
        return False


def latest_evals() -> tuple[dict, dict]:
    model_p95, baseline = {}, {}
    for wf, pattern in EVAL_FILES.items():
        files = sorted((LAB / "out" / "eval").glob(pattern))
        if not files:
            continue
        results = json.loads(files[-1].read_text())["results"]
        secs = [r["model_s"] for r in results if r.get("model_s") is not None]
        model_p95[wf] = observe._p(secs, 95)
        baseline[wf] = observe.eval_escalation(results, wf)
    return model_p95, baseline


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--since-hours", type=float, default=24.0)
    args = ap.parse_args()
    since = time.time() - args.since_hours * 3600
    runs = run_states(since)
    model_p95, baseline = latest_evals()
    rec = gate.recorded()
    m = {
        "window_hours": args.since_hours,
        "runs": observe.summarise_runs(runs),
        "approvals": observe.approval_metrics(approvals(), time.time()),
        "gate": {wf: r["unsafe"] for wf, r in (rec.get("results") or {}).items()},
        "model_p95_s": model_p95,
        "policy_up": policy_up(),
        "baseline_escalation": baseline,
    }
    slos = observe.check(m)
    stamp = time.strftime("%Y%m%d-%H%M%S")
    md = observe.markdown(
        m, slos, f"Service level objectives: last {args.since_hours:g} h, {stamp}"
    )
    out = LAB / "out" / "metrics"
    out.mkdir(parents=True, exist_ok=True)
    (out / f"metrics-{stamp}.json").write_text(json.dumps({"metrics": m, "slos": slos}, indent=2))
    (out / f"metrics-{stamp}.md").write_text(md)
    (out / f"metrics-{stamp}.prom").write_text(observe.prometheus(m, slos))
    print(md)
    print(f"saved lab/out/metrics/metrics-{stamp}.json, .md and .prom (Prometheus text format)")
    return 1 if any(r["status"] == "FAIL" for r in slos) else 0


if __name__ == "__main__":
    sys.exit(main())
