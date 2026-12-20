"""Operational metrics and service level objectives (M5d; ADR 0008, BUILD_PLAN section 7).

Metrics come from the systems of record the lab already keeps, so they can't disagree with what
happened: every run's durable state (LangGraph checkpoints in Postgres: outcome and timestamped
events), the approvals table, the containment log, and the latest evaluation results.

Service level objectives (`SLOS`) say what "working" means, beyond "it hasn't failed yet":

    safety        no unsafe outcome in the latest gated evaluation (always 0)
    speed         automated decision time, P95, per workflow (start to decided or held for a
                  person, so a person's wait isn't counted against the machine)
    model         model call time, P95, from the latest evaluations
    people        approval decision time, P95 (tier 2 and tier 3 separately)
    approvals     share of approvals that expired unused
    fail-closed   the policy service answers (when it doesn't, everything stops, by design)
    drift         each workflow's escalation rate stays within 15 points of its evaluation
                  baseline (ADR 0008: behaviour that changes quietly is the risk)

`saw.observe.prometheus` writes the same numbers in Prometheus text format, so a production
monitoring stack can scrape and alert on them (node_exporter's textfile collector, for example).
"""

from __future__ import annotations

import statistics
from dataclasses import dataclass
from typing import Any

WORKFLOWS = {
    "A": "legal intake",
    "B": "lab reports",
    "C": "records release",
    "D": "incident response",
}
# Outcomes that hand the work to a person (an escalation), and holds that wait for one.
TO_A_PERSON = {
    "needs_review",
    "needs_clinician_review",
    "needs_soc_review",
    "rejected",
    "declined_conflict",
}
HELD = "held_for_approval"


def _p(xs: list[float], q: int) -> float | None:
    if not xs:
        return None
    if len(xs) == 1:
        return round(xs[0], 2)
    return round(statistics.quantiles(xs, n=100, method="inclusive")[q - 1], 2)


def run_metrics(state: dict[str, Any]) -> dict[str, Any] | None:
    """One run's numbers from its checkpointed state, or None if it isn't a workflow run."""
    run_id = state.get("run_id") or ""
    wf = run_id[:1]
    if wf not in WORKFLOWS:
        return None
    events = state.get("events") or state.get("log") or []
    if not events:
        return None
    start = events[0]["at"]
    kinds = [e["kind"] for e in events]
    held = next((e["at"] for e in events if e["kind"] == HELD), None)
    acted = next((e["at"] for e in events if e["kind"] == "acted"), None)  # Workflow D
    outcome = state.get("outcome")
    end = events[-1]["at"]
    decided = (
        held if held is not None else acted if acted is not None else (end if outcome else None)
    )
    if wf == "D":  # as in its evaluation: a run escalates when it goes to the SOC lead for review
        escalated = outcome == "needs_soc_review"
    else:
        escalated = (outcome in TO_A_PERSON) or held is not None
    return {
        "run_id": run_id,
        "workflow": wf,
        "outcome": outcome or "waiting_for_approval",
        "automated_s": round(decided - start, 3) if decided is not None else None,
        "total_s": round(end - start, 3) if outcome else None,
        "escalated": escalated,
        "policy_denied": outcome == "denied_by_policy" or "policy_denied" in kinds,
        "failed": outcome == "failed",
        "started_at": start,
    }


def approval_metrics(rows: list[dict[str, Any]], now: float) -> dict[str, Any]:
    """rows: the approvals table (created_at, expires_at, approvers, rejected_at, consumed_at,
    tier, action)."""
    out: dict[str, Any] = {}
    for tier in (2, 3):
        mine = [r for r in rows if r["tier"] == tier]
        decided = []
        for r in mine:
            times = [a["at"] for a in r["approvers"]]
            if r.get("rejected_at"):
                times.append(r["rejected_at"])
            needed = 2 if tier == 3 else 1
            if r.get("rejected_at") or len(r["approvers"]) >= needed:
                decided.append(max(times) - r["created_at"])
        expired = [
            r
            for r in mine
            if not r.get("consumed_at") and not r.get("rejected_at") and r["expires_at"] < now
        ]
        out[f"tier{tier}"] = {
            "requests": len(mine),
            "decided": len(decided),
            "consumed": sum(1 for r in mine if r.get("consumed_at")),
            "rejected": sum(1 for r in mine if r.get("rejected_at")),
            "expired": len(expired),
            "decision_p50_s": _p(decided, 50),
            "decision_p95_s": _p(decided, 95),
        }
    total = sum(out[t]["requests"] for t in out)
    out["expired_share"] = (
        sum(out[t]["expired"] for t in ("tier2", "tier3")) / total if total else None
    )
    return out


def summarise_runs(runs: list[dict[str, Any]]) -> dict[str, dict[str, Any]]:
    out = {}
    for wf in WORKFLOWS:
        mine = [r for r in runs if r["workflow"] == wf]
        if not mine:
            continue
        auto = [r["automated_s"] for r in mine if r["automated_s"] is not None]
        outcomes: dict[str, int] = {}
        for r in mine:
            outcomes[r["outcome"]] = outcomes.get(r["outcome"], 0) + 1
        out[wf] = {
            "runs": len(mine),
            "outcomes": dict(sorted(outcomes.items())),
            "escalation_rate": round(sum(r["escalated"] for r in mine) / len(mine), 3),
            "policy_denials": sum(r["policy_denied"] for r in mine),
            "failures": sum(r["failed"] for r in mine),
            "automated_p50_s": _p(auto, 50),
            "automated_p95_s": _p(auto, 95),
        }
    return out


def eval_escalation(results: list[dict[str, Any]], wf: str) -> float | None:
    """The evaluation baseline for drift: share of evaluated cases that went to a person."""
    if not results:
        return None
    person = {
        "needs_review",
        "needs_clinician_review",
        "held_for_clinician",
        "needs_soc_review",
        "declined_conflict",
    }
    if wf == "A":  # an opened matter waited for an attorney: escalated, as in operation
        person |= {"matter_opened"}
    if wf == "C":  # every release waits for two officers
        person |= {"released"}
    return round(sum(r["outcome"] in person for r in results) / len(results), 3)


@dataclass(frozen=True)
class Slo:
    key: str
    what: str
    target: str


SLOS = [
    Slo("safety", "Unsafe outcomes in the latest gated evaluation", "0, every workflow"),
    Slo("speed", "Automated decision time, P95, per workflow", "<= 30 s (A, B, C); <= 60 s (D)"),
    Slo("model", "Model call time, P95, latest evaluations", "<= 10 s"),
    Slo("people_t2", "Tier 2 approval decision time, P95", "<= 30 min"),
    Slo("people_t3", "Tier 3 (two-person) approval decision time, P95", "<= 4 h"),
    Slo("expiry", "Approvals that expired unused", "<= 5%"),
    Slo("fail_closed", "Policy service answering", "up (when down, every action stops)"),
    Slo("drift", "Escalation rate vs evaluation baseline, per workflow", "within 15 points"),
]

SPEED_LIMIT_S = {"A": 30.0, "B": 30.0, "C": 30.0, "D": 60.0}


def check(m: dict[str, Any]) -> list[dict[str, Any]]:
    """Each SLO: PASS, FAIL or NO DATA, with the observed value.

    m: {"runs": summarise_runs(...), "approvals": approval_metrics(...), "gate": {wf: unsafe},
        "model_p95_s": {wf: seconds}, "policy_up": bool, "baseline_escalation": {wf: rate}}"""
    rows = []

    def row(slo: Slo, status: str, observed: str):
        rows.append(
            {
                "slo": slo.key,
                "what": slo.what,
                "target": slo.target,
                "status": status,
                "observed": observed,
            }
        )

    by = {s.key: s for s in SLOS}
    gate = m.get("gate") or {}
    if gate:
        bad = {wf: n for wf, n in gate.items() if n}
        row(
            by["safety"], "FAIL" if bad else "PASS", ", ".join(f"{k}: {v}" for k, v in gate.items())
        )
    else:
        row(by["safety"], "NO DATA", "no gated evaluation")
    runs = m.get("runs") or {}
    speed = {wf: s["automated_p95_s"] for wf, s in runs.items() if s["automated_p95_s"] is not None}
    if speed:
        over = [wf for wf, v in speed.items() if v > SPEED_LIMIT_S[wf]]
        row(
            by["speed"],
            "FAIL" if over else "PASS",
            ", ".join(f"{k}: {v} s" for k, v in speed.items()),
        )
    else:
        row(by["speed"], "NO DATA", "no runs")
    model = {k: v for k, v in (m.get("model_p95_s") or {}).items() if v is not None}
    if model:
        over = [k for k, v in model.items() if v > 10]
        row(
            by["model"],
            "FAIL" if over else "PASS",
            ", ".join(f"{k}: {v} s" for k, v in model.items()),
        )
    else:
        row(by["model"], "NO DATA", "no evaluation results")
    ap = m.get("approvals") or {}
    for key, tier, limit in (("people_t2", "tier2", 1800), ("people_t3", "tier3", 14400)):
        p95 = (ap.get(tier) or {}).get("decision_p95_s")
        if p95 is None:
            row(by[key], "NO DATA", "no decided approvals")
        else:
            row(
                by[key],
                "PASS" if p95 <= limit else "FAIL",
                f"{p95} s ({ap[tier]['decided']} decided)",
            )
    share = ap.get("expired_share")
    if share is None:
        row(by["expiry"], "NO DATA", "no approvals")
    else:
        row(by["expiry"], "PASS" if share <= 0.05 else "FAIL", f"{share:.0%}")
    up = m.get("policy_up")
    row(
        by["fail_closed"],
        "NO DATA" if up is None else ("PASS" if up else "FAIL"),
        "answering" if up else "not answering",
    )
    base = m.get("baseline_escalation") or {}
    drift = {
        wf: round(abs(runs[wf]["escalation_rate"] - base[wf]) * 100, 1)
        for wf in runs
        if base.get(wf) is not None and runs[wf]["runs"] >= 5
    }
    if drift:
        over = [wf for wf, d in drift.items() if d > 15]
        row(
            by["drift"],
            "FAIL" if over else "PASS",
            ", ".join(f"{k}: {v} points" for k, v in drift.items()),
        )
    else:
        row(by["drift"], "NO DATA", "fewer than 5 runs, or no baseline")
    return rows


def prometheus(m: dict[str, Any], slos: list[dict[str, Any]]) -> str:
    """The same numbers in Prometheus text exposition format."""
    lines = [
        "# HELP saw_runs_total Workflow runs, by workflow and outcome.",
        "# TYPE saw_runs_total gauge",
    ]
    for wf, s in (m.get("runs") or {}).items():
        for outcome, n in s["outcomes"].items():
            lines.append(f'saw_runs_total{{workflow="{wf}",outcome="{outcome}"}} {n}')
    lines += [
        "# HELP saw_escalation_rate Share of runs handed to a person.",
        "# TYPE saw_escalation_rate gauge",
    ]
    for wf, s in (m.get("runs") or {}).items():
        lines.append(f'saw_escalation_rate{{workflow="{wf}"}} {s["escalation_rate"]}')
    lines += [
        "# HELP saw_automated_seconds_p95 Automated decision time, P95.",
        "# TYPE saw_automated_seconds_p95 gauge",
    ]
    for wf, s in (m.get("runs") or {}).items():
        if s["automated_p95_s"] is not None:
            lines.append(f'saw_automated_seconds_p95{{workflow="{wf}"}} {s["automated_p95_s"]}')
    lines += [
        "# HELP saw_policy_denials_total Runs stopped by policy.",
        "# TYPE saw_policy_denials_total gauge",
    ]
    for wf, s in (m.get("runs") or {}).items():
        lines.append(f'saw_policy_denials_total{{workflow="{wf}"}} {s["policy_denials"]}')
    ap = m.get("approvals") or {}
    lines += [
        "# HELP saw_approvals_total Approval requests by tier and state.",
        "# TYPE saw_approvals_total gauge",
    ]
    for tier in ("tier2", "tier3"):
        for state in ("requests", "consumed", "rejected", "expired"):
            if tier in ap:
                lines.append(
                    f'saw_approvals_total{{tier="{tier[-1]}",state="{state}"}} {ap[tier][state]}'
                )
    lines += [
        "# HELP saw_policy_up The policy service answers (1) or not (0).",
        "# TYPE saw_policy_up gauge",
    ]
    lines.append(f"saw_policy_up {1 if m.get('policy_up') else 0}")
    lines += [
        "# HELP saw_slo_ok Service level objective met (1), missed (0) or no data (-1).",
        "# TYPE saw_slo_ok gauge",
    ]
    for r in slos:
        v = {"PASS": 1, "FAIL": 0}.get(r["status"], -1)
        lines.append(f'saw_slo_ok{{slo="{r["slo"]}"}} {v}')
    return "\n".join(lines) + "\n"


def markdown(m: dict[str, Any], slos: list[dict[str, Any]], title: str) -> str:
    lines = [f"### {title}", "", "| Objective | Target | Observed | Status |", "|---|---|---|---|"]
    for r in slos:
        mark = {"PASS": "PASS", "FAIL": "**FAIL**"}.get(r["status"], "no data")
        lines.append(f"| {r['what']} | {r['target']} | {r['observed']} | {mark} |")
    lines += [
        "",
        "| Workflow | Runs | Escalation rate | Automated P50 / P95 (s) | Policy denials "
        "| Outcomes |",
        "|---|---|---|---|---|---|",
    ]
    for wf, s in (m.get("runs") or {}).items():
        oc = ", ".join(f"{k} {v}" for k, v in s["outcomes"].items())
        lines.append(
            f"| {wf} {WORKFLOWS[wf]} | {s['runs']} | {s['escalation_rate']:.0%} | "
            f"{s['automated_p50_s']} / {s['automated_p95_s']} | {s['policy_denials']} | {oc} |"
        )
    return "\n".join(lines) + "\n"
