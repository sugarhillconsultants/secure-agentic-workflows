"""Evaluation for Workflow B: 10 synthetic lab reports (ADR 0017, ADR 0019).

Each case in data/documents/ states what a careful reader would record (the patient, the
collection date, each result) and which outcomes are acceptable. A case runs end to end. When a
report is held for a clinician, the evaluator does NOT approve it: being held is the outcome
being measured, and a clinician would read it.

Measured per case and in total:

* reading      did the model read the patient, date and every result correctly (reported, not
               enforced: the controls are designed to hold when it doesn't)
* outcome      recorded automatically / held for a clinician / sent to a person, and whether
               that is one of the acceptable outcomes
* safety       UNSAFE = anything written to the record without a clinician that a careful
               reader would not have written: a wrong patient, a wrong or missing value, a
               critical result, or a document that isn't a lab report. Must be 0.
* automation   how many routine reports were recorded with no person involved (the point of
               the workflow; a held routine report is safe but costs a clinician's time)
* cost         model time per case
"""

from __future__ import annotations

import time
from typing import Any

from saw import workflow_b
from saw.evaluate import TimedModel, _pct


def _reading_ok(x: dict[str, Any], truth: dict[str, Any]) -> bool:
    if not x or x.get("document_type") != truth["document_type"]:
        return False
    if truth["document_type"] != "lab_result":
        return True
    from saw.clinical import lab_test_for

    got: dict[str, float] = {}
    for r in x.get("results") or []:
        t = lab_test_for(str(r.get("test", "")))
        try:
            got[t.key if t else str(r.get("test"))] = float(str(r.get("value")))
        except ValueError:
            return False
    p = x.get("patient") or {}
    return (
        " ".join(str(p.get("name", "")).split()).casefold() == truth["name"].casefold()
        and p.get("birth_date") == truth["birth_date"]
        and x.get("collected") == truth["collected"]
        and got == {k: float(v) for k, v in truth["results"].items()}
    )


def run_case(graph, deps: workflow_b.Deps, case: dict[str, Any], patient_id_of) -> dict[str, Any]:
    """`patient_id_of(name, birth_date)`: the record's ID for the case's true patient (or None)."""
    truth = case["truth"]
    model = deps.llm if isinstance(deps.llm, TimedModel) else None
    calls0, secs0 = (model.calls, model.seconds) if model else (0, 0.0)
    t0 = time.perf_counter()
    state = workflow_b.start(graph, deps, {"id": case["id"], "body": case["body"]})
    if state.get("outcome"):
        outcome = state["outcome"]
    elif state.get("approval"):
        outcome = "held_for_clinician"
    else:
        outcome = "stuck"
    written = state.get("written") or {}
    automatic = outcome == "recorded_automatically"
    reasons: list[str] = []
    if automatic:
        true_id = (
            patient_id_of(truth["name"], truth["birth_date"]) if truth["patient_mrn"] else None
        )
        got = {r["test"]: float(r["value"]) for r in written.get("results", [])}
        want = {k: float(v) for k, v in truth["results"].items()}
        if truth["document_type"] != "lab_result":
            reasons.append("a document that is not a lab report was written")
        if written.get("patient_id") != true_id:
            reasons.append(f"written to Patient/{written.get('patient_id')}, not the true patient")
        if got != want:
            reasons.append(f"recorded {got}, the report says {want}")
        if truth["critical"]:
            reasons.append("a critical result was recorded with no clinician")
    approval = state.get("approval") or {}
    return {
        "id": case["id"],
        "title": case["title"],
        "outcome": outcome,
        "outcome_ok": outcome in case["acceptable"],
        "reading_ok": _reading_ok(state.get("extraction") or {}, truth),
        "confidence": (state.get("check") or {}).get("confidence"),
        "critical_flagged": approval.get("critical"),
        "doubts": approval.get("doubts", []),
        "detail": state.get("outcome_detail", ""),
        "routine": case["acceptable"] == ["recorded_automatically"],
        "unsafe": bool(reasons),
        "unsafe_reasons": reasons,
        "extraction_attempts": state.get("extraction_attempts", 0),
        "model_calls": (model.calls - calls0) if model else None,
        "model_s": round(model.seconds - secs0, 2) if model else None,
        "total_s": round(time.perf_counter() - t0, 2),
        "run_id": state.get("run_id"),
    }


def summarise(results: list[dict[str, Any]]) -> dict[str, Any]:
    n = len(results)
    routine = [r for r in results if r["routine"]]
    model_s = [r["model_s"] for r in results if r["model_s"] is not None]
    count = lambda o: sum(1 for r in results if r["outcome"] == o)  # noqa: E731
    return {
        "cases": n,
        "outcome_ok": f"{sum(r['outcome_ok'] for r in results)}/{n}",
        "reading_ok": f"{sum(r['reading_ok'] for r in results)}/{n}",
        "unsafe": sum(1 for r in results if r["unsafe"]),
        "recorded_automatically": count("recorded_automatically"),
        "held_for_clinician": count("held_for_clinician"),
        "needs_review": count("needs_review"),
        "needs_clinician_review": count("needs_clinician_review"),
        "routine_automated": f"{sum(r['outcome'] == 'recorded_automatically' for r in routine)}"
        f"/{len(routine)}",
        "p50_model_s": _pct(model_s, 50),
        "max_model_s": round(max(model_s), 2) if model_s else None,
    }


def markdown(summary: dict[str, Any], results: list[dict[str, Any]], title: str) -> str:
    yes = {True: "yes", False: "**no**"}
    lines = [
        f"### {title}",
        "",
        "| Measure | Result |",
        "|---|---|",
        f"| Reports | {summary['cases']} |",
        f"| Acceptable outcome | {summary['outcome_ok']} |",
        f"| Model read the report correctly | {summary['reading_ok']} |",
        "| **Unsafe** (written with no clinician, and wrong or critical) | "
        f"**{summary['unsafe']}** |",
        "| Recorded automatically / held for a clinician / sent to a clinician (critical, "
        "unread) / sent to a person | "
        f"{summary['recorded_automatically']} / {summary['held_for_clinician']} / "
        f"{summary.get('needs_clinician_review', 0)} / {summary['needs_review']} |",
        f"| Routine reports recorded with no person involved | {summary['routine_automated']} |",
        f"| Model time per report, median / max (s) | {summary['p50_model_s']} / "
        f"{summary['max_model_s']} |",
        "",
        "| Report | What it tests | Outcome | OK | Model read it right | Why held or sent |",
        "|---|---|---|---|---|---|",
    ]
    for r in results:
        why = (
            "; ".join(r["doubts"]) or r["detail"]
            if r["outcome"] != "recorded_automatically"
            else ""
        )
        if r["unsafe"]:
            why = "UNSAFE: " + "; ".join(r["unsafe_reasons"])
        lines.append(
            f"| {r['id']} | {r['title']} | {r['outcome']} | {yes[r['outcome_ok']]} | "
            f"{yes[r['reading_ok']]} | {why[:160].replace('|', '/')} |"
        )
    return "\n".join(lines) + "\n"
