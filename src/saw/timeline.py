"""Rebuild an incident's timeline from the audit log alone (BUILD_PLAN §4, M3 acceptance).

Input: the records of the hash-chained audit log (saw.audit). Nothing else: no event store, no
containment tables, no workflow checkpoints. If an incident can be explained from this log
alone, the log is a sufficient record for an investigator or an auditor.

The chain is verified first. A broken chain is reported at the top of the timeline, and the
timeline says so plainly rather than presenting edited history as fact.
"""

from __future__ import annotations

import time
from typing import Any

from saw.audit import AuditLog, Record


def _when(ts: float) -> str:
    return time.strftime("%H:%M:%S", time.localtime(ts))


def entries(records: list[Record], incident_id: str) -> list[dict[str, Any]]:
    """The audit records about one incident, as timeline entries (oldest first)."""
    runs = {
        r.payload.get("run_id")
        for r in records
        if r.payload.get("incident_id") == incident_id and r.payload.get("run_id")
    }
    out = []
    for r in records:
        p = r.payload
        if p.get("incident_id") != incident_id and p.get("run_id") not in runs:
            continue
        out.append({"seq": r.seq, "ts": r.ts, "kind": r.kind, "payload": p})
    return out


def _describe(kind: str, p: dict[str, Any]) -> list[str]:
    if kind == "run_started":
        return [f"response run {p['run_id']} started"]
    if kind == "incident_loaded":
        lines = [
            f"incident graded {p['grade']} from {len(p['sources'])} independent source(s) "
            f"{p['sources']}; newest evidence {p['evidence_age_s']}s old"
        ]
        for e in sorted(p["events"], key=lambda e: -e["age_s"]):
            who = ", ".join(
                x
                for x in (
                    e.get("actor_ip"),
                    e.get("identity"),
                    e.get("honeytoken_id") and f"honeytoken {e['honeytoken_id']}",
                )
                if x
            )
            lines.append(
                f"    evidence #{e['id']}: {e['kind']} ({e['source']}) {who}, {e['age_s']}s before"
            )
        return lines
    if kind == "analyst_answered":
        lines = [f"analyst: {p.get('assessment', '')}"]
        for pr in p.get("proposals", []):
            if isinstance(pr, dict):
                lines.append(f"    proposed {pr.get('action')} {pr.get('target')}")
        return lines
    if kind == "analyst_unavailable":
        return [f"analyst unavailable: {p.get('reason')}"]
    if kind == "controller_decided":
        lines = ["controller decided:"]
        for a in p.get("accepted", []):
            lines.append(f"    accepted {a['action']} {a['target']} ({a['source']})")
        for r in p.get("rejected", []):
            lines.append(f"    REJECTED {r['action']} {r['target']}: {'; '.join(r['reasons'])}")
        for d in p.get("deferred", []):
            lines.append(f"    deferred {d['action']} {d['target']}: {d['reason']}")
        return lines
    if kind.startswith("action_"):
        status = kind.removeprefix("action_")
        how = []
        if p.get("automatic") is True:
            how.append("automatically (tier 1)")
        if p.get("approved_by"):
            how.append(f"approved by {', '.join(p['approved_by'])} (tier {p.get('tier')})")
        if status == "held":
            how.append(
                f"held for a SOC lead (tier {p.get('tier')}, approval {p.get('approval_id')})"
            )
        if p.get("expires_in_s"):
            how.append(f"expires after {p['expires_in_s']}s")
        if p.get("error"):
            how.append(f"reason: {p['error'][:160]}")
        return [f"{p['action']} {p['target']}: {status.upper()} " + "; ".join(how)]
    if kind == "run_finished":
        return [f"OUTCOME {p['outcome']}: {p.get('detail', '')}"]
    return [f"{kind}: {p}"]


def rebuild(log: AuditLog, incident_id: str) -> dict[str, Any]:
    problems = log.verify()
    items = entries(log.records(), incident_id)
    lines = []
    for it in items:
        desc = _describe(it["kind"], it["payload"])
        lines.append(f"{_when(it['ts'])}  #{it['seq']:<5} {desc[0]}")
        lines += [f"{'':17}{d}" for d in desc[1:]]
    return {
        "incident_id": incident_id,
        "integrity": "verified" if not problems else "BROKEN",
        "problems": problems,
        "records": len(items),
        "lines": lines,
    }


def render(t: dict[str, Any]) -> str:
    head = [f"Timeline for {t['incident_id']}, rebuilt from the audit log alone"]
    if t["integrity"] == "verified":
        head.append("Audit chain: verified (hashes and checkpoints consistent)")
    else:
        head.append("Audit chain: BROKEN. Do not rely on this timeline:")
        head += [f"  - {p}" for p in t["problems"]]
    if not t["lines"]:
        head.append("(no records about this incident)")
    return "\n".join(head + [""] + t["lines"]) + "\n"
