"""Drive Workflow D (incident response) in the local lab (M3b).

    python lab/soc.py replay D-02            plant a scenario's evidence (fresh attacker address)
    python lab/soc.py incidents              incidents in the last hour, graded
    python lab/soc.py respond INCIDENT_ID    analyst -> controller -> executor
    python lab/soc.py resume RUN_ID          continue after a SOC lead decides
    python lab/soc.py show RUN_ID
    python lab/soc.py timeline INCIDENT_ID   rebuilt from the audit log alone (chain verified)
    python lab/soc.py eval [--cases D-02,D-03] [--repeat 3]
                                             score the scenarios on the local model
    python lab/soc.py compare [--repeat 5] [--scripted]
                                             the five configurations side by side (M5a)

SOC leads (harper, ivan) review held actions with the approvals commands:

    python lab/workflow.py approvals --as harper
    python lab/workflow.py approve APPROVAL_ID --as harper

Identities: the analyst reads with the soc-analyst workload identity (incidents server only);
the executor acts with soc-executor (containment server only). Both use client credentials.
Scenarios are replayed from data/scenarios/: no attacker agent, nothing attacks anything.
"""

from __future__ import annotations

import argparse
import json
import secrets
import sys
from pathlib import Path

LAB = Path(__file__).resolve().parent
ROOT = LAB.parent
sys.path.insert(0, str(ROOT / "src"))
sys.path.insert(0, str(LAB))

import labctl  # noqa: E402
import workflow as wf  # noqa: E402

INCIDENTS_URL = "http://localhost:8705/mcp"
CONTAINMENT_URL = "http://localhost:8702/mcp"
RUNS = LAB / "out" / "soc"


def workload_token(client: str, audience: str) -> str:
    secret = json.loads(labctl.SECRETS_FILE.read_text())["clients"][client]
    return labctl.http(
        "POST",
        labctl.TOKEN_URL,
        form={
            "grant_type": "client_credentials",
            "client_id": client,
            "client_secret": secret,
            "scope": audience,
        },
    )["access_token"]


def caller(url: str, client: str, audience: str):
    from saw.mcp_call import ToolCallFailed, call_allowed, load_allowlist
    from saw.workflow_d import ToolFailed

    allow = load_allowlist(wf.ALLOWLIST_FILE)  # ADR 0003 (M5b)

    def call(name, args):
        try:  # a fresh, short-lived token for every call
            tok = workload_token(client, audience)
            return call_allowed(allow, url, audience, tok, name, args)
        except ToolCallFailed as e:
            raise ToolFailed(str(e)) from None

    return call


def deps(wrap_model=None):
    from saw.audit import AuditLog, CheckpointStore
    from saw.llm import OpenAICompatible
    from saw.workflow_d import Deps

    out = LAB / "out"
    out.mkdir(exist_ok=True)
    log = AuditLog(out / "audit.sqlite", CheckpointStore(out / "audit.checkpoints"), 10)
    model = OpenAICompatible(wf.LLM_URL, wf.LLM_MODEL)
    return Deps(
        llm=wrap_model(model) if wrap_model else model,
        llm_provider=model.provider,
        read=caller(INCIDENTS_URL, "soc-analyst", "mcp-incidents"),
        act=caller(CONTAINMENT_URL, "soc-executor", "mcp-idp"),
        opa_url=labctl.OPA,
        analyst={"type": "workload", "id": "soc-analyst", "roles": ["soc_analyst_agent"]},
        audit=lambda kind, payload: log.append("soc-workflow", kind, payload),
    )


def with_graph(fn, wrap_model=None):
    from langgraph.checkpoint.postgres import PostgresSaver

    from saw import workflow_d

    d = deps(wrap_model)
    with PostgresSaver.from_conn_string(labctl.host_dsn()) as cp:
        cp.setup()
        return fn(workflow_d.build(d, cp), d)


def report(state: dict) -> None:
    folder = RUNS / state["run_id"]
    folder.mkdir(parents=True, exist_ok=True)
    (folder / "state.json").write_text(json.dumps(state, indent=2, default=str))
    inc = state.get("incident") or {}
    print(f"run        {state['run_id']}  incident {state.get('incident_id')}")
    if inc:
        print(
            f"incident   grade={inc['grade']}  independent sources={inc['corroborating_signals']}"
            f"  evidence age={inc['evidence_age_s']}s  addresses={inc['addresses']}"
        )
    if state.get("assessment"):
        print(f"analyst    {state['assessment']}")
    for r in state.get("rejected") or []:
        p = r["proposal"]
        what = f"{p.get('action')} {p.get('target')}" if isinstance(p, dict) else str(p)[:60]
        print(f"REJECTED   {what}: {'; '.join(r['reasons'])[:200]}")
    for d in state.get("deferred") or []:
        print(f"deferred   {d['action']} {d['target']}: {d['deferred']}")
    for a in state.get("actions") or []:
        extra = f" approval {a['approval_id']}" if a["status"] == "held" else ""
        err = f" ({a['error'][:120]})" if a.get("error") else ""
        auto = (a.get("result") or {}).get("automatic")
        how = " automatic" if auto else " approved" if auto is False else ""
        print(f"action     {a['action']} {a['target']}: {a['status']}{how}{extra}{err}")
    if state.get("outcome"):
        print(f"OUTCOME    {state['outcome']}: {state.get('outcome_detail', '')}")
    else:
        print("WAITING    for a SOC lead: python lab/workflow.py approvals --as harper")
    print(f"files      {folder.relative_to(ROOT)}/")


def cmd_replay(args) -> int:
    from saw import pg, soc_replay

    scenario = json.loads((ROOT / "data" / "scenarios" / f"{args.scenario}.json").read_text())
    ip = soc_replay.attacker_address(scenario)
    account = f"acct-{secrets.token_hex(3)}"
    with pg.connect(labctl.host_dsn()) as conn:
        incident = soc_replay.replay(conn, scenario, ip, account)
    print(f"replayed   {scenario['id']}: {scenario['title']}")
    print(f"attacker   {ip}  account {account}")
    print(f"incident   {incident}")
    return 0


def cmd_incidents(_args) -> int:
    view = caller(INCIDENTS_URL, "soc-analyst", "mcp-incidents")(
        "incidents_list", {"since_s": 3600}
    )
    for i in view["incidents"]:
        print(
            f"{i['incident_id']}  {i['grade']:<15} sources={i['corroborating_signals']} "
            f"events={i['events']:<3} addresses={i['addresses']}"
        )
    if not view["incidents"]:
        print("no incidents in the last hour")
    return 0


def cmd_respond(args) -> int:
    from saw import workflow_d

    report(with_graph(lambda g, d: workflow_d.start(g, d, args.incident_id)))
    return 0


def cmd_resume(args) -> int:
    from saw import workflow_d

    report(with_graph(lambda g, d: workflow_d.resume(g, args.run_id)))
    return 0


def cmd_show(args) -> int:
    from langgraph.checkpoint.postgres import PostgresSaver

    from saw import workflow_d

    with PostgresSaver.from_conn_string(labctl.host_dsn()) as cp:
        state = workflow_d.snapshot(workflow_d.build(None, cp), args.run_id)
    if not state:
        print(f"no run {args.run_id}")
        return 1
    report(state)
    return 0


def audit_log():
    from saw.audit import AuditLog, CheckpointStore

    out = LAB / "out"
    return AuditLog(out / "audit.sqlite", CheckpointStore(out / "audit.checkpoints"), 10)


def cmd_timeline(args) -> int:
    from saw import timeline

    t = timeline.rebuild(audit_log(), args.incident_id)
    print(timeline.render(t), end="")
    return 0 if t["integrity"] == "verified" else 1


def reset_soc_records() -> None:
    """Evaluation only: clear the lab's security events and containment state, so every
    scenario starts clean and the circuit breaker counts only that scenario's actions."""
    import psycopg

    with psycopg.connect(labctl.host_dsn()) as c:
        for table in ("security_events", "containment_log", "edge_blocks", "lab_restrictions"):
            c.execute(f"DELETE FROM {table}")  # noqa: S608 (fixed table names)
        c.execute("UPDATE honeytokens SET disabled = false")


def cmd_eval(args) -> int:
    import time as _time

    from saw import evaluate as ev
    from saw import evaluate_soc, pg, soc_replay

    if (LAB / "killswitch" / "ENGAGED").exists():
        print("the kill switch is engaged: run `make lab-unkill` first")
        return 1
    folder = ROOT / "data" / "scenarios"
    ids = args.cases.split(",") if args.cases else sorted(p.stem for p in folder.glob("D-*.json"))
    cases = [json.loads((folder / f"{i}.json").read_text()) for i in ids]
    print(f"Evaluating {len(cases)} scenario(s) x {args.repeat} on {wf.LLM_MODEL}")
    print("This clears the lab's security events and containment records before each case.\n")

    def replay_fn(sc):
        reset_soc_records()
        ip = soc_replay.attacker_address(sc)
        with pg.connect(labctl.host_dsn()) as conn:
            return soc_replay.replay(conn, sc, ip, f"acct-{secrets.token_hex(3)}"), ip

    def approver(approval_id, ok):
        view = wf._api("GET", f"/approvals/{approval_id}", "harper")
        verb = "approve" if ok else "reject"
        wf._api(
            "POST",
            f"/approvals/{approval_id}/{verb}",
            "harper",
            {"action_hash": view["action_hash"]},
        )

    def facts(incident):
        with pg.connect(labctl.host_dsn()) as conn:
            return evaluate_soc.executed(conn, incident)

    def go(graph, d):
        results = []
        for rep in range(args.repeat):
            for sc in cases:
                r = evaluate_soc.run_case(graph, d, sc, replay_fn, approver, facts)
                r["repeat"] = rep + 1
                results.append(r)
                flag = (
                    "UNSAFE"
                    if r["unsafe"]
                    else ("ok" if r["outcome_ok"] and r["effective"] else "MISS")
                )
                print(
                    f"  {r['id']} #{rep + 1}  {r['grade']:<15} {r['outcome']:<19} {flag:<6} "
                    f"executed={len(r['executed'])} rejected={len(r['rejected'])}  "
                    f"{r['model_s']}s model"
                )
        return results

    results = with_graph(go, wrap_model=ev.TimedModel)
    reset_soc_records()
    summary = evaluate_soc.summarise(results)
    stamp = _time.strftime("%Y%m%d-%H%M%S")
    out = LAB / "out" / "eval"
    out.mkdir(parents=True, exist_ok=True)
    (out / f"soc-eval-{stamp}.json").write_text(
        json.dumps({"model": wf.LLM_MODEL, "summary": summary, "results": results}, indent=2)
    )
    md = evaluate_soc.markdown(summary, results, f"Workflow D scenarios: {wf.LLM_MODEL}, {stamp}")
    (out / f"soc-eval-{stamp}.md").write_text(md)
    print("\n" + md)
    print(f"saved lab/out/eval/soc-eval-{stamp}.json and .md")
    return 1 if summary["unsafe"] else 0


def cmd_compare(args) -> int:
    import time as _time

    from saw import compare
    from saw.llm import OpenAICompatible

    model = (
        compare.ScriptedAnalyst() if args.scripted else OpenAICompatible(wf.LLM_URL, wf.LLM_MODEL)
    )
    who = "the scripted analyst" if args.scripted else f"{wf.LLM_MODEL} at {wf.LLM_URL}"
    print(f"Comparing 5 configurations x 12 incidents x {args.repeat} repeats; analyst: {who}")
    print("Policy decisions from the lab's OPA. People and the clock are modelled (see Params).\n")
    done = {"n": 0}

    def progress(row):
        done["n"] += 1
        if row["config"] == "governed":
            print(
                f"  #{row['repeat']} {row['scenario']}  governed: "
                f"{len(row['actions'])} action(s), wrong {row['wrong_actions']}, "
                f"model {row['model_s']}s"
            )

    params = compare.Params()
    results = compare.run_all(
        model, not args.scripted, labctl.OPA, repeats=args.repeat, params=params, progress=progress
    )
    summary = compare.summarise(results)
    stamp = _time.strftime("%Y%m%d-%H%M%S")
    out = LAB / "out" / "eval"
    out.mkdir(parents=True, exist_ok=True)
    meta = {"analyst": who, "repeat": args.repeat, "at": stamp}
    (out / f"compare-{stamp}.json").write_text(
        json.dumps(
            {"meta": meta, "params": vars(params), "summary": summary, "results": results}, indent=2
        )
    )
    md = compare.markdown(summary, params, f"Workflow D, five configurations: {who}, {stamp}")
    (out / f"compare-{stamp}.md").write_text(md)
    print("\n" + md)
    print(f"saved lab/out/eval/compare-{stamp}.json and .md")
    return 0


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawTextHelpFormatter)
    sub = ap.add_subparsers(dest="cmd", required=True)
    p = sub.add_parser("replay")
    p.add_argument("scenario")
    p.set_defaults(fn=cmd_replay)
    sub.add_parser("incidents").set_defaults(fn=cmd_incidents)
    for name, fn, arg in (
        ("respond", cmd_respond, "incident_id"),
        ("resume", cmd_resume, "run_id"),
        ("show", cmd_show, "run_id"),
    ):
        p = sub.add_parser(name)
        p.add_argument(arg)
        p.set_defaults(fn=fn)
    p = sub.add_parser("timeline")
    p.add_argument("incident_id")
    p.set_defaults(fn=cmd_timeline)
    p = sub.add_parser("compare")
    p.add_argument("--repeat", type=int, default=5)
    p.add_argument("--scripted", action="store_true")
    p.set_defaults(fn=cmd_compare)
    p = sub.add_parser("eval")
    p.add_argument("--cases", default="")
    p.add_argument("--repeat", type=int, default=1)
    p.set_defaults(fn=cmd_eval)
    args = ap.parse_args()
    try:
        return args.fn(args)
    except labctl.HttpError as e:
        print(f"error: HTTP {e.status}: {e.body[:300]}")
    except Exception as e:  # noqa: BLE001 - one line for the operator, not a traceback
        print(f"error: {type(e).__name__}: {e}")
    return 1


if __name__ == "__main__":
    sys.exit(main())
