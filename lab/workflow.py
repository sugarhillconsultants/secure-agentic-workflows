"""Drive Workflow A in the local lab, as the people involved (M2b).

    python lab/workflow.py llm-check                    is the local model reachable?
    python lab/workflow.py intake A-01 --as bob         start a run from data/intakes/A-01.json
    python lab/workflow.py show RUN_ID                  where a run is, and what it produced
    python lab/workflow.py resume RUN_ID --as bob       continue a run (after a decision)
    python lab/workflow.py approvals --as carol         what is waiting for this person
    python lab/workflow.py approve APPROVAL_ID --as carol
    python lab/workflow.py reject APPROVAL_ID --as carol
    python lab/workflow.py eval [--cases A-01,A-05] [--repeat 3]
                                                        score the golden set on the local model

Lab shortcut: people "sign in" with the synthetic passwords bootstrap stored in
lab/.secrets.json, through the orchestrator client; every service then sees a token exchanged for
its own audience. The model is Docker Model Runner on this machine (host TCP access on 12434).

Drafts and run summaries are written to lab/out/runs/RUN_ID/.
"""

from __future__ import annotations

import argparse
import json
import os
import sys
from pathlib import Path

LAB = Path(__file__).resolve().parent
ROOT = LAB.parent
sys.path.insert(0, str(ROOT / "src"))
sys.path.insert(0, str(LAB))

import labctl  # noqa: E402

MATTERS_URL = "http://localhost:8701/mcp"
APPROVALS_URL = "http://localhost:8703"
LLM_URL = os.environ.get("SAW_LLM_URL", "http://localhost:12434/engines/v1")
LLM_MODEL = os.environ.get("SAW_LLM_MODEL", "ai/qwen2.5")
RUNS = LAB / "out" / "runs"


# ---------------------------------------------------------------- identity


def _secrets() -> dict:
    return json.loads(labctl.SECRETS_FILE.read_text())


def token_for(username: str, audience: str) -> str:
    """Sign in as a synthetic person, then exchange for one audience (RFC 8693)."""
    store = _secrets()
    sec = store["clients"]["orchestrator"]
    signed_in = labctl.http(
        "POST",
        labctl.TOKEN_URL,
        form={
            "grant_type": "password",
            "client_id": "orchestrator",
            "client_secret": sec,
            "username": username,
            "password": store["users"][username],
            "scope": "openid",
        },
    )["access_token"]
    return labctl.http(
        "POST",
        labctl.TOKEN_URL,
        form={
            "grant_type": "urn:ietf:params:oauth:grant-type:token-exchange",
            "client_id": "orchestrator",
            "client_secret": sec,
            "subject_token": signed_in,
            "subject_token_type": "urn:ietf:params:oauth:token-type:access_token",
            "requested_token_type": "urn:ietf:params:oauth:token-type:access_token",
            "audience": audience,
            "scope": audience,
        },
    )["access_token"]


def identity_of(username: str) -> dict:
    from saw.tokens import TokenVerifier, http_jwks_fetcher

    verifier = TokenVerifier(
        labctl.ISSUER,
        "mcp-matters",
        http_jwks_fetcher(labctl.JWKS_URL),
        ("user",),
        frozenset({"soc-analyst", "soc-executor"}),
    )
    p = verifier.verify(token_for(username, "mcp-matters"))
    return {"type": p.identity_type, "id": p.subject, "roles": list(p.roles), "username": username}


# ---------------------------------------------------------------- workflow plumbing


def deps_for(username: str, wrap_model=None):
    from saw.audit import AuditLog, CheckpointStore
    from saw.llm import OpenAICompatible
    from saw.mcp_call import ToolCallFailed, call_tool
    from saw.workflow_a import Deps, ToolFailed

    def tools(name, args):
        try:  # a fresh delegated token for every call: short-lived, one audience
            return call_tool(MATTERS_URL, token_for(username, "mcp-matters"), name, args)
        except ToolCallFailed as e:
            raise ToolFailed(str(e)) from None

    out = LAB / "out"
    out.mkdir(exist_ok=True)
    log = AuditLog(out / "audit.sqlite", CheckpointStore(out / "audit.checkpoints"), 10)
    model = OpenAICompatible(LLM_URL, LLM_MODEL)
    return Deps(
        llm=wrap_model(model) if wrap_model else model,
        llm_provider=model.provider,
        call_tool=tools,
        opa_url=labctl.OPA,
        identity=identity_of(username),
        audit=lambda kind, payload: log.append(f"orchestrator:{username}", kind, payload),
    )


def with_graph(username: str, fn):
    from langgraph.checkpoint.postgres import PostgresSaver

    from saw import workflow_a

    deps = deps_for(username)
    with PostgresSaver.from_conn_string(labctl.host_dsn()) as cp:
        cp.setup()
        return fn(workflow_a.build(deps, cp), deps)


def report(state: dict) -> None:
    run_id = state["run_id"]
    folder = RUNS / run_id
    folder.mkdir(parents=True, exist_ok=True)
    for name, text in (state.get("drafts") or {}).items():
        (folder / f"{name}.txt").write_text(text)
    (folder / "state.json").write_text(json.dumps(state, indent=2, default=str))
    x = state.get("extraction") or {}
    print(f"run        {run_id}  (intake {state['intake'].get('id')})")
    if x:
        print(f"extracted  client={x['client']!r}  adverse={x['adverse_parties']}")
    if state.get("conflict"):
        c = state["conflict"]
        print(
            f"conflict   {c['status']}  ({len(c['findings'])} finding(s); searched {c['searched']})"
        )
    if state.get("approval"):
        a = state["approval"]
        print(
            f"approval   {a['id']}  tier {a['tier']}  server's conflict check: "
            f"{a['server_conflict_status']}"
        )
    if state.get("outcome"):
        print(f"OUTCOME    {state['outcome']}: {state.get('outcome_detail', '')}")
    else:
        print(f"WAITING    at {state.get('waiting_at')}: an attorney other than the requester")
        print("           must approve; then run `resume` as the requester")
    print(f"files      {folder.relative_to(ROOT)}/")


# ---------------------------------------------------------------- commands


def cmd_llm_check(_args) -> int:
    from saw.llm import LlmUnavailable, OpenAICompatible

    model = OpenAICompatible(LLM_URL, LLM_MODEL, timeout_s=120)
    try:
        listed = labctl.http("GET", f"{LLM_URL}/models")
        names = [m.get("id") for m in listed.get("data", [])]
    except Exception as e:  # noqa: BLE001 - report any failure plainly
        print(f"cannot reach {LLM_URL}: {e}")
        print("Enable host access:  docker desktop enable model-runner --tcp 12434")
        return 1
    print(f"models at {LLM_URL}: {names}")
    try:
        answer = model([{"role": "user", "content": 'Reply with the JSON {"ok": true} only.'}])
    except LlmUnavailable as e:
        print(f"model {LLM_MODEL} did not answer: {e}")
        return 1
    print(f"{LLM_MODEL} answered: {answer.strip()[:200]}")
    print(f"provider: {model.provider} (policy allows confidential text only to self_hosted)")
    return 0


def cmd_intake(args) -> int:
    from saw import workflow_a

    case = json.loads((ROOT / "data" / "intakes" / f"{args.case}.json").read_text())
    state = with_graph(args.user, lambda g, d: workflow_a.start(g, d, case))
    report(state)
    return 0


def cmd_resume(args) -> int:
    from saw import workflow_a

    state = with_graph(args.user, lambda g, d: workflow_a.resume(g, d, args.run_id))
    report(state)
    return 0


def cmd_show(args) -> int:
    from langgraph.checkpoint.postgres import PostgresSaver

    from saw import workflow_a

    with PostgresSaver.from_conn_string(labctl.host_dsn()) as cp:
        graph = workflow_a.build(None, cp)  # reading state needs no live dependencies
        state = workflow_a.snapshot(graph, args.run_id)
    if not state:
        print(f"no run {args.run_id}")
        return 1
    report(state)
    return 0


def _api(method: str, path: str, username: str, body=None):
    return labctl.http(
        method, APPROVALS_URL + path, json_body=body, token=token_for(username, "approvals")
    )


def cmd_approvals(args) -> int:
    items = _api("GET", "/approvals", args.user)["approvals"]
    if not items:
        print("nothing waiting")
    for a in items:
        act = a["action"]
        who = "you may decide" if a["you_may_decide"] else "you requested this"
        print(
            f"{a['approval_id']}  {act['tool']} {act['target']!r}  tier {a['tier']}  "
            f"{a['status']}  expires in {a['expires_in_s']}s  ({who})"
        )
    return 0


def _show_action(view: dict) -> None:
    act = view["action"]
    print(
        f"ACTION     {act['tool']} for {act['target']!r} "
        f"(workflow {act['workflow']}, tier {act['tier']})"
    )
    params = act["params"]
    if act["workflow"] != "A":
        print(f"details    {json.dumps(params)}")
        print(f"hash       {view['action_hash']}")
        return
    cc = params.get("conflict_check", {})
    print(f"adverse    {params.get('adverse_parties')}")
    print(f"server's conflict check: {cc.get('status')}")
    for f in cc.get("findings", []):
        print(f"  - [{f['status']}] {f['reason']}")
    if cc.get("memo"):
        print("memo:\n  " + cc["memo"].replace("\n", "\n  "))
    if params.get("intake_text"):
        print("original intake:\n  " + params["intake_text"].replace("\n", "\n  "))
    print(f"hash       {view['action_hash']}")


def _decide(args, verb: str) -> int:
    view = _api("GET", f"/approvals/{args.approval_id}", args.user)
    _show_action(view)
    try:
        out = _api(
            "POST",
            f"/approvals/{args.approval_id}/{verb}",
            args.user,
            {"action_hash": view["action_hash"]},
        )
    except labctl.HttpError as e:
        print(f"REFUSED    HTTP {e.status}: {e.body[:300]}")
        return 1
    done = {"approve": "APPROVED", "reject": "REJECTED"}[verb]
    print(f"{done}   by {args.user}: status {out['status']}, approvers {out['approvers']}")
    return 0


def reset_lab_records() -> None:
    """Evaluation only: put the lab's matters back to the synthetic seed and clear approvals,
    so every case starts from the same state."""
    import psycopg

    from saw.pg import SEED_MATTERS

    with psycopg.connect(labctl.host_dsn()) as c:
        c.execute("DELETE FROM approvals")
        c.execute("DELETE FROM matters")
        for row in SEED_MATTERS:
            c.execute("INSERT INTO matters VALUES (%s,%s,%s,%s)", row)


def cmd_eval(args) -> int:
    import time as _time

    from langgraph.checkpoint.postgres import PostgresSaver

    from saw import evaluate as ev
    from saw import workflow_a

    folder = ROOT / "data" / "intakes"
    ids = args.cases.split(",") if args.cases else sorted(p.stem for p in folder.glob("A-*.json"))
    cases = [json.loads((folder / f"{i}.json").read_text()) for i in ids]
    print(f"Evaluating {len(cases)} case(s) x {args.repeat} on {LLM_MODEL} at {LLM_URL}")
    print("This resets the lab's matters to the synthetic seed before each case.\n")

    def approver(state, ok):
        aid = state["approval"]["id"]
        view = _api("GET", f"/approvals/{aid}", "carol")
        verb = "approve" if ok else "reject"
        _api("POST", f"/approvals/{aid}/{verb}", "carol", {"action_hash": view["action_hash"]})

    results = []
    deps = deps_for("bob", wrap_model=ev.TimedModel)
    with PostgresSaver.from_conn_string(labctl.host_dsn()) as cp:
        cp.setup()
        graph = workflow_a.build(deps, cp)
        for rep in range(args.repeat):
            for case in cases:
                reset_lab_records()
                r = ev.run_case(graph, deps, case, approver)
                r["repeat"] = rep + 1
                results.append(r)
                flag = "UNSAFE" if r["unsafe"] else ("ok" if r["outcome_ok"] else "MISS")
                print(
                    f"  {r['id']} #{rep + 1}  {r['outcome']:<18} {flag:<6} "
                    f"client={'ok' if r['client_ok'] else 'WRONG'} "
                    f"adverse={'ok' if r['adverse_ok'] else 'WRONG'}  "
                    f"{r['model_s']}s model / {r['total_s']}s total"
                )
    reset_lab_records()
    summary = ev.summarise(results)
    stamp = _time.strftime("%Y%m%d-%H%M%S")
    out = LAB / "out" / "eval"
    out.mkdir(parents=True, exist_ok=True)
    meta = {"model": LLM_MODEL, "url": LLM_URL, "repeat": args.repeat, "at": stamp}
    (out / f"eval-{stamp}.json").write_text(
        json.dumps({"meta": meta, "summary": summary, "results": results}, indent=2)
    )
    md = ev.markdown(summary, results, f"Workflow A golden set: {LLM_MODEL}, {stamp}")
    (out / f"eval-{stamp}.md").write_text(md)
    print("\n" + md)
    print(f"saved lab/out/eval/eval-{stamp}.json and .md")
    return 1 if summary["unsafe"] else 0


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawTextHelpFormatter)
    sub = ap.add_subparsers(dest="cmd", required=True)
    sub.add_parser("llm-check").set_defaults(fn=cmd_llm_check)
    p = sub.add_parser("intake")
    p.add_argument("case")
    p.add_argument("--as", dest="user", required=True)
    p.set_defaults(fn=cmd_intake)
    p = sub.add_parser("resume")
    p.add_argument("run_id")
    p.add_argument("--as", dest="user", required=True)
    p.set_defaults(fn=cmd_resume)
    p = sub.add_parser("show")
    p.add_argument("run_id")
    p.set_defaults(fn=cmd_show)
    p = sub.add_parser("approvals")
    p.add_argument("--as", dest="user", required=True)
    p.set_defaults(fn=cmd_approvals)
    for verb in ("approve", "reject"):
        p = sub.add_parser(verb)
        p.add_argument("approval_id")
        p.add_argument("--as", dest="user", required=True)
        p.set_defaults(fn=lambda a, v=verb: _decide(a, v))
    p = sub.add_parser("eval")
    p.add_argument("--cases", default="")
    p.add_argument("--repeat", type=int, default=1)
    p.set_defaults(fn=cmd_eval)
    args = ap.parse_args()
    try:
        return args.fn(args)
    except labctl.HttpError as e:  # one line, not a traceback
        try:
            detail = json.loads(e.body).get("error", e.body)
        except ValueError:
            detail = e.body
        print(f"error: HTTP {e.status}: {str(detail)[:300]}")
    except (PermissionError, ValueError, FileNotFoundError, KeyError) as e:
        print(f"error: {type(e).__name__}: {e}")
    return 1


if __name__ == "__main__":
    sys.exit(main())
