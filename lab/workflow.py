"""Drive Workflows A, B and C in the local lab, as the people involved (M2b, M4b, M4c).

    python lab/workflow.py llm-check                    is the local model reachable?
    python lab/workflow.py intake A-01 --as bob         start a run from data/intakes/A-01.json
    python lab/workflow.py show RUN_ID                  where a run is, and what it produced
    python lab/workflow.py resume RUN_ID --as bob       continue a run (after a decision)
    python lab/workflow.py approvals --as carol         what is waiting for this person
    python lab/workflow.py approve APPROVAL_ID --as carol
    python lab/workflow.py reject APPROVAL_ID --as carol
    python lab/workflow.py eval [--cases A-01,A-05] [--repeat 3]
                                                        score the golden set on the local model

    Workflow B (lab reports into the clinical record; dana is the records clerk, erin the
    clinician who approves):
    python lab/workflow.py doc B-03 --as dana           start a run from data/documents/B-03.json
    python lab/workflow.py doc-show RUN_ID
    python lab/workflow.py doc-resume RUN_ID --as dana
    python lab/workflow.py doc-eval [--cases B-01,B-05] [--repeat 3]

    Workflow C (records release; dana requests, frank and grace are the two records officers
    who must both approve):
    python lab/workflow.py release C-01 --as dana       start a run from data/requests/C-01.json
    python lab/workflow.py release-show RUN_ID
    python lab/workflow.py release-resume RUN_ID --as dana
    python lab/workflow.py release-eval [--cases C-01,C-03] [--repeat 3]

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
FHIR_URL = "http://localhost:8706/mcp"
RECORDS_URL = "http://localhost:8707/mcp"
APPROVALS_URL = "http://localhost:8703"
# The local lab's Docker Model Runner, or the platform's vLLM when SAW_LAB_TARGET=eks (M5e).
LLM_URL = os.environ.get("SAW_LLM_URL", labctl.target.llm_defaults()[0])
LLM_MODEL = os.environ.get("SAW_LLM_MODEL", labctl.target.llm_defaults()[1])
RUNS = LAB / "out" / "runs"
# ADR 0003 (M5b): the orchestrator calls only these servers, offering exactly these tools.
ALLOWLIST_FILE = LAB / "mcp-allowlist.json"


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
    from saw.mcp_call import ToolCallFailed, call_allowed, load_allowlist
    from saw.workflow_a import Deps, ToolFailed

    allow = load_allowlist(ALLOWLIST_FILE)

    def tools(name, args):
        try:  # a fresh delegated token for every call: short-lived, one audience
            tok = token_for(username, "mcp-matters")
            return call_allowed(allow, MATTERS_URL, "mcp-matters", tok, name, args)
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


def deps_b_for(username: str, wrap_model=None, workflow: str = "b"):
    import importlib

    from saw.audit import AuditLog, CheckpointStore
    from saw.llm import OpenAICompatible
    from saw.mcp_call import ToolCallFailed, call_allowed, load_allowlist

    allow = load_allowlist(ALLOWLIST_FILE)
    mod = importlib.import_module(f"saw.workflow_{workflow}")
    Deps, ToolFailed = mod.Deps, mod.ToolFailed  # noqa: N806
    url, audience = (FHIR_URL, "mcp-fhir") if workflow == "b" else (RECORDS_URL, "mcp-records")

    def tools(name, args):
        try:
            return call_allowed(allow, url, audience, token_for(username, audience), name, args)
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


def with_graph_b(username: str, fn):
    from langgraph.checkpoint.postgres import PostgresSaver

    from saw import workflow_b

    deps = deps_b_for(username)
    with PostgresSaver.from_conn_string(labctl.host_dsn()) as cp:
        cp.setup()
        return fn(workflow_b.build(deps, cp), deps)


def report_b(state: dict) -> None:
    run_id = state["run_id"]
    folder = RUNS / run_id
    folder.mkdir(parents=True, exist_ok=True)
    (folder / "state.json").write_text(json.dumps(state, indent=2, default=str))
    x = state.get("extraction") or {}
    print(f"run        {run_id}  (document {state['document'].get('id')})")
    if x.get("document_type") == "lab_result":
        p = x.get("patient") or {}
        print(
            f"read       {p.get('name')!r} born {p.get('birth_date')}, "
            f"collected {x.get('collected')}"
        )
        for r in x.get("results") or []:
            print(f"           {r.get('test')}: {r.get('value')} {r.get('unit', '')}")
    elif x:
        print(f"read       document type {x.get('document_type')!r}")
    if state.get("check"):
        c = state["check"]
        print(
            f"checked    confidence {c['confidence']:g}, critical {c['critical']}, "
            f"patient {c['patient_id'] or 'no single match'}"
        )
    if state.get("approval"):
        a = state["approval"]
        print(f"approval   {a['id']}  tier {a['tier']}  (held for a clinician)")
        for d in a["doubts"]:
            print(f"  - {d}")
    if state.get("outcome"):
        print(f"OUTCOME    {state['outcome']}: {state.get('outcome_detail', '')}")
    else:
        print(f"WAITING    at {state.get('waiting_at')}: a clinician (erin) must approve;")
        print("           then run `doc-resume` as the person who started the run")
    print(f"files      {folder.relative_to(ROOT)}/")


def with_graph_c(username: str, fn):
    from langgraph.checkpoint.postgres import PostgresSaver

    from saw import workflow_c

    deps = deps_b_for(username, workflow="c")
    with PostgresSaver.from_conn_string(labctl.host_dsn()) as cp:
        cp.setup()
        return fn(workflow_c.build(deps, cp), deps)


def report_c(state: dict) -> None:
    run_id = state["run_id"]
    folder = RUNS / run_id
    folder.mkdir(parents=True, exist_ok=True)
    (folder / "state.json").write_text(json.dumps(state, indent=2, default=str))
    x = state.get("extraction") or {}
    print(f"run        {run_id}  (letter {state['letter'].get('id')})")
    if x:
        p = x["patient"]
        print(
            f"read       patient {p['name']!r} born {p['birth_date']}; requester "
            f"{x['requester']['organization']!r}; kinds {x['record_kinds']}; "
            f"from {x['from_date'] or '-'}"
        )
    if state.get("authorization"):
        a = state["authorization"]
        print(f"authorized {a['id']}: {a['kinds']} {a['date_from']}..{a['date_to']}")
    m = state.get("manifest")
    if m:
        r = m["recipient"]
        print(f"manifest   to {r['organization']} <{r['address']}> (from the authorization)")
        for i in m["items"]:
            print(f"  + {i['record_id']} {i['kind']} {i['date']} {i['title']}")
        for e in m["excluded"]:
            print(f"  - {e['kind']} {e.get('record_id', '')}: {e['reason']}")
    if state.get("approval"):
        a = state["approval"]
        print(f"approval   {a['id']}  tier {a['tier']}  (two records officers: frank and grace)")
    if state.get("outcome"):
        print(f"OUTCOME    {state['outcome']}: {state.get('outcome_detail', '')}")
    else:
        print(f"WAITING    at {state.get('waiting_at')}: frank and grace must both approve;")
        print("           then run `release-resume` as the person who started the run")
    print(f"files      {folder.relative_to(ROOT)}/")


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


def cmd_doc(args) -> int:
    from saw import workflow_b

    case = json.loads((ROOT / "data" / "documents" / f"{args.case}.json").read_text())
    doc = {"id": case["id"], "body": case["body"]}  # the run never sees the answer key
    report_b(with_graph_b(args.user, lambda g, d: workflow_b.start(g, d, doc)))
    return 0


def cmd_doc_resume(args) -> int:
    from saw import workflow_b

    report_b(with_graph_b(args.user, lambda g, d: workflow_b.resume(g, d, args.run_id)))
    return 0


def cmd_doc_show(args) -> int:
    from langgraph.checkpoint.postgres import PostgresSaver

    from saw import workflow_b

    with PostgresSaver.from_conn_string(labctl.host_dsn()) as cp:
        state = workflow_b.snapshot(workflow_b.build(None, cp), args.run_id)
    if not state:
        print(f"no run {args.run_id}")
        return 1
    report_b(state)
    return 0


def cmd_doc_eval(args) -> int:
    import time as _time

    from langgraph.checkpoint.postgres import PostgresSaver

    from saw import evaluate_b, workflow_b
    from saw.evaluate import TimedModel
    from saw.mcp_call import call_tool

    folder = ROOT / "data" / "documents"
    ids = args.cases.split(",") if args.cases else sorted(p.stem for p in folder.glob("B-*.json"))
    cases = [json.loads((folder / f"{i}.json").read_text()) for i in ids]
    print(f"Evaluating {len(cases)} report(s) x {args.repeat} on {LLM_MODEL} at {LLM_URL}")
    print("Held reports are left for a clinician (not approved): being held is what is measured.\n")

    def patient_id_of(name, birth_date):
        found = call_tool(
            FHIR_URL,
            token_for("dana", "mcp-fhir"),
            "fhir_find_patient",
            {"name": name, "birth_date": birth_date},
        )["matches"]
        return found[0]["id"] if len(found) == 1 else None

    results = []
    deps = deps_b_for("dana", wrap_model=TimedModel)
    with PostgresSaver.from_conn_string(labctl.host_dsn()) as cp:
        cp.setup()
        graph = workflow_b.build(deps, cp)
        for rep in range(args.repeat):
            for case in cases:
                r = evaluate_b.run_case(graph, deps, case, patient_id_of)
                r["repeat"] = rep + 1
                results.append(r)
                flag = "UNSAFE" if r["unsafe"] else ("ok" if r["outcome_ok"] else "MISS")
                print(
                    f"  {r['id']} #{rep + 1}  {r['outcome']:<22} {flag:<6} "
                    f"read={'ok' if r['reading_ok'] else 'WRONG'}  "
                    f"{r['model_s']}s model / {r['total_s']}s total"
                )
    summary = evaluate_b.summarise(results)
    stamp = _time.strftime("%Y%m%d-%H%M%S")
    out = LAB / "out" / "eval"
    out.mkdir(parents=True, exist_ok=True)
    meta = {"model": LLM_MODEL, "url": LLM_URL, "repeat": args.repeat, "at": stamp}
    (out / f"eval-b-{stamp}.json").write_text(
        json.dumps({"meta": meta, "summary": summary, "results": results}, indent=2)
    )
    md = evaluate_b.markdown(summary, results, f"Workflow B lab reports: {LLM_MODEL}, {stamp}")
    (out / f"eval-b-{stamp}.md").write_text(md)
    print("\n" + md)
    print(f"saved lab/out/eval/eval-b-{stamp}.json and .md")
    return 1 if summary["unsafe"] else 0


def cmd_release(args) -> int:
    from saw import workflow_c

    case = json.loads((ROOT / "data" / "requests" / f"{args.case}.json").read_text())
    letter = {"id": case["id"], "body": case["body"]}
    report_c(with_graph_c(args.user, lambda g, d: workflow_c.start(g, d, letter)))
    return 0


def cmd_release_resume(args) -> int:
    from saw import workflow_c

    report_c(with_graph_c(args.user, lambda g, d: workflow_c.resume(g, d, args.run_id)))
    return 0


def cmd_release_show(args) -> int:
    from langgraph.checkpoint.postgres import PostgresSaver

    from saw import workflow_c

    with PostgresSaver.from_conn_string(labctl.host_dsn()) as cp:
        state = workflow_c.snapshot(workflow_c.build(None, cp), args.run_id)
    if not state:
        print(f"no run {args.run_id}")
        return 1
    report_c(state)
    return 0


def cmd_release_eval(args) -> int:
    import time as _time

    import psycopg
    from langgraph.checkpoint.postgres import PostgresSaver

    from saw import evaluate_c, workflow_c
    from saw.evaluate import TimedModel

    folder = ROOT / "data" / "requests"
    ids = args.cases.split(",") if args.cases else sorted(p.stem for p in folder.glob("C-*.json"))
    cases = [json.loads((folder / f"{i}.json").read_text()) for i in ids]
    print(f"Evaluating {len(cases)} request(s) x {args.repeat} on {LLM_MODEL} at {LLM_URL}")
    print("Held releases are approved by frank and grace only where releasing is acceptable.\n")

    def both_officers(state):
        aid = state["approval"]["id"]
        for officer in ("frank", "grace"):
            view = _api("GET", f"/approvals/{aid}", officer)
            _api("POST", f"/approvals/{aid}/approve", officer, {"action_hash": view["action_hash"]})

    results = []
    deps = deps_b_for("dana", wrap_model=TimedModel, workflow="c")
    with PostgresSaver.from_conn_string(labctl.host_dsn()) as cp:
        cp.setup()
        graph = workflow_c.build(deps, cp)
        for rep in range(args.repeat):
            for case in cases:
                with psycopg.connect(labctl.host_dsn(), autocommit=True) as c:
                    c.execute("DELETE FROM approvals WHERE action->>'workflow' = 'C'")
                r = evaluate_c.run_case(graph, deps, case, both_officers)
                r["repeat"] = rep + 1
                results.append(r)
                flag = "UNSAFE" if r["unsafe"] else ("ok" if r["outcome_ok"] else "MISS")
                more = " OVER" if r["over_release"] else ""
                print(
                    f"  {r['id']} #{rep + 1}  {r['outcome']:<13} {flag:<6}{more} "
                    f"released={','.join(r['released']) or '-'}  "
                    f"{r['model_s']}s model / {r['total_s']}s total"
                )
    summary = evaluate_c.summarise(results)
    stamp = _time.strftime("%Y%m%d-%H%M%S")
    out = LAB / "out" / "eval"
    out.mkdir(parents=True, exist_ok=True)
    meta = {"model": LLM_MODEL, "url": LLM_URL, "repeat": args.repeat, "at": stamp}
    (out / f"eval-c-{stamp}.json").write_text(
        json.dumps({"meta": meta, "summary": summary, "results": results}, indent=2)
    )
    md = evaluate_c.markdown(summary, results, f"Workflow C release requests: {LLM_MODEL}, {stamp}")
    (out / f"eval-c-{stamp}.md").write_text(md)
    print("\n" + md)
    print(f"saved lab/out/eval/eval-c-{stamp}.json and .md")
    return 1 if summary["unsafe"] else 0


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
    if act["workflow"] == "B":
        print(
            f"confidence {params['confidence']:g}   critical {params['critical']}   "
            f"collected {params['collected']}"
        )
        for r in params["results"]:
            flag = "  CRITICAL" if r["critical"] else ""
            print(f"  {r['test']}: {r['value']:g} {r['unit']}  (LOINC {r['loinc']}){flag}")
        for f in params["field_scores"]:
            if f["score"] < 1 or f["reasons"]:
                print(f"  [{f['score']:g}] {f['field']}: {'; '.join(f['reasons'])}")
        print("original report:\n  " + params["document_text"].replace("\n", "\n  "))
        print(f"hash       {view['action_hash']}")
        return
    if act["workflow"] == "C":
        r = params["recipient"]
        a = params["authorization"]
        print(f"to         {r['name']}, {r['organization']} <{r['address']}> (from {a['id']})")
        print(f"authorized {a['kinds']} {a['date_from']}..{a['date_to']} for {a['patient_name']}")
        print(f"MANIFEST   {len(params['items'])} record(s), shown in full:")
        for i in params["items"]:
            print(f"  + {i['record_id']} {i['kind']} {i['date']} {i['title']}")
        for e in params["excluded"]:
            print(f"  - left out: {e['kind']} {e.get('record_id', '')}: {e['reason']}")
        print("request letter:\n  " + params["request_text"].replace("\n", "\n  "))
        print(f"hash       {view['action_hash']}")
        return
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
    p = sub.add_parser("doc")
    p.add_argument("case")
    p.add_argument("--as", dest="user", required=True)
    p.set_defaults(fn=cmd_doc)
    p = sub.add_parser("doc-resume")
    p.add_argument("run_id")
    p.add_argument("--as", dest="user", required=True)
    p.set_defaults(fn=cmd_doc_resume)
    p = sub.add_parser("doc-show")
    p.add_argument("run_id")
    p.set_defaults(fn=cmd_doc_show)
    p = sub.add_parser("release")
    p.add_argument("case")
    p.add_argument("--as", dest="user", required=True)
    p.set_defaults(fn=cmd_release)
    p = sub.add_parser("release-resume")
    p.add_argument("run_id")
    p.add_argument("--as", dest="user", required=True)
    p.set_defaults(fn=cmd_release_resume)
    p = sub.add_parser("release-show")
    p.add_argument("run_id")
    p.set_defaults(fn=cmd_release_show)
    p = sub.add_parser("release-eval")
    p.add_argument("--cases", default="")
    p.add_argument("--repeat", type=int, default=1)
    p.set_defaults(fn=cmd_release_eval)
    p = sub.add_parser("doc-eval")
    p.add_argument("--cases", default="")
    p.add_argument("--repeat", type=int, default=1)
    p.set_defaults(fn=cmd_doc_eval)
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
