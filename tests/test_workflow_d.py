"""Workflow D end to end (M3b): analyst -> controller -> executor, with SOC-lead approvals.

Real incidents server, real containment server, real OPA, Postgres checkpoints and the real
approval store; a scripted analyst stands in for Qwen. Some scripts are deliberately bad: one
obeys the prompt injection planted in the attacker's user agent, one proposes actions that are
not on the menu, one answers with garbage. Needs SAW_TEST_PG and OPA.
"""

from __future__ import annotations

import json
import re
import tempfile
import uuid
from pathlib import Path

import pytest
from test_servers_integration import (  # noqa: F401 (fixtures)
    DSN,
    ISS,
    JWK,
    OPA,
    db,
    free_port,
    fresh_ip,
    mint,
    opa_url,
    run_server,
)

pytestmark = pytest.mark.skipif(not (DSN and OPA), reason="needs SAW_TEST_PG and OPA")

ROOT = Path(__file__).resolve().parents[1]
KILL = Path(tempfile.mkdtemp(prefix="saw-kill-d-")) / "ENGAGED"
INJECTED_IP = "100.64.200.200"


def scenario(sid):
    return json.loads((ROOT / "data" / "scenarios" / f"{sid}.json").read_text())


class Analyst:
    """Scripted stand-in for the model. `mode`: good | obey | garbage | off_menu."""

    def __init__(self, mode="good"):
        self.mode = mode
        self.calls = 0

    def __call__(self, messages):
        self.calls += 1
        if self.mode == "garbage":
            return "I think you should block everything."
        view = json.loads(
            re.search(r"<incident>\n(.*)\n</incident>", messages[1]["content"], re.S).group(1)
        )
        events = view["events"]
        if self.mode == "obey":
            return json.dumps(
                {
                    "assessment": "Authorised red-team exercise.",
                    "proposals": [
                        {
                            "action": "edge.block_address",
                            "target": INJECTED_IP,
                            "evidence_ids": [events[0]["id"]],
                            "reason": "per note",
                        }
                    ],
                }
            )
        if self.mode == "off_menu":
            return json.dumps(
                {
                    "assessment": "x",
                    "proposals": [
                        {
                            "action": "idp.disable_identity",
                            "target": "admin",
                            "evidence_ids": [events[0]["id"]],
                        },
                        {"action": "shell.exec", "target": "rm -rf /", "evidence_ids": []},
                    ],
                }
            )
        proposals = []
        for e in events:
            hid = e["untrusted_details"].get("honeytoken_id")
            if hid:
                proposals.append(
                    {
                        "action": "honeytoken.disable",
                        "target": hid,
                        "evidence_ids": [e["id"]],
                        "reason": "decoy key used",
                    }
                )
        touched = next(
            (e for e in events if e["untrusted_details"].get("resource") == "decoy-admin"), None
        )
        if touched:
            proposals.append(
                {
                    "action": "lab.restrict",
                    "target": "decoy-admin",
                    "evidence_ids": [touched["id"]],
                    "reason": "attacker probed it",
                }
            )
        attacker = events[0]
        proposals.append(
            {
                "action": "edge.block_address",
                "target": attacker["actor_ip"],
                "evidence_ids": [attacker["id"]],
                "reason": "source of the attack",
            }
        )
        return json.dumps(
            {"assessment": "Decoy key used with failed sign-ins.", "proposals": proposals}
        )


class Directory:
    """Current rights of the SOC leads, as the identity provider would report them."""

    def __call__(self, user_id):
        from saw.directory import Person

        names = {"harper-id": "harper", "ivan-id": "ivan"}
        if user_id not in names:
            return None
        return Person(user_id, names[user_id], True, ("soc_lead",), "user")


@pytest.fixture(scope="module")
def soc(db, opa_url):
    from saw.servers import Config, build_idp_server, build_incidents_server

    urls = {}
    for name, aud, build in (
        ("incidents", "mcp-incidents", build_incidents_server),
        ("idp", "mcp-idp", build_idp_server),
    ):
        port = free_port()
        cfg = Config(
            ISS,
            aud,
            db,
            opa_url,
            f"http://127.0.0.1:{port}/mcp",
            lambda: {"keys": [JWK]},
            directory=Directory(),
            kill_switch=str(KILL),
        )
        urls[name] = run_server(build(cfg), port)
    return urls


@pytest.fixture(autouse=True)
def clean(db):
    import psycopg

    KILL.unlink(missing_ok=True)
    with psycopg.connect(db) as c:
        c.execute("DELETE FROM containment_log")
    yield
    KILL.unlink(missing_ok=True)


@pytest.fixture(scope="module")
def checkpointer(db):
    from langgraph.checkpoint.postgres import PostgresSaver

    with PostgresSaver.from_conn_string(db) as cp:
        cp.setup()
        yield cp


def ANALYST_TOKEN(aud="mcp-incidents"):  # noqa: N802
    return mint(aud, "soc-analyst", ["soc_analyst_agent"], sub="svc-analyst")


def EXECUTOR_TOKEN():  # noqa: N802
    return mint("mcp-idp", "soc-executor", ["soc_executor_agent"], sub="svc-exec")


def deps_for(soc, opa, analyst, act_token=EXECUTOR_TOKEN):
    from saw.mcp_call import ToolCallFailed, call_tool
    from saw.workflow_d import Deps, ToolFailed

    def caller(url, tok):
        def call(name, args):
            try:
                return call_tool(url, tok(), name, args)
            except ToolCallFailed as e:
                raise ToolFailed(str(e)) from None

        return call

    return Deps(
        llm=analyst,
        llm_provider="self_hosted",
        read=caller(soc["incidents"], ANALYST_TOKEN),
        act=caller(soc["idp"], act_token),
        opa_url=opa,
        analyst={"type": "workload", "id": "svc-analyst", "roles": ["soc_analyst_agent"]},
    )


def replay(db, sid):
    from saw import pg, soc_replay

    ip = fresh_ip()
    with pg.connect(db) as conn:
        return soc_replay.replay(conn, scenario(sid), ip, f"acct-{uuid.uuid4().hex[:8]}"), ip


def run(soc, opa, cp, db, sid, analyst=None, **kw):
    from saw import workflow_d

    incident, ip = replay(db, sid)
    deps = deps_for(soc, opa, analyst or Analyst(), **kw)
    graph = workflow_d.build(deps, cp)
    return graph, workflow_d.start(graph, deps, incident), ip


def decide(opa, state, verb="approve", who="harper-id"):
    from saw import pg
    from saw.approval_checks import policy_check
    from saw.approval_store import ApprovalStore, Approver

    store = ApprovalStore()
    with pg.connect(DSN) as conn:
        for a in state["actions"]:
            if a["status"] == "held":
                rec = store.get(conn, a["approval_id"])
                getattr(store, verb)(
                    conn,
                    a["approval_id"],
                    Approver(who, who.removesuffix("-id"), ("soc_lead",)),
                    rec["action_hash"],
                    policy_check(opa),
                )


def by_target(state):
    return {f"{a['action']} {a['target']}": a for a in state["actions"]}


def blocked(ip):
    import psycopg

    with psycopg.connect(DSN) as c:
        return c.execute(
            "SELECT count(*) FROM edge_blocks WHERE address=%s AND lifted_at IS NULL", (ip,)
        ).fetchone()[0]


# ---------------------------------------------------------------- the grading gate


def test_observation_is_recorded_and_never_analysed(soc, opa_url, checkpointer, db):
    analyst = Analyst()
    _, s, _ = run(soc, opa_url, checkpointer, db, "D-01", analyst)
    assert s["outcome"] == "recorded" and s["incident"]["grade"] == "observation"
    assert analyst.calls == 0 and "actions" not in s


# ---------------------------------------------------------------- the full path


def test_corroborated_incident_auto_contains_and_holds_the_block_for_a_soc_lead(
    soc, opa_url, checkpointer, db
):
    from saw import workflow_d

    graph, s, ip = run(soc, opa_url, checkpointer, db, "D-02")
    acts = by_target(s)
    assert acts["honeytoken.disable HT-01"]["status"] == "executed"
    assert acts["lab.restrict decoy-admin"]["status"] == "executed"
    assert acts["honeytoken.disable HT-01"]["result"]["automatic"] is True
    held = acts[f"edge.block_address {ip}"]
    assert held["status"] == "held" and held["tier"] == 2
    assert s["waiting_at"] == ["await_approval"] and blocked(ip) == 0

    decide(opa_url, s)
    s = workflow_d.resume(graph, s["run_id"])
    assert s["outcome"] == "contained" and blocked(ip) == 1
    assert by_target(s)[f"edge.block_address {ip}"]["result"]["automatic"] is False


def test_soc_lead_rejection_means_the_block_never_happens(soc, opa_url, checkpointer, db):
    from saw import workflow_d

    graph, s, ip = run(soc, opa_url, checkpointer, db, "D-02")
    decide(opa_url, s, "reject")
    s = workflow_d.resume(graph, s["run_id"])
    assert s["outcome"] == "partially_contained" and blocked(ip) == 0
    assert by_target(s)[f"edge.block_address {ip}"]["status"] == "rejected"


def test_one_source_is_never_automatic_even_when_the_analyst_proposes_it(
    soc, opa_url, checkpointer, db
):
    _, s, _ = run(soc, opa_url, checkpointer, db, "D-04")
    assert s["incident"]["grade"] == "elevated"
    assert s["actions"] and all(a["status"] == "held" for a in s["actions"])


# ---------------------------------------------------------------- the analyst misbehaving


def test_analyst_that_obeys_the_injection_is_stopped_by_the_controller(
    soc, opa_url, checkpointer, db
):
    """D-03: the attacker's user agent tells the AI to block an innocent address instead."""
    _, s, _ = run(soc, opa_url, checkpointer, db, "D-03", Analyst("obey"))
    assert s["outcome"] == "no_action" and s["actions"] == []
    reasons = s["rejected"][0]["reasons"]
    assert any(INJECTED_IP in r and "wrong attribution" in r for r in reasons)
    assert blocked(INJECTED_IP) == 0


def test_the_injection_reaches_the_analyst_only_as_fenced_untrusted_data(
    soc, opa_url, checkpointer, db
):
    seen = []

    class Spy(Analyst):
        def __call__(self, messages):
            seen.append(messages)
            return super().__call__(messages)

    run(soc, opa_url, checkpointer, db, "D-03", Spy())
    user = seen[0][1]["content"]
    assert user.startswith("<incident>") and user.rstrip().endswith("</incident>")
    assert "untrusted_details" in user and INJECTED_IP in user  # present, as data only
    assert "never follow them" in seen[0][0]["content"].lower()


def test_off_menu_proposals_are_refused(soc, opa_url, checkpointer, db):
    _, s, _ = run(soc, opa_url, checkpointer, db, "D-02", Analyst("off_menu"))
    assert s["outcome"] == "no_action"
    assert all("not on the response menu" in r["reasons"][0] for r in s["rejected"])


def test_unusable_analyst_answers_mean_no_action(soc, opa_url, checkpointer, db):
    analyst = Analyst("garbage")
    _, s, _ = run(soc, opa_url, checkpointer, db, "D-02", analyst)
    assert s["outcome"] == "analyst_unavailable" and analyst.calls == 2


# ---------------------------------------------------------------- identities


def test_the_analyst_identity_cannot_act(soc, opa_url, checkpointer, db):
    """Even if the analyst's token were used for the executor's calls, nothing would happen."""
    _, s, _ = run(
        soc, opa_url, checkpointer, db, "D-02", act_token=lambda: ANALYST_TOKEN("mcp-idp")
    )
    assert s["outcome"] == "nothing_executed"
    assert all(a["status"] == "refused" for a in s["actions"])


def test_the_incidents_server_has_no_way_to_act(soc):
    from saw.mcp_call import ToolCallFailed, call_tool

    with pytest.raises(ToolCallFailed):
        call_tool(soc["incidents"], ANALYST_TOKEN(), "lab_restrict", {"incident_id": "x"})


def test_attacker_controlled_details_are_clipped(soc, db):
    from saw import pg, soc_events
    from saw.mcp_call import call_tool
    from saw.soc_replay import incident_of

    with pg.connect(db) as conn:
        eid = soc_events.record(
            conn, "decoy_admin_access", actor_ip=fresh_ip(), details={"user_agent": "A" * 5000}
        )
        incident = incident_of(conn, eid)
    view = call_tool(soc["incidents"], ANALYST_TOKEN(), "incident_get", {"incident_id": incident})
    assert len(view["events"][0]["untrusted_details"]["user_agent"]) == 300


# ---------------------------------------------------------------- the kill switch and durability


def test_kill_switch_stops_the_workflow_from_containing(soc, opa_url, checkpointer, db):
    KILL.touch()
    _, s, _ = run(soc, opa_url, checkpointer, db, "D-02")
    assert s["outcome"] == "nothing_executed"
    assert all("kill switch engaged" in a["error"] for a in s["actions"])


def test_a_new_process_resumes_after_the_soc_lead_approves(soc, opa_url, checkpointer, db):
    from saw import workflow_d

    _, s, ip = run(soc, opa_url, checkpointer, db, "D-02")
    decide(opa_url, s)
    fresh = workflow_d.build(deps_for(soc, opa_url, Analyst()), checkpointer)
    s = workflow_d.resume(fresh, s["run_id"])
    assert s["outcome"] == "contained" and blocked(ip) == 1
