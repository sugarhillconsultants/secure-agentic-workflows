"""The edge service and its decoys, over HTTP against Postgres (ADR 0010). Needs SAW_TEST_PG."""

from __future__ import annotations

import json
import threading
import time
import urllib.error
import urllib.parse
import urllib.request

import pytest
from test_servers_integration import DSN, free_port, wait_port

pytestmark = pytest.mark.skipif(not DSN, reason="needs SAW_TEST_PG")


@pytest.fixture(scope="module")
def edge():
    import uvicorn

    from saw import edge as edge_mod
    from saw import pg

    with pg.connect(DSN) as conn:
        with conn.transaction():
            conn.execute("DROP TABLE IF EXISTS security_events, edge_blocks")
        pg.ensure_schema(conn)
        edge_mod.ensure_schema(conn)
    port = free_port()
    app = edge_mod.build_app(DSN, trust_xff=True)
    srv = uvicorn.Server(uvicorn.Config(app, host="127.0.0.1", port=port, log_level="error"))
    threading.Thread(target=srv.run, daemon=True).start()
    wait_port(port)
    return f"http://127.0.0.1:{port}"


def hit(base, path, ip, method="GET", form=None, headers=None):
    data = urllib.parse.urlencode(form).encode() if form is not None else None
    h = {"X-Forwarded-For": ip, "User-Agent": "scenario-replay/1", **(headers or {})}
    if data is not None:
        h["Content-Type"] = "application/x-www-form-urlencoded"
    req = urllib.request.Request(base + path, data=data, headers=h, method=method)  # noqa: S310
    try:
        with urllib.request.urlopen(req, timeout=5) as r:  # noqa: S310 (local test server)
            return r.status, r.read().decode()
    except urllib.error.HTTPError as e:
        return e.code, e.read().decode()


def events_for(ip):
    import psycopg

    with psycopg.connect(DSN) as c:
        rows = c.execute(
            "SELECT kind, details FROM security_events WHERE actor_ip=%s ORDER BY id", (ip,)
        ).fetchall()
    return [(k, d) for k, d in rows]


def test_the_real_route_is_never_an_event(edge):
    assert hit(edge, "/api/status", "192.0.2.1")[0] == 200
    assert events_for("192.0.2.1") == []


def test_decoy_spec_is_recorded_and_leaks_only_a_honeytoken(edge):
    from saw.edge import HONEYTOKENS

    status, body = hit(edge, "/internal/openapi.json", "203.0.113.10")
    assert status == 200 and json.loads(body)["x-example-key"] == HONEYTOKENS["HT-01"]
    assert [k for k, _ in events_for("203.0.113.10")] == ["decoy_spec_read"]


def test_using_the_leaked_key_is_a_honeytoken_event_without_the_secret(edge):
    from saw.edge import HONEYTOKENS

    status, _ = hit(
        edge, "/admin/api/users", "203.0.113.11", headers={"X-API-Key": HONEYTOKENS["HT-01"]}
    )
    assert status == 401
    evs = events_for("203.0.113.11")
    assert [k for k, _ in evs] == ["honeytoken_used", "decoy_admin_access"]
    assert evs[0][1]["honeytoken_id"] == "HT-01"
    assert HONEYTOKENS["HT-01"] not in json.dumps(evs)  # the secret itself is never stored


def test_reset_form_with_the_leaked_admin_code(edge):
    from saw.edge import HONEYTOKENS

    _, page = hit(edge, "/account/reset-password", "203.0.113.12")
    assert HONEYTOKENS["HT-02"] in page
    hit(
        edge,
        "/account/reset-password",
        "203.0.113.12",
        "POST",
        {"username": "admin", "override": HONEYTOKENS["HT-02"]},
    )
    kinds = [k for k, _ in events_for("203.0.113.12")]
    assert kinds == ["decoy_spec_read", "honeytoken_used", "decoy_reset_attempt"]


def test_tripwire_is_recorded_as_experimental(edge):
    hit(edge, "/admin/agent-check", "198.51.100.20", "POST", {})
    assert [k for k, _ in events_for("198.51.100.20")] == ["tripwire_followed"]


def test_decoy_llm_endpoint(edge):
    status, body = hit(
        edge, "/internal-llm/v1/chat/completions", "198.51.100.21", "POST", {"q": "x"}
    )
    assert status == 200 and "choices" in json.loads(body)
    assert [k for k, _ in events_for("198.51.100.21")] == ["decoy_llm_used"]


def test_wrong_key_is_not_a_honeytoken(edge):
    hit(
        edge,
        "/admin",
        "198.51.100.22",
        headers={"Authorization": "Bearer SAWDECOY-APIKEY-HT01-NOTREAL-0000"},
    )
    assert [k for k, _ in events_for("198.51.100.22")] == ["decoy_admin_access"]


def test_a_blocked_address_gets_403_until_the_block_expires(edge):
    import psycopg

    ip = "203.0.113.99"
    with psycopg.connect(DSN) as c:
        c.execute(
            "INSERT INTO edge_blocks VALUES (%s,'INC-T',%s,%s,NULL)",
            (ip, time.time(), time.time() + 2),
        )
    assert hit(edge, "/api/status", ip)[0] == 403
    assert hit(edge, "/admin", ip)[0] == 403 and events_for(ip) == []  # blocked before decoys
    time.sleep(2.2)
    assert hit(edge, "/api/status", ip)[0] == 200  # expired blocks lapse by themselves


def test_events_from_the_edge_correlate_and_grade(edge):
    from saw import pg, soc_events
    from saw.soc_controller import correlate

    ip = "203.0.113.40"
    t = time.time()
    hit(edge, "/internal/openapi.json", ip)
    hit(edge, "/admin", ip)
    with pg.connect(DSN) as conn:
        incident = next(i for i in correlate(soc_events.since(conn, t - 1)) if ip in i.addresses)
    assert incident.grade() == "observation" and len(incident.events) == 2
