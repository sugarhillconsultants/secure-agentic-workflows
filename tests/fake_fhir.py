"""A tiny in-memory FHIR R4 store for tests: the handful of interactions saw.fhir uses.

Patient search by family/given (prefix, case-insensitive, as HAPI does) and birthdate;
Observation search by subject; transaction bundles of POSTs with ifNoneExist on an identifier.
`down = True` makes every request fail with HTTP 503 (a store outage).
"""

from __future__ import annotations

import json
import threading
import urllib.parse
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer


class FakeFhir:
    def __init__(self):
        self.resources: dict[str, dict[str, dict]] = {"Patient": {}, "Observation": {}}
        self.next_id = 1
        self.down = False
        self.lock = threading.Lock()
        self.transactions = 0

    def _ident(self, res):
        return {f"{i.get('system')}|{i.get('value')}" for i in res.get("identifier", [])}

    def transaction(self, bundle):
        out = []
        with self.lock:
            self.transactions += 1
            for e in bundle["entry"]:
                res, req = e["resource"], e["request"]
                kind = res["resourceType"]
                cond = req.get("ifNoneExist", "")
                key = cond.removeprefix("identifier=")
                existing = next(
                    (r for r in self.resources[kind].values() if key and key in self._ident(r)),
                    None,
                )
                if existing:
                    out.append(
                        {"response": {"status": "200 OK", "location": f"{kind}/{existing['id']}"}}
                    )
                    continue
                rid = str(self.next_id)
                self.next_id += 1
                self.resources[kind][rid] = {**res, "id": rid}
                out.append(
                    {
                        "response": {
                            "status": "201 Created",
                            "location": f"{kind}/{rid}/_history/1",
                        }
                    }
                )
        return {"resourceType": "Bundle", "type": "transaction-response", "entry": out}

    def search(self, kind, q):
        rows = list(self.resources[kind].values())
        if kind == "Patient":

            def ok(p):
                n = p["name"][0]
                fam = q.get("family", [""])[0].casefold()
                giv = q.get("given", [""])[0].casefold()
                return (
                    n["family"].casefold().startswith(fam)
                    and any(g.casefold().startswith(giv) for g in n["given"])
                    and p.get("birthDate") == q.get("birthdate", [None])[0]
                )

            rows = [p for p in rows if ok(p)]
        elif kind == "Observation":
            subj = q.get("subject", [""])[0]
            rows = [o for o in rows if o["subject"]["reference"] == subj]
        return {
            "resourceType": "Bundle",
            "type": "searchset",
            "entry": [{"resource": r} for r in rows],
        }

    def serve(self) -> tuple[str, ThreadingHTTPServer]:
        store = self

        class Handler(BaseHTTPRequestHandler):
            def log_message(self, *a):
                pass

            def _send(self, code, body):
                data = json.dumps(body).encode()
                self.send_response(code)
                self.send_header("Content-Type", "application/fhir+json")
                self.send_header("Content-Length", str(len(data)))
                self.end_headers()
                self.wfile.write(data)

            def do_GET(self):  # noqa: N802
                if store.down:
                    return self._send(503, {"resourceType": "OperationOutcome"})
                url = urllib.parse.urlparse(self.path)
                path = url.path.removeprefix("/fhir").strip("/")
                if path == "metadata":
                    return self._send(200, {"resourceType": "CapabilityStatement"})
                if path in store.resources:
                    return self._send(200, store.search(path, urllib.parse.parse_qs(url.query)))
                return self._send(404, {"resourceType": "OperationOutcome"})

            def do_POST(self):  # noqa: N802
                if store.down:
                    return self._send(503, {"resourceType": "OperationOutcome"})
                body = json.loads(self.rfile.read(int(self.headers["Content-Length"])))
                if body.get("type") != "transaction":
                    return self._send(400, {"resourceType": "OperationOutcome"})
                return self._send(200, store.transaction(body))

        srv = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        threading.Thread(target=srv.serve_forever, daemon=True).start()
        return f"http://127.0.0.1:{srv.server_address[1]}/fhir", srv
