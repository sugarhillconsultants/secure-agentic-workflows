"""A small FHIR R4 client for the FHIR MCP server (Workflow B, M4a).

Only the FHIR MCP server talks to the FHIR store (HAPI FHIR in the lab). The store has no
authentication of its own, so it sits on a network that only that server can reach, and no port
is published to the host: every read and write goes through the server's token, policy and
approval gates.

Writes are idempotent at the store too. Each Observation carries an identifier made from the
source document and the test, and is created with `ifNoneExist` on that identifier, so a retry
after a crash between the store's commit and ours never records a result twice (ADR 0014).

Patients are synthetic and seeded from data/patients.json (conditional create by identifier).
"""

from __future__ import annotations

import json
import urllib.error
import urllib.parse
import urllib.request
from pathlib import Path
from typing import Any

MRN_SYSTEM = "urn:saw:synthetic-mrn"
OBS_SYSTEM = "urn:saw:document-result"
SEED = Path(__file__).resolve().parents[2] / "data" / "patients.json"


class FhirError(Exception):
    pass


class FhirClient:
    def __init__(self, base_url: str, timeout_s: float = 20.0):
        self.base = base_url.rstrip("/")
        self.timeout_s = timeout_s

    def _req(self, method: str, path: str, body: dict | None = None) -> dict[str, Any]:
        data = json.dumps(body).encode() if body is not None else None
        req = urllib.request.Request(  # noqa: S310 (configured FHIR endpoint)
            f"{self.base}/{path}",
            data=data,
            method=method,
            headers={"Accept": "application/fhir+json", "Content-Type": "application/fhir+json"},
        )
        try:
            with urllib.request.urlopen(req, timeout=self.timeout_s) as resp:  # noqa: S310
                return json.loads(resp.read() or b"{}")
        except urllib.error.HTTPError as e:
            raise FhirError(f"FHIR {method} {path.split('?')[0]}: HTTP {e.code}") from None
        except (urllib.error.URLError, TimeoutError, OSError, ValueError) as e:
            raise FhirError(f"FHIR store unreachable: {e}") from None

    def ready(self) -> bool:
        try:
            return self._req("GET", "metadata").get("resourceType") == "CapabilityStatement"
        except FhirError:
            return False

    @staticmethod
    def _entries(bundle: dict[str, Any]) -> list[dict[str, Any]]:
        return [e["resource"] for e in bundle.get("entry", []) if "resource" in e]

    def find_patients(self, name: str, birth_date: str) -> list[dict[str, Any]]:
        """Patients with this birth date whose given and family names match the name."""
        parts = name.split()
        if not parts:
            return []
        q = urllib.parse.urlencode(
            {"family": parts[-1], "given": parts[0], "birthdate": birth_date, "_count": "10"}
        )
        found = []
        for p in self._entries(self._req("GET", f"Patient?{q}")):
            n = (p.get("name") or [{}])[0]
            full = " ".join([*n.get("given", []), n.get("family", "")])
            # The store's name search is a prefix match; insist on the exact name here.
            if " ".join(full.casefold().split()) == " ".join(name.casefold().split()):
                found.append({"id": p["id"], "name": full, "birth_date": p.get("birthDate")})
        return found

    def observations(self, patient_id: str) -> list[dict[str, Any]]:
        q = urllib.parse.urlencode({"subject": f"Patient/{patient_id}", "_count": "100"})
        out = []
        for o in self._entries(self._req("GET", f"Observation?{q}")):
            coding = (o.get("code", {}).get("coding") or [{}])[0]
            vq = o.get("valueQuantity", {})
            out.append(
                {
                    "id": o.get("id"),
                    "loinc": coding.get("code"),
                    "display": coding.get("display"),
                    "value": vq.get("value"),
                    "unit": vq.get("unit"),
                    "effective": o.get("effectiveDateTime"),
                    "identifier": (o.get("identifier") or [{}])[0].get("value"),
                }
            )
        return out

    def record_results(
        self,
        patient_id: str,
        document_id: str,
        collected: str,
        results: list[dict[str, Any]],
        note: str,
    ) -> list[str]:
        """One transaction: an Observation per result, each created only if not already there."""
        entries = []
        for r in results:
            ident = f"{document_id}:{r['loinc']}"
            entries.append(
                {
                    "resource": {
                        "resourceType": "Observation",
                        "status": "final",
                        "identifier": [{"system": OBS_SYSTEM, "value": ident}],
                        "category": [
                            {
                                "coding": [
                                    {
                                        "system": "http://terminology.hl7.org/CodeSystem/"
                                        "observation-category",
                                        "code": "laboratory",
                                    }
                                ]
                            }
                        ],
                        "code": {
                            "coding": [
                                {
                                    "system": "http://loinc.org",
                                    "code": r["loinc"],
                                    "display": r["display"],
                                }
                            ]
                        },
                        "subject": {"reference": f"Patient/{patient_id}"},
                        "effectiveDateTime": collected,
                        "valueQuantity": {
                            "value": r["value"],
                            "unit": r["unit"],
                            "system": "http://unitsofmeasure.org",
                            "code": r["unit"],
                        },
                        "interpretation": (
                            [{"text": "critical: outside safe limits"}] if r["critical"] else []
                        ),
                        "note": [{"text": note[:500]}],
                    },
                    "request": {
                        "method": "POST",
                        "url": "Observation",
                        "ifNoneExist": f"identifier={OBS_SYSTEM}|{ident}",
                    },
                }
            )
        bundle = self._req(
            "POST", "", {"resourceType": "Bundle", "type": "transaction", "entry": entries}
        )
        ids = []
        for e in bundle.get("entry", []):
            loc = e.get("response", {}).get("location", "")
            ids.append(loc.split("/_history")[0])
        if len(ids) != len(entries):
            raise FhirError("FHIR transaction answered with the wrong number of entries")
        return ids

    def seed_patients(self, path: Path = SEED) -> int:
        """Create the synthetic patients that don't exist yet. Returns how many there are."""
        people = json.loads(path.read_text())["patients"]
        entries = [
            {
                "resource": {
                    "resourceType": "Patient",
                    "identifier": [{"system": MRN_SYSTEM, "value": p["mrn"]}],
                    "name": [{"family": p["family"], "given": [p["given"]]}],
                    "birthDate": p["birth_date"],
                    "meta": {"tag": [{"system": "urn:saw", "code": "synthetic"}]},
                },
                "request": {
                    "method": "POST",
                    "url": "Patient",
                    "ifNoneExist": f"identifier={MRN_SYSTEM}|{p['mrn']}",
                },
            }
            for p in people
        ]
        self._req("POST", "", {"resourceType": "Bundle", "type": "transaction", "entry": entries})
        return len(people)
