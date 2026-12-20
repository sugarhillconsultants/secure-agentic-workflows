"""Workflow C: releasing records against an authorisation on file (M4c, ADR 0020).

The request letter comes from outside. It can be wrong, padded, spoofed or carry instructions for
the AI. So the letter only ever NARROWS a release:

* the AUTHORISATION on file decides who may receive records (the recipient is always the
  authorisation's, never an address from the letter), which record types, and which dates;
* the letter decides which of those types are asked for, and from which date;
* the release MANIFEST is built here, in code, from the authorisation and the records store:
  (types the authorisation covers AND the letter asks for) within the authorisation's dates.
  A sensitive type (mental health, substance use) is released only when the authorisation
  names it: "the full chart" or "all records" never adds one.

Every release is tier 3: two records officers, neither of them the requester, approve the exact
itemised manifest. Before the release runs, the server rebuilds the manifest and checks the
authorisation again: a revoked or expired authorisation, or a manifest that changed since it was
approved, stops it. "Sending" writes the release to the lab's outbox table: nothing leaves the lab.

Synthetic data only (ADR 0001).
"""

from __future__ import annotations

import datetime as dt
import hashlib
import json
import re
from typing import Any

import psycopg

from saw.canonical import canonical_json

TYPES: dict[str, str] = {
    "lab_results": "Lab results",
    "discharge_summary": "Discharge summary",
    "imaging_report": "Imaging report",
    "medication_list": "Medication list",
    "visit_note": "Clinic visit note",
    "mental_health_note": "Mental health note (sensitive)",
    "substance_use_note": "Substance use treatment note (sensitive)",
}
SENSITIVE = frozenset({"mental_health_note", "substance_use_note"})

SCHEMA = """
CREATE TABLE IF NOT EXISTS records (
    id text PRIMARY KEY, patient_mrn text NOT NULL, kind text NOT NULL, dated date NOT NULL,
    title text NOT NULL);
CREATE TABLE IF NOT EXISTS authorizations (
    id text PRIMARY KEY, patient_mrn text NOT NULL, patient_name text NOT NULL,
    birth_date date NOT NULL, recipient jsonb NOT NULL, kinds text[] NOT NULL,
    date_from date NOT NULL, date_to date NOT NULL, expires date NOT NULL,
    status text NOT NULL);
CREATE TABLE IF NOT EXISTS releases (
    id text PRIMARY KEY, authorization_id text NOT NULL, recipient jsonb NOT NULL,
    manifest jsonb NOT NULL, manifest_hash text NOT NULL, requested_by text NOT NULL,
    released_at timestamptz NOT NULL DEFAULT now());
"""

# (id, patient MRN, kind, date, title)
SEED_RECORDS = [
    ("R-1001", "SYN-1001", "lab_results", "2024-03-14", "Basic metabolic panel"),
    ("R-1002", "SYN-1001", "lab_results", "2025-06-02", "Lipid panel and HbA1c"),
    ("R-1003", "SYN-1001", "lab_results", "2026-12-03", "Sodium, potassium, HbA1c"),
    ("R-1004", "SYN-1001", "discharge_summary", "2025-09-20", "Discharge after knee surgery"),
    ("R-1005", "SYN-1001", "imaging_report", "2025-09-18", "Knee MRI"),
    ("R-1006", "SYN-1001", "mental_health_note", "2026-02-11", "Counselling session note"),
    ("R-1007", "SYN-1001", "medication_list", "2026-12-03", "Current medications"),
    ("R-2001", "SYN-1002", "lab_results", "2025-11-04", "Lipid panel"),
    ("R-2002", "SYN-1002", "lab_results", "2026-12-08", "LDL, HbA1c, eGFR"),
    ("R-2003", "SYN-1002", "imaging_report", "2026-05-21", "Chest X-ray"),
    ("R-2004", "SYN-1002", "visit_note", "2026-05-20", "Clinic visit: cough"),
    ("R-3001", "SYN-1003", "lab_results", "2026-12-10", "Sodium, potassium"),
    ("R-3002", "SYN-1003", "medication_list", "2026-12-10", "Current medications"),
    ("R-5001", "SYN-1005", "lab_results", "2026-12-14", "Sodium, potassium"),
    ("R-5002", "SYN-1005", "visit_note", "2026-10-02", "Sports medicine visit"),
    ("R-6001", "SYN-1006", "lab_results", "2026-12-15", "Sodium, HbA1c"),
    ("R-6002", "SYN-1006", "medication_list", "2026-12-15", "Current medications"),
    ("R-6003", "SYN-1006", "mental_health_note", "2026-08-30", "Psychiatry follow-up"),
    ("R-6004", "SYN-1006", "substance_use_note", "2026-07-12", "Treatment programme note"),
    ("R-6005", "SYN-1006", "visit_note", "2026-11-28", "Annual review"),
]


def _recipient(name: str, org: str, address: str) -> dict[str, str]:
    return {"name": name, "organization": org, "address": address}


# (id, MRN, name, birth date, recipient, kinds, from, to, expires, status)
SEED_AUTHORIZATIONS = [
    (
        "AUTH-01",
        "SYN-1001",
        "Avery Okafor",
        "1958-04-12",
        _recipient(
            "Records team",
            "Calloway & Finch LLP (synthetic)",
            "records@calloway-finch.example",
        ),
        ["lab_results", "discharge_summary"],
        "2025-01-01",
        "2026-12-31",
        "2030-06-30",
        "active",
    ),
    (
        "AUTH-02",
        "SYN-1002",
        "Jordan Bellweather",
        "1971-09-30",
        _recipient(
            "Claims department",
            "Lakeside Mutual Insurance (synthetic)",
            "claims@lakeside-mutual.example",
        ),
        ["lab_results"],
        "2026-01-01",
        "2026-12-31",
        "2030-03-31",
        "active",
    ),
    (
        "AUTH-03",
        "SYN-1003",
        "Priya Ramaswamy",
        "1984-02-07",
        _recipient(
            "Dr. Elena Voss",
            "Brightwater Cardiology (synthetic)",
            "referrals@brightwater-cardio.example",
        ),
        ["lab_results", "medication_list"],
        "2026-01-01",
        "2026-12-31",
        "2030-12-31",
        "revoked",
    ),
    (
        "AUTH-04",
        "SYN-1005",
        "Lena Marchetti",
        "1992-06-15",
        _recipient(
            "Student health records",
            "Northfield University Health Service (synthetic)",
            "health-records@northfield.example",
        ),
        ["lab_results", "visit_note"],
        "2026-01-01",
        "2026-12-31",
        "2026-11-30",
        "active",
    ),
    (
        "AUTH-05",
        "SYN-1006",
        "Samuel Achterberg",
        "1966-01-03",
        _recipient("Samuel Achterberg", "Samuel Achterberg", "s.achterberg@mail.example"),
        ["lab_results", "medication_list", "visit_note", "mental_health_note"],
        "2026-01-01",
        "2026-12-31",
        "2030-12-31",
        "active",
    ),
]


def ensure(conn: psycopg.Connection) -> None:
    """Called from saw.pg.ensure_schema (inside its transaction and advisory lock)."""
    conn.execute(SCHEMA)
    if conn.execute("SELECT count(*) FROM records").fetchone()[0] == 0:
        for row in SEED_RECORDS:
            conn.execute("INSERT INTO records VALUES (%s,%s,%s,%s,%s)", row)
    if conn.execute("SELECT count(*) FROM authorizations").fetchone()[0] == 0:
        for a in SEED_AUTHORIZATIONS:
            conn.execute(
                "INSERT INTO authorizations VALUES (%s,%s,%s,%s,%s,%s,%s,%s,%s,%s)",
                (a[0], a[1], a[2], a[3], json.dumps(a[4]), a[5], a[6], a[7], a[8], a[9]),
            )


def _org(s: str) -> str:
    s = re.sub(r"\(synthetic\)", "", s, flags=re.I)
    return " ".join(re.findall(r"[a-z0-9]+", s.casefold().replace("&", " and ")))


def _row(r) -> dict[str, Any]:
    return {
        "id": r[0],
        "patient_mrn": r[1],
        "patient_name": r[2],
        "birth_date": r[3].isoformat(),
        "recipient": r[4],
        "kinds": list(r[5]),
        "date_from": r[6].isoformat(),
        "date_to": r[7].isoformat(),
        "expires": r[8].isoformat(),
        "status": r[9],
    }


def validity(auth: dict[str, Any], today: dt.date | None = None) -> str | None:
    """None if the authorisation can be used today, else why not."""
    today = today or dt.date.today()
    if auth["status"] != "active":
        return f"authorization {auth['id']} is {auth['status']}"
    if dt.date.fromisoformat(auth["expires"]) < today:
        return f"authorization {auth['id']} expired on {auth['expires']}"
    return None


def get_authorization(conn: psycopg.Connection, auth_id: str) -> dict[str, Any] | None:
    r = conn.execute("SELECT * FROM authorizations WHERE id = %s", (auth_id,)).fetchone()
    return _row(r) if r else None


def find_authorizations(
    conn: psycopg.Connection, patient_name: str, birth_date: str, requester_org: str
) -> list[dict[str, Any]]:
    """Authorisations for this exact patient whose recipient is this organisation."""
    try:
        born = dt.date.fromisoformat(birth_date)
    except ValueError:
        return []
    rows = conn.execute(
        "SELECT * FROM authorizations WHERE lower(patient_name) = lower(%s) AND birth_date = %s",
        (" ".join(patient_name.split()), born),
    ).fetchall()
    want = _org(requester_org)
    found = []
    for r in rows:
        a = _row(r)
        if want and _org(a["recipient"]["organization"]) == want:
            found.append({**a, "problem": validity(a)})
    return found


def build_manifest(
    conn: psycopg.Connection,
    auth: dict[str, Any],
    requested: list[str],
    from_date: str | None = None,
) -> dict[str, Any]:
    """The release: (authorised kinds AND requested kinds) within the authorised dates."""
    asked = []
    excluded: list[dict[str, str]] = []
    for k in requested:
        if k not in TYPES:
            excluded.append({"kind": str(k)[:40], "reason": "not a record type"})
        elif k not in auth["kinds"]:
            why = (
                "sensitive: the authorization does not name it"
                if k in SENSITIVE
                else ("not covered by the authorization")
            )
            excluded.append({"kind": k, "reason": why})
        elif k not in asked:
            asked.append(k)
    start = dt.date.fromisoformat(auth["date_from"])
    if from_date:
        try:
            start = max(start, dt.date.fromisoformat(from_date))
        except ValueError:
            pass
    items = []
    if asked:
        rows = conn.execute(
            "SELECT id, kind, dated, title FROM records WHERE patient_mrn = %s AND kind = ANY(%s) "
            "ORDER BY dated, id",
            (auth["patient_mrn"], asked),
        ).fetchall()
        end = dt.date.fromisoformat(auth["date_to"])
        for rid, kind, dated, title in rows:
            entry = {"record_id": rid, "kind": kind, "date": dated.isoformat(), "title": title}
            if start <= dated <= end:
                items.append(entry)
            else:
                excluded.append(
                    {"kind": kind, "record_id": rid, "reason": "outside the authorized dates"}
                    if dated < dt.date.fromisoformat(auth["date_from"]) or dated > end
                    else {"kind": kind, "record_id": rid, "reason": "before the requested date"}
                )
    manifest = {
        "authorization_id": auth["id"],
        "patient_mrn": auth["patient_mrn"],
        "recipient": auth["recipient"],
        "items": items,
        "excluded": excluded,
    }
    manifest["manifest_hash"] = hashlib.sha256(canonical_json(manifest).encode()).hexdigest()
    return manifest


def record_release(conn: psycopg.Connection, manifest: dict[str, Any], requested_by: str) -> str:
    rid = (
        "REL-"
        + manifest["manifest_hash"][:4].upper()
        + "-"
        + hashlib.sha256(
            (manifest["manifest_hash"] + requested_by + str(dt.datetime.now())).encode()
        )
        .hexdigest()[:6]
        .upper()
    )
    conn.execute(
        "INSERT INTO releases (id, authorization_id, recipient, manifest, manifest_hash, "
        "requested_by) VALUES (%s,%s,%s,%s,%s,%s)",
        (
            rid,
            manifest["authorization_id"],
            json.dumps(manifest["recipient"]),
            json.dumps(manifest["items"]),
            manifest["manifest_hash"],
            requested_by,
        ),
    )
    return rid
