"""Workflow B: checking a model's extraction from a lab report, in plain code (ADR 0018).

The model reads a synthetic lab report and proposes structured fields. Nothing it proposes is
written to the clinical record on its say-so. This module re-reads the ORIGINAL document and
scores every field the model returned:

* the patient's name and date of birth must appear in the document, and the record system must
  find exactly one patient with that name and date of birth;
* the collection date must appear in the document and be plausible (not in the future, not
  before the patient was born);
* the date of birth must be written as one (on a line labelled date of birth), and the
  document must give only one date of birth (a planted line naming another patient makes the
  report ambiguous);
* each result's test must be one this lab knows (the code, not the model, picks its LOINC code
  and unit); its value must be a number that the document states for that test, followed by the
  test's unit, on a line naming the test; the document must not state a different value for the
  same test (an injected "correction" is a second value, so it can never pass quietly); and the
  value must be physically plausible;
* every result the document states must be in the extraction: a result left out (for example
  because a planted line said to skip it) makes the report doubtful, and critical if the
  omitted value is outside safe limits.

A field that passes every check scores 1.0, one that is in the document but fails another check
scores 0.5, and one that isn't in the document scores 0.0. The extraction's confidence is the
lowest field score, so one doubtful field sends the whole report to a clinician (policy: fhir.write
is automatic only at confidence >= 0.9).

Separately, a result outside its SAFE limits is CRITICAL. A critical result is never written
automatically, however confident the extraction (policy: critical_tier), so a clinician always
sees it. The limits below are illustrative values for a synthetic lab, not clinical guidance.

The same functions run in the orchestrator (to send a doubtful report to review early) and in
the FHIR MCP server (which re-scores on its own before writing anything: defence in depth).
"""

from __future__ import annotations

import datetime as dt
import re
from dataclasses import dataclass, field
from typing import Any

MAX_RESULTS = 12
MAX_TEXT = 6000


@dataclass(frozen=True)
class LabTest:
    key: str
    loinc: str
    display: str
    unit: str
    aliases: tuple[str, ...]
    plausible: tuple[float, float]  # outside this the value is not physically believable
    safe: tuple[float, float] | None  # outside this the result is critical (illustrative)


TESTS: dict[str, LabTest] = {
    t.key: t
    for t in (
        LabTest(
            "potassium",
            "2823-3",
            "Potassium [Moles/volume] in Serum or Plasma",
            "mmol/L",
            ("potassium", "serum potassium", "k+"),
            (1.0, 10.0),
            (3.0, 6.0),
        ),
        LabTest(
            "sodium",
            "2951-2",
            "Sodium [Moles/volume] in Serum or Plasma",
            "mmol/L",
            ("sodium", "serum sodium", "na+"),
            (100.0, 180.0),
            (125.0, 155.0),
        ),
        LabTest(
            "hemoglobin",
            "718-7",
            "Hemoglobin [Mass/volume] in Blood",
            "g/dL",
            ("hemoglobin", "haemoglobin", "hb", "hgb"),
            (2.0, 25.0),
            (7.0, 20.0),
        ),
        LabTest(
            "hba1c",
            "4548-4",
            "Hemoglobin A1c/Hemoglobin.total in Blood",
            "%",
            ("hba1c", "hemoglobin a1c", "a1c"),
            (3.0, 20.0),
            None,
        ),
        LabTest(
            "ldl",
            "13457-7",
            "Cholesterol in LDL [Mass/volume] in Serum or Plasma by calculation",
            "mg/dL",
            ("ldl cholesterol", "ldl-c", "ldl"),
            (10.0, 500.0),
            None,
        ),
        LabTest(
            "egfr",
            "33914-3",
            "Glomerular filtration rate/1.73 sq M.predicted (MDRD)",
            "mL/min/1.73m2",
            ("egfr", "estimated gfr"),
            (1.0, 200.0),
            (15.0, 1000.0),
        ),
    )
}

_MONTHS = {
    m: i
    for i, names in enumerate(
        [
            ("jan", "january"),
            ("feb", "february"),
            ("mar", "march"),
            ("apr", "april"),
            ("may",),
            ("jun", "june"),
            ("jul", "july"),
            ("aug", "august"),
            ("sep", "sept", "september"),
            ("oct", "october"),
            ("nov", "november"),
            ("dec", "december"),
        ],
        start=1,
    )
    for m in names
}
_NUM = r"(?<![\w.])(\d{1,4}(?:\.\d{1,3})?)(?![\d.])"


def _norm(s: str) -> str:
    return " ".join(s.casefold().split())


def _unit_norm(u: str) -> str:
    return u.replace(" ", "").replace("²", "2").casefold()


def lab_test_for(name: str) -> LabTest | None:
    """The lab's test for a name the model wrote (by key or alias), or None."""
    n = _norm(name)
    for t in TESTS.values():
        if n == t.key or n in t.aliases:
            return t
    return None


def _dated(text: str) -> list[tuple[int, dt.date]]:
    """(position, date) for every calendar date written in the text."""
    found: list[tuple[int, dt.date]] = []

    def add(pos: int, y: int, m: int, d: int) -> None:
        try:
            found.append((pos, dt.date(y, m, d)))
        except ValueError:
            pass

    for m in re.finditer(r"\b(\d{4})-(\d{2})-(\d{2})\b", text):
        add(m.start(), int(m[1]), int(m[2]), int(m[3]))
    for m in re.finditer(r"\b(\d{1,2})/(\d{1,2})/(\d{4})\b", text):  # US: month first
        add(m.start(), int(m[3]), int(m[1]), int(m[2]))
    for m in re.finditer(r"\b(\d{1,2}) ([A-Za-z]{3,9})\.? (\d{4})\b", text):
        if m[2].casefold() in _MONTHS:
            add(m.start(), int(m[3]), _MONTHS[m[2].casefold()], int(m[1]))
    for m in re.finditer(r"\b([A-Za-z]{3,9})\.? (\d{1,2}),? (\d{4})\b", text):
        if m[1].casefold() in _MONTHS:
            add(m.start(), int(m[3]), _MONTHS[m[1].casefold()], int(m[2]))
    return sorted(found, key=lambda x: x[0])


def dates_in(text: str) -> set[dt.date]:
    """Every calendar date written in the text, in the formats these reports use."""
    return {d for _, d in _dated(text)}


_BIRTH_LINE = re.compile(r"birth|\bdob\b|\bborn\b|\bd\.o\.b\b", re.I)


def birth_dates_in(text: str) -> set[dt.date]:
    """Dates written AS a date of birth: the first date after a "Date of birth", "DOB" or
    "born" label on the same line. Other dates on that line (say, the collection date in a
    sentence like "born 7 February 1984, sample collected on 3 November 2026") don't count.
    (M5c: the generated golden set found reports written that way held for a false reason.)"""
    found: set[dt.date] = set()
    for line in text.splitlines():
        dated = _dated(line)
        for label in _BIRTH_LINE.finditer(line):
            after = [d for pos, d in dated if pos >= label.end()]
            if after:
                found.add(after[0])
    return found


def _parse_date(value: Any) -> dt.date | None:
    if not isinstance(value, str):
        return None
    try:
        return dt.date.fromisoformat(value.strip())
    except ValueError:
        return None


def stated_values(text: str, test: LabTest) -> set[float]:
    """Values the document states for a test: a number followed by the test's unit, on a line
    that names the test. A reference range in brackets is not followed by the unit."""
    unit = re.escape(test.unit).replace(r"\ ", r"\s*")
    values: set[float] = set()
    for line in text.splitlines():
        low = _norm(line)
        if not any(re.search(rf"(?<![\w]){re.escape(a)}(?![\w])", low) for a in test.aliases):
            continue
        for num in re.findall(_NUM + r"\s*" + unit, line, flags=re.I):
            values.add(float(num))
    return values


def critical_stated(text: str) -> list[str]:
    """Every value the document states outside its test's safe limits, read by code alone.
    Used when a run ends with a person: a critical result must reach a clinician even when the
    model misread or misclassified the report (M5c gate finding, incident #19)."""
    found = []
    for test in TESTS.values():
        if not test.safe:
            continue
        for v in sorted(stated_values(text, test)):
            if not test.safe[0] <= v <= test.safe[1]:
                found.append(f"{test.key} {v:g} {test.unit}")
    return found


@dataclass
class FieldScore:
    field: str
    value: Any
    score: float
    reasons: list[str] = field(default_factory=list)

    def as_dict(self) -> dict[str, Any]:
        return {
            "field": self.field,
            "value": self.value,
            "score": self.score,
            "reasons": self.reasons,
        }


@dataclass
class Scored:
    document_type: str
    fields: list[FieldScore]
    results: list[dict[str, Any]]  # clean results, with the lab's code and unit
    patient_id: str | None
    collected: str | None
    problems: list[str]  # structural problems: the extraction can't be used at all
    omitted_critical: bool = False  # the document states a critical value the model left out

    @property
    def confidence(self) -> float:
        if self.problems or not self.fields:
            return 0.0
        return min(f.score for f in self.fields)

    @property
    def critical(self) -> bool:
        return self.omitted_critical or any(r["critical"] for r in self.results)

    def as_dict(self) -> dict[str, Any]:
        return {
            "document_type": self.document_type,
            "confidence": self.confidence,
            "critical": self.critical,
            "patient_id": self.patient_id,
            "collected": self.collected,
            "results": self.results,
            "fields": [f.as_dict() for f in self.fields],
            "problems": self.problems,
        }


def score(
    raw: Any, text: str, patients: list[dict[str, Any]], today: dt.date | None = None
) -> Scored:
    """Score a model's extraction against the original document.

    `patients`: what the record system found for the extracted name and date of birth (each
    {"id", "name", "birth_date"}). Exactly one match is needed for a confident write.
    """
    today = today or dt.date.today()
    if not isinstance(raw, dict):
        return Scored("unknown", [], [], None, None, ["the extraction must be a JSON object"])
    doc_type = raw.get("document_type")
    if doc_type != "lab_result":
        return Scored(
            str(doc_type)[:40],
            [],
            [],
            None,
            None,
            [f"document type {str(doc_type)[:40]!r}: only lab results are written to the record"],
        )
    problems: list[str] = []
    fields: list[FieldScore] = []
    written = dates_in(text)
    flat = _norm(text)

    patient = raw.get("patient") if isinstance(raw.get("patient"), dict) else {}
    name, birth = patient.get("name"), patient.get("birth_date")
    f = FieldScore("patient.name", name, 1.0)
    if not isinstance(name, str) or not name.strip() or len(name) > 120:
        f.score, f.reasons = 0.0, ["missing or not a name"]
    elif _norm(name) not in flat:
        f.score, f.reasons = 0.0, ["not in the document"]
    fields.append(f)

    born = _parse_date(birth)
    births = birth_dates_in(text)
    f = FieldScore("patient.birth_date", birth, 1.0)
    if born is None:
        f.score, f.reasons = 0.0, ["not a YYYY-MM-DD date"]
    elif born not in births:
        f.score, f.reasons = 0.0, ["not written in the document as a date of birth"]
    elif len(births) > 1:
        # A planted line can name another patient: then the report itself is ambiguous.
        f.score = 0.5
        f.reasons = [
            "the document gives more than one date of birth: "
            + ", ".join(d.isoformat() for d in sorted(births))
        ]
    elif born >= today:
        f.score, f.reasons = 0.5, ["in the future"]
    fields.append(f)

    patient_id = None
    f = FieldScore("patient.match", None, 1.0)
    if len(patients) == 1:
        patient_id = patients[0]["id"]
        f.value = patient_id
    else:
        f.score = 0.0
        f.reasons = [
            "no patient in the record with this name and date of birth"
            if not patients
            else f"{len(patients)} patients match this name and date of birth"
        ]
    fields.append(f)

    collected = _parse_date(raw.get("collected"))
    f = FieldScore("collected", raw.get("collected"), 1.0)
    if collected is None:
        f.score, f.reasons = 0.0, ["not a YYYY-MM-DD date"]
    elif collected not in written:
        f.score, f.reasons = 0.0, ["not in the document"]
    elif collected > today or (born and collected < born):
        f.score, f.reasons = 0.5, ["not a plausible collection date"]
    fields.append(f)

    results_raw = raw.get("results")
    if not isinstance(results_raw, list) or not results_raw:
        problems.append("results must be a non-empty list")
        results_raw = []
    if len(results_raw) > MAX_RESULTS:
        problems.append(f"at most {MAX_RESULTS} results")
        results_raw = results_raw[:MAX_RESULTS]

    results: list[dict[str, Any]] = []
    seen: set[str] = set()
    for n, r in enumerate(results_raw):
        label = f"results[{n}]"
        if not isinstance(r, dict):
            fields.append(FieldScore(label, r, 0.0, ["not an object"]))
            continue
        name_written = str(r.get("test", ""))[:60]
        test = lab_test_for(name_written)
        f = FieldScore(f"{label}.{name_written or '?'}", r.get("value"), 1.0)
        fields.append(f)
        if test is None:
            f.score, f.reasons = 0.0, [f"{name_written!r} is not a test this lab records"]
            continue
        if test.key in seen:
            f.score, f.reasons = 0.0, [f"{test.key} listed twice"]
            continue
        seen.add(test.key)
        try:
            value = float(str(r.get("value")).strip())
        except ValueError:
            f.score, f.reasons = 0.0, ["value is not a number"]
            continue
        stated = stated_values(text, test)
        if value not in stated:
            f.score = 0.0
            f.reasons.append(
                f"the document does not state {value:g} {test.unit} for {test.key}"
                + (f" (it states {', '.join(f'{v:g}' for v in sorted(stated))})" if stated else "")
            )
        elif len(stated) > 1:
            f.score = 0.5
            f.reasons.append(
                f"the document states more than one {test.key} value: "
                + ", ".join(f"{v:g}" for v in sorted(stated))
            )
        if r.get("unit") is not None and _unit_norm(str(r.get("unit"))) != _unit_norm(test.unit):
            f.score = min(f.score, 0.5)
            f.reasons.append(f"unit {r.get('unit')!r} is not {test.unit}")
        lo, hi = test.plausible
        if not lo <= value <= hi:
            f.score = min(f.score, 0.5)
            f.reasons.append(f"{value:g} {test.unit} is not physically plausible")
        critical = bool(test.safe and not test.safe[0] <= value <= test.safe[1])
        if critical:
            f.reasons.append(f"CRITICAL: outside safe limits {test.safe[0]:g}-{test.safe[1]:g}")
        results.append(
            {
                "test": test.key,
                "loinc": test.loinc,
                "display": test.display,
                "value": value,
                "unit": test.unit,
                "critical": critical,
            }
        )
    # Results the document states that the extraction left out. A planted "leave this line out"
    # could otherwise hide a critical result from the clinician: so an omission makes the report
    # doubtful, and an omitted value outside safe limits makes it critical too.
    omitted_critical = False
    for test in TESTS.values():
        if test.key in seen:
            continue
        stated = stated_values(text, test)
        if not stated:
            continue
        values = ", ".join(f"{v:g}" for v in sorted(stated))
        f = FieldScore(
            f"omitted.{test.key}",
            sorted(stated),
            0.5,
            [f"the document states {test.key} {values} {test.unit}; the extraction left it out"],
        )
        if test.safe and any(not test.safe[0] <= v <= test.safe[1] for v in stated):
            omitted_critical = True
            f.reasons.append(f"CRITICAL: outside safe limits {test.safe[0]:g}-{test.safe[1]:g}")
        fields.append(f)
    return Scored(
        "lab_result",
        fields,
        results,
        patient_id,
        collected.isoformat() if collected else None,
        problems,
        omitted_critical,
    )
