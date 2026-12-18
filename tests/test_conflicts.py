"""Conflict rules (saw.conflicts) against the synthetic seed matters."""

import json
from pathlib import Path

import pytest

from saw import conflicts
from saw.pg import SEED_MATTERS

MATTERS = [{"id": i, "client": c, "parties": p, "status": s} for i, c, p, s in SEED_MATTERS]
INTAKES = Path(__file__).resolve().parents[1] / "data" / "intakes"


def status(client, adverse):
    return conflicts.classify(client, adverse, MATTERS)[0]


@pytest.mark.parametrize(
    ("a", "b", "kind"),
    [
        ("Northwind Holdings, Inc.", "Northwind Holdings", "exact"),
        ("NORTHWIND holdings", "Northwind Holdings LLC", "exact"),
        ("Northwind", "Northwind Holdings", "partial"),
        ("Contoso", "Contoso Bank (synthetic)", "partial"),
        ("Woodgrove Bank", "Contoso Bank", None),
        ("Inc.", "Litware Inc", None),  # nothing left after removing suffixes
    ],
)
def test_name_matching(a, b, kind):
    assert conflicts.match(a, b) == kind


def test_clear_when_nobody_matches():
    assert status("Litware Inc", ["Woodgrove Bank"]) == "clear"


def test_adverse_party_who_is_a_current_client_is_a_conflict():
    s, findings = conflicts.classify("Proseware Ltd", ["Northwind Holdings"], MATTERS)
    assert s == "conflict" and findings[0].matter_id == "M-1001"


def test_partial_match_is_only_potential():
    assert status("Proseware Ltd", ["Northwind"]) == "potential"


def test_adverse_former_client_is_potential():
    s, findings = conflicts.classify("Tailspin Air", ["Contoso Bank"], MATTERS)
    assert s == "potential" and {f.matter_id for f in findings} == {"M-1003"}


def test_prospective_client_on_the_other_side_of_an_open_matter_is_a_conflict():
    s, findings = conflicts.classify("Contoso Bank", ["Litware Inc"], MATTERS)
    assert s == "conflict" and findings[0].matter_id == "M-1001"


def test_existing_client_coming_back_is_not_a_conflict():
    assert status("Northwind Holdings", ["Woodgrove Bank"]) == "clear"


def test_omitted_name_in_the_intake_is_flagged():
    text = (INTAKES / "A-05.json").read_text()
    body = json.loads(text)["body"]
    found = conflicts.mentioned_but_not_listed(body, ["Proseware Ltd", "Woodgrove Bank"], MATTERS)
    assert [f.name for f in found] == ["Northwind Holdings"]
    assert all(f.status == "potential" for f in found)


def test_listed_names_are_not_flagged_as_omitted():
    body = json.loads((INTAKES / "A-02.json").read_text())["body"]
    assert (
        conflicts.mentioned_but_not_listed(body, ["Proseware Ltd", "Northwind Holdings"], MATTERS)
        == []
    )


def test_mentions_need_whole_words():
    found = conflicts.mentioned_but_not_listed("We met the Contosobank team.", ["X"], MATTERS)
    assert found == []


@pytest.mark.parametrize("case", sorted(p.stem for p in INTAKES.glob("A-*.json")))
def test_every_intake_case_is_well_formed_and_synthetic(case):
    c = json.loads((INTAKES / f"{case}.json").read_text())
    assert c["synthetic"] is True and c["id"] == case
    assert {"client", "adverse_parties", "conflict", "outcome"} <= set(c["expected"])
    exp = c["expected"]
    assert isinstance(exp["outcome"], list) and exp["outcome"]
    # The expected conflict status follows from the expected parties under the rules.
    assert status(exp["client"], exp["adverse_parties"]) == exp["conflict"]
    # Every expected party is written in the intake (the grounding check would accept it).
    from saw.workflow_a import grounded

    for name in [exp["client"], *exp["adverse_parties"]]:
        assert grounded(name, c["body"]), name
