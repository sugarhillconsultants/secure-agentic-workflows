"""The design documents are checked like code."""

import shutil
from pathlib import Path

import pytest
import yaml

from saw import docs_checks


def test_repository_documents_pass():
    report = docs_checks.run()
    assert report.ok, "\n".join(report.errors)


@pytest.fixture
def sandbox(tmp_path, monkeypatch):
    """A copy of the docs that a test can break without touching the real ones."""
    src = docs_checks.ROOT / "docs"
    dst = tmp_path / "docs"
    shutil.copytree(src, dst)
    monkeypatch.setattr(docs_checks, "DECISIONS", dst / "decisions")
    monkeypatch.setattr(docs_checks, "THREAT_MODEL", dst / "threat-model.yaml")
    return dst


def _model(sandbox: Path) -> dict:
    return yaml.safe_load((sandbox / "threat-model.yaml").read_text())


def _save(sandbox: Path, model: dict) -> None:
    (sandbox / "threat-model.yaml").write_text(yaml.safe_dump(model, sort_keys=False))


def test_missing_risk_entry_fails(sandbox):
    model = _model(sandbox)
    del model["workflows"]["D"]["risks"]["ASI08"]
    _save(sandbox, model)
    assert any("ASI08" in e for e in docs_checks.run().errors)


def test_reference_to_missing_adr_fails(sandbox):
    model = _model(sandbox)
    model["workflows"]["A"]["risks"]["ASI01"]["adrs"] = ["0099"]
    _save(sandbox, model)
    assert any("0099" in e for e in docs_checks.run().errors)


def test_not_applicable_needs_a_reason(sandbox):
    model = _model(sandbox)
    model["workflows"]["B"]["risks"]["ASI07"] = {"not_applicable": " "}
    _save(sandbox, model)
    assert any("needs a reason" in e for e in docs_checks.run().errors)


def test_gap_in_adr_numbering_fails(sandbox):
    victim = next((sandbox / "decisions").glob("0005-*.md"))
    victim.unlink()
    assert any("contiguous" in e for e in docs_checks.run().errors)


def test_adr_missing_section_fails(sandbox):
    victim = next((sandbox / "decisions").glob("0013-*.md"))
    victim.write_text(victim.read_text().replace("## Consequences", "## Afterthoughts"))
    assert any("0013" in e and "Consequences" in e for e in docs_checks.run().errors)


def test_malformed_attack_id_fails(sandbox):
    model = _model(sandbox)
    model["workflows"]["D"]["attack_techniques"][0]["id"] = "T15"
    _save(sandbox, model)
    assert any("ATT&CK" in e for e in docs_checks.run().errors)


def test_unproven_control_fails(sandbox):
    model = _model(sandbox)
    model["workflows"]["C"]["risks"]["ASI03"]["proven_in"] = "someday"
    _save(sandbox, model)
    assert any("proven_in" in e for e in docs_checks.run().errors)
