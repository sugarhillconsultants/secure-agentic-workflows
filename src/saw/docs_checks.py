"""Checks that keep the design documents honest.

Milestone 0 has no runtime code yet, so the documents *are* the product. These checks run in
CI and fail the build when the ADR catalogue, the threat model or the review checklist drift
out of step with each other:

* ADRs are numbered contiguously, each has the required sections, and the index lists them all.
* The threat model covers every workflow against every OWASP Agentic Top 10 risk (ASI01-ASI10),
  either with controls or with an explicit reason it does not apply.
* Every control references ADRs that exist and is proven in a named milestone.
* Workflow D's ATT&CK mapping uses well-formed technique IDs.

Run: python -m saw.docs_checks
"""

from __future__ import annotations

import re
import sys
from dataclasses import dataclass, field
from pathlib import Path

import yaml

ROOT = Path(__file__).resolve().parents[2]
DECISIONS = ROOT / "docs" / "decisions"
THREAT_MODEL = ROOT / "docs" / "threat-model.yaml"

ASI_IDS = [f"ASI{n:02d}" for n in range(1, 11)]
WORKFLOWS = ["A", "B", "C", "D"]
MILESTONES = {"M0", "M1", "M2", "M3", "M4", "M5"}
ADR_FILE = re.compile(r"^(\d{4})-[a-z0-9-]+\.md$")
ADR_REF = re.compile(r"^\d{4}$")
ATTACK_ID = re.compile(r"^T\d{4}(\.\d{3})?$")
REQUIRED_ADR_SECTIONS = ("## Status", "## Context", "## Decision", "## Consequences")


@dataclass
class Report:
    errors: list[str] = field(default_factory=list)

    def fail(self, msg: str) -> None:
        self.errors.append(msg)

    @property
    def ok(self) -> bool:
        return not self.errors


def adr_numbers(report: Report) -> set[str]:
    numbers: list[str] = []
    for path in sorted(DECISIONS.glob("*.md")):
        if path.name == "README.md":
            continue
        m = ADR_FILE.match(path.name)
        if not m:
            report.fail(f"{path.name}: ADR file name must look like NNNN-lower-kebab-title.md")
            continue
        numbers.append(m.group(1))
        text = path.read_text(encoding="utf-8")
        for section in REQUIRED_ADR_SECTIONS:
            if section not in text:
                report.fail(f"{path.name}: missing section '{section}'")
        if not text.startswith(f"# ADR {m.group(1)}:"):
            report.fail(f"{path.name}: first line must be '# ADR {m.group(1)}: <title>'")
    expected = [f"{n:04d}" for n in range(1, len(numbers) + 1)]
    if numbers != expected:
        report.fail(f"ADR numbers must be contiguous from 0001; found {numbers}")
    index = (DECISIONS / "README.md").read_text(encoding="utf-8")
    for n in numbers:
        if f"[{n}]" not in index:
            report.fail(f"docs/decisions/README.md does not list ADR {n}")
    return set(numbers)


def check_threat_model(report: Report, adrs: set[str]) -> None:
    model = yaml.safe_load(THREAT_MODEL.read_text(encoding="utf-8"))
    workflows = model.get("workflows", {})
    if sorted(workflows) != WORKFLOWS:
        report.fail(f"threat model must define workflows {WORKFLOWS}; found {sorted(workflows)}")
    for wf_id, wf in workflows.items():
        risks = wf.get("risks", {})
        missing = [a for a in ASI_IDS if a not in risks]
        extra = [a for a in risks if a not in ASI_IDS]
        if missing:
            report.fail(f"workflow {wf_id}: no entry for {missing}")
        if extra:
            report.fail(f"workflow {wf_id}: unknown risk ids {extra}")
        for asi, entry in risks.items():
            where = f"workflow {wf_id} {asi}"
            if "not_applicable" in entry:
                if not str(entry["not_applicable"]).strip():
                    report.fail(f"{where}: not_applicable needs a reason")
                continue
            if not str(entry.get("threat", "")).strip():
                report.fail(f"{where}: missing threat")
            controls = entry.get("controls") or []
            if not controls:
                report.fail(f"{where}: no controls")
            for refs in entry.get("adrs") or []:
                if not ADR_REF.match(str(refs)) or str(refs) not in adrs:
                    report.fail(f"{where}: ADR '{refs}' does not exist")
            if not entry.get("adrs"):
                report.fail(f"{where}: no ADR reference")
            if entry.get("proven_in") not in MILESTONES:
                report.fail(f"{where}: proven_in must be one of {sorted(MILESTONES)}")
            if not str(entry.get("validation", "")).strip():
                report.fail(f"{where}: missing validation case")
    attack = workflows.get("D", {}).get("attack_techniques") or []
    if not attack:
        report.fail("workflow D: attack_techniques must list the ATT&CK techniques it defends")
    for t in attack:
        if not ATTACK_ID.match(str(t.get("id", ""))):
            report.fail(f"workflow D: malformed ATT&CK id {t.get('id')!r}")
        if not str(t.get("signal", "")).strip():
            report.fail(f"workflow D: technique {t.get('id')} needs the signal we detect it by")


def check_controls_matrix(report: Report, adrs: set[str]) -> None:
    """M5f: the controls matrix is generated from the framework map and the threat model."""
    import importlib.util

    spec = importlib.util.spec_from_file_location(
        "controls_matrix", ROOT / "scripts" / "controls_matrix.py"
    )
    cm = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(cm)
    families, threats = cm.load()
    for p in cm.problems(families, threats, adrs):
        report.fail(f"framework map: {p}")
    if not cm.OUT.exists() or cm.OUT.read_text() != cm.render(families, threats):
        report.fail(
            "docs/deliverables/controls-matrix.md is stale: run python scripts/controls_matrix.py"
        )


def run() -> Report:
    report = Report()
    adrs = adr_numbers(report)
    check_threat_model(report, adrs)
    check_controls_matrix(report, adrs)
    return report


def main() -> int:
    report = run()
    if report.ok:
        print("docs checks passed")
        return 0
    for e in report.errors:
        print(f"FAIL {e}")
    return 1


if __name__ == "__main__":
    sys.exit(main())
