# ruff: noqa: E501 (the reference key below is a table of one-line descriptions)
"""Write docs/deliverables/controls-matrix.md from the framework map and the threat model (M5f).

    python scripts/controls_matrix.py           write the matrix
    python scripts/controls_matrix.py --check   exit 1 if it is stale (run by the docs checks)

The OWASP Agentic Top 10 column is not typed by hand: it lists every threat-model entry whose
ADRs include one of the family's, per workflow, so the matrix can't drift from the threat model.
"""

from __future__ import annotations

import sys
from pathlib import Path

import yaml

ROOT = Path(__file__).resolve().parents[1]
MAP = ROOT / "docs" / "deliverables" / "framework-map.yaml"
THREATS = ROOT / "docs" / "threat-model.yaml"
OUT = ROOT / "docs" / "deliverables" / "controls-matrix.md"

ASI_NAMES = {
    "ASI01": "Agent Goal Hijack",
    "ASI02": "Tool Misuse & Exploitation",
    "ASI03": "Identity & Privilege Abuse",
    "ASI04": "Agentic Supply Chain",
    "ASI05": "Unexpected Code Execution",
    "ASI06": "Memory & Context Poisoning",
    "ASI07": "Insecure Inter-Agent Communication",
    "ASI08": "Cascading Failures",
    "ASI09": "Human-Agent Trust Exploitation",
    "ASI10": "Rogue Agents",
}

# Short descriptions of every reference the map uses, paraphrased from the sources named in
# framework-map.yaml (checked 2026-12-24). A reference missing here fails the docs checks.
NIST = {
    "GOVERN 1.4": "Risk management process and outcomes set through transparent policies, procedures and controls",
    "GOVERN 6.1": "Policies and procedures address AI risks from third-party entities",
    "MAP 3.5": "Processes for human oversight are defined, assessed and documented",
    "MAP 4.1": "Technology and legal risks of AI components, including third-party software, are mapped",
    "MAP 4.2": "Internal risk controls for AI components, including third-party AI, are identified and documented",
    "MEASURE 1.1": "Metrics for the most significant mapped risks are selected; unmeasurable risks are documented",
    "MEASURE 2.3": "Performance or assurance criteria are measured under conditions like deployment",
    "MEASURE 2.4": "Functionality and behavior are monitored in production",
    "MEASURE 2.5": "The system is shown valid and reliable; limits of generalization are documented",
    "MEASURE 2.6": "Evaluated regularly for safety; residual risk within tolerance; able to fail safely",
    "MEASURE 2.7": "Security and resilience are evaluated and documented",
    "MEASURE 2.8": "Transparency and accountability risks are examined and documented",
    "MEASURE 3.1": "Existing, unanticipated and emergent risks are identified and tracked",
    "MANAGE 1.3": "Responses to high-priority risks are developed, planned and documented",
    "MANAGE 2.3": "Procedures respond to and recover from a previously unknown risk",
    "MANAGE 2.4": "Mechanisms exist to supersede, disengage or deactivate AI systems",
    "MANAGE 3.1": "Third-party risks and benefits are monitored, with controls applied",
    "MANAGE 4.1": "Post-deployment monitoring plans, including override, incident response and recovery",
    "MANAGE 4.3": "Incidents and errors are communicated; tracking and recovery are documented",
}
ISO = {
    "A.3.2": "AI roles and responsibilities",
    "A.4.4": "Tooling resources",
    "A.6.1.3": "Processes for responsible design and development",
    "A.6.2.2": "AI system requirements and specification",
    "A.6.2.4": "Verification and validation",
    "A.6.2.5": "AI system deployment",
    "A.6.2.6": "Operation and monitoring",
    "A.6.2.8": "Recording of event logs",
    "A.7.5": "Provenance of data",
    "A.8.4": "Communication of incidents",
    "A.9.2": "Processes for responsible use",
    "A.9.4": "Intended use of the AI system",
    "A.10.3": "Suppliers",
}
SOC2 = {
    "CC4.1": "Ongoing and separate evaluations of controls",
    "CC4.2": "Reporting control deficiencies in time",
    "CC5.1": "Choosing control activities that reduce risk",
    "CC5.2": "General controls over technology",
    "CC5.3": "Policies and the procedures that carry them out",
    "CC6.1": "Logical access security over information assets",
    "CC6.2": "Registering and authorizing users before access",
    "CC6.3": "Managing access by role, with least privilege and separation of duties",
    "CC6.6": "Protection from threats outside the system boundary",
    "CC6.7": "Controlling the movement and removal of information",
    "CC7.1": "Detecting configuration changes and new vulnerabilities",
    "CC7.2": "Monitoring components for anomalies",
    "CC7.3": "Evaluating security events to find incidents",
    "CC7.4": "Incident response program",
    "CC7.5": "Recovering from security incidents",
    "CC8.1": "Change management",
    "CC9.2": "Vendor and business partner risk",
}
KEYS = {"nist_ai_rmf": NIST, "iso_42001": ISO, "soc2": SOC2}


def load() -> tuple[list[dict], dict]:
    return yaml.safe_load(MAP.read_text())["families"], yaml.safe_load(THREATS.read_text())


def owasp_for(family: dict, threats: dict) -> dict[str, list[str]]:
    """{ASI id: [workflows]} for threat-model entries answered by the family's ADRs."""
    hits: dict[str, list[str]] = {}
    for wf, w in threats["workflows"].items():
        for asi, entry in w["risks"].items():
            if set(entry.get("adrs", [])) & set(family["adrs"]):
                hits.setdefault(asi, []).append(wf)
    return dict(sorted(hits.items()))


def proven_in(family: dict, threats: dict) -> list[str]:
    ms = set()
    for w in threats["workflows"].values():
        for entry in w["risks"].values():
            if set(entry.get("adrs", [])) & set(family["adrs"]) and entry.get("proven_in"):
                ms.add(entry["proven_in"])
    return sorted(ms)


def render(families: list[dict], threats: dict) -> str:
    lines = [
        "# Controls matrix",
        "",
        "<!-- Generated by scripts/controls_matrix.py from framework-map.yaml and "
        "docs/threat-model.yaml. Edit those, not this file. -->",
        "",
        "Each row is a family of controls built and tested in this project, with the framework "
        "items it produces evidence for, and where that evidence is. **This is a mapping, not a "
        "claim of compliance, conformity or certification** with any framework, and the lab "
        "uses synthetic data only (ADR 0001).",
        "",
        "- **OWASP:** OWASP Top 10 for Agentic Applications (2026). Derived from "
        "`docs/threat-model.yaml`: the risks, per workflow (A legal intake, B lab reports, "
        "C records release, D security response), that the family's ADRs answer.",
        "- **NIST AI RMF:** AI RMF 1.0 (NIST AI 100-1) Core subcategories.",
        "- **ISO/IEC 42001:** Annex A control numbers (2023). Titles in the key are paraphrased; "
        "confirm wording against a licensed copy.",
        "- **SOC 2:** AICPA 2017 Trust Services Criteria (revised points of focus, 2022), Common "
        "Criteria. Titles in the key are paraphrased.",
        "",
        "| Control family | ADRs | OWASP Agentic Top 10 | NIST AI RMF | ISO/IEC 42001 | SOC 2 | "
        "Proven in | Evidence |",
        "|---|---|---|---|---|---|---|---|",
    ]
    for f in families:
        owasp = owasp_for(f, threats)
        owasp_cell = "<br>".join(f"{a} ({', '.join(w)})" for a, w in owasp.items()) or "-"
        evidence = "<br>".join(f"`{e}`" for e in f["evidence"])
        lines.append(
            f"| **{f['name']}** | {', '.join(f['adrs'])} | {owasp_cell} | "
            f"{'<br>'.join(f['nist_ai_rmf'])} | {'<br>'.join(f['iso_42001'])} | "
            f"{'<br>'.join(f['soc2'])} | {', '.join(proven_in(f, threats)) or 'M5'} | {evidence} |"
        )
    lines += ["", "## What each family does", ""]
    for f in families:
        lines.append(f"**{f['name']}.** {' '.join(f['summary'].split())}")
        lines.append("")
    covered = {a for f in families for a in owasp_for(f, threats)}
    lines += [
        "## Coverage of the OWASP Agentic Top 10",
        "",
        "| Risk | Name | Families answering it | Not applicable in |",
        "|---|---|---|---|",
    ]
    for asi, name in ASI_NAMES.items():
        fams = [f["name"] for f in families if asi in owasp_for(f, threats)]
        na = [wf for wf, w in threats["workflows"].items() if "not_applicable" in w["risks"][asi]]
        lines.append(f"| {asi} | {name} | {'; '.join(fams) or '-'} | {', '.join(na) or '-'} |")
    all_na = [
        a
        for a in ASI_NAMES
        if a not in covered
        and all("not_applicable" in w["risks"][a] for w in threats["workflows"].values())
    ]
    note = "Reasons for each not-applicable entry are in `docs/threat-model.yaml`."
    for a in all_na:
        reason = next(iter(threats["workflows"].values()))["risks"][a]["not_applicable"]
        note += f" {a} applies to no workflow here: {reason}"
    lines += ["", note, ""]
    used = {k: sorted({r for f in families for r in f[k]}, key=_order) for k in KEYS}
    for title, k in (
        ("Key: NIST AI RMF subcategories used", "nist_ai_rmf"),
        ("Key: ISO/IEC 42001 Annex A controls used", "iso_42001"),
        ("Key: SOC 2 Common Criteria used", "soc2"),
    ):
        lines += [f"## {title}", "", "| Reference | Paraphrased |", "|---|---|"]
        lines += [f"| {r} | {KEYS[k].get(r, '?')} |" for r in used[k]]
        lines.append("")
    return "\n".join(lines)


def _order(ref: str):
    """GOVERN, MAP, MEASURE, MANAGE in the framework's order; then numerically."""
    fn = {"GOVERN": 0, "MAP": 1, "MEASURE": 2, "MANAGE": 3}
    head, _, num = ref.replace("A.", "A ").replace("CC", "CC ").partition(" ")
    return (fn.get(head, 9), [int(x) for x in num.split(".") if x.isdigit()])


def problems(families: list[dict], threats: dict, adrs: set[str]) -> list[str]:
    out = []
    used = {
        a
        for w in threats["workflows"].values()
        for e in w["risks"].values()
        for a in e.get("adrs", [])
    }
    mapped = {a for f in families for a in f["adrs"]}
    for f in families:
        for a in f["adrs"]:
            if a not in adrs:
                out.append(f"{f['id']}: ADR {a} does not exist")
        for e in f["evidence"]:
            if not (ROOT / e.split("#")[0].strip()).exists():
                out.append(f"{f['id']}: evidence {e} does not exist")
        for key in ("nist_ai_rmf", "iso_42001", "soc2", "summary"):
            if not f.get(key):
                out.append(f"{f['id']}: no {key}")
        for key, known in KEYS.items():
            for ref in f.get(key, []):
                if ref not in known:
                    out.append(f"{f['id']}: {key} reference {ref!r} is not in the key")
    for a in sorted(used - mapped):
        out.append(f"ADR {a} is used by the threat model but belongs to no control family")
    covered = {a for f in families for a in owasp_for(f, threats)}
    for a in ASI_NAMES:
        applicable = [
            w for w, x in threats["workflows"].items() if "not_applicable" not in x["risks"][a]
        ]
        if a not in covered and applicable:
            out.append(
                f"{a} applies to workflow(s) {', '.join(applicable)} but no family answers it"
            )
    return out


def main() -> int:
    families, threats = load()
    text = render(families, threats)
    if "--check" in sys.argv:
        if not OUT.exists() or OUT.read_text() != text:
            print("controls-matrix.md is stale: run python scripts/controls_matrix.py")
            return 1
        return 0
    OUT.write_text(text)
    print(f"wrote {OUT.relative_to(ROOT)}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
