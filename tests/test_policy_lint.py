"""Guard against the fail-open patterns found in incidents #4 and #7.

In Rego, `not input.x.y <= 900` evaluates to FALSE when y is missing, so a deny rule written
that way silently does not fire (#4). The same happens to a lookup keyed by input:
`not data.workflows[input.workflow]` does not fire when `workflow` is absent (#7). The policy
must negate only helper rules that check type and value positively. This test fails the build if
either pattern comes back.
"""

import re
from pathlib import Path

POLICY = Path(__file__).resolve().parents[1] / "policy"
FORBIDDEN = re.compile(r"^\s*not\s+input\.|\bnot\s+data\.[^\n]*\[input\.", re.MULTILINE)


def test_no_negated_input_expressions():
    offenders = []
    for path in POLICY.rglob("*.rego"):
        if path.name.endswith("_test.rego"):
            continue
        # Comments may quote the bad pattern to explain it; only code counts.
        code = re.sub(r"#[^\n]*", "", path.read_text())
        for m in FORBIDDEN.finditer(code):
            line = code[: m.start()].count("\n") + 1
            offenders.append(f"{path.name}:{line}")
    assert not offenders, f"negate a helper rule instead of input directly: {offenders}"


def test_guard_actually_catches_the_pattern():
    assert FORBIDDEN.search("deny contains x if {\n\tnot input.incident.age <= 900\n}")
    assert FORBIDDEN.search('deny contains "x" if not data.workflows[input.workflow]')
    assert not FORBIDDEN.search('deny contains "unknown workflow" if not known_workflow')
