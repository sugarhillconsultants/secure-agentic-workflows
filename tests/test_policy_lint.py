"""Guard against the fail-open pattern found in incident #4.

In Rego, `not input.x.y <= 900` evaluates to FALSE when y is missing, so a deny rule written
that way silently does not fire. The policy must negate only helper rules that check type and
value positively. This test fails the build if the pattern comes back.
"""

import re
from pathlib import Path

POLICY = Path(__file__).resolve().parents[1] / "policy"
FORBIDDEN = re.compile(r"^\s*not\s+input\.", re.MULTILINE)


def test_no_negated_input_expressions():
    offenders = []
    for path in POLICY.rglob("*.rego"):
        if path.name.endswith("_test.rego"):
            continue
        for m in FORBIDDEN.finditer(path.read_text()):
            line = path.read_text()[: m.start()].count("\n") + 1
            offenders.append(f"{path.name}:{line}")
    assert not offenders, f"negate a helper rule instead of input directly: {offenders}"


def test_guard_actually_catches_the_pattern():
    assert FORBIDDEN.search("deny contains x if {\n\tnot input.incident.age <= 900\n}")
