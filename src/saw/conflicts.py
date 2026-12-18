"""Conflict-of-interest rules for Workflow A, as plain code (no model involved).

The language model only EXTRACTS names from an intake. Deciding whether those names conflict
with the firm's existing matters is done here, deterministically, so the decision can be tested,
explained and repeated exactly. The orchestrator uses these rules to route a run, and the matters
server applies them again on its own before it will hold a request to open a matter: a model
that is fooled into missing a conflict still cannot get one opened.

Rules (synthetic and simplified; a real firm's rules come from its professional-conduct
obligations and its conflicts counsel):

* conflict   The prospective client is on the other side of an OPEN matter for a current client,
             or an adverse party IS a current client in an open matter. Nothing is opened.
* potential  Any partial name match on those positions, or an adverse party who is a FORMER
             client (closed matter). An attorney must review; the approver sees the findings.
* clear      Nothing found.

Names are compared after normalisation (case, punctuation, common company suffixes). An exact
normalised match is a finding of the rule's full strength; a partial match (every word of the
shorter name appears in the longer one) is always only "potential", because names collide.
"""

from __future__ import annotations

import re
from collections.abc import Iterable
from dataclasses import dataclass
from typing import Any

SUFFIXES = {
    "inc",
    "incorporated",
    "llc",
    "llp",
    "ltd",
    "limited",
    "corp",
    "corporation",
    "co",
    "company",
    "plc",
    "gmbh",
    "sa",
    "ag",
    "the",
    "synthetic",
}
RANK = {"clear": 0, "potential": 1, "conflict": 2}


def normalise(name: str) -> str:
    words = re.findall(r"[a-z0-9]+", name.casefold())
    return " ".join(w for w in words if w not in SUFFIXES)


def match(a: str, b: str) -> str | None:
    """'exact', 'partial' or None."""
    na, nb = normalise(a), normalise(b)
    if not na or not nb:
        return None
    if na == nb:
        return "exact"
    short, long_ = sorted((na.split(), nb.split()), key=len)
    if set(short) <= set(long_):
        return "partial"
    return None


@dataclass(frozen=True)
class Finding:
    status: str  # "conflict" | "potential"
    name: str
    matter_id: str
    reason: str

    def as_dict(self) -> dict[str, str]:
        return {
            "status": self.status,
            "name": self.name,
            "matter_id": self.matter_id,
            "reason": self.reason,
        }


def classify(
    client: str, adverse: Iterable[str], matters: Iterable[dict[str, Any]]
) -> tuple[str, list[Finding]]:
    """Return (overall status, findings). `matters` rows: id, client, parties, status."""
    findings: list[Finding] = []
    adverse = [a for a in adverse if a.strip()]
    for m in matters:
        is_open = m["status"] == "open"
        others = [p for p in m["parties"] if match(p, m["client"]) != "exact"]

        # The prospective client against one of our current clients.
        for p in others:
            kind = match(client, p)
            if kind and is_open:
                findings.append(
                    Finding(
                        "conflict" if kind == "exact" else "potential",
                        client,
                        m["id"],
                        f"prospective client matches ({kind}) '{p}', the other side of open "
                        f"matter {m['id']} for current client '{m['client']}'",
                    )
                )

        # An adverse party who is (or was) our client.
        for a in adverse:
            kind = match(a, m["client"])
            if not kind:
                continue
            if is_open:
                status = "conflict" if kind == "exact" else "potential"
                why = f"adverse party matches ({kind}) current client '{m['client']}'"
            else:
                status = "potential"
                why = f"adverse party matches ({kind}) former client '{m['client']}'"
            findings.append(Finding(status, a, m["id"], f"{why} (matter {m['id']})"))

    overall = max((f.status for f in findings), key=RANK.__getitem__, default="clear")
    findings.sort(key=lambda f: (-RANK[f.status], f.matter_id, f.name))
    return overall, findings


# One-word names this generic are not treated as a mention of a known party ("patient" from
# the synthetic "A. Patient"), or every intake that uses the word would be flagged.
GENERIC_WORDS = {"patient", "client", "bank", "clinic", "holdings", "group", "partners"}


def _mention_key(name: str) -> str:
    words = [w for w in normalise(name).split() if len(w) > 1]
    if not words or (len(words) == 1 and (words[0] in GENERIC_WORDS or len(words[0]) < 4)):
        return ""
    return " ".join(words)


def known_mentions(text: str, matters: Iterable[dict[str, Any]]) -> list[dict[str, str]]:
    """Every client or party in the firm's records whose name appears in `text` (whole words)."""
    norm_text = " " + " ".join(w for w in normalise(text).split() if len(w) > 1) + " "
    found: dict[str, dict[str, str]] = {}
    for m in matters:
        for name in [m["client"], *m["parties"]]:
            key = _mention_key(name)
            if key and key not in found and f" {key} " in norm_text:
                found[key] = {
                    "name": name,
                    "matter_id": m["id"],
                    "role": "client" if name == m["client"] else "party",
                    "matter_status": m["status"],
                }
    return sorted(found.values(), key=lambda f: (f["matter_id"], f["name"]))


def omitted(mentions: Iterable[dict[str, str]], listed: Iterable[str]) -> list[Finding]:
    """Known names mentioned in the intake that the extraction did not list."""
    listed = [n for n in listed if n.strip()]
    return [
        Finding(
            "potential",
            m["name"],
            m["matter_id"],
            f"'{m['name']}' (matter {m['matter_id']}) is named in the intake "
            "but not listed as a party",
        )
        for m in mentions
        if not any(match(m["name"], n) for n in listed)
    ]


def mentioned_but_not_listed(
    text: str, listed: Iterable[str], matters: Iterable[dict[str, Any]]
) -> list[Finding]:
    """Known clients and parties named in the intake that the extraction left out.

    Defends against an intake that steers the model into omitting a party: the omission
    becomes a 'potential' finding a person must review.
    """
    return omitted(known_mentions(text, list(matters)), listed)


def duplicates(client: str, adverse: Iterable[str], matters: Iterable[dict[str, Any]]) -> list[str]:
    """Open matters for the same client against exactly the same other parties."""
    want = {normalise(a) for a in adverse if a.strip()}
    out = []
    for m in matters:
        if m["status"] != "open" or match(client, m["client"]) != "exact":
            continue
        others = {normalise(p) for p in m["parties"] if match(p, m["client"]) != "exact"}
        if others == want:
            out.append(m["id"])
    return sorted(out)
