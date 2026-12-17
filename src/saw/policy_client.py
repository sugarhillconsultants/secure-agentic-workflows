"""Ask the OPA policy decision point (ADR 0005). Any failure is a denial (fail closed)."""

from __future__ import annotations

import json
import urllib.error
import urllib.request
from typing import Any

DENY_UNAVAILABLE = {"allow": False, "tier": 0, "reasons": ["policy decision point unavailable"]}


def decide(opa_url: str, policy_input: dict[str, Any], timeout_s: float = 3.0) -> dict[str, Any]:
    req = urllib.request.Request(  # noqa: S310 (configured OPA URL)
        f"{opa_url.rstrip('/')}/v1/data/saw/authz/decision",
        data=json.dumps({"input": policy_input}).encode(),
        headers={"Content-Type": "application/json"},
        method="POST",
    )
    try:
        with urllib.request.urlopen(req, timeout=timeout_s) as resp:  # noqa: S310
            result = json.load(resp).get("result")
    except (urllib.error.URLError, TimeoutError, OSError, ValueError):
        return dict(DENY_UNAVAILABLE)
    if not isinstance(result, dict) or result.get("allow") is not True:
        return result if isinstance(result, dict) else dict(DENY_UNAVAILABLE)
    tier = result.get("tier")
    if not isinstance(tier, int) or isinstance(tier, bool) or tier not in (1, 2, 3):
        return {"allow": False, "tier": 0, "reasons": ["malformed policy decision"]}
    return result
