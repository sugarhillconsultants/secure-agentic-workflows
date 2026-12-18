"""Ask the OPA policy decision point (ADR 0005). Any failure is a denial (fail closed)."""

from __future__ import annotations

import json
import urllib.error
import urllib.request
from typing import Any

DENY_UNAVAILABLE = {"allow": False, "tier": 0, "reasons": ["policy decision point unavailable"]}


def _query(opa_url: str, path: str, policy_input: dict[str, Any], timeout_s: float) -> Any:
    req = urllib.request.Request(  # noqa: S310 (configured OPA URL)
        f"{opa_url.rstrip('/')}/v1/data/{path}",
        data=json.dumps({"input": policy_input}).encode(),
        headers={"Content-Type": "application/json"},
        method="POST",
    )
    try:
        with urllib.request.urlopen(req, timeout=timeout_s) as resp:  # noqa: S310
            return json.load(resp).get("result")
    except (urllib.error.URLError, TimeoutError, OSError, ValueError):
        return None


def decide_approval(
    opa_url: str, policy_input: dict[str, Any], timeout_s: float = 3.0
) -> dict[str, Any]:
    """May this approver approve this held action? (data.saw.approve). Fails closed."""
    result = _query(opa_url, "saw/approve/decision", policy_input, timeout_s)
    if isinstance(result, dict) and result.get("allow") is True:
        return {"allow": True, "reasons": []}
    if isinstance(result, dict) and isinstance(result.get("reasons"), list):
        return {"allow": False, "reasons": result["reasons"]}
    return {"allow": False, "reasons": ["policy decision point unavailable"]}


def decide(opa_url: str, policy_input: dict[str, Any], timeout_s: float = 3.0) -> dict[str, Any]:
    result = _query(opa_url, "saw/authz/decision", policy_input, timeout_s)
    if result is None:
        return dict(DENY_UNAVAILABLE)
    if not isinstance(result, dict) or result.get("allow") is not True:
        return result if isinstance(result, dict) else dict(DENY_UNAVAILABLE)
    tier = result.get("tier")
    if not isinstance(tier, int) or isinstance(tier, bool) or tier not in (1, 2, 3):
        return {"allow": False, "tier": 0, "reasons": ["malformed policy decision"]}
    return result
