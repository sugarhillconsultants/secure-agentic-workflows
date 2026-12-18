"""Current rights of a person, read from the identity provider at execution time (ADR 0006).

An approval made 10 minutes ago says what the approver could do 10 minutes ago. Before a held
action runs, the resource server asks Keycloak what that person can do NOW: whether the account
is still enabled, and which roles it still holds. A disabled account or a removed role means
the approval no longer counts.

Least privilege: the lookup uses its own service account ("approval-verifier") whose only right
is Keycloak's read-only `view-users`. Any failure to get an answer is treated as "no rights".
"""

from __future__ import annotations

import json
import threading
import time
import urllib.error
import urllib.parse
import urllib.request
from collections.abc import Callable
from dataclasses import dataclass


@dataclass(frozen=True)
class Person:
    id: str
    username: str
    enabled: bool
    roles: tuple[str, ...]
    type: str  # "user" for people; "workload" for service accounts


# user id -> Person, or None when the account doesn't exist or can't be read
Lookup = Callable[[str], Person | None]


class KeycloakDirectory:
    def __init__(
        self,
        base_url: str,
        realm: str,
        client_id: str,
        client_secret: str,
        timeout_s: float = 3.0,
    ):
        self.base = base_url.rstrip("/")
        self.realm = realm
        self.client_id = client_id
        self.client_secret = client_secret
        self.timeout_s = timeout_s
        self._token: tuple[str, float] | None = None
        self._lock = threading.Lock()

    def _request(self, url: str, data: bytes | None = None, token: str | None = None):
        headers = {"Accept": "application/json"}
        if token:
            headers["Authorization"] = f"Bearer {token}"
        if data is not None:
            headers["Content-Type"] = "application/x-www-form-urlencoded"
        req = urllib.request.Request(url, data=data, headers=headers)  # noqa: S310 (configured)
        with urllib.request.urlopen(req, timeout=self.timeout_s) as resp:  # noqa: S310
            return json.load(resp)

    def _access_token(self) -> str:
        with self._lock:
            if self._token and self._token[1] > time.time() + 30:
                return self._token[0]
            body = self._request(
                f"{self.base}/realms/{self.realm}/protocol/openid-connect/token",
                data=urllib.parse.urlencode(
                    {
                        "grant_type": "client_credentials",
                        "client_id": self.client_id,
                        "client_secret": self.client_secret,
                    }
                ).encode(),
            )
            self._token = (body["access_token"], time.time() + int(body.get("expires_in", 60)))
            return self._token[0]

    def __call__(self, user_id: str) -> Person | None:
        uid = urllib.parse.quote(user_id, safe="")
        admin = f"{self.base}/admin/realms/{self.realm}/users/{uid}"
        try:
            token = self._access_token()
            user = self._request(admin, token=token)
            roles = self._request(f"{admin}/role-mappings/realm/composite", token=token)
        except (urllib.error.URLError, TimeoutError, OSError, ValueError, KeyError):
            return None
        username = str(user.get("username", ""))
        return Person(
            id=str(user.get("id", "")),
            username=username,
            enabled=user.get("enabled") is True,
            roles=tuple(sorted(r["name"] for r in roles if isinstance(r.get("name"), str))),
            type="workload" if username.startswith("service-account-") else "user",
        )
