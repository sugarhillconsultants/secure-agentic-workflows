"""Resource-server token verification (ADR 0003, ADR 0004, ADR 0012, ADR 0014).

Every MCP server verifies every token itself, whatever the orchestrator or OPA decided:
* the signature, against the issuer's published keys (JWKS), with an allow-list of algorithms
  (never "none", never HMAC with a public key);
* the issuer, exactly;
* that THIS server is an audience. A token minted for another server is refused, even if it is
  otherwise valid. With Keycloak's standard token exchange the orchestrator asks for one
  audience at a time, so a token normally names exactly one server;
* expiry and not-before, with small clock-skew leeway;
* the identity type the server serves (a delegated employee token or a workload token).

The verifier returns a small, typed Principal; servers never read raw claims themselves.
"""

from __future__ import annotations

import json
import time
import urllib.request
from collections.abc import Callable
from dataclasses import dataclass

import jwt
from jwt import PyJWK

ALLOWED_ALGORITHMS = ["RS256", "ES256", "PS256"]
LEEWAY_S = 30


class TokenRejected(Exception):
    """The token must not be accepted. The message is safe to log; it never contains the token."""


@dataclass(frozen=True)
class Principal:
    subject: str
    identity_type: str  # "user" (delegated, Workflows A-C) or "workload" (Workflow D)
    client: str  # azp: the client the token was issued to (the orchestrator, or a workload)
    username: str | None
    roles: tuple[str, ...]
    audiences: tuple[str, ...]
    expires_at: int


JwksFetcher = Callable[[], dict]


def http_jwks_fetcher(url: str, timeout_s: float = 5.0) -> JwksFetcher:
    def fetch() -> dict:
        with urllib.request.urlopen(url, timeout=timeout_s) as resp:  # noqa: S310 (configured URL)
            return json.load(resp)

    return fetch


class TokenVerifier:
    def __init__(
        self,
        issuer: str,
        audience: str,
        jwks: JwksFetcher,
        accepted_identity_types: tuple[str, ...] = ("user", "workload"),
        workload_clients: frozenset[str] = frozenset(),
        clock: Callable[[], float] = time.time,
        refresh_interval_s: float = 300,
    ):
        self.issuer = issuer
        self.audience = audience
        self._fetch = jwks
        self.accepted = accepted_identity_types
        self.workload_clients = workload_clients
        self.clock = clock
        self.refresh_interval_s = refresh_interval_s
        self._keys: dict[str, PyJWK] = {}
        self._fetched_at = float("-inf")

    def _load_keys(self, force: bool = False) -> None:
        now = self.clock()
        if not force and now - self._fetched_at < self.refresh_interval_s:
            return
        keys: dict[str, PyJWK] = {}
        for jwk in self._fetch().get("keys", []):
            if jwk.get("use", "sig") != "sig" or "kid" not in jwk:
                continue
            if jwk.get("alg") and jwk["alg"] not in ALLOWED_ALGORITHMS:
                continue
            try:
                keys[jwk["kid"]] = PyJWK(jwk)
            except jwt.PyJWTError:
                continue
        self._keys = keys
        self._fetched_at = now

    def _key_for(self, kid: str) -> PyJWK:
        self._load_keys()
        if kid not in self._keys:
            self._load_keys(force=True)  # key rotation: refetch once
        if kid not in self._keys:
            raise TokenRejected("unknown signing key")
        return self._keys[kid]

    def verify(self, token: str) -> Principal:
        try:
            header = jwt.get_unverified_header(token)
        except jwt.PyJWTError:
            raise TokenRejected("malformed token") from None
        alg, kid = header.get("alg"), header.get("kid")
        if alg not in ALLOWED_ALGORITHMS:
            raise TokenRejected(f"algorithm not allowed: {alg}")
        if not kid:
            raise TokenRejected("token has no key id")
        key = self._key_for(kid)
        try:
            claims = jwt.decode(
                token,
                key=key.key,
                algorithms=[alg],
                audience=self.audience,
                issuer=self.issuer,
                leeway=LEEWAY_S,
                options={"require": ["exp", "iat", "iss", "aud", "sub"]},
            )
        except jwt.ExpiredSignatureError:
            raise TokenRejected("token expired") from None
        except jwt.InvalidAudienceError:
            raise TokenRejected(f"token is not for this server ({self.audience})") from None
        except jwt.InvalidIssuerError:
            raise TokenRejected("wrong issuer") from None
        except jwt.MissingRequiredClaimError as e:
            raise TokenRejected(f"missing claim: {e.claim}") from None
        except jwt.PyJWTError as e:
            raise TokenRejected(f"invalid token: {type(e).__name__}") from None

        client = claims.get("azp") or ""
        identity_type = "workload" if client in self.workload_clients else "user"
        if identity_type not in self.accepted:
            raise TokenRejected(f"{identity_type} tokens are not accepted by this server")
        aud = claims["aud"]
        audiences = tuple([aud] if isinstance(aud, str) else aud)
        roles = tuple(claims.get("realm_access", {}).get("roles", []))
        return Principal(
            subject=claims["sub"],
            identity_type=identity_type,
            client=client,
            username=claims.get("preferred_username"),
            roles=roles,
            audiences=audiences,
            expires_at=int(claims["exp"]),
        )
