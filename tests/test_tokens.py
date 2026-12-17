"""Resource-server verification: each MCP server refuses anything not meant for it."""

import base64
import json
import time

import jwt
import pytest
from cryptography.hazmat.primitives.asymmetric import rsa

from saw.tokens import Principal, TokenRejected, TokenVerifier

ISS = "http://localhost:8080/realms/saw"


def _rsa():
    return rsa.generate_private_key(public_exponent=65537, key_size=2048)


KEY_A, KEY_B = _rsa(), _rsa()


def _jwk(private_key, kid):
    jwk = json.loads(jwt.algorithms.RSAAlgorithm.to_jwk(private_key.public_key()))
    return {**jwk, "kid": kid, "use": "sig", "alg": "RS256"}


def _token(key=KEY_A, kid="a", alg="RS256", **overrides):
    now = int(time.time())
    claims = {
        "iss": ISS,
        "aud": "mcp-matters",
        "sub": "user-alice",
        "azp": "orchestrator",
        "iat": now,
        "exp": now + 300,
        "preferred_username": "alice",
        "realm_access": {"roles": ["paralegal"]},
    }
    claims.update(overrides)
    claims = {k: v for k, v in claims.items() if v is not None}
    return jwt.encode(claims, key, algorithm=alg, headers={"kid": kid})


class Jwks:
    def __init__(self, *keys):
        self.keys = list(keys)
        self.calls = 0

    def __call__(self):
        self.calls += 1
        return {"keys": self.keys}


def verifier(jwks=None, audience="mcp-matters", **kw):
    return TokenVerifier(
        ISS,
        audience,
        jwks or Jwks(_jwk(KEY_A, "a")),
        workload_clients=frozenset({"soc-executor", "soc-analyst"}),
        **kw,
    )


def test_valid_delegated_token():
    p = verifier().verify(_token())
    assert p == Principal(
        "user-alice",
        "user",
        "orchestrator",
        "alice",
        ("paralegal",),
        ("mcp-matters",),
        p.expires_at,
    )


def test_token_for_another_server_is_refused():
    with pytest.raises(TokenRejected, match="not for this server"):
        verifier(audience="mcp-idp").verify(_token(aud="mcp-matters"))


def test_token_with_several_audiences_is_accepted_only_by_named_ones():
    tok = _token(aud=["mcp-matters", "account"])
    assert verifier().verify(tok).audiences == ("mcp-matters", "account")
    with pytest.raises(TokenRejected):
        verifier(audience="mcp-idp").verify(tok)


def test_wrong_issuer_refused():
    with pytest.raises(TokenRejected, match="wrong issuer"):
        verifier().verify(_token(iss="http://evil.example/realms/saw"))


def test_expired_refused():
    with pytest.raises(TokenRejected, match="expired"):
        verifier().verify(_token(exp=int(time.time()) - 120))


def test_signed_by_unknown_key_refused():
    with pytest.raises(TokenRejected, match="unknown signing key"):
        verifier().verify(_token(key=KEY_B, kid="b"))


def test_forged_signature_with_known_kid_refused():
    with pytest.raises(TokenRejected, match="invalid token"):
        verifier().verify(_token(key=KEY_B, kid="a"))


def test_alg_none_refused():
    body = {"iss": ISS, "aud": "mcp-matters", "sub": "x", "iat": 1, "exp": 9999999999}

    def b64(d):
        return base64.urlsafe_b64encode(json.dumps(d).encode()).rstrip(b"=").decode()

    tok = f"{b64({'alg': 'none', 'kid': 'a'})}.{b64(body)}."
    with pytest.raises(TokenRejected, match="algorithm not allowed"):
        verifier().verify(tok)


def test_hmac_with_public_key_refused():
    """Classic confusion attack: sign HS256 using the server's public key as the secret."""
    with pytest.raises(TokenRejected, match="algorithm not allowed"):
        verifier().verify(_token(key="a-shared-secret-that-is-long-enough-32b", alg="HS256"))


def test_missing_subject_refused():
    with pytest.raises(TokenRejected, match="missing claim: sub"):
        verifier().verify(_token(sub=None))


def test_malformed_token_refused():
    with pytest.raises(TokenRejected, match="malformed"):
        verifier().verify("not-a-jwt")


def test_workload_token_recognised_and_can_be_refused():
    tok = _token(
        aud="mcp-idp",
        azp="soc-executor",
        sub="svc-exec",
        realm_access={"roles": ["soc_executor_agent"]},
    )
    p = verifier(audience="mcp-idp").verify(tok)
    assert p.identity_type == "workload" and p.roles == ("soc_executor_agent",)
    with pytest.raises(TokenRejected, match="workload tokens are not accepted"):
        verifier(audience="mcp-idp", accepted_identity_types=("user",)).verify(tok)


def test_user_token_refused_by_workload_only_server():
    with pytest.raises(TokenRejected, match="user tokens are not accepted"):
        verifier(accepted_identity_types=("workload",)).verify(_token())


def test_key_rotation_refetches_once():
    jwks = Jwks(_jwk(KEY_A, "a"))
    v = verifier(jwks)
    v.verify(_token())
    jwks.keys.append(_jwk(KEY_B, "b"))  # issuer rotates in a new key
    assert v.verify(_token(key=KEY_B, kid="b")).subject == "user-alice"
    assert jwks.calls == 2


def test_jwks_entries_for_other_uses_or_algs_are_ignored():
    enc = {**_jwk(KEY_A, "a"), "use": "enc"}
    with pytest.raises(TokenRejected, match="unknown signing key"):
        verifier(Jwks(enc)).verify(_token())


def test_rejection_messages_never_contain_the_token():
    tok = _token(aud="elsewhere")
    with pytest.raises(TokenRejected) as e:
        verifier().verify(tok)
    assert tok not in str(e.value)
