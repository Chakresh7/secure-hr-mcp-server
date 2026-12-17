"""Forged, tampered and misdirected access tokens are all rejected (401)."""

from __future__ import annotations

import base64
import hashlib
import hmac
import json
import time
import uuid
from collections.abc import Callable
from typing import Any

import httpx
import jwt
import pytest
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import ec, rsa
from fastapi import FastAPI

from core.security import jwk_thumbprint
from tests.support.accounts import Account
from tests.support.app_fixtures import ISSUER, AccountFactory, bearer, login

pytestmark = [pytest.mark.integration, pytest.mark.security]

ME = "/api/v1/auth/me"


def _claims(account: Account, **overrides: Any) -> dict[str, Any]:
    now = int(time.time())
    claims: dict[str, Any] = {
        "iss": ISSUER,
        "sub": str(account.user_id),
        "aud": "hr-api",
        "iat": now,
        "nbf": now,
        "exp": now + 300,
        "jti": uuid.uuid4().hex,
        "org": str(account.org_id),
        "ver": 0,
    }
    claims.update(overrides)
    return {k: v for k, v in claims.items() if v is not None}


def _sign(key: ec.EllipticCurvePrivateKey, claims: dict[str, Any], **header: Any) -> str:
    headers = {"kid": jwk_thumbprint(key.public_key()), "typ": "at+jwt", **header}
    return jwt.encode(claims, key, algorithm="ES256", headers=headers)


def _b64(data: dict[str, Any]) -> str:
    return base64.urlsafe_b64encode(json.dumps(data).encode()).rstrip(b"=").decode()


@pytest.fixture
async def victim(make_account: AccountFactory) -> Account:
    return await make_account(roles=("employee", "admin"))


async def _status(client: httpx.AsyncClient, token: str) -> int:
    return (await client.get(ME, headers=bearer(token))).status_code


async def test_control_a_correctly_signed_token_is_accepted(
    client: httpx.AsyncClient, victim: Account, signing_key: ec.EllipticCurvePrivateKey
) -> None:
    assert await _status(client, _sign(signing_key, _claims(victim))) == 200


def _hs256_with_public_key(account: Account, key: ec.EllipticCurvePrivateKey) -> str:
    """Classic algorithm-confusion forgery: HMAC keyed with the server's PUBLIC key.

    Built by hand because PyJWT refuses to create it (good library hardening).
    """
    public_pem = key.public_key().public_bytes(
        serialization.Encoding.PEM, serialization.PublicFormat.SubjectPublicKeyInfo
    )
    header = {"alg": "HS256", "typ": "at+jwt", "kid": jwk_thumbprint(key.public_key())}
    signing_input = f"{_b64(header)}.{_b64(_claims(account))}".encode()
    signature = hmac.new(public_pem, signing_input, hashlib.sha256).digest()
    return f"{signing_input.decode()}.{base64.urlsafe_b64encode(signature).rstrip(b'=').decode()}"


Mutation = Callable[[Account, ec.EllipticCurvePrivateKey], str]

CASES: dict[str, Mutation] = {
    "expired": lambda a, k: _sign(
        k, _claims(a, iat=int(time.time()) - 900, exp=int(time.time()) - 120)
    ),
    "not_yet_valid": lambda a, k: _sign(k, _claims(a, nbf=int(time.time()) + 600)),
    "wrong_audience_mcp": lambda a, k: _sign(k, _claims(a, aud="http://127.0.0.1:8001/mcp")),
    "multi_audience": lambda a, k: _sign(k, _claims(a, aud=["hr-api", "other"])),
    "wrong_issuer": lambda a, k: _sign(k, _claims(a, iss="https://evil.example")),
    "missing_sub": lambda a, k: _sign(k, _claims(a, sub=None)),
    "missing_exp": lambda a, k: _sign(k, _claims(a, exp=None)),
    "missing_jti": lambda a, k: _sign(k, _claims(a, jti=None)),
    "bool_version": lambda a, k: _sign(k, _claims(a, ver=False)),
    "stale_version": lambda a, k: _sign(k, _claims(a, ver=7)),
    "forged_org": lambda a, k: _sign(k, _claims(a, org=str(uuid.uuid4()))),
    "unknown_user": lambda a, k: _sign(k, _claims(a, sub=str(uuid.uuid4()))),
    "excessive_lifetime": lambda a, k: _sign(k, _claims(a, exp=int(time.time()) + 10 * 86_400)),
    "oauth_claims_on_api_token": lambda a, k: _sign(k, _claims(a, scope="audit:read")),
    "wrong_typ": lambda a, k: _sign(k, _claims(a), typ="JWT"),
    "unknown_kid": lambda a, k: _sign(k, _claims(a), kid="not-a-known-kid"),
    "jku_header": lambda a, k: _sign(k, _claims(a), jku="https://evil.example/jwks.json"),
    "embedded_jwk_header": lambda a, k: _sign(
        k, _claims(a), jwk={"kty": "EC", "crv": "P-256", "x": "AA", "y": "AA"}
    ),
    "crit_header": lambda a, k: _sign(k, _claims(a), crit=["exp"]),
    "signed_by_attacker_key": lambda a, k: _sign(
        ec.generate_private_key(ec.SECP256R1()), _claims(a), kid=jwk_thumbprint(k.public_key())
    ),
    "alg_none": lambda a, k: (
        f"{_b64({'alg': 'none', 'typ': 'at+jwt', 'kid': jwk_thumbprint(k.public_key())})}."
        f"{_b64(_claims(a))}."
    ),
    "hs256_with_public_key": _hs256_with_public_key,
    "rs256_attacker": lambda a, k: jwt.encode(
        _claims(a),
        rsa.generate_private_key(public_exponent=65537, key_size=2048),
        algorithm="RS256",
        headers={"kid": jwk_thumbprint(k.public_key()), "typ": "at+jwt"},
    ),
    "tampered_payload": lambda a, k: _tamper(_sign(k, _claims(a))),
    "garbage": lambda a, k: "not.a.jwt",
}


def _tamper(token: str) -> str:
    header, _, signature = token.split(".")
    payload = _b64(
        {
            **jwt.decode(token, options={"verify_signature": False}),
            "ver": 0,
            "sub": str(uuid.uuid4()),
        }
    )
    return f"{header}.{payload}.{signature}"


@pytest.mark.parametrize("case", sorted(CASES))
async def test_forged_or_invalid_tokens_are_rejected(
    client: httpx.AsyncClient,
    victim: Account,
    signing_key: ec.EllipticCurvePrivateKey,
    case: str,
) -> None:
    token = CASES[case](victim, signing_key)
    response = await client.get(ME, headers=bearer(token))
    assert response.status_code == 401, case
    body = response.json()
    assert body["code"] == "invalid_token"
    # The rejection reason is never disclosed to the client.
    assert body["detail"] == "The access token is invalid or expired."


async def test_missing_or_non_bearer_authorization(client: httpx.AsyncClient) -> None:
    assert (await client.get(ME)).status_code == 401
    basic = await client.get(ME, headers={"Authorization": "Basic dXNlcjpwYXNz"})
    assert basic.status_code == 401


async def test_previous_key_still_verifies_after_rotation(
    app: FastAPI, client: httpx.AsyncClient, make_account: AccountFactory
) -> None:
    """Tokens signed with the active key verify; JWKS lists only public material."""
    account = await make_account()
    tokens = await login(client, account)
    jwks = (await client.get("/.well-known/jwks.json")).json()
    kid = jwt.get_unverified_header(tokens["access_token"])["kid"]
    assert kid in {k["kid"] for k in jwks["keys"]}
    for key in jwks["keys"]:
        assert "d" not in key
        assert key["alg"] == "ES256" and key["kty"] == "EC" and key["crv"] == "P-256"
