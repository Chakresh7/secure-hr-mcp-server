"""Unit tests: JWKS cache, JWKS parsing, PKCE, redirect matching, request signer,
MCP domain-error mapping."""

from __future__ import annotations

import asyncio
import uuid
from collections.abc import Mapping
from typing import Any

import pytest
from cryptography.hazmat.primitives.asymmetric import ec
from fastmcp import FastMCP
from fastmcp.exceptions import ToolError

from app.auth.oauth import OAuthError, RequestSigner, pkce_matches, redirect_uri_allowed
from core.security import KeyRing, jwk_thumbprint, public_keys_from_jwks
from domain.errors import Forbidden
from mcp_client.oauth import new_pkce
from mcp_server import context as request_ctx
from mcp_server.auth.jwks import JwksCache, JwksUnavailable
from mcp_server.policies.registry import secured_tool


def _jwks(*keys: ec.EllipticCurvePrivateKey) -> dict[str, Any]:
    ring = KeyRing.from_keys(keys[0], [k.public_key() for k in keys[1:]])
    return ring.jwks()


class FakeFetcher:
    def __init__(self, document: Mapping[str, Any] | Exception) -> None:
        self.document = document
        self.calls = 0

    async def __call__(self) -> Mapping[str, Any]:
        self.calls += 1
        if isinstance(self.document, Exception):
            raise self.document
        return self.document


# --- JWKS parsing ---------------------------------------------------------------------------


def test_jwks_parsing_rejects_mislabelled_private_and_foreign_keys() -> None:
    key = ec.generate_private_key(ec.SECP256R1())
    other = ec.generate_private_key(ec.SECP256R1())
    good = _jwks(key)["keys"][0]
    mislabelled = {**_jwks(other)["keys"][0], "kid": good["kid"]}  # known kid, wrong key
    private = {**good, "d": "AAAA"}
    rsa_like = {**good, "kty": "RSA"}
    wrong_alg = {**good, "alg": "ES384"}
    enc = {**good, "use": "enc"}
    parsed = public_keys_from_jwks(
        {"keys": [mislabelled, private, rsa_like, wrong_alg, enc, "junk", good]}
    )
    assert list(parsed) == [good["kid"]]
    assert jwk_thumbprint(parsed[good["kid"]]) == good["kid"]
    assert public_keys_from_jwks({"keys": "nope"}) == {}


# --- JWKS cache -----------------------------------------------------------------------------


async def test_unknown_kid_refetch_is_rate_limited() -> None:
    now = [0.0]
    fetcher = FakeFetcher(_jwks(ec.generate_private_key(ec.SECP256R1())))
    cache = JwksCache(fetcher, ttl_s=300, min_refresh_interval_s=30, clock=lambda: now[0])
    await cache.keys_for("x")
    for _ in range(50):  # kid spraying
        await cache.keys_for(uuid.uuid4().hex)
    assert fetcher.calls == 1
    now[0] = 31.0
    await cache.keys_for("still-unknown")
    assert fetcher.calls == 2


async def test_rotation_is_picked_up_via_unknown_kid() -> None:
    now = [0.0]
    old, new = ec.generate_private_key(ec.SECP256R1()), ec.generate_private_key(ec.SECP256R1())
    fetcher = FakeFetcher(_jwks(old))
    cache = JwksCache(fetcher, ttl_s=300, min_refresh_interval_s=30, clock=lambda: now[0])
    await cache.keys_for("bootstrap")
    fetcher.document = _jwks(new, old)
    now[0] = 40.0
    keys = await cache.keys_for(jwk_thumbprint(new.public_key()))
    assert jwk_thumbprint(new.public_key()) in keys


async def test_fails_closed_without_keys_and_tolerates_brief_outages() -> None:
    now = [0.0]
    down = FakeFetcher(ConnectionError("down"))
    with pytest.raises(JwksUnavailable):
        await JwksCache(down, ttl_s=60, min_refresh_interval_s=1, clock=lambda: now[0]).keys_for(
            "k"
        )

    fetcher = FakeFetcher(_jwks(ec.generate_private_key(ec.SECP256R1())))
    cache = JwksCache(
        fetcher, ttl_s=60, min_refresh_interval_s=1, max_stale_s=120, clock=lambda: now[0]
    )
    await cache.keys_for("k")
    fetcher.document = JwksUnavailable("AS down")
    now[0] = 100.0  # TTL passed, refresh fails, still within max_stale: keep serving
    assert await cache.keys_for("k")
    now[0] = 500.0  # beyond max_stale: fail closed
    with pytest.raises(JwksUnavailable):
        await cache.keys_for("k")


async def test_concurrent_misses_share_one_fetch() -> None:
    fetcher = FakeFetcher(_jwks(ec.generate_private_key(ec.SECP256R1())))
    cache = JwksCache(fetcher, ttl_s=300, min_refresh_interval_s=30)
    await asyncio.gather(*(cache.keys_for("k") for _ in range(20)))
    assert fetcher.calls == 1


# --- PKCE, redirects, signed requests ----------------------------------------------------------


def test_pkce() -> None:
    verifier, challenge = new_pkce()
    assert pkce_matches(verifier, challenge)
    assert not pkce_matches(verifier + "x", challenge)
    assert not pkce_matches("short", challenge)
    assert not pkce_matches("x" * 43 + " ", challenge)


@pytest.mark.parametrize(
    ("requested", "allowed"),
    [
        ("http://127.0.0.1/callback", True),
        ("http://127.0.0.1:61234/callback", True),
        ("http://127.0.0.1:61234/callback?x=1", False),
        ("http://127.0.0.1:61234/other", False),
        ("http://localhost:61234/callback", False),
        ("https://127.0.0.1:61234/callback", False),
        ("http://127.0.0.1.evil.example:61234/callback", False),
        ("http://evil@127.0.0.1:61234/callback", False),
        ("http://127.0.0.1:61234/callback#x", False),
        ("http://127.0.0.1:99999/callback", False),
        ("http://[::1]:61234/callback", False),  # not registered
    ],
)
def test_redirect_uri_matching(requested: str, allowed: bool) -> None:
    assert redirect_uri_allowed(requested, ["http://127.0.0.1/callback"]) is allowed


def test_ipv6_loopback_when_registered() -> None:
    assert redirect_uri_allowed("http://[::1]:5000/cb", ["http://[::1]/cb"])


def test_request_signer() -> None:
    now = [1000.0]
    signer = RequestSigner(b"k" * 32, clock=lambda: now[0])
    blob = signer.sign({"client_id": "c", "expires_at": 1300})
    assert signer.verify(blob)["client_id"] == "c"
    with pytest.raises(OAuthError):
        RequestSigner(b"x" * 32, clock=lambda: now[0]).verify(blob)  # other key
    body, mac = blob.split(".")
    with pytest.raises(OAuthError):
        signer.verify(f"{body}A.{mac}")  # tampered
    now[0] = 1301.0
    with pytest.raises(OAuthError, match="expired"):
        signer.verify(blob)


# --- MCP error mapping ----------------------------------------------------------------------------


class _FakeSession:
    def __init__(self) -> None:
        self.rolled_back = 0

    async def rollback(self) -> None:
        self.rolled_back += 1


@pytest.mark.parametrize(
    ("raised", "expected"),
    [
        (Forbidden(reason="missing_permission:audit:read secret-internal-detail"), ToolError),
        (RuntimeError("database exploded with secret-internal-detail"), RuntimeError),
    ],
)
async def test_tool_failures_roll_back_and_never_leak_reasons(
    raised: Exception, expected: type[Exception]
) -> None:
    mcp: FastMCP[Any] = FastMCP("unit")

    @secured_tool(mcp, "whoami", description="unit")
    async def whoami() -> str:
        raise raised

    session = _FakeSession()
    token = request_ctx._session.set(session)  # type: ignore[arg-type]
    try:
        tool = (await mcp.local_provider.list_tools())[0]
        with pytest.raises(expected) as info:
            await tool.fn()
    finally:
        request_ctx._session.reset(token)
    assert session.rolled_back == 1  # defense in depth: never commit a failed call
    if expected is ToolError:
        assert str(info.value).startswith("forbidden:")
        assert "secret-internal-detail" not in str(info.value)
