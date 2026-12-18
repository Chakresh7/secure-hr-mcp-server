"""Unit tests: key ring, token service, password hashing/policy, rate limiter, settings."""

from __future__ import annotations

import uuid
from datetime import UTC, datetime, timedelta
from typing import Any

import pytest
from cryptography.hazmat.primitives.asymmetric import ec
from pydantic import ValidationError

from core.config import Environment, Settings
from core.passwords import PasswordHasherService, PasswordPolicyError, validate_new_password
from core.rate_limit import InMemoryRateLimiter
from core.security import KeyConfigurationError, KeyRing, TokenError, TokenService

APP_URL = "postgresql+asyncpg://hr_app:a@localhost/hr"
OWNER_URL = "postgresql+asyncpg://hr_owner:o@localhost/hr"


def _settings(**overrides: Any) -> Settings:
    values: dict[str, Any] = {
        "environment": Environment.TEST,
        "database_url": APP_URL,
        "migrations_database_url": OWNER_URL,
    }
    values.update(overrides)
    return Settings(_env_file=None, **values)  # type: ignore[call-arg]


# --- key ring / tokens -----------------------------------------------------------


def test_kid_is_deterministic_thumbprint_and_jwks_is_public_only() -> None:
    key = ec.generate_private_key(ec.SECP256R1())
    old = ec.generate_private_key(ec.SECP256R1())
    ring = KeyRing.from_keys(key, [old.public_key()])
    again = KeyRing.from_keys(key)
    assert ring.signing_kid == again.signing_kid
    assert len(ring.verification_keys) == 2
    for jwk in ring.jwks()["keys"]:
        assert "d" not in jwk


def test_non_p256_keys_are_refused() -> None:
    with pytest.raises(KeyConfigurationError):
        KeyRing.from_keys(ec.generate_private_key(ec.SECP384R1()))


def test_missing_key_configuration_fails_fast() -> None:
    with pytest.raises(KeyConfigurationError):
        KeyRing.from_settings(_settings())


def _service(key: ec.EllipticCurvePrivateKey, clock: Any = None) -> TokenService:
    ring = KeyRing.from_keys(key)
    if clock is None:
        return TokenService(ring, issuer="https://issuer.test", leeway_s=30)
    return TokenService(ring, issuer="https://issuer.test", leeway_s=30, clock=clock)


def test_roundtrip_and_rotation() -> None:
    old_key, new_key = (
        ec.generate_private_key(ec.SECP256R1()),
        ec.generate_private_key(ec.SECP256R1()),
    )
    issued = _service(old_key).issue_access_token(
        subject=uuid.uuid4(), org_id=uuid.uuid4(), token_version=3, audience="hr-api", ttl_s=600
    )
    rotated = TokenService(
        KeyRing.from_keys(new_key, [old_key.public_key()]),
        issuer="https://issuer.test",
        leeway_s=30,
    )
    claims = rotated.decode(issued.token, audience="hr-api")
    assert claims.token_version == 3
    with pytest.raises(TokenError, match="unknown_kid"):
        _service(new_key).decode(issued.token, audience="hr-api")


def test_expired_beyond_leeway_is_rejected() -> None:
    key = ec.generate_private_key(ec.SECP256R1())
    past = datetime.now(UTC) - timedelta(minutes=20)
    token = (
        _service(key, clock=lambda: past)
        .issue_access_token(
            subject=uuid.uuid4(), org_id=uuid.uuid4(), token_version=0, audience="hr-api", ttl_s=600
        )
        .token
    )
    with pytest.raises(TokenError, match="expired"):
        _service(key).decode(token, audience="hr-api")


def test_mcp_scopes_and_client_roundtrip() -> None:
    key = ec.generate_private_key(ec.SECP256R1())
    service = _service(key)
    token = service.issue_access_token(
        subject=uuid.uuid4(),
        org_id=uuid.uuid4(),
        token_version=0,
        audience="https://mcp.test/mcp",
        ttl_s=600,
        scopes={"leave:read", "employee:read"},
        client_id="hr-mcp-cli",
    ).token
    claims = service.decode(token, audience="https://mcp.test/mcp")
    assert claims.scopes == {"leave:read", "employee:read"}
    assert claims.client_id == "hr-mcp-cli"
    with pytest.raises(TokenError):
        service.decode(token, audience="hr-api")


# --- passwords -------------------------------------------------------------------


def test_hasher_never_raises_on_bad_hashes() -> None:
    hasher = PasswordHasherService(time_cost=1, memory_kib=8192, parallelism=1)
    good = hasher.hash("correct horse battery")
    assert hasher.verify(good, "correct horse battery")
    assert not hasher.verify(good, "wrong")
    assert not hasher.verify("not-a-hash", "anything")
    hasher.dummy_verify("anything")  # must not raise


def test_rehash_is_detected_when_parameters_increase() -> None:
    weak = PasswordHasherService(time_cost=1, memory_kib=8192, parallelism=1)
    strong = PasswordHasherService(time_cost=2, memory_kib=16384, parallelism=1)
    assert strong.needs_rehash(weak.hash("some passphrase"))


@pytest.mark.parametrize(
    ("password", "message"),
    [
        ("short", "at least"),
        ("x" * 129, "at most"),
        ("password1234", "common"),
        ("aaaaaaaaaaaaaa", "repetitive"),
        ("my-alice.smith-pass", "username"),
        ("alice.smith.work.email", "username"),
    ],
)
def test_password_policy_rejections(password: str, message: str) -> None:
    with pytest.raises(PasswordPolicyError, match=message):
        validate_new_password(password, username="alice.smith", email="alice.smith@corp.test")


def test_password_policy_accepts_long_passphrase() -> None:
    validate_new_password("Granite Orbit Tulip 1987", username="alice", email="a@corp.test")


# --- rate limiter ------------------------------------------------------------------


async def test_sliding_window_and_isolation() -> None:
    now = [0.0]
    limiter = InMemoryRateLimiter(clock=lambda: now[0])
    results = [(await limiter.hit("k", limit=3, window_s=60)).allowed for _ in range(4)]
    assert results == [True, True, True, False]
    assert (await limiter.hit("other", limit=3, window_s=60)).allowed  # per-key isolation
    denied = await limiter.hit("k", limit=3, window_s=60)
    assert denied.retry_after_s == 60
    now[0] = 61.0
    assert (await limiter.hit("k", limit=3, window_s=60)).allowed


async def test_memory_is_bounded() -> None:
    limiter = InMemoryRateLimiter(max_keys=10)
    for i in range(100):
        await limiter.hit(f"spray-{i}", limit=1, window_s=60)
    assert len(limiter._events) == 10


# --- settings (R-01 and transport hardening) -------------------------------------


@pytest.mark.parametrize(
    ("field", "value"), [("access_token_ttl_s", 3600), ("mcp_access_token_ttl_s", 900)]
)
def test_r01_ttl_limits_enforced_outside_dev(field: str, value: int) -> None:
    with pytest.raises(ValidationError, match="TTL"):
        _settings(**{field: value})
    _settings(environment=Environment.DEV, **{field: value})


def test_audiences_must_differ() -> None:
    with pytest.raises(ValidationError, match="must differ"):
        _settings(api_audience="http://127.0.0.1:8001/mcp")


def test_wildcard_cors_rejected() -> None:
    with pytest.raises(ValidationError, match="CORS"):
        _settings(cors_allowed_origins=["*"])


def test_production_requires_https_and_strong_argon2() -> None:
    with pytest.raises(ValidationError, match="https"):
        _settings(environment=Environment.PRODUCTION, oauth_issuer="http://auth.corp.test")
    with pytest.raises(ValidationError, match="argon2"):
        _settings(
            environment=Environment.PRODUCTION,
            oauth_issuer="https://auth.corp.test",
            mcp_resource_uri="https://mcp.corp.test/mcp",
            oauth_request_key="k" * 32,
            audit_hmac_key="a" * 32,
            password_hash_memory_kib=8192,
        )


def test_oauth_request_key_required_in_production_and_must_be_long() -> None:
    production = {
        "environment": Environment.PRODUCTION,
        "oauth_issuer": "https://auth.corp.test",
        "mcp_resource_uri": "https://mcp.corp.test/mcp",
    }
    # The MCP server and migrations start without it (least privilege) ...
    settings = _settings(**production)
    # ... but the authorization server refuses to start.
    with pytest.raises(ValueError, match="OAUTH_REQUEST_KEY is required"):
        settings.require_authorization_server_secrets()
    with pytest.raises(ValidationError, match="at least 32"):
        _settings(oauth_request_key="short")
    _settings(
        **production, oauth_request_key="k" * 32, audit_hmac_key="a" * 32
    ).require_authorization_server_secrets()


def test_only_one_key_source() -> None:
    with pytest.raises(ValidationError, match="only one"):
        _settings(jwt_private_key_pem="x", jwt_private_key_file="secrets/jwt_private.pem")
