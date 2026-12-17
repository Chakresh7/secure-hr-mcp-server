"""JWT signing and verification (ES256) with a key ring published as JWKS.

* Only ES256 is accepted. The algorithm is pinned on verification, so `alg=none`
  and HS256-with-public-key confusion are impossible.
* Verification keys are chosen by `kid` from the local key ring only. Tokens that
  carry key-location headers (`jku`, `x5u`, `jwk`, `x5c`) or `crit` are rejected.
* `typ` must be `at+jwt` (RFC 9068) so other JWT kinds cannot be replayed as access
  tokens.
* `aud` must be a single string equal to the expected audience (no multi-audience
  tokens), and `iss`, `exp`, `nbf`, `iat`, `sub`, `jti` are required.
* `kid` is the RFC 7638 JWK thumbprint of the public key, so it is deterministic and
  needs no separate configuration.
"""

from __future__ import annotations

import base64
import hashlib
import json
import uuid
from collections.abc import Callable, Iterable, Mapping
from dataclasses import dataclass, field
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any

import jwt
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import ec
from jwt.algorithms import ECAlgorithm

from core.config import Settings

ALGORITHM = "ES256"
ACCESS_TOKEN_TYP = "at+jwt"  # noqa: S105 (JWT typ header value)
_FORBIDDEN_HEADERS = frozenset({"jku", "x5u", "jwk", "x5c", "crit"})
#: Upper bound on any accepted token's lifetime, independent of configuration.
_MAX_TOKEN_LIFETIME_S = 86_400

Clock = Callable[[], datetime]


def utc_now() -> datetime:
    return datetime.now(UTC)


class KeyConfigurationError(RuntimeError):
    """Signing keys are missing or unusable. Raised at startup only."""


class TokenError(Exception):
    """Token rejected. ``reason`` is for audit/logs only, never sent to clients."""

    def __init__(self, reason: str) -> None:
        super().__init__(reason)
        self.reason = reason


def _b64url_uint(value: int) -> str:
    raw = value.to_bytes((value.bit_length() + 7) // 8 or 1, "big")
    raw = raw.rjust(32, b"\x00")
    return base64.urlsafe_b64encode(raw).rstrip(b"=").decode("ascii")


def jwk_thumbprint(public_key: ec.EllipticCurvePublicKey) -> str:
    """RFC 7638 thumbprint (SHA-256) of a P-256 public key."""
    numbers = public_key.public_numbers()
    canonical = json.dumps(
        {"crv": "P-256", "kty": "EC", "x": _b64url_uint(numbers.x), "y": _b64url_uint(numbers.y)},
        separators=(",", ":"),
        sort_keys=True,
    )
    digest = hashlib.sha256(canonical.encode("ascii")).digest()
    return base64.urlsafe_b64encode(digest).rstrip(b"=").decode("ascii")


def _require_p256(key: object) -> None:
    curve = getattr(key, "curve", None)
    if not isinstance(curve, ec.SECP256R1):
        raise KeyConfigurationError("JWT keys must be EC P-256 (ES256)")


@dataclass(frozen=True)
class KeyRing:
    """Active signing key plus all public keys accepted for verification."""

    signing_key: ec.EllipticCurvePrivateKey
    signing_kid: str
    verification_keys: Mapping[str, ec.EllipticCurvePublicKey]

    @classmethod
    def from_keys(
        cls,
        signing_key: ec.EllipticCurvePrivateKey,
        previous_public_keys: Iterable[ec.EllipticCurvePublicKey] = (),
    ) -> KeyRing:
        _require_p256(signing_key)
        public = signing_key.public_key()
        keys: dict[str, ec.EllipticCurvePublicKey] = {jwk_thumbprint(public): public}
        for old in previous_public_keys:
            _require_p256(old)
            keys[jwk_thumbprint(old)] = old
        return cls(signing_key, jwk_thumbprint(public), keys)

    @classmethod
    def from_settings(cls, settings: Settings) -> KeyRing:
        if settings.jwt_private_key_pem is not None:
            pem = settings.jwt_private_key_pem.get_secret_value().encode("utf-8")
        elif settings.jwt_private_key_file is not None:
            try:
                pem = settings.jwt_private_key_file.read_bytes()
            except OSError as exc:
                raise KeyConfigurationError("JWT private key file is not readable") from exc
        else:
            raise KeyConfigurationError(
                "no signing key: set JWT_PRIVATE_KEY_FILE or JWT_PRIVATE_KEY_PEM"
            )
        try:
            private = serialization.load_pem_private_key(pem, password=None)
        except ValueError as exc:
            raise KeyConfigurationError("JWT private key is not a valid PEM key") from exc
        if not isinstance(private, ec.EllipticCurvePrivateKey):
            raise KeyConfigurationError("JWT keys must be EC P-256 (ES256)")
        previous = [_load_public(path) for path in settings.jwt_previous_public_key_files]
        return cls.from_keys(private, previous)

    def jwks(self) -> dict[str, list[dict[str, str]]]:
        keys = []
        for kid, public in self.verification_keys.items():
            jwk = ECAlgorithm.to_jwk(public, as_dict=True)
            keys.append(
                {
                    "kty": jwk["kty"],
                    "crv": jwk["crv"],
                    "x": jwk["x"],
                    "y": jwk["y"],
                    "kid": kid,
                    "use": "sig",
                    "alg": ALGORITHM,
                }
            )
        return {"keys": keys}


def _load_public(path: Path) -> ec.EllipticCurvePublicKey:
    try:
        key = serialization.load_pem_public_key(path.read_bytes())
    except (OSError, ValueError) as exc:
        raise KeyConfigurationError("a previous JWT public key is unreadable") from exc
    if not isinstance(key, ec.EllipticCurvePublicKey):
        raise KeyConfigurationError("JWT keys must be EC P-256 (ES256)")
    return key


@dataclass(frozen=True)
class AccessClaims:
    """Verified claims of an access token. Identity only: never trust roles from here."""

    subject: uuid.UUID
    org_id: uuid.UUID
    token_version: int
    audience: str
    jti: str
    issued_at: datetime
    expires_at: datetime
    scopes: frozenset[str] | None = None
    client_id: str | None = None
    raw: Mapping[str, Any] = field(default_factory=dict, repr=False)


@dataclass(frozen=True)
class IssuedToken:
    token: str
    expires_in: int
    claims: AccessClaims


class TokenService:
    def __init__(
        self, keyring: KeyRing, *, issuer: str, leeway_s: int, clock: Clock = utc_now
    ) -> None:
        self._keyring = keyring
        self._issuer = issuer
        self._clock = clock
        self._validator = TokenValidator(
            lambda: keyring.verification_keys, issuer=issuer, leeway_s=leeway_s
        )

    @property
    def issuer(self) -> str:
        return self._issuer

    def issue_access_token(
        self,
        *,
        subject: uuid.UUID,
        org_id: uuid.UUID,
        token_version: int,
        audience: str,
        ttl_s: int,
        scopes: Iterable[str] | None = None,
        client_id: str | None = None,
    ) -> IssuedToken:
        now = self._clock().replace(microsecond=0)
        expires = now + timedelta(seconds=ttl_s)
        payload: dict[str, Any] = {
            "iss": self._issuer,
            "sub": str(subject),
            "aud": audience,
            "iat": int(now.timestamp()),
            "nbf": int(now.timestamp()),
            "exp": int(expires.timestamp()),
            "jti": uuid.uuid4().hex,
            "org": str(org_id),
            "ver": token_version,
        }
        scope_set = frozenset(scopes) if scopes is not None else None
        if scope_set is not None:
            payload["scope"] = " ".join(sorted(scope_set))
        if client_id is not None:
            payload["client_id"] = client_id
        token = jwt.encode(
            payload,
            self._keyring.signing_key,
            algorithm=ALGORITHM,
            headers={"kid": self._keyring.signing_kid, "typ": ACCESS_TOKEN_TYP},
        )
        claims = AccessClaims(
            subject=subject,
            org_id=org_id,
            token_version=token_version,
            audience=audience,
            jti=payload["jti"],
            issued_at=now,
            expires_at=expires,
            scopes=scope_set,
            client_id=client_id,
            raw=payload,
        )
        return IssuedToken(token=token, expires_in=ttl_s, claims=claims)

    def decode(self, token: str, *, audience: str) -> AccessClaims:
        return self._validator.decode(token, audience=audience)


class TokenValidator:
    """Strict access-token validation with PUBLIC keys only.

    Shared by FastAPI (keys from its own key ring) and the MCP server (keys from
    the AS JWKS), so both enforce exactly the same rules (Gate G5, revision R5-1).
    """

    def __init__(
        self,
        keys: Callable[[], Mapping[str, ec.EllipticCurvePublicKey]],
        *,
        issuer: str,
        leeway_s: int,
    ) -> None:
        self._keys = keys
        self._issuer = issuer
        self._leeway = leeway_s

    def decode(self, token: str, *, audience: str) -> AccessClaims:
        try:
            header = jwt.get_unverified_header(token)
        except jwt.PyJWTError as exc:
            raise TokenError("malformed") from exc
        if header.get("alg") != ALGORITHM:
            raise TokenError("algorithm_not_allowed")
        if header.get("typ") != ACCESS_TOKEN_TYP:
            raise TokenError("wrong_token_type")
        if _FORBIDDEN_HEADERS & header.keys():
            raise TokenError("forbidden_header")
        kid = header.get("kid")
        key = self._keys().get(kid) if isinstance(kid, str) else None
        if key is None:
            raise TokenError("unknown_kid")

        try:
            payload = jwt.decode(
                token,
                key,
                algorithms=[ALGORITHM],
                audience=audience,
                issuer=self._issuer,
                leeway=self._leeway,
                options={"require": ["exp", "iat", "nbf", "iss", "aud", "sub", "jti"]},
            )
        except jwt.ExpiredSignatureError as exc:
            raise TokenError("expired") from exc
        except jwt.PyJWTError as exc:
            raise TokenError(f"invalid:{type(exc).__name__}") from exc

        return _parse_claims(payload, audience)


def _parse_claims(payload: Mapping[str, Any], audience: str) -> AccessClaims:
    if payload.get("aud") != audience:  # reject multi-audience (list) tokens
        raise TokenError("audience_not_exact")
    try:
        subject = uuid.UUID(str(payload["sub"]))
        org_id = uuid.UUID(str(payload["org"]))
    except (KeyError, ValueError) as exc:
        raise TokenError("bad_identity_claims") from exc
    version = payload.get("ver")
    if type(version) is not int or version < 0:
        raise TokenError("bad_version_claim")
    jti = payload["jti"]
    if not isinstance(jti, str) or not jti:
        raise TokenError("bad_jti")
    iat, exp = payload["iat"], payload["exp"]
    if not isinstance(iat, int | float) or not isinstance(exp, int | float):
        raise TokenError("bad_time_claims")
    if exp - iat > _MAX_TOKEN_LIFETIME_S or exp <= iat:
        raise TokenError("lifetime_out_of_bounds")

    scope = payload.get("scope")
    if scope is not None and not isinstance(scope, str):
        raise TokenError("bad_scope_claim")
    client_id = payload.get("client_id")
    if client_id is not None and not isinstance(client_id, str):
        raise TokenError("bad_client_id_claim")

    return AccessClaims(
        subject=subject,
        org_id=org_id,
        token_version=version,
        audience=audience,
        jti=jti,
        issued_at=datetime.fromtimestamp(iat, UTC),
        expires_at=datetime.fromtimestamp(exp, UTC),
        scopes=frozenset(scope.split()) if scope is not None else None,
        client_id=client_id,
        raw=dict(payload),
    )


def peek_kid(token: str) -> str | None:
    """The unverified `kid` header, used only to pick a key. Never trusted otherwise."""
    try:
        kid = jwt.get_unverified_header(token).get("kid")
    except jwt.PyJWTError:
        return None
    return kid if isinstance(kid, str) and 0 < len(kid) <= 128 else None


def public_keys_from_jwks(document: Mapping[str, Any]) -> dict[str, ec.EllipticCurvePublicKey]:
    """Parse a JWKS document, keeping only ES256 (P-256) signing keys.

    A key is accepted only if its `kid` equals its own RFC 7638 thumbprint, so a
    tampered document cannot attach a known `kid` to a different key.
    """
    keys: dict[str, ec.EllipticCurvePublicKey] = {}
    entries = document.get("keys")
    if not isinstance(entries, list):
        return keys
    for entry in entries:
        if not isinstance(entry, dict):
            continue
        if entry.get("kty") != "EC" or entry.get("crv") != "P-256":
            continue
        if entry.get("use", "sig") != "sig" or entry.get("alg", ALGORITHM) != ALGORITHM:
            continue
        if any(private in entry for private in ("d", "p", "q")):
            continue  # never accept private key material from a JWKS
        try:
            key = ECAlgorithm.from_jwk(json.dumps({k: entry[k] for k in ("kty", "crv", "x", "y")}))
        except (KeyError, ValueError, jwt.PyJWTError):
            continue
        if not isinstance(key, ec.EllipticCurvePublicKey):
            continue
        kid = jwk_thumbprint(key)
        if entry.get("kid") == kid:
            keys[kid] = key
    return keys


def hash_secret(secret: str) -> bytes:
    """SHA-256 of a high-entropy opaque secret (refresh tokens, auth codes)."""
    return hashlib.sha256(secret.encode("utf-8")).digest()
