"""OAuth 2.1 Authorization Server for MCP clients (Authorization Code + PKCE).

Security properties (Phase 5 plan, revision R5-1):
* Public clients only, PKCE S256 only, ``state`` required, RFC 8707 ``resource``
  required and must equal MCP_RESOURCE_URI.
* Redirect URIs: exact match, except registered loopback URIs where only the port
  may vary (RFC 8252 section 7.3). ``localhost`` is never accepted.
* The validated authorization request travels through the login form as an
  HMAC-signed, time-limited blob bound to a CSRF cookie, and is re-validated on
  POST, so client/redirect/scope/challenge cannot be swapped after consent.
* Codes: 256-bit, hashed at rest, single use, short TTL, bound to client,
  redirect URI, PKCE challenge, resource, user and tenant. A reused code revokes
  the token family issued from it.
* Granted scopes = DB permissions AND client allowed scopes AND requested scopes,
  re-intersected with *current* DB permissions on every refresh.
"""

from __future__ import annotations

import base64
import hashlib
import hmac
import json
import re
import secrets
import time
import uuid
from dataclasses import asdict, dataclass
from datetime import timedelta
from typing import Any
from urllib.parse import urlencode, urlsplit

from sqlalchemy import text
from sqlalchemy.ext.asyncio import AsyncSession

from app.auth.service import AuthService, TokenPair, VerifiedUser
from core.config import Settings
from core.security import Clock, hash_secret, utc_now
from database.session import set_tenant_context
from domain import audit
from domain.errors import InvalidToken
from domain.policies.permissions import Permission
from domain.repositories import rbac as rbac_repo
from domain.repositories import tokens as token_repo

CODE_PREFIX = "hrc_"
_PKCE_VERIFIER = re.compile(r"^[A-Za-z0-9\-._~]{43,128}$")
_PKCE_CHALLENGE = re.compile(r"^[A-Za-z0-9\-_]{43}$")
_STATE = re.compile(r"^[\x21-\x7e]{1,512}$")
_LOOPBACK_HOSTS = frozenset({"127.0.0.1", "::1"})  # urlsplit().hostname form
_KNOWN_SCOPES = frozenset(p.value for p in Permission)
#: Namespace for deriving a token family id from an authorization code hash.
_CODE_FAMILY_NS = uuid.UUID("5d0f9a52-8f6e-4c63-9a55-6b8f0d1c2e77")


class OAuthError(Exception):
    """An OAuth protocol error (RFC 6749 section 5.2 / 4.1.2.1)."""

    def __init__(self, error: str, description: str, *, status: int = 400) -> None:
        super().__init__(description)
        self.error = error
        self.description = description
        self.status = status


class AuthorizationRedirectError(OAuthError):
    """Error that may be reported to the (already validated) redirect URI."""

    def __init__(self, error: str, description: str, *, redirect_uri: str, state: str | None):
        super().__init__(error, description)
        self.redirect_uri = redirect_uri
        self.state = state


@dataclass(frozen=True)
class AuthorizationRequest:
    client_id: str
    client_name: str
    redirect_uri: str
    scopes: tuple[str, ...]
    state: str
    code_challenge: str
    resource: str
    csrf: str
    expires_at: int


# --- small, independently tested helpers -------------------------------------------


def pkce_matches(verifier: str, challenge: str) -> bool:
    if not _PKCE_VERIFIER.match(verifier):
        return False
    digest = hashlib.sha256(verifier.encode("ascii")).digest()
    computed = base64.urlsafe_b64encode(digest).rstrip(b"=").decode("ascii")
    return hmac.compare_digest(computed, challenge)


def redirect_uri_allowed(requested: str, registered: list[str]) -> bool:
    """Exact match, or a registered loopback URI with only the port varying (RFC 8252)."""
    if requested in registered:
        return True
    try:
        req = urlsplit(requested)
        req_port = req.port
    except ValueError:
        return False
    if req.scheme != "http" or req_port is None or req.fragment or "@" in req.netloc:
        return False
    for candidate in registered:
        reg = urlsplit(candidate)
        if (
            reg.scheme == "http"
            and reg.hostname in _LOOPBACK_HOSTS
            and req.hostname == reg.hostname
            and req.path == reg.path
            and req.query == reg.query
        ):
            return True
    return False


class RequestSigner:
    """HMAC-SHA256 signed, expiring JSON blobs (compact, URL-safe)."""

    def __init__(self, key: bytes, *, clock: Any = time.time) -> None:
        self._key = key
        self._clock = clock

    def sign(self, payload: dict[str, Any]) -> str:
        body = base64.urlsafe_b64encode(
            json.dumps(payload, separators=(",", ":"), sort_keys=True).encode()
        ).rstrip(b"=")
        mac = base64.urlsafe_b64encode(hmac.new(self._key, body, hashlib.sha256).digest())
        return f"{body.decode()}.{mac.rstrip(b'=').decode()}"

    def verify(self, blob: str) -> dict[str, Any]:
        try:
            body, mac = blob.split(".", 1)
            expected = base64.urlsafe_b64encode(
                hmac.new(self._key, body.encode(), hashlib.sha256).digest()
            ).rstrip(b"=")
            if not hmac.compare_digest(expected, mac.encode()):
                raise ValueError("bad signature")
            payload: dict[str, Any] = json.loads(
                base64.urlsafe_b64decode(body + "=" * (-len(body) % 4))
            )
        except (ValueError, TypeError) as exc:
            raise OAuthError("invalid_request", "The authorization request is invalid.") from exc
        if int(payload.get("expires_at", 0)) < self._clock():
            raise OAuthError("invalid_request", "The authorization request has expired.")
        return payload


def build_redirect(redirect_uri: str, params: dict[str, str]) -> str:
    separator = "&" if urlsplit(redirect_uri).query else "?"
    return f"{redirect_uri}{separator}{urlencode(params)}"


def family_for_code(code_hash: bytes) -> uuid.UUID:
    return uuid.uuid5(_CODE_FAMILY_NS, code_hash.hex())


# --- the authorization server ---------------------------------------------------------


class OAuthService:
    def __init__(
        self,
        *,
        settings: Settings,
        auth: AuthService,
        signer: RequestSigner,
        clock: Clock = utc_now,
    ) -> None:
        self._settings = settings
        self._auth = auth
        self._signer = signer
        self._clock = clock

    # -- authorize (GET) -----------------------------------------------------------

    async def validate_authorization_request(
        self, session: AsyncSession, params: dict[str, str | None]
    ) -> AuthorizationRequest:
        client_id = params.get("client_id") or ""
        redirect_uri = params.get("redirect_uri") or ""
        client = await token_repo.get_client(session, client_id) if client_id else None
        # Client and redirect URI problems are NEVER redirected (open redirector).
        if client is None or not client.is_active or not client.is_public:
            raise OAuthError("invalid_client", "Unknown or disabled client.")
        if not redirect_uri or not redirect_uri_allowed(redirect_uri, list(client.redirect_uris)):
            raise OAuthError("invalid_request", "The redirect URI is not registered.")

        state = params.get("state")

        def fail(error: str, description: str) -> AuthorizationRedirectError:
            return AuthorizationRedirectError(
                error, description, redirect_uri=redirect_uri, state=state
            )

        if params.get("response_type") != "code":
            raise fail("unsupported_response_type", "Only response_type=code is supported.")
        if not state or not _STATE.match(state):
            raise fail("invalid_request", "A valid state parameter is required.")
        if params.get("code_challenge_method") != "S256":
            raise fail("invalid_request", "PKCE with code_challenge_method=S256 is required.")
        challenge = params.get("code_challenge") or ""
        if not _PKCE_CHALLENGE.match(challenge):
            raise fail("invalid_request", "A valid S256 code_challenge is required.")
        if params.get("resource") != self._settings.mcp_resource_uri:
            raise fail("invalid_target", "The resource parameter must name this MCP server.")

        requested = (params.get("scope") or "").split()
        if any(s not in _KNOWN_SCOPES for s in requested):
            raise fail("invalid_scope", "Unknown scope requested.")
        allowed = set(client.allowed_scopes)
        scopes = tuple(sorted((set(requested) or allowed) & allowed))

        return AuthorizationRequest(
            client_id=client.client_id,
            client_name=client.name,
            redirect_uri=redirect_uri,
            scopes=scopes,
            state=state,
            code_challenge=challenge,
            resource=self._settings.mcp_resource_uri,
            csrf=secrets.token_urlsafe(24),
            expires_at=int(time.time()) + self._settings.oauth_authorize_request_ttl_s,
        )

    def seal(self, request: AuthorizationRequest) -> str:
        return self._signer.sign(asdict(request))

    # -- authorize (POST) ------------------------------------------------------------

    async def unseal(
        self, session: AsyncSession, blob: str, *, csrf_cookie: str | None
    ) -> AuthorizationRequest:
        payload = self._signer.verify(blob)
        try:
            request = AuthorizationRequest(**{**payload, "scopes": tuple(payload["scopes"])})
        except (TypeError, KeyError) as exc:
            raise OAuthError("invalid_request", "The authorization request is invalid.") from exc
        if not csrf_cookie or not hmac.compare_digest(csrf_cookie, request.csrf):
            raise OAuthError("invalid_request", "The login form expired. Start again.")
        # Re-validate against current state: the client may have been disabled.
        client = await token_repo.get_client(session, request.client_id)
        if (
            client is None
            or not client.is_active
            or not redirect_uri_allowed(request.redirect_uri, list(client.redirect_uris))
        ):
            raise OAuthError("invalid_client", "Unknown or disabled client.")
        return request

    async def issue_code(
        self, session: AsyncSession, request: AuthorizationRequest, user: VerifiedUser
    ) -> str:
        access = await rbac_repo.access_for_token_grant(
            session, org_id=user.org_id, user_id=user.id
        )
        held = set(access.permissions) if access else set()
        granted = " ".join(sorted(set(request.scopes) & held))
        code = CODE_PREFIX + secrets.token_urlsafe(32)
        await token_repo.insert_authorization_code(
            session,
            code_hash=hash_secret(code),
            client_id=request.client_id,
            user_id=user.id,
            org_id=user.org_id,
            redirect_uri=request.redirect_uri,
            code_challenge=request.code_challenge,
            scope=granted,
            resource=request.resource,
            expires_at=self._clock() + timedelta(seconds=self._settings.oauth_code_ttl_s),
        )
        return code

    # -- token endpoint ----------------------------------------------------------------

    async def exchange_code(self, session: AsyncSession, form: dict[str, str]) -> TokenPair:
        code = form.get("code", "")
        client_id = form.get("client_id", "")
        if not code.startswith(CODE_PREFIX) or not client_id:
            raise OAuthError("invalid_grant", "The authorization code is invalid.")
        code_hash = hash_secret(code)
        row = await token_repo.get_code_for_update(session, code_hash)
        if row is None:
            raise OAuthError("invalid_grant", "The authorization code is invalid.")
        audit.identify(user_id=row.user_id, org_id=row.org_id, client_id=row.client_id)
        now = self._clock()
        if row.used_at is not None:
            # Code replay: revoke everything issued from the first redemption.
            await token_repo.revoke_family(session, family_for_code(code_hash), now)
            await session.commit()
            raise OAuthError("invalid_grant", "The authorization code is invalid.")
        # Any failed attempt burns the code (single use, no retries).
        await token_repo.mark_code_used(session, code_hash, now)
        failure: OAuthError | None = None
        if row.expires_at <= now:
            failure = OAuthError("invalid_grant", "The authorization code has expired.")
        elif row.client_id != client_id or row.redirect_uri != form.get("redirect_uri"):
            failure = OAuthError("invalid_grant", "The authorization code is invalid.")
        elif form.get("resource") not in (None, "", row.resource):
            failure = OAuthError("invalid_target", "The resource does not match.")
        elif not pkce_matches(form.get("code_verifier", ""), row.code_challenge):
            failure = OAuthError("invalid_grant", "PKCE verification failed.")
        if failure is not None:
            await session.commit()
            raise failure

        client = await self._active_client(session, client_id)
        await set_tenant_context(session, org_id=row.org_id, user_id=row.user_id)
        token_version = await self._active_user_version(session, row.user_id, row.org_id)
        scopes = await self._current_scopes(
            session, row.org_id, row.user_id, set(row.scope.split()), set(client.allowed_scopes)
        )
        return await self._auth.issue_pair(
            session,
            user_id=row.user_id,
            org_id=row.org_id,
            token_version=token_version,
            family_id=family_for_code(code_hash),
            family_expires_at=now + timedelta(seconds=self._settings.mcp_refresh_token_ttl_s),
            audience=self._settings.mcp_resource_uri,
            access_ttl_s=self._settings.mcp_access_token_ttl_s,
            scopes=scopes,
            client_id=client_id,
        )

    async def refresh(self, session: AsyncSession, form: dict[str, str]) -> TokenPair:
        client_id = form.get("client_id", "")
        client = await self._active_client(session, client_id)
        try:
            rotated = await self._auth.rotate(
                session,
                refresh_token=form.get("refresh_token", ""),
                audience=self._settings.mcp_resource_uri,
                client_id=client_id,
            )
        except InvalidToken as exc:
            raise OAuthError("invalid_grant", "The refresh token is invalid.") from exc
        granted = set((rotated.scope or "").split())
        requested = set((form.get("scope") or "").split())
        if requested and not requested <= granted:
            raise OAuthError("invalid_scope", "Requested scope exceeds the original grant.")
        scopes = await self._current_scopes(
            session,
            rotated.org_id,
            rotated.user_id,
            requested or granted,
            set(client.allowed_scopes),
        )
        return await self._auth.issue_pair(
            session,
            user_id=rotated.user_id,
            org_id=rotated.org_id,
            token_version=rotated.token_version,
            family_id=rotated.family_id,
            family_expires_at=rotated.family_expires_at,
            audience=self._settings.mcp_resource_uri,
            access_ttl_s=self._settings.mcp_access_token_ttl_s,
            scopes=scopes,
            client_id=client_id,
        )

    async def revoke(self, session: AsyncSession, *, token: str, client_id: str) -> None:
        """RFC 7009: always 'succeeds'; revokes only the caller client's own tokens."""
        row = await token_repo.get_by_hash(session, hash_secret(token)) if token else None
        if row is not None and row.client_id == client_id and client_id:
            await token_repo.revoke_family(session, row.family_id, self._clock())

    # -- helpers -----------------------------------------------------------------------

    async def _active_client(self, session: AsyncSession, client_id: str) -> Any:
        client = await token_repo.get_client(session, client_id) if client_id else None
        if client is None or not client.is_active:
            raise OAuthError("invalid_client", "Unknown or disabled client.", status=401)
        return client

    async def _active_user_version(
        self, session: AsyncSession, user_id: uuid.UUID, org_id: uuid.UUID
    ) -> int:
        user = (
            await session.execute(
                text("SELECT is_active, token_version FROM users WHERE id = :id AND org_id = :org"),
                {"id": user_id, "org": org_id},
            )
        ).one_or_none()
        if user is None or not user.is_active:
            raise OAuthError("invalid_grant", "The grant is no longer valid.")
        return int(user.token_version)

    async def _current_scopes(
        self,
        session: AsyncSession,
        org_id: uuid.UUID,
        user_id: uuid.UUID,
        wanted: set[str],
        client_allowed: set[str],
    ) -> frozenset[str]:
        access = await rbac_repo.access_for_token_grant(session, org_id=org_id, user_id=user_id)
        held = set(access.permissions) if access else set()
        return frozenset(wanted & held & client_allowed)
