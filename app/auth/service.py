"""API authentication: login, refresh rotation with reuse detection, logout.

Security properties:
* Login looks users up through authn.lookup_login() (works under forced RLS before
  a tenant is known, ADR-11) and always performs one argon2 verification, even for
  unknown users, so timing does not reveal which usernames exist.
* Wrong password, unknown user and disabled user produce the same error.
* Refresh tokens are opaque 256-bit secrets. Only sha256(token) is stored.
* Rotation: each refresh token is single-use. Presenting a used token revokes the
  whole family (theft detection); that revocation is committed even though the
  request fails.
* Families have an absolute lifetime: rotation never extends the original expiry.
* Refresh tokens are audience-bound: /auth/refresh accepts only API tokens.
"""

from __future__ import annotations

import asyncio
import secrets
import uuid
from dataclasses import dataclass
from datetime import datetime, timedelta

from sqlalchemy import text, update
from sqlalchemy.ext.asyncio import AsyncSession

from core.config import Settings
from core.passwords import PasswordHasherService, PasswordPolicyError, validate_new_password
from core.security import Clock, TokenService, hash_secret, utc_now
from database.models import User
from database.session import set_tenant_context
from domain import audit
from domain.errors import InvalidArgument, InvalidCredentials, InvalidToken
from domain.principal import Principal
from domain.repositories import tokens as token_repo

REFRESH_TOKEN_PREFIX = "hrt_"  # noqa: S105 (prefix, not a secret)
_LOOKUP_LOGIN = text(
    "SELECT id, org_id, password_hash, is_active, token_version FROM authn.lookup_login(:login)"
)


class InvalidRefreshToken(InvalidToken):
    code = "invalid_grant"
    default_message = "The refresh token is invalid, expired or revoked."


class InvalidCurrentPassword(InvalidArgument):
    code = "invalid_current_password"
    default_message = "The current password is incorrect."


@dataclass(frozen=True)
class TokenPair:
    access_token: str
    expires_in: int
    refresh_token: str
    refresh_expires_in: int
    scope: str | None = None


@dataclass(frozen=True)
class VerifiedUser:
    id: uuid.UUID
    org_id: uuid.UUID
    token_version: int


@dataclass(frozen=True)
class RotatedToken:
    user_id: uuid.UUID
    org_id: uuid.UUID
    token_version: int
    family_id: uuid.UUID
    family_expires_at: datetime
    scope: str | None


def new_refresh_token() -> str:
    return REFRESH_TOKEN_PREFIX + secrets.token_urlsafe(32)


class AuthService:
    def __init__(
        self,
        *,
        settings: Settings,
        tokens: TokenService,
        hasher: PasswordHasherService,
        clock: Clock = utc_now,
    ) -> None:
        self._settings = settings
        self._tokens = tokens
        self._hasher = hasher
        self._clock = clock

    # --- login ------------------------------------------------------------------

    async def verify_credentials(
        self, session: AsyncSession, *, login: str, password: str
    ) -> VerifiedUser:
        """Timing-safe credential check shared by /auth/login and /oauth/authorize.

        On success the transaction is bound to the user's tenant, last_login_at is
        updated and the hash is upgraded if parameters changed.
        """
        rows = (await session.execute(_LOOKUP_LOGIN, {"login": login})).all()
        if len(rows) != 1:
            await asyncio.to_thread(self._hasher.dummy_verify, password)
            raise InvalidCredentials(reason="unknown_user")
        user = rows[0]
        # Attribute the attempt (also a failed one) to the account it targets.
        audit.identify(user_id=user.id, org_id=user.org_id)
        # Verify BEFORE checking is_active so every path costs one argon2 verification.
        valid = await asyncio.to_thread(self._hasher.verify, user.password_hash, password)
        if not valid:
            raise InvalidCredentials(reason="wrong_password")
        if not user.is_active:
            raise InvalidCredentials(reason="user_disabled")

        await set_tenant_context(session, org_id=user.org_id, user_id=user.id)
        values: dict[str, object] = {"last_login_at": self._clock()}
        if self._hasher.needs_rehash(user.password_hash):
            values["password_hash"] = await asyncio.to_thread(self._hasher.hash, password)
        await session.execute(
            update(User).where(User.id == user.id, User.org_id == user.org_id).values(**values)
        )
        return VerifiedUser(user.id, user.org_id, user.token_version)

    async def login(self, session: AsyncSession, *, login: str, password: str) -> TokenPair:
        user = await self.verify_credentials(session, login=login, password=password)
        return await self.issue_pair(
            session,
            user_id=user.id,
            org_id=user.org_id,
            token_version=user.token_version,
            family_id=uuid.uuid4(),
            family_expires_at=self._clock() + timedelta(seconds=self._settings.refresh_token_ttl_s),
        )

    # --- refresh ------------------------------------------------------------------

    async def rotate(
        self,
        session: AsyncSession,
        *,
        refresh_token: str,
        audience: str,
        client_id: str | None,
    ) -> RotatedToken:
        """Consume one refresh token (single use) with reuse detection.

        The token must be bound to ``audience`` and ``client_id`` (None for API
        tokens). Shared by /auth/refresh and the OAuth refresh_token grant.
        """
        if not refresh_token.startswith(REFRESH_TOKEN_PREFIX):
            raise InvalidRefreshToken(reason="malformed")
        row = await token_repo.get_by_hash_for_update(session, hash_secret(refresh_token))
        if row is None:
            raise InvalidRefreshToken(reason="unknown")
        audit.identify(user_id=row.user_id, org_id=row.org_id, client_id=row.client_id)
        if row.audience != audience or row.client_id != client_id:
            raise InvalidRefreshToken(reason="wrong_audience_or_client")
        now = self._clock()
        if row.revoked_at is not None:
            raise InvalidRefreshToken(reason="revoked")
        if row.used_at is not None:
            # Reuse of a rotated token: assume theft, kill the whole family and
            # persist that even though this request fails.
            await token_repo.revoke_family(session, row.family_id, now)
            await session.commit()
            raise InvalidRefreshToken(reason="reuse_detected")
        if row.expires_at <= now:
            raise InvalidRefreshToken(reason="expired")

        await set_tenant_context(session, org_id=row.org_id, user_id=row.user_id)
        user = (
            await session.execute(
                text("SELECT is_active, token_version FROM users WHERE id = :id AND org_id = :org"),
                {"id": row.user_id, "org": row.org_id},
            )
        ).one_or_none()
        if user is None or not user.is_active:
            await token_repo.revoke_family(session, row.family_id, now)
            await session.commit()
            raise InvalidRefreshToken(reason="user_disabled")

        await token_repo.mark_used(session, row.id, now)
        return RotatedToken(
            user_id=row.user_id,
            org_id=row.org_id,
            token_version=user.token_version,
            family_id=row.family_id,
            family_expires_at=row.expires_at,
            scope=row.scope,
        )

    async def refresh(self, session: AsyncSession, *, refresh_token: str) -> TokenPair:
        rotated = await self.rotate(
            session,
            refresh_token=refresh_token,
            audience=self._settings.api_audience,
            client_id=None,
        )
        return await self.issue_pair(
            session,
            user_id=rotated.user_id,
            org_id=rotated.org_id,
            token_version=rotated.token_version,
            family_id=rotated.family_id,
            family_expires_at=rotated.family_expires_at,
        )

    # --- logout / password ----------------------------------------------------------

    async def logout(
        self, session: AsyncSession, principal: Principal, *, refresh_token: str
    ) -> None:
        """Revoke the presented token's family if it belongs to the caller.

        Always succeeds from the client's point of view: no oracle for other
        users' tokens. The access token stays valid until it expires (R-01).
        """
        if not refresh_token.startswith(REFRESH_TOKEN_PREFIX):
            return
        row = await token_repo.get_by_hash(session, hash_secret(refresh_token))
        if row is not None and row.user_id == principal.user_id:
            await token_repo.revoke_family(session, row.family_id, self._clock())

    async def logout_all(self, session: AsyncSession, principal: Principal) -> None:
        """Invalidate every token of the caller immediately (R-01)."""
        await self._bump_version_and_revoke(session, principal)

    async def change_password(
        self,
        session: AsyncSession,
        principal: Principal,
        *,
        current_password: str,
        new_password: str,
    ) -> None:
        user = (
            await session.execute(
                text(
                    "SELECT username, email, password_hash FROM users "
                    "WHERE id = :id AND org_id = :org"
                ),
                {"id": principal.user_id, "org": principal.org_id},
            )
        ).one()
        if not await asyncio.to_thread(self._hasher.verify, user.password_hash, current_password):
            raise InvalidCurrentPassword()
        if new_password == current_password:
            raise InvalidArgument("The new password must differ from the current one.")
        try:
            validate_new_password(new_password, username=user.username, email=user.email)
        except PasswordPolicyError as exc:
            raise InvalidArgument(str(exc)) from exc
        new_hash = await asyncio.to_thread(self._hasher.hash, new_password)
        await session.execute(
            update(User)
            .where(User.id == principal.user_id, User.org_id == principal.org_id)
            .values(password_hash=new_hash)
        )
        await self._bump_version_and_revoke(session, principal)

    # --- helpers ------------------------------------------------------------------

    async def _bump_version_and_revoke(self, session: AsyncSession, principal: Principal) -> None:
        await session.execute(
            update(User)
            .where(User.id == principal.user_id, User.org_id == principal.org_id)
            .values(token_version=User.token_version + 1)
        )
        await token_repo.revoke_all_for_user(session, principal.user_id, self._clock())

    async def issue_pair(
        self,
        session: AsyncSession,
        *,
        user_id: uuid.UUID,
        org_id: uuid.UUID,
        token_version: int,
        family_id: uuid.UUID,
        family_expires_at: datetime,
        audience: str | None = None,
        access_ttl_s: int | None = None,
        scopes: frozenset[str] | None = None,
        client_id: str | None = None,
    ) -> TokenPair:
        """Issue an access token plus a new refresh token in ``family_id``.

        Defaults produce an API pair. MCP pairs pass the MCP audience, TTL,
        granted scopes and client, which the refresh token is bound to.
        """
        audience = audience or self._settings.api_audience
        refresh_token = new_refresh_token()
        scope_str = " ".join(sorted(scopes)) if scopes is not None else None
        await token_repo.insert_refresh_token(
            session,
            user_id=user_id,
            org_id=org_id,
            family_id=family_id,
            token_hash=hash_secret(refresh_token),
            audience=audience,
            expires_at=family_expires_at,
            client_id=client_id,
            scope=scope_str,
        )
        access = self._tokens.issue_access_token(
            subject=user_id,
            org_id=org_id,
            token_version=token_version,
            audience=audience,
            ttl_s=access_ttl_s or self._settings.access_token_ttl_s,
            scopes=scopes,
            client_id=client_id,
        )
        remaining = int((family_expires_at - self._clock()).total_seconds())
        return TokenPair(
            access_token=access.token,
            expires_in=access.expires_in,
            refresh_token=refresh_token,
            refresh_expires_in=max(remaining, 0),
            scope=scope_str,
        )
