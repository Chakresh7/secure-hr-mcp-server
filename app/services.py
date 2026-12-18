"""Process-wide service container, built once per application instance."""

from __future__ import annotations

import secrets
from dataclasses import dataclass

from sqlalchemy.ext.asyncio import AsyncEngine, AsyncSession, async_sessionmaker

from app.auth.oauth import OAuthService, RequestSigner
from app.auth.service import AuthService
from core.config import Settings
from core.passwords import PasswordHasherService
from core.rate_limit import InMemoryRateLimiter, RateLimiter
from core.security import Clock, KeyRing, TokenService, utc_now
from database.session import create_runtime_engine, create_session_factory
from domain.services.principal_loader import PrincipalLoader
from domain.services.rbac_service import RbacService
from domain.services.user_service import UserService


@dataclass(frozen=True)
class AppServices:
    settings: Settings
    engine: AsyncEngine
    session_factory: async_sessionmaker[AsyncSession]
    keyring: KeyRing
    tokens: TokenService
    hasher: PasswordHasherService
    rate_limiter: RateLimiter
    principals: PrincipalLoader
    auth: AuthService
    users: UserService
    rbac: RbacService
    oauth: OAuthService

    @classmethod
    def build(cls, settings: Settings, *, clock: Clock = utc_now) -> AppServices:
        """Fails fast (KeyConfigurationError) if signing keys are missing or invalid."""
        keyring = KeyRing.from_settings(settings)
        tokens = TokenService(
            keyring, issuer=settings.oauth_issuer, leeway_s=settings.jwt_leeway_s, clock=clock
        )
        hasher = PasswordHasherService.from_settings(settings)
        engine = create_runtime_engine(settings)
        auth = AuthService(settings=settings, tokens=tokens, hasher=hasher, clock=clock)
        request_key = (
            settings.oauth_request_key.get_secret_value().encode()
            if settings.oauth_request_key is not None
            else secrets.token_bytes(32)  # dev/test only (Settings enforces this)
        )
        return cls(
            settings=settings,
            engine=engine,
            session_factory=create_session_factory(engine),
            keyring=keyring,
            tokens=tokens,
            hasher=hasher,
            rate_limiter=InMemoryRateLimiter(),
            principals=PrincipalLoader(),
            auth=auth,
            users=UserService(hasher),
            rbac=RbacService(),
            oauth=OAuthService(
                settings=settings, auth=auth, signer=RequestSigner(request_key), clock=clock
            ),
        )
