"""Process-wide service container, built once per application instance."""

from __future__ import annotations

from dataclasses import dataclass

from sqlalchemy.ext.asyncio import AsyncEngine, AsyncSession, async_sessionmaker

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

    @classmethod
    def build(cls, settings: Settings, *, clock: Clock = utc_now) -> AppServices:
        """Fails fast (KeyConfigurationError) if signing keys are missing or invalid."""
        keyring = KeyRing.from_settings(settings)
        tokens = TokenService(
            keyring, issuer=settings.oauth_issuer, leeway_s=settings.jwt_leeway_s, clock=clock
        )
        hasher = PasswordHasherService.from_settings(settings)
        engine = create_runtime_engine(settings)
        return cls(
            settings=settings,
            engine=engine,
            session_factory=create_session_factory(engine),
            keyring=keyring,
            tokens=tokens,
            hasher=hasher,
            rate_limiter=InMemoryRateLimiter(),
            principals=PrincipalLoader(),
            auth=AuthService(settings=settings, tokens=tokens, hasher=hasher, clock=clock),
            users=UserService(hasher),
            rbac=RbacService(),
        )
