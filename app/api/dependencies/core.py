"""Request-scoped dependencies: services, DB session, authenticated principal.

The DB session uses ``Depends(scope="function")`` (FastAPI 0.168): the dependency
exits right after the endpoint returns and *before* the response is sent, so a
failed commit becomes a 500 instead of a false success. Exceptions roll back.
"""

from __future__ import annotations

from collections.abc import AsyncIterator, Awaitable, Callable
from typing import Annotated

from fastapi import Depends, Request
from fastapi.security import HTTPAuthorizationCredentials, HTTPBearer
from sqlalchemy.ext.asyncio import AsyncSession

from app.services import AppServices
from core.security import TokenError
from domain import audit
from domain.errors import InvalidToken, Unauthenticated
from domain.policies.permissions import Permission
from domain.policies.registry import POLICY
from domain.principal import Principal


def get_services(request: Request) -> AppServices:
    services: AppServices = request.app.state.services
    return services


ServicesDep = Annotated[AppServices, Depends(get_services)]


async def get_session(services: ServicesDep) -> AsyncIterator[AsyncSession]:
    async with services.session_factory() as session:
        try:
            yield session
            await session.commit()
        except BaseException:
            await session.rollback()
            raise


SessionDep = Annotated[AsyncSession, Depends(get_session, scope="function")]

_bearer = HTTPBearer(auto_error=False, description="API access token (aud=hr-api)")


async def get_principal(
    request: Request,
    services: ServicesDep,
    session: SessionDep,
    credentials: Annotated[HTTPAuthorizationCredentials | None, Depends(_bearer)],
) -> Principal:
    if credentials is None:
        raise Unauthenticated(reason="missing_token")
    try:
        claims = services.tokens.decode(
            credentials.credentials, audience=services.settings.api_audience
        )
    except TokenError as exc:
        raise InvalidToken(reason=exc.reason) from exc
    if claims.client_id is not None or claims.scopes is not None:
        # API tokens never carry OAuth client/scope claims.
        raise InvalidToken(reason="unexpected_oauth_claims")
    audit.identify(user_id=claims.subject, org_id=claims.org_id)
    return await services.principals.load(
        session,
        user_id=claims.subject,
        org_id=claims.org_id,
        token_version=claims.token_version,
        request_id=getattr(request.state, "request_id", None),
    )


PrincipalDep = Annotated[Principal, Depends(get_principal, scope="function")]


def require_permission(*permissions: Permission) -> Callable[..., Awaitable[Principal]]:
    """Route guard: all listed permissions are required (deny by default)."""

    async def dependency(principal: PrincipalDep) -> Principal:
        POLICY.authorize(principal, *permissions)
        return principal

    return dependency
