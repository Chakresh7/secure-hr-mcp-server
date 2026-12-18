"""/api/v1/auth: login, refresh, logout, current user, password change."""

from __future__ import annotations

from fastapi import APIRouter, Request, Response, status

from app.api.dependencies.core import PrincipalDep, ServicesDep, SessionDep
from app.schemas.auth import (
    ChangePasswordRequest,
    LoginRequest,
    LogoutRequest,
    MeResponse,
    RefreshRequest,
    TokenResponse,
)
from app.services import AppServices
from domain import audit
from domain.errors import RateLimited

router = APIRouter(prefix="/auth", tags=["auth"])


def client_ip(request: Request) -> str:
    # Proxy headers are NOT trusted (no X-Forwarded-For parsing) until a trusted
    # proxy list is configured; otherwise clients could spoof their rate-limit key.
    return request.client.host if request.client else "unknown"


async def _limit(services: AppServices, key: str, limit: int) -> None:
    decision = await services.rate_limiter.hit(
        key, limit=limit, window_s=services.settings.rate_limit_window_s
    )
    if not decision.allowed:
        raise RateLimited(decision.retry_after_s, reason=key.split(":", 1)[0])


@router.post("/login", response_model=TokenResponse)
async def login(
    body: LoginRequest, request: Request, services: ServicesDep, session: SessionDep
) -> TokenResponse:
    ip = client_ip(request)
    settings = services.settings
    audit.annotate(login_fp=audit.login_fingerprint(services.audit_key, body.username))
    await _limit(services, f"login_ip:{ip}", settings.login_rate_limit_per_ip)
    await _limit(
        services, f"login_user:{ip}:{body.username.lower()}", settings.login_rate_limit_per_user
    )
    pair = await services.auth.login(
        session, login=body.username, password=body.password.get_secret_value()
    )
    return TokenResponse(
        access_token=pair.access_token,
        expires_in=pair.expires_in,
        refresh_token=pair.refresh_token,
        refresh_token_expires_in=pair.refresh_expires_in,
    )


@router.post("/refresh", response_model=TokenResponse)
async def refresh(
    body: RefreshRequest, request: Request, services: ServicesDep, session: SessionDep
) -> TokenResponse:
    await _limit(
        services, f"refresh_ip:{client_ip(request)}", services.settings.refresh_rate_limit_per_ip
    )
    pair = await services.auth.refresh(session, refresh_token=body.refresh_token.get_secret_value())
    return TokenResponse(
        access_token=pair.access_token,
        expires_in=pair.expires_in,
        refresh_token=pair.refresh_token,
        refresh_token_expires_in=pair.refresh_expires_in,
    )


@router.post("/logout", status_code=status.HTTP_204_NO_CONTENT)
async def logout(
    body: LogoutRequest, principal: PrincipalDep, services: ServicesDep, session: SessionDep
) -> Response:
    await services.auth.logout(
        session, principal, refresh_token=body.refresh_token.get_secret_value()
    )
    return Response(status_code=status.HTTP_204_NO_CONTENT)


@router.post("/logout-all", status_code=status.HTTP_204_NO_CONTENT)
async def logout_all(
    principal: PrincipalDep, services: ServicesDep, session: SessionDep
) -> Response:
    await services.auth.logout_all(session, principal)
    return Response(status_code=status.HTTP_204_NO_CONTENT)


@router.get("/me", response_model=MeResponse)
async def me(principal: PrincipalDep, services: ServicesDep, session: SessionDep) -> MeResponse:
    user = await services.users.get_self(session, principal)
    return MeResponse(
        user_id=principal.user_id,
        org_id=principal.org_id,
        employee_id=principal.employee_id,
        username=user.username,
        email=user.email,
        roles=sorted(principal.roles),
        permissions=sorted(p.value for p in principal.permissions),
    )


@router.post("/change-password", status_code=status.HTTP_204_NO_CONTENT)
async def change_password(
    body: ChangePasswordRequest,
    principal: PrincipalDep,
    services: ServicesDep,
    session: SessionDep,
) -> Response:
    await services.auth.change_password(
        session,
        principal,
        current_password=body.current_password.get_secret_value(),
        new_password=body.new_password.get_secret_value(),
    )
    return Response(status_code=status.HTTP_204_NO_CONTENT)
