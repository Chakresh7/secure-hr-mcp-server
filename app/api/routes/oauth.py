"""OAuth 2.1 endpoints (authorization server for MCP clients) and RFC 8414 metadata."""

from __future__ import annotations

from typing import Annotated

from fastapi import APIRouter, Cookie, Form, Request
from fastapi.responses import JSONResponse, RedirectResponse, Response

from app.api.dependencies.core import ServicesDep, SessionDep
from app.api.routes.auth import client_ip
from app.auth.oauth import AuthorizationRedirectError, OAuthError, build_redirect
from app.auth.pages import CSRF_COOKIE, authorize_page, error_page
from app.services import AppServices
from domain import audit
from domain.errors import InvalidCredentials, RateLimited
from domain.policies.permissions import Permission

router = APIRouter(tags=["oauth"])

_NO_STORE = {"Cache-Control": "no-store", "Pragma": "no-cache"}


def _oauth_error(exc: OAuthError) -> JSONResponse:
    if (context := audit.current()) is not None:
        context.fail(exc.error, exc.description)
    headers = dict(_NO_STORE)
    if exc.status == 401:
        headers["WWW-Authenticate"] = 'Basic realm="oauth"'
    return JSONResponse(
        {"error": exc.error, "error_description": exc.description},
        status_code=exc.status,
        headers=headers,
    )


@router.get("/.well-known/oauth-authorization-server")
async def metadata(services: ServicesDep) -> JSONResponse:
    issuer = services.settings.oauth_issuer.rstrip("/")
    return JSONResponse(
        {
            "issuer": issuer,
            "authorization_endpoint": f"{issuer}/oauth/authorize",
            "token_endpoint": f"{issuer}/oauth/token",
            "revocation_endpoint": f"{issuer}/oauth/revoke",
            "jwks_uri": f"{issuer}/.well-known/jwks.json",
            "response_types_supported": ["code"],
            "grant_types_supported": ["authorization_code", "refresh_token"],
            "code_challenge_methods_supported": ["S256"],
            "token_endpoint_auth_methods_supported": ["none"],
            "revocation_endpoint_auth_methods_supported": ["none"],
            "scopes_supported": sorted(p.value for p in Permission),
            "authorization_response_iss_parameter_supported": True,
        },
        headers={"Cache-Control": "public, max-age=300"},
    )


@router.get("/oauth/authorize")
async def authorize(request: Request, services: ServicesDep, session: SessionDep) -> Response:
    params = {k: request.query_params.get(k) for k in request.query_params.keys()}  # noqa: SIM118
    if any(len(request.query_params.getlist(k)) > 1 for k in params):
        return error_page("Duplicate parameters are not allowed.")
    try:
        auth_request = await services.oauth.validate_authorization_request(session, params)
    except AuthorizationRedirectError as exc:
        return _redirect_error(services, exc.redirect_uri, exc.error, exc.description, exc.state)
    except OAuthError as exc:
        return error_page(exc.description)
    return authorize_page(auth_request, services.oauth.seal(auth_request))


@router.post("/oauth/authorize")
async def authorize_submit(
    *,
    request: Request,
    services: ServicesDep,
    session: SessionDep,
    auth_request: Annotated[str, Form(max_length=4096)],
    action: Annotated[str, Form(max_length=16)],
    username: Annotated[str, Form(max_length=254)] = "",
    password: Annotated[str, Form(max_length=1024)] = "",
    csrf: Annotated[str | None, Cookie(alias=CSRF_COOKIE)] = None,
) -> Response:
    try:
        sealed = await services.oauth.unseal(session, auth_request, csrf_cookie=csrf)
    except OAuthError as exc:
        if (context := audit.current()) is not None:
            context.fail(exc.error, exc.description)
        return error_page(exc.description)

    if (context := audit.current()) is not None:
        context.client_id = sealed.client_id
    if action == "deny":
        audit.annotate(consent="denied")
        return _redirect_error(
            services, sealed.redirect_uri, "access_denied", "The user denied access.", sealed.state
        )
    if action != "approve":
        return error_page("Invalid action.")

    audit.annotate(login_fp=audit.login_fingerprint(services.audit_key, username))
    try:
        await _limit_login(services, client_ip(request), username)
        user = await services.auth.verify_credentials(session, login=username, password=password)
    except (InvalidCredentials, RateLimited) as exc:
        if (context := audit.current()) is not None:
            context.fail(exc.code, exc.reason)
        message = (
            "Too many attempts. Try again later."
            if isinstance(exc, RateLimited)
            else "Invalid credentials."
        )
        # Same signed request (still bound to the CSRF cookie) so the user can retry.
        return authorize_page(sealed, auth_request, error=message, status_code=401)

    code = await services.oauth.issue_code(session, sealed, user)
    location = build_redirect(
        sealed.redirect_uri,
        {"code": code, "state": sealed.state, "iss": services.settings.oauth_issuer.rstrip("/")},
    )
    response = RedirectResponse(location, status_code=303, headers=_NO_STORE)
    response.delete_cookie(CSRF_COOKIE, path="/oauth")
    return response


@router.post("/oauth/token")
async def token(
    *,
    request: Request,
    services: ServicesDep,
    session: SessionDep,
    grant_type: Annotated[str, Form(max_length=64)] = "",
    client_id: Annotated[str, Form(max_length=128)] = "",
    code: Annotated[str, Form(max_length=256)] = "",
    redirect_uri: Annotated[str, Form(max_length=2048)] = "",
    code_verifier: Annotated[str, Form(max_length=256)] = "",
    refresh_token: Annotated[str, Form(max_length=256)] = "",
    resource: Annotated[str, Form(max_length=2048)] = "",
    scope: Annotated[str, Form(max_length=2048)] = "",
) -> Response:
    decision = await services.rate_limiter.hit(
        f"oauth_token_ip:{client_ip(request)}",
        limit=services.settings.refresh_rate_limit_per_ip,
        window_s=services.settings.rate_limit_window_s,
    )
    if not decision.allowed:
        return _oauth_error(OAuthError("slow_down", "Too many requests.", status=429))
    form = {
        "client_id": client_id,
        "code": code,
        "redirect_uri": redirect_uri,
        "code_verifier": code_verifier,
        "refresh_token": refresh_token,
        "resource": resource,
        "scope": scope,
    }
    try:
        if grant_type == "authorization_code":
            pair = await services.oauth.exchange_code(session, form)
        elif grant_type == "refresh_token":
            pair = await services.oauth.refresh(session, form)
        else:
            raise OAuthError("unsupported_grant_type", "Unsupported grant_type.")
    except OAuthError as exc:
        return _oauth_error(exc)
    return JSONResponse(
        {
            "access_token": pair.access_token,
            "token_type": "Bearer",
            "expires_in": pair.expires_in,
            "refresh_token": pair.refresh_token,
            "scope": pair.scope or "",
        },
        headers=_NO_STORE,
    )


@router.post("/oauth/revoke")
async def revoke(
    services: ServicesDep,
    session: SessionDep,
    token: Annotated[str, Form(max_length=256)] = "",
    client_id: Annotated[str, Form(max_length=128)] = "",
) -> Response:
    await services.oauth.revoke(session, token=token, client_id=client_id)
    return Response(status_code=200, headers=_NO_STORE)


def _redirect_error(
    services: AppServices, redirect_uri: str, error: str, description: str, state: str | None
) -> Response:
    params = {
        "error": error,
        "error_description": description,
        "iss": services.settings.oauth_issuer.rstrip("/"),
    }
    if state:
        params["state"] = state
    return RedirectResponse(
        build_redirect(redirect_uri, params), status_code=303, headers=_NO_STORE
    )


async def _limit_login(services: AppServices, ip: str, username: str) -> None:
    settings = services.settings
    for key, limit in (
        (f"login_ip:{ip}", settings.login_rate_limit_per_ip),
        (f"login_user:{ip}:{username.lower()}", settings.login_rate_limit_per_user),
    ):
        decision = await services.rate_limiter.hit(
            key, limit=limit, window_s=settings.rate_limit_window_s
        )
        if not decision.allowed:
            raise RateLimited(decision.retry_after_s, reason="oauth_login")
