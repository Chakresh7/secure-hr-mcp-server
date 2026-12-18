"""OAuth 2.1 authorization server: authorize (PKCE, signed request, CSRF), token,
refresh, revoke. In-process ASGI client against real PostgreSQL."""

from __future__ import annotations

import html
import re
import secrets
from typing import Any
from urllib.parse import parse_qs, urlsplit

import httpx
import jwt
import pytest
from fastapi import FastAPI
from sqlalchemy import text
from sqlalchemy.ext.asyncio import AsyncEngine

from core.config import Settings
from mcp_client.oauth import new_pkce
from tests.support.accounts import Account
from tests.support.app_fixtures import AccountFactory

pytestmark = [pytest.mark.integration, pytest.mark.security]

CLIENT = "hr-mcp-cli"
REDIRECT = "http://127.0.0.1:54321/callback"


def _params(settings: Settings, challenge: str, **overrides: str | None) -> dict[str, str]:
    params: dict[str, str | None] = {
        "response_type": "code",
        "client_id": CLIENT,
        "redirect_uri": REDIRECT,
        "state": "st-" + secrets.token_hex(8),
        "code_challenge": challenge,
        "code_challenge_method": "S256",
        "resource": settings.mcp_resource_uri,
    }
    params.update(overrides)
    return {k: v for k, v in params.items() if v is not None}


def _sealed(page: httpx.Response) -> str:
    match = re.search(r'name="auth_request" value="([^"]+)"', page.text)
    assert match, page.text
    return html.unescape(match.group(1))


def _query(location: str) -> dict[str, str]:
    return {k: v[0] for k, v in parse_qs(urlsplit(location).query).items()}


async def authorize(
    client: httpx.AsyncClient,
    settings: Settings,
    account: Account,
    *,
    scope: str | None = None,
    password: str | None = None,
) -> tuple[str, str, dict[str, str]]:
    """Full browser leg. Returns (code, verifier, params)."""
    verifier, challenge = new_pkce()
    params = _params(settings, challenge, scope=scope)
    page = await client.get("/oauth/authorize", params=params)
    assert page.status_code == 200, page.text
    submit = await client.post(
        "/oauth/authorize",
        data={
            "auth_request": _sealed(page),
            "username": account.username,
            "password": password or account.password,
            "action": "approve",
        },
    )
    assert submit.status_code == 303, submit.text
    query = _query(submit.headers["location"])
    assert query["state"] == params["state"]
    return query["code"], verifier, params


async def exchange(
    client: httpx.AsyncClient, auth_code: str, verifier: str, **overrides: str
) -> httpx.Response:
    data = {
        "grant_type": "authorization_code",
        "code": auth_code,
        "code_verifier": verifier,
        "redirect_uri": REDIRECT,
        "client_id": CLIENT,
    }
    data.update(overrides)
    return await client.post("/oauth/token", data=data)


@pytest.fixture
def settings(app: FastAPI) -> Settings:
    services: Any = app.state.services
    return services.settings  # type: ignore[no-any-return]


# --- metadata ---------------------------------------------------------------------------


async def test_authorization_server_metadata(client: httpx.AsyncClient, settings: Settings) -> None:
    meta = (await client.get("/.well-known/oauth-authorization-server")).json()
    assert meta["issuer"] == settings.oauth_issuer
    assert meta["code_challenge_methods_supported"] == ["S256"]
    assert meta["grant_types_supported"] == ["authorization_code", "refresh_token"]
    assert meta["token_endpoint_auth_methods_supported"] == ["none"]
    assert "audit:read" in meta["scopes_supported"]


# --- authorize: GET validation ---------------------------------------------------------------


async def test_login_page_is_hardened(client: httpx.AsyncClient, settings: Settings) -> None:
    _, challenge = new_pkce()
    page = await client.get("/oauth/authorize", params=_params(settings, challenge))
    assert page.status_code == 200
    csp = page.headers["content-security-policy"]
    assert "default-src 'none'" in csp and "frame-ancestors 'none'" in csp
    assert "form-action 'self' http://127.0.0.1:54321" in csp
    assert page.headers["x-frame-options"] == "DENY"
    assert page.headers["cache-control"] == "no-store"
    cookie = page.headers["set-cookie"].lower()
    assert "hr_oauth_csrf=" in cookie and "httponly" in cookie and "samesite=strict" in cookie
    assert "<script" not in page.text.lower()


@pytest.mark.parametrize(
    "override",
    [
        {"client_id": "unknown-client"},
        {"redirect_uri": "http://localhost:54321/callback"},
        {"redirect_uri": "http://127.0.0.1:54321/other"},
        {"redirect_uri": "https://evil.example/callback"},
        {"redirect_uri": "http://127.0.0.1:54321/callback#frag"},
        {"redirect_uri": "http://user@127.0.0.1:54321/callback"},
        {"redirect_uri": None},
    ],
)
async def test_untrusted_client_or_redirect_never_redirects(
    client: httpx.AsyncClient, settings: Settings, override: dict[str, str | None]
) -> None:
    _, challenge = new_pkce()
    response = await client.get("/oauth/authorize", params=_params(settings, challenge, **override))
    assert response.status_code == 400
    assert "location" not in response.headers  # no open redirector


async def test_loopback_port_may_vary(client: httpx.AsyncClient, settings: Settings) -> None:
    _, challenge = new_pkce()
    for redirect in ("http://127.0.0.1:61000/callback", "http://127.0.0.1/callback"):
        params = _params(settings, challenge, redirect_uri=redirect)
        assert (await client.get("/oauth/authorize", params=params)).status_code == 200


@pytest.mark.parametrize(
    ("override", "error"),
    [
        ({"state": None}, "invalid_request"),
        ({"code_challenge_method": "plain"}, "invalid_request"),
        ({"code_challenge": "too-short"}, "invalid_request"),
        ({"resource": "http://127.0.0.1:9999/mcp"}, "invalid_target"),
        ({"resource": None}, "invalid_target"),
        ({"scope": "payroll:read_all"}, "invalid_scope"),
        ({"response_type": "token"}, "unsupported_response_type"),
    ],
)
async def test_invalid_requests_redirect_with_error(
    client: httpx.AsyncClient, settings: Settings, override: dict[str, str | None], error: str
) -> None:
    _, challenge = new_pkce()
    params = _params(settings, challenge, **override)
    response = await client.get("/oauth/authorize", params=params)
    assert response.status_code == 303
    query = _query(response.headers["location"])
    assert query["error"] == error
    assert query["iss"] == settings.oauth_issuer
    if "state" in params:
        assert query["state"] == params["state"]


async def test_duplicate_parameters_rejected(client: httpx.AsyncClient, settings: Settings) -> None:
    _, challenge = new_pkce()
    query = httpx.QueryParams(_params(settings, challenge)).add("client_id", "other")
    assert (await client.get(f"/oauth/authorize?{query}")).status_code == 400


# --- authorize: POST ------------------------------------------------------------------------


async def test_tampered_request_or_missing_csrf_is_rejected(
    client: httpx.AsyncClient, settings: Settings, make_account: AccountFactory
) -> None:
    account = await make_account()
    _, challenge = new_pkce()
    page = await client.get("/oauth/authorize", params=_params(settings, challenge))
    sealed = _sealed(page)
    body, mac = sealed.split(".")
    tampered = f"{body[:-4]}AAAA.{mac}"
    form = {"username": account.username, "password": account.password, "action": "approve"}

    response = await client.post("/oauth/authorize", data={**form, "auth_request": tampered})
    assert response.status_code == 400 and "location" not in response.headers

    client.cookies.clear()  # CSRF cookie gone: a cross-site form post looks like this
    response = await client.post("/oauth/authorize", data={**form, "auth_request": sealed})
    assert response.status_code == 400 and "location" not in response.headers


async def test_wrong_password_rerenders_form_without_code(
    client: httpx.AsyncClient, settings: Settings, make_account: AccountFactory
) -> None:
    account = await make_account()
    _, challenge = new_pkce()
    page = await client.get("/oauth/authorize", params=_params(settings, challenge))
    response = await client.post(
        "/oauth/authorize",
        data={
            "auth_request": _sealed(page),
            "username": account.username,
            "password": "not-the-password",
            "action": "approve",
        },
    )
    assert response.status_code == 401
    assert "Invalid credentials." in response.text
    assert "location" not in response.headers


async def test_user_can_deny(
    client: httpx.AsyncClient, settings: Settings, make_account: AccountFactory
) -> None:
    _, challenge = new_pkce()
    params = _params(settings, challenge)
    page = await client.get("/oauth/authorize", params=params)
    response = await client.post(
        "/oauth/authorize", data={"auth_request": _sealed(page), "action": "deny"}
    )
    assert response.status_code == 303
    query = _query(response.headers["location"])
    assert query["error"] == "access_denied" and query["state"] == params["state"]
    assert "code" not in query


# --- token endpoint ---------------------------------------------------------------------------


async def test_code_exchange_issues_bound_mcp_tokens(
    client: httpx.AsyncClient, settings: Settings, make_account: AccountFactory
) -> None:
    hr = await make_account(roles=("employee", "hr"))
    code, verifier, _ = await authorize(client, settings, hr)
    response = await exchange(client, code, verifier)
    assert response.status_code == 200, response.text
    assert response.headers["cache-control"] == "no-store"
    body = response.json()
    claims = jwt.decode(body["access_token"], options={"verify_signature": False})
    assert claims["aud"] == settings.mcp_resource_uri
    assert claims["client_id"] == CLIENT
    assert claims["sub"] == str(hr.user_id)
    assert "employee:read_all" in claims["scope"].split()
    assert "audit:read" not in claims["scope"].split()  # user lacks it
    assert body["scope"] == claims["scope"]


async def test_requested_scope_narrows_grant(
    client: httpx.AsyncClient, settings: Settings, make_account: AccountFactory
) -> None:
    hr = await make_account(roles=("employee", "hr"))
    code, verifier, _ = await authorize(client, settings, hr, scope="employee:read audit:read")
    body = (await exchange(client, code, verifier)).json()
    assert body["scope"] == "employee:read"  # audit:read requested but not held


@pytest.mark.parametrize(
    ("override", "error"),
    [
        ({"code_verifier": "x" * 60}, "invalid_grant"),
        ({"redirect_uri": "http://127.0.0.1:54322/callback"}, "invalid_grant"),
        ({"client_id": "another-client"}, "invalid_grant"),
        ({"resource": "http://127.0.0.1:9999/mcp"}, "invalid_target"),
        ({"code": "hrc_" + "A" * 43}, "invalid_grant"),
        ({"grant_type": "password"}, "unsupported_grant_type"),
    ],
)
async def test_code_exchange_failures(
    client: httpx.AsyncClient,
    settings: Settings,
    make_account: AccountFactory,
    override: dict[str, str],
    error: str,
) -> None:
    code, verifier, _ = await authorize(client, settings, await make_account())
    response = await exchange(client, code, verifier, **override)
    assert response.status_code == 400
    assert response.json()["error"] == error
    if override.get("grant_type") is None and "code" not in override:
        # Any failed attempt burns the code: the correct verifier no longer works.
        assert (await exchange(client, code, verifier)).json()["error"] == "invalid_grant"


async def test_code_replay_revokes_tokens_from_first_redemption(
    client: httpx.AsyncClient, settings: Settings, make_account: AccountFactory
) -> None:
    code, verifier, _ = await authorize(client, settings, await make_account())
    first = (await exchange(client, code, verifier)).json()
    replay = await exchange(client, code, verifier)
    assert replay.json()["error"] == "invalid_grant"
    refreshed = await client.post(
        "/oauth/token",
        data={
            "grant_type": "refresh_token",
            "refresh_token": first["refresh_token"],
            "client_id": CLIENT,
        },
    )
    assert refreshed.status_code == 400


async def test_expired_code(
    client: httpx.AsyncClient,
    settings: Settings,
    make_account: AccountFactory,
    owner_engine: AsyncEngine,
) -> None:
    code, verifier, _ = await authorize(client, settings, await make_account())
    async with owner_engine.begin() as conn:
        await conn.execute(
            text(
                "UPDATE oauth_authorization_codes SET created_at = now() - interval '10 minutes', "
                "expires_at = now() - interval '5 minutes' WHERE used_at IS NULL"
            )
        )
    assert (await exchange(client, code, verifier)).json()["error"] == "invalid_grant"


# --- refresh, revocation, client state ---------------------------------------------------------


async def _tokens(
    client: httpx.AsyncClient, settings: Settings, account: Account
) -> dict[str, Any]:
    code, verifier, _ = await authorize(client, settings, account)
    body: dict[str, Any] = (await exchange(client, code, verifier)).json()
    return body


async def _refresh(client: httpx.AsyncClient, token: str, **extra: str) -> httpx.Response:
    return await client.post(
        "/oauth/token",
        data={"grant_type": "refresh_token", "refresh_token": token, "client_id": CLIENT, **extra},
    )


async def test_refresh_rotates_and_detects_reuse(
    client: httpx.AsyncClient, settings: Settings, make_account: AccountFactory
) -> None:
    first = await _tokens(client, settings, await make_account())
    second = await _refresh(client, first["refresh_token"])
    assert second.status_code == 200
    assert (await _refresh(client, first["refresh_token"])).status_code == 400  # reuse
    assert (await _refresh(client, second.json()["refresh_token"])).status_code == 400


async def test_refresh_reflects_revoked_permissions(
    client: httpx.AsyncClient,
    settings: Settings,
    make_account: AccountFactory,
    owner_engine: AsyncEngine,
) -> None:
    hr = await make_account(roles=("employee", "hr"))
    tokens = await _tokens(client, settings, hr)
    assert "leave:approve" in tokens["scope"]
    async with owner_engine.begin() as conn:
        await conn.execute(
            text(
                "DELETE FROM user_roles WHERE user_id = :u "
                "AND role_id = (SELECT id FROM roles WHERE name = 'hr')"
            ),
            {"u": hr.user_id},
        )
    refreshed = (await _refresh(client, tokens["refresh_token"])).json()
    assert "leave:approve" not in refreshed["scope"].split()
    assert "employee:read" in refreshed["scope"].split()


async def test_refresh_cannot_widen_scope(
    client: httpx.AsyncClient, settings: Settings, make_account: AccountFactory
) -> None:
    hr = await make_account(roles=("employee", "hr"))
    code, verifier, _ = await authorize(client, settings, hr, scope="employee:read")
    tokens = (await exchange(client, code, verifier)).json()
    widened = await _refresh(client, tokens["refresh_token"], scope="employee:read leave:approve")
    assert widened.json()["error"] == "invalid_scope"


async def test_api_and_mcp_refresh_tokens_are_not_interchangeable(
    client: httpx.AsyncClient, settings: Settings, make_account: AccountFactory
) -> None:
    account = await make_account()
    mcp = await _tokens(client, settings, account)
    api = (
        await client.post(
            "/api/v1/auth/login", json={"username": account.username, "password": account.password}
        )
    ).json()
    assert (await _refresh(client, api["refresh_token"])).status_code == 400
    at_api = await client.post("/api/v1/auth/refresh", json={"refresh_token": mcp["refresh_token"]})
    assert at_api.status_code == 401


async def test_disabled_client_is_refused(
    client: httpx.AsyncClient,
    settings: Settings,
    make_account: AccountFactory,
    owner_engine: AsyncEngine,
) -> None:
    tokens = await _tokens(client, settings, await make_account())
    async with owner_engine.begin() as conn:
        await conn.execute(
            text("UPDATE oauth_clients SET is_active = false WHERE client_id = :c"), {"c": CLIENT}
        )
    try:
        response = await _refresh(client, tokens["refresh_token"])
        assert response.status_code == 401
        assert response.json()["error"] == "invalid_client"
        _, challenge = new_pkce()
        page = await client.get("/oauth/authorize", params=_params(settings, challenge))
        assert page.status_code == 400
    finally:
        async with owner_engine.begin() as conn:
            await conn.execute(
                text("UPDATE oauth_clients SET is_active = true WHERE client_id = :c"),
                {"c": CLIENT},
            )


async def test_revocation_only_affects_the_callers_own_tokens(
    client: httpx.AsyncClient, settings: Settings, make_account: AccountFactory
) -> None:
    tokens = await _tokens(client, settings, await make_account())
    foreign = await client.post(
        "/oauth/revoke", data={"token": tokens["refresh_token"], "client_id": "someone-else"}
    )
    assert foreign.status_code == 200  # RFC 7009: no oracle...
    rotated = await _refresh(client, tokens["refresh_token"])
    assert rotated.status_code == 200  # ...and another client cannot revoke it

    own = await client.post(
        "/oauth/revoke", data={"token": rotated.json()["refresh_token"], "client_id": CLIENT}
    )
    assert own.status_code == 200
    assert (await _refresh(client, rotated.json()["refresh_token"])).status_code == 400
