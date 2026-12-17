"""Login, /auth/me, logout, logout-all, change password (project.md section 11)."""

from __future__ import annotations

import logging

import httpx
import jwt
import pytest
from fastapi import FastAPI
from sqlalchemy import text
from sqlalchemy.ext.asyncio import AsyncEngine

from tests.support.accounts import set_active
from tests.support.app_fixtures import ISSUER, AccountFactory, bearer, login

pytestmark = pytest.mark.integration

LOGIN = "/api/v1/auth/login"


async def test_valid_login_issues_verifiable_tokens(
    client: httpx.AsyncClient, make_account: AccountFactory, owner_engine: AsyncEngine
) -> None:
    account = await make_account()
    response = await client.post(
        LOGIN, json={"username": account.username, "password": account.password}
    )
    assert response.status_code == 200
    assert response.headers["cache-control"] == "no-store"
    body = response.json()
    assert body["token_type"] == "Bearer"
    assert body["expires_in"] == 900
    assert body["refresh_token"].startswith("hrt_")

    claims = jwt.decode(body["access_token"], options={"verify_signature": False})
    assert claims["sub"] == str(account.user_id)
    assert claims["org"] == str(account.org_id)
    assert claims["aud"] == "hr-api"
    assert claims["iss"] == ISSUER
    assert claims["ver"] == 0
    assert {"iat", "nbf", "exp", "jti"} <= claims.keys()
    assert "role" not in claims and "roles" not in claims  # identity only
    assert jwt.get_unverified_header(body["access_token"])["typ"] == "at+jwt"

    # Only the hash of the refresh token is stored, bound to user/org/audience.
    async with owner_engine.connect() as conn:
        row = (
            await conn.execute(
                text(
                    "SELECT org_id, audience, client_id, octet_length(token_hash) AS n "
                    "FROM refresh_tokens WHERE user_id = :u"
                ),
                {"u": account.user_id},
            )
        ).one()
    assert (row.org_id, row.audience, row.client_id, row.n) == (account.org_id, "hr-api", None, 32)


async def test_login_by_email_case_insensitive(
    client: httpx.AsyncClient, make_account: AccountFactory
) -> None:
    account = await make_account()
    response = await client.post(
        LOGIN, json={"username": account.email.upper(), "password": account.password}
    )
    assert response.status_code == 200


@pytest.mark.parametrize("case", ["wrong_password", "unknown_user", "disabled_user"])
async def test_invalid_credentials_are_indistinguishable(
    client: httpx.AsyncClient, make_account: AccountFactory, owner_engine: AsyncEngine, case: str
) -> None:
    account = await make_account()
    username, password = account.username, account.password
    if case == "wrong_password":
        password = "not-the-right-password"
    elif case == "unknown_user":
        username = "no.such.user.anywhere"
    else:
        await set_active(owner_engine, account.user_id, False)

    response = await client.post(LOGIN, json={"username": username, "password": password})
    assert response.status_code == 401
    body = response.json()
    assert response.headers["content-type"] == "application/problem+json"
    assert body["code"] == "invalid_credentials"
    assert body["detail"] == "Invalid credentials."
    assert set(body) == {"type", "title", "status", "detail", "code", "request_id"}


async def test_login_rate_limit_per_ip_and_username(
    client: httpx.AsyncClient, make_account: AccountFactory
) -> None:
    account = await make_account()
    payload = {"username": account.username, "password": "wrong-password-123"}
    statuses = [(await client.post(LOGIN, json=payload)).status_code for _ in range(6)]
    assert statuses == [401] * 5 + [429]
    limited = await client.post(LOGIN, json=payload)
    assert limited.json()["code"] == "rate_limited"
    assert int(limited.headers["retry-after"]) >= 1
    # Even the correct password is refused while limited (no bypass).
    ok_payload = {"username": account.username, "password": account.password}
    assert (await client.post(LOGIN, json=ok_payload)).status_code == 429


async def test_validation_errors_never_echo_secrets(client: httpx.AsyncClient) -> None:
    secret = "super-secret-password-value"
    response = await client.post(
        LOGIN, json={"username": "x", "password": secret, "unexpected": "field"}
    )
    assert response.status_code == 422
    assert secret not in response.text
    assert response.json()["code"] == "invalid_argument"


async def test_me_returns_identity_roles_and_db_permissions(
    client: httpx.AsyncClient, make_account: AccountFactory
) -> None:
    account = await make_account(roles=("employee", "hr"))
    tokens = await login(client, account)
    response = await client.get("/api/v1/auth/me", headers=bearer(tokens["access_token"]))
    assert response.status_code == 200
    body = response.json()
    assert body["user_id"] == str(account.user_id)
    assert body["employee_id"] == str(account.employee_id)
    assert body["roles"] == ["employee", "hr"]
    assert "employee:read_all" in body["permissions"]  # from hr
    assert "leave:create" in body["permissions"]  # from employee (additive)
    assert "audit:read" not in body["permissions"]
    assert "password" not in response.text


async def test_disabled_user_existing_token_rejected(
    client: httpx.AsyncClient, make_account: AccountFactory, owner_engine: AsyncEngine
) -> None:
    account = await make_account()
    tokens = await login(client, account)
    await set_active(owner_engine, account.user_id, False)
    response = await client.get("/api/v1/auth/me", headers=bearer(tokens["access_token"]))
    assert response.status_code == 401
    assert response.headers["www-authenticate"].startswith("Bearer")


async def test_logout_revokes_refresh_but_access_token_lives_until_expiry(
    client: httpx.AsyncClient, make_account: AccountFactory
) -> None:
    """Risk register R-01: documented behaviour, asserted exactly."""
    account = await make_account()
    tokens = await login(client, account)
    headers = bearer(tokens["access_token"])

    out = await client.post(
        "/api/v1/auth/logout", json={"refresh_token": tokens["refresh_token"]}, headers=headers
    )
    assert out.status_code == 204
    refresh = await client.post(
        "/api/v1/auth/refresh", json={"refresh_token": tokens["refresh_token"]}
    )
    assert refresh.status_code == 401
    assert (await client.get("/api/v1/auth/me", headers=headers)).status_code == 200


async def test_logout_ignores_other_users_refresh_tokens(
    client: httpx.AsyncClient, make_account: AccountFactory
) -> None:
    victim, attacker = await make_account(), await make_account()
    victim_tokens = await login(client, victim)
    attacker_tokens = await login(client, attacker)
    out = await client.post(
        "/api/v1/auth/logout",
        json={"refresh_token": victim_tokens["refresh_token"]},
        headers=bearer(attacker_tokens["access_token"]),
    )
    assert out.status_code == 204  # no oracle...
    refresh = await client.post(
        "/api/v1/auth/refresh", json={"refresh_token": victim_tokens["refresh_token"]}
    )
    assert refresh.status_code == 200  # ...and the victim's session is untouched


async def test_logout_all_invalidates_access_and_refresh_tokens(
    client: httpx.AsyncClient, make_account: AccountFactory
) -> None:
    account = await make_account()
    first, second = await login(client, account), await login(client, account)
    out = await client.post("/api/v1/auth/logout-all", headers=bearer(first["access_token"]))
    assert out.status_code == 204
    for tokens in (first, second):
        me = await client.get("/api/v1/auth/me", headers=bearer(tokens["access_token"]))
        assert me.status_code == 401
        refresh = await client.post(
            "/api/v1/auth/refresh", json={"refresh_token": tokens["refresh_token"]}
        )
        assert refresh.status_code == 401


async def test_change_password(client: httpx.AsyncClient, make_account: AccountFactory) -> None:
    account = await make_account()
    tokens = await login(client, account)
    headers = bearer(tokens["access_token"])
    new_password = "A-Completely-New-Passphrase-7"

    wrong = await client.post(
        "/api/v1/auth/change-password",
        json={"current_password": "nope-nope-nope", "new_password": new_password},
        headers=headers,
    )
    assert wrong.status_code == 422
    assert wrong.json()["code"] == "invalid_current_password"

    weak = await client.post(
        "/api/v1/auth/change-password",
        json={"current_password": account.password, "new_password": "short"},
        headers=headers,
    )
    assert weak.status_code == 422

    ok = await client.post(
        "/api/v1/auth/change-password",
        json={"current_password": account.password, "new_password": new_password},
        headers=headers,
    )
    assert ok.status_code == 204
    # All existing tokens are now invalid (R-01) ...
    assert (await client.get("/api/v1/auth/me", headers=headers)).status_code == 401
    # ... the old password fails and the new one works.
    old = await client.post(
        LOGIN, json={"username": account.username, "password": account.password}
    )
    assert old.status_code == 401
    new = await client.post(LOGIN, json={"username": account.username, "password": new_password})
    assert new.status_code == 200


async def test_no_secrets_in_logs(
    client: httpx.AsyncClient,
    make_account: AccountFactory,
    caplog: pytest.LogCaptureFixture,
    app: FastAPI,
) -> None:
    caplog.set_level(logging.DEBUG)
    account = await make_account()
    tokens = await login(client, account)
    await client.post("/api/v1/auth/refresh", json={"refresh_token": tokens["refresh_token"]})
    await client.post(LOGIN, json={"username": account.username, "password": "wrong-password-1"})
    logged = caplog.text
    assert account.password not in logged
    assert tokens["access_token"] not in logged
    assert tokens["refresh_token"] not in logged
