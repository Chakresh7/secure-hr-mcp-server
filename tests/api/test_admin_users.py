"""Tenant-scoped user administration (ADR-14) and its privilege boundaries."""

from __future__ import annotations

import uuid

import httpx
import pytest
from sqlalchemy.ext.asyncio import AsyncEngine

from tests.support.accounts import Org
from tests.support.app_fixtures import AccountFactory, bearer, login

pytestmark = [pytest.mark.integration, pytest.mark.security]

USERS = "/api/v1/admin/users"
NEW_PASSWORD = "Fresh-Account-Passphrase-9"


async def _admin_headers(
    client: httpx.AsyncClient, make_account: AccountFactory, org: Org | None = None
) -> dict[str, str]:
    admin = await make_account(roles=("employee", "admin"), org=org)
    return bearer((await login(client, admin))["access_token"])


async def test_admin_creates_user_with_base_role_only(
    client: httpx.AsyncClient, make_account: AccountFactory
) -> None:
    headers = await _admin_headers(client, make_account)
    username = f"new.{uuid.uuid4().hex[:8]}"
    response = await client.post(
        USERS,
        json={"username": username, "email": f"{username}@example.com", "password": NEW_PASSWORD},
        headers=headers,
    )
    assert response.status_code == 201, response.text
    body = response.json()
    assert body["roles"] == ["employee"]
    assert body["is_active"] is True
    assert "password" not in response.text and "hash" not in response.text
    # The new account can log in.
    login_response = await client.post(
        "/api/v1/auth/login", json={"username": username, "password": NEW_PASSWORD}
    )
    assert login_response.status_code == 200


@pytest.mark.parametrize("roles", [("employee",), ("employee", "hr")])
async def test_non_admins_cannot_manage_users(
    client: httpx.AsyncClient, make_account: AccountFactory, roles: tuple[str, ...]
) -> None:
    account = await make_account(roles=roles)
    headers = bearer((await login(client, account))["access_token"])
    assert (await client.get(USERS, headers=headers)).status_code == 403
    created = await client.post(
        USERS,
        json={"username": "sneaky.user", "email": "s@example.com", "password": NEW_PASSWORD},
        headers=headers,
    )
    assert created.status_code == 403
    assert created.json()["code"] == "forbidden"
    disable = await client.post(f"{USERS}/{account.user_id}/disable", headers=headers)
    assert disable.status_code == 403


async def test_admin_cannot_see_or_touch_other_tenants_users(
    client: httpx.AsyncClient, make_account: AccountFactory, org_b: Org
) -> None:
    headers = await _admin_headers(client, make_account)  # admin of org A
    outsider = await make_account(org=org_b)

    for method, path, kwargs in [
        ("GET", f"{USERS}/{outsider.user_id}", {}),
        ("PATCH", f"{USERS}/{outsider.user_id}", {"json": {"email": "pwned@example.com"}}),
        ("POST", f"{USERS}/{outsider.user_id}/disable", {}),
    ]:
        response = await client.request(method, path, headers=headers, **kwargs)
        assert response.status_code == 404, (method, path)

    listing = (await client.get(USERS, params={"limit": 100}, headers=headers)).json()
    while True:
        assert all(item["id"] != str(outsider.user_id) for item in listing["items"])
        if not listing["next_cursor"]:
            break
        listing = (
            await client.get(
                USERS, params={"limit": 100, "cursor": listing["next_cursor"]}, headers=headers
            )
        ).json()
    # The outsider is still active and can log in.
    assert (await login(client, outsider))["access_token"]


async def test_disable_user_kills_existing_sessions(
    client: httpx.AsyncClient, make_account: AccountFactory
) -> None:
    headers = await _admin_headers(client, make_account)
    target = await make_account()
    target_tokens = await login(client, target)

    response = await client.post(f"{USERS}/{target.user_id}/disable", headers=headers)
    assert response.status_code == 200
    assert response.json()["is_active"] is False

    me = await client.get("/api/v1/auth/me", headers=bearer(target_tokens["access_token"]))
    assert me.status_code == 401
    refresh = await client.post(
        "/api/v1/auth/refresh", json={"refresh_token": target_tokens["refresh_token"]}
    )
    assert refresh.status_code == 401


async def test_admin_cannot_disable_self(
    client: httpx.AsyncClient, make_account: AccountFactory
) -> None:
    admin = await make_account(roles=("employee", "admin"))
    headers = bearer((await login(client, admin))["access_token"])
    response = await client.post(f"{USERS}/{admin.user_id}/disable", headers=headers)
    assert response.status_code == 409


async def test_duplicate_username_or_email_conflicts(
    client: httpx.AsyncClient, make_account: AccountFactory, org_b: Org
) -> None:
    headers = await _admin_headers(client, make_account)
    existing = await make_account(org=org_b)  # global uniqueness spans tenants (ADR-11)
    response = await client.post(
        USERS,
        json={
            "username": existing.username,
            "email": "unique.address@example.com",
            "password": NEW_PASSWORD,
        },
        headers=headers,
    )
    assert response.status_code == 409


@pytest.mark.parametrize(
    "payload",
    [
        {"username": "has@sign", "email": "a@example.com", "password": NEW_PASSWORD},
        {"username": "ok.name", "email": "not-an-email", "password": NEW_PASSWORD},
        {"username": "ok.name", "email": "a@example.com", "password": "short"},
        {"username": "ok.name", "email": "a@example.com", "password": "ok.name-Passphrase-1"},
        {
            "username": "ok.name",
            "email": "a@example.com",
            "password": NEW_PASSWORD,
            "role": "admin",
        },
    ],
)
async def test_create_user_input_validation(
    client: httpx.AsyncClient, make_account: AccountFactory, payload: dict[str, str]
) -> None:
    headers = await _admin_headers(client, make_account)
    response = await client.post(USERS, json=payload, headers=headers)
    assert response.status_code == 422
    assert payload["password"] not in response.text


async def test_update_user_and_pagination(
    client: httpx.AsyncClient, make_account: AccountFactory, owner_engine: AsyncEngine
) -> None:
    headers = await _admin_headers(client, make_account)
    target = await make_account()
    new_email = f"renamed.{uuid.uuid4().hex[:6]}@example.com"
    updated = await client.patch(
        f"{USERS}/{target.user_id}", json={"email": new_email}, headers=headers
    )
    assert updated.status_code == 200
    assert updated.json()["email"] == new_email
    assert (
        await client.patch(f"{USERS}/{target.user_id}", json={}, headers=headers)
    ).status_code == 422

    await make_account()  # guarantees more than one page at limit=2
    page = await client.get(USERS, params={"limit": 2}, headers=headers)
    assert page.status_code == 200
    assert len(page.json()["items"]) == 2
    assert page.json()["next_cursor"]
    bad_cursor = await client.get(USERS, params={"cursor": "%%%"}, headers=headers)
    assert bad_cursor.status_code == 422
