"""Refresh-token rotation, reuse detection, audience binding, expiry."""

from __future__ import annotations

import asyncio
import uuid
from datetime import UTC, datetime, timedelta

import httpx
import pytest
from sqlalchemy import insert, text
from sqlalchemy.ext.asyncio import AsyncEngine

from app.auth.service import new_refresh_token
from core.security import hash_secret
from database.models import RefreshToken
from tests.support.accounts import set_active
from tests.support.app_fixtures import AccountFactory, bearer, login

pytestmark = pytest.mark.integration

REFRESH = "/api/v1/auth/refresh"


async def _refresh(client: httpx.AsyncClient, token: str) -> httpx.Response:
    return await client.post(REFRESH, json={"refresh_token": token})


async def test_rotation_issues_new_pair_and_retires_old_token(
    client: httpx.AsyncClient, make_account: AccountFactory
) -> None:
    account = await make_account()
    first = await login(client, account)
    rotated = await _refresh(client, first["refresh_token"])
    assert rotated.status_code == 200
    second = rotated.json()
    assert second["refresh_token"] != first["refresh_token"]
    # Absolute family lifetime: rotation never extends the session.
    assert second["refresh_token_expires_in"] <= first["refresh_token_expires_in"]
    me = await client.get("/api/v1/auth/me", headers=bearer(second["access_token"]))
    assert me.status_code == 200


async def test_reuse_of_rotated_token_revokes_whole_family(
    client: httpx.AsyncClient, make_account: AccountFactory
) -> None:
    account = await make_account()
    first = await login(client, account)
    second = (await _refresh(client, first["refresh_token"])).json()

    replay = await _refresh(client, first["refresh_token"])  # attacker replays old token
    assert replay.status_code == 401
    assert replay.json()["code"] == "invalid_grant"
    # The legitimate (newest) token is revoked too: theft detected, family killed.
    assert (await _refresh(client, second["refresh_token"])).status_code == 401


async def test_other_families_survive_reuse_detection(
    client: httpx.AsyncClient, make_account: AccountFactory
) -> None:
    account = await make_account()
    laptop, phone = await login(client, account), await login(client, account)
    await _refresh(client, laptop["refresh_token"])
    await _refresh(client, laptop["refresh_token"])  # reuse -> laptop family revoked
    assert (await _refresh(client, phone["refresh_token"])).status_code == 200


async def test_concurrent_refresh_of_same_token_succeeds_at_most_once(
    client: httpx.AsyncClient, make_account: AccountFactory
) -> None:
    account = await make_account()
    tokens = await login(client, account)
    results = await asyncio.gather(*(_refresh(client, tokens["refresh_token"]) for _ in range(3)))
    statuses = sorted(r.status_code for r in results)
    assert statuses == [200, 401, 401]


@pytest.mark.parametrize("token", ["hrt_" + "A" * 43, "not-a-refresh-token-at-all"])
async def test_unknown_or_malformed_refresh_token(client: httpx.AsyncClient, token: str) -> None:
    response = await _refresh(client, token)
    assert response.status_code == 401
    assert response.json()["code"] == "invalid_grant"


async def _insert_token(
    engine: AsyncEngine, user_id: uuid.UUID, org_id: uuid.UUID, **overrides: object
) -> str:
    token = new_refresh_token()
    now = datetime.now(UTC)
    values: dict[str, object] = {
        "user_id": user_id,
        "org_id": org_id,
        "family_id": uuid.uuid4(),
        "token_hash": hash_secret(token),
        "audience": "hr-api",
        "expires_at": now + timedelta(days=1),
    }
    values.update(overrides)
    async with engine.begin() as conn:
        await conn.execute(insert(RefreshToken).values(**values))
    return token


async def test_mcp_refresh_token_rejected_by_api_refresh(
    client: httpx.AsyncClient, make_account: AccountFactory, setup_engine: AsyncEngine
) -> None:
    account = await make_account()
    token = await _insert_token(
        setup_engine,
        account.user_id,
        account.org_id,
        audience="http://127.0.0.1:8001/mcp",
        client_id="hr-mcp-cli",
        scope="employee:read",
    )
    assert (await _refresh(client, token)).status_code == 401


async def test_expired_refresh_token_rejected(
    client: httpx.AsyncClient, make_account: AccountFactory, setup_engine: AsyncEngine
) -> None:
    account = await make_account()
    past = datetime.now(UTC) - timedelta(days=2)
    async with setup_engine.begin() as conn:
        # created_at must precede expires_at (CHECK constraint): backdate both.
        token = new_refresh_token()
        await conn.execute(
            insert(RefreshToken).values(
                user_id=account.user_id,
                org_id=account.org_id,
                family_id=uuid.uuid4(),
                token_hash=hash_secret(token),
                audience="hr-api",
                created_at=past,
                expires_at=past + timedelta(hours=1),
            )
        )
    assert (await _refresh(client, token)).status_code == 401


async def test_disabled_user_cannot_refresh_and_family_is_revoked(
    client: httpx.AsyncClient, make_account: AccountFactory, setup_engine: AsyncEngine
) -> None:
    account = await make_account()
    tokens = await login(client, account)
    await set_active(setup_engine, account.user_id, False)
    assert (await _refresh(client, tokens["refresh_token"])).status_code == 401
    async with setup_engine.connect() as conn:
        live = (
            await conn.execute(
                text(
                    "SELECT count(*) FROM refresh_tokens WHERE user_id = :u AND revoked_at IS NULL"
                ),
                {"u": account.user_id},
            )
        ).scalar_one()
    assert live == 0
