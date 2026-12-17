"""Bootstrap admin script: creates a working admin, refuses bad input."""

from __future__ import annotations

import uuid

import httpx
import pytest
from sqlalchemy.ext.asyncio import AsyncEngine

from core.passwords import PasswordPolicyError
from scripts.create_admin import create_admin
from tests.support.accounts import FAST_HASHER, Org
from tests.support.app_fixtures import bearer

pytestmark = pytest.mark.integration

PASSWORD = "Bootstrap-Admin-Passphrase-3"


async def test_created_admin_can_log_in_with_admin_permissions(
    owner_engine: AsyncEngine, org_a: Org, client: httpx.AsyncClient
) -> None:
    username = f"boot.{uuid.uuid4().hex[:8]}"
    async with owner_engine.begin() as conn:
        await create_admin(
            conn,
            org_slug=org_a.slug,
            username=username,
            email=f"{username}@example.com",
            password=PASSWORD,
            hasher=FAST_HASHER,
        )
    tokens = (
        await client.post("/api/v1/auth/login", json={"username": username, "password": PASSWORD})
    ).json()
    me = (await client.get("/api/v1/auth/me", headers=bearer(tokens["access_token"]))).json()
    assert me["roles"] == ["admin", "employee"]
    assert "user:manage" in me["permissions"]
    assert me["org_id"] == str(org_a.id)


async def test_rejects_unknown_org_and_weak_password(owner_engine: AsyncEngine, org_a: Org) -> None:
    async with owner_engine.connect() as conn:
        with pytest.raises(LookupError):
            await create_admin(
                conn,
                org_slug="no-such-org",
                username="x.admin",
                email="x.admin@example.com",
                password=PASSWORD,
                hasher=FAST_HASHER,
            )
        with pytest.raises(PasswordPolicyError):
            await create_admin(
                conn,
                org_slug=org_a.slug,
                username="y.admin",
                email="y.admin@example.com",
                password="weak",
                hasher=FAST_HASHER,
            )
        await conn.rollback()
