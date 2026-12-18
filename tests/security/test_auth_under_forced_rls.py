"""Phase 7 readiness: the Phase 3 auth flows work with RLS ENABLED and FORCED.

Runs against a dedicated database where every tenant table has FORCE ROW LEVEL
SECURITY. Any code path that forgets to set the tenant context would see zero rows
and fail here, long before Phase 7 turns RLS on for real.
"""

from __future__ import annotations

from collections.abc import AsyncIterator

import httpx
import pytest
from sqlalchemy import text
from sqlalchemy.ext.asyncio import AsyncEngine, create_async_engine
from sqlalchemy.pool import NullPool

from app.main import create_app
from core.config import Settings
from database.models import TENANT_TABLES
from tests.support.accounts import Account, create_account, create_org
from tests.support.app_fixtures import ISSUER, bearer
from tests.support.db import PgServer, create_database, run_alembic

pytestmark = [pytest.mark.integration, pytest.mark.security]

RLS_DB = "hr_rls_forced"


@pytest.fixture(scope="module")
async def rls_world(
    pg_server: PgServer,
) -> AsyncIterator[tuple[AsyncEngine, Account, Account, Account]]:
    await create_database(pg_server, RLS_DB)
    run_alembic(pg_server.owner_url(RLS_DB), "upgrade", "head")
    owner = create_async_engine(pg_server.owner_url(RLS_DB), poolclass=NullPool)
    org_a, org_b = await create_org(owner), await create_org(owner)
    admin = await create_account(owner, org_a, roles=("employee", "admin"))
    employee = await create_account(owner, org_a)
    outsider = await create_account(owner, org_b)
    async with owner.begin() as conn:
        for table in TENANT_TABLES:
            await conn.execute(text(f"ALTER TABLE {table} ENABLE ROW LEVEL SECURITY"))
            await conn.execute(text(f"ALTER TABLE {table} FORCE ROW LEVEL SECURITY"))
    yield owner, admin, employee, outsider
    await owner.dispose()


@pytest.fixture
async def rls_client(
    api_settings: Settings, pg_server: PgServer, rls_world: object
) -> AsyncIterator[httpx.AsyncClient]:
    settings = api_settings.model_copy(
        update={
            "database_url": api_settings.database_url.__class__(
                pg_server.app_url(RLS_DB).render_as_string(hide_password=False)
            )
        }
    )
    application = create_app(settings)
    async with application.router.lifespan_context(application):
        transport = httpx.ASGITransport(app=application)
        async with httpx.AsyncClient(transport=transport, base_url=ISSUER) as client:
            yield client


async def test_rls_is_really_forced(
    rls_world: tuple[AsyncEngine, Account, Account, Account],
) -> None:
    owner = rls_world[0]
    async with owner.connect() as conn:
        # Even the table OWNER sees nothing without a tenant context.
        assert (await conn.execute(text("SELECT count(*) FROM users"))).scalar_one() == 0


async def test_full_auth_flow_under_forced_rls(
    rls_client: httpx.AsyncClient, rls_world: tuple[AsyncEngine, Account, Account, Account]
) -> None:
    _, admin, employee, outsider = rls_world

    login = await rls_client.post(
        "/api/v1/auth/login", json={"username": admin.username, "password": admin.password}
    )
    assert login.status_code == 200, login.text
    tokens = login.json()
    headers = bearer(tokens["access_token"])

    me = await rls_client.get("/api/v1/auth/me", headers=headers)
    assert me.status_code == 200
    assert me.json()["employee_id"] == str(admin.employee_id)

    refreshed = await rls_client.post(
        "/api/v1/auth/refresh", json={"refresh_token": tokens["refresh_token"]}
    )
    assert refreshed.status_code == 200
    headers = bearer(refreshed.json()["access_token"])

    created = await rls_client.post(
        "/api/v1/admin/users",
        json={
            "username": "rls.created.user",
            "email": "rls.created.user@example.com",
            "password": "Forced-RLS-Passphrase-1",
        },
        headers=headers,
    )
    assert created.status_code == 201, created.text

    listing = await rls_client.get("/api/v1/admin/users", headers=headers)
    usernames = {u["username"] for u in listing.json()["items"]}
    assert {admin.username, employee.username, "rls.created.user"} <= usernames
    assert outsider.username not in usernames

    cross = await rls_client.get(f"/api/v1/admin/users/{outsider.user_id}", headers=headers)
    assert cross.status_code == 404

    disabled = await rls_client.post(
        f"/api/v1/admin/users/{employee.user_id}/disable", headers=headers
    )
    assert disabled.status_code == 200
    assert disabled.json()["is_active"] is False
