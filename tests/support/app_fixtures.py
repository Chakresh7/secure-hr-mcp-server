"""FastAPI test fixtures: real app, real hr_app runtime role, real PostgreSQL."""

from __future__ import annotations

from collections.abc import AsyncIterator, Awaitable, Callable
from typing import Any

import httpx
import pytest
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import ec
from fastapi import FastAPI
from pydantic import SecretStr
from sqlalchemy import text
from sqlalchemy.ext.asyncio import AsyncEngine, create_async_engine
from sqlalchemy.pool import NullPool

from app.main import create_app
from core.config import Environment, Settings
from tests.conftest import MAIN_DB
from tests.support.accounts import Account, Org, create_account, create_org
from tests.support.db import PgServer
from tests.support.leak_scan import scan_rows

ISSUER = "http://testserver"


@pytest.fixture(scope="session")
def signing_key() -> ec.EllipticCurvePrivateKey:
    return ec.generate_private_key(ec.SECP256R1())


@pytest.fixture(scope="session")
def api_settings(pg_server: PgServer, signing_key: ec.EllipticCurvePrivateKey) -> Settings:
    pem = signing_key.private_bytes(
        serialization.Encoding.PEM,
        serialization.PrivateFormat.PKCS8,
        serialization.NoEncryption(),
    ).decode()
    return Settings(
        _env_file=None,  # type: ignore[call-arg]
        environment=Environment.TEST,
        database_url=SecretStr(pg_server.app_url(MAIN_DB).render_as_string(hide_password=False)),
        migrations_database_url=SecretStr(
            pg_server.owner_url(MAIN_DB).render_as_string(hide_password=False)
        ),
        jwt_private_key_pem=SecretStr(pem),
        oauth_issuer=ISSUER,
        password_hash_time_cost=1,
        password_hash_memory_kib=8192,
        password_hash_parallelism=1,
        db_pool_size=5,
    )


@pytest.fixture(scope="session")
async def setup_engine(pg_server: PgServer) -> AsyncIterator[AsyncEngine]:
    """Privileged engine for test SETUP and INSPECTION only (superuser: bypasses RLS).

    Under FORCE ROW LEVEL SECURITY even the schema owner sees nothing without a
    tenant context, by design. Application code never uses this role."""
    engine = create_async_engine(pg_server.superuser_url(MAIN_DB), poolclass=NullPool)
    yield engine
    try:
        # Phase 9: no audit row written during the whole session may contain a
        # secret (token shapes, test passwords).
        async with engine.connect() as conn:
            rows = [
                dict(r) for r in (await conn.execute(text("SELECT * FROM audit_logs"))).mappings()
            ]
        leaks = scan_rows(rows)
        assert not leaks, f"secrets found in audit rows: {leaks[:20]}"
    finally:
        await engine.dispose()


@pytest.fixture(scope="session")
async def org_a(setup_engine: AsyncEngine) -> Org:
    return await create_org(setup_engine)


@pytest.fixture(scope="session")
async def org_b(setup_engine: AsyncEngine) -> Org:
    return await create_org(setup_engine)


@pytest.fixture
async def app(api_settings: Settings) -> AsyncIterator[FastAPI]:
    """Fresh app per test: rate-limit state never leaks between tests."""
    application = create_app(api_settings)
    async with application.router.lifespan_context(application):
        yield application


@pytest.fixture
async def client(app: FastAPI) -> AsyncIterator[httpx.AsyncClient]:
    transport = httpx.ASGITransport(app=app)
    async with httpx.AsyncClient(transport=transport, base_url=ISSUER) as http:
        yield http


AccountFactory = Callable[..., Awaitable[Account]]


@pytest.fixture
def make_account(setup_engine: AsyncEngine, org_a: Org) -> AccountFactory:
    async def factory(*, org: Org | None = None, **kwargs: Any) -> Account:
        return await create_account(setup_engine, org or org_a, **kwargs)

    return factory


async def login(client: httpx.AsyncClient, account: Account) -> dict[str, Any]:
    response = await client.post(
        "/api/v1/auth/login", json={"username": account.username, "password": account.password}
    )
    assert response.status_code == 200, response.text
    body: dict[str, Any] = response.json()
    return body


def bearer(token: str) -> dict[str, str]:
    return {"Authorization": f"Bearer {token}"}
