"""Shared fixtures.

Integration tests run against a real PostgreSQL 16 container (testcontainers) with
the production role model bootstrapped and all migrations applied. If Docker is not
available, integration tests ERROR rather than skip: security proofs must never be
silently skipped.
"""

from __future__ import annotations

import logging
from collections.abc import AsyncIterator, Iterator

import pytest
from sqlalchemy.ext.asyncio import AsyncConnection, AsyncEngine, create_async_engine
from sqlalchemy.pool import NullPool
from testcontainers.community.postgres import PostgresContainer

from tests.support.db import PgServer, bootstrap_roles, new_server, run_alembic
from tests.support.guards import assert_real_authorization
from tests.support.leak_scan import LeakCollector

pytest_plugins = ["tests.support.app_fixtures", "tests.support.live_stack"]

MAIN_DB = "hr_test"
_LEAKS = LeakCollector()


def pytest_configure(config: pytest.Config) -> None:
    """Phase 9: scan every log record of the session for secrets."""
    logging.getLogger().addHandler(_LEAKS)


def pytest_sessionfinish(session: pytest.Session, exitstatus: int) -> None:
    if _LEAKS.hits:
        reporter = session.config.pluginmanager.get_plugin("terminalreporter")
        if reporter is not None:
            reporter.section("SECRET LEAKS IN LOGS", sep="!", red=True)
            for hit in _LEAKS.hits[:50]:
                reporter.line(hit, red=True)
        session.exitstatus = pytest.ExitCode.TESTS_FAILED


POSTGRES_IMAGE = "postgres:16-alpine"


@pytest.fixture(scope="session")
def _pg_container() -> Iterator[PostgresContainer]:
    with PostgresContainer(POSTGRES_IMAGE, dbname=MAIN_DB, driver="asyncpg") as container:
        yield container


@pytest.fixture(scope="session")
async def pg_server(_pg_container: PostgresContainer) -> PgServer:
    server = new_server(
        _pg_container.get_container_host_ip(),
        int(_pg_container.get_exposed_port(5432)),
        _pg_container.username,
        _pg_container.password,
    )
    await bootstrap_roles(server, MAIN_DB)
    run_alembic(server.owner_url(MAIN_DB), "upgrade", "head")
    return server


@pytest.fixture(scope="session")
async def super_engine(pg_server: PgServer) -> AsyncIterator[AsyncEngine]:
    engine = create_async_engine(pg_server.superuser_url(MAIN_DB), poolclass=NullPool)
    yield engine
    await engine.dispose()


@pytest.fixture(scope="session")
async def app_engine(pg_server: PgServer) -> AsyncIterator[AsyncEngine]:
    """Runtime role (hr_app) with a single pooled connection (to test GUC bleed)."""
    engine = create_async_engine(pg_server.app_url(MAIN_DB), pool_size=1, max_overflow=0)
    yield engine
    await engine.dispose()


@pytest.fixture
async def db(super_engine: AsyncEngine) -> AsyncIterator[AsyncConnection]:
    """Superuser connection inside a transaction that is always rolled back.

    Tests switch identity with ``SET LOCAL ROLE`` (see tests.support.sql.as_role),
    so setup and assertions under different roles share one isolated transaction.
    """
    async with super_engine.connect() as conn:
        transaction = await conn.begin()
        try:
            yield conn
        finally:
            await transaction.rollback()


@pytest.fixture(autouse=True)
def _security_tests_use_real_authorization(request: pytest.FixtureRequest) -> Iterator[None]:
    """R-02 mock guard: any `security`-marked test fails if the policy engine or a
    repository is patched, before or after the test body."""
    if request.node.get_closest_marker("security") is None:
        yield
        return
    assert_real_authorization()
    yield
    assert_real_authorization()
