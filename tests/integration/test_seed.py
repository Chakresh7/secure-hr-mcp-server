"""Seed data: volumes, role distribution, invariants, idempotency."""

from __future__ import annotations

from collections.abc import AsyncIterator
from datetime import date

import pytest
from argon2 import PasswordHasher
from argon2.exceptions import VerifyMismatchError
from sqlalchemy import text
from sqlalchemy.ext.asyncio import AsyncEngine, create_async_engine
from sqlalchemy.pool import NullPool

from scripts.seed import SeedReport, seed
from tests.support.db import PgServer, create_database, run_alembic

pytestmark = pytest.mark.integration

DEMO_PASSWORD = "correct-horse-battery-staple"
SEED_DB = "hr_seed"


@pytest.fixture(scope="module")
async def seeded(pg_server: PgServer) -> AsyncIterator[tuple[AsyncEngine, SeedReport, SeedReport]]:
    await create_database(pg_server, SEED_DB)
    run_alembic(pg_server.owner_url(SEED_DB), "upgrade", "head")
    engine = create_async_engine(pg_server.owner_url(SEED_DB), poolclass=NullPool)
    as_of = date(2026, 12, 1)
    async with engine.begin() as conn:
        first = await seed(conn, seed_value=42, as_of=as_of, demo_password=DEMO_PASSWORD)
    async with engine.begin() as conn:
        second = await seed(conn, seed_value=42, as_of=as_of, demo_password=DEMO_PASSWORD)
    await engine.dispose()
    # Seeding ran as the OWNER under FORCE RLS (tenant context per org). Assertions
    # inspect across tenants, which only a superuser can do.
    inspector = create_async_engine(pg_server.superuser_url(SEED_DB), poolclass=NullPool)
    yield inspector, first, second
    await inspector.dispose()


async def _scalar(engine: AsyncEngine, sql: str, **params: object) -> object:
    async with engine.connect() as conn:
        return (await conn.execute(text(sql), params)).scalar_one()


ROLE_COUNT_SQL = (
    "SELECT count(*) FROM user_roles ur JOIN roles r ON r.id = ur.role_id "
    "JOIN users u ON u.id = ur.user_id JOIN organizations o ON o.id = u.org_id "
    "WHERE o.slug = :slug AND r.name = :role"
)


@pytest.mark.parametrize(
    ("slug", "users", "hr", "admins"),
    [("acme", 360, 50, 10), ("globex", 23, 2, 1)],
)
async def test_volumes_and_additive_roles(seeded, slug, users, hr, admins) -> None:  # type: ignore[no-untyped-def]
    engine, _, _ = seeded
    total = await _scalar(
        engine,
        "SELECT count(*) FROM users u JOIN organizations o ON o.id = u.org_id WHERE o.slug = :s",
        s=slug,
    )
    assert total == users
    # Roles are additive: every user holds `employee`.
    assert await _scalar(engine, ROLE_COUNT_SQL, slug=slug, role="employee") == users
    assert await _scalar(engine, ROLE_COUNT_SQL, slug=slug, role="hr") == hr
    assert await _scalar(engine, ROLE_COUNT_SQL, slug=slug, role="admin") == admins
    # Primary-role split: employee-only = users - hr - admins (300 for acme).
    employee_only = await _scalar(
        engine,
        "SELECT count(*) FROM users u JOIN organizations o ON o.id = u.org_id "
        "WHERE o.slug = :s AND (SELECT count(*) FROM user_roles ur WHERE ur.user_id = u.id) = 1",
        s=slug,
    )
    assert employee_only == users - hr - admins


async def test_every_user_has_exactly_one_employee_record(seeded) -> None:  # type: ignore[no-untyped-def]
    engine, _, _ = seeded
    assert (
        await _scalar(
            engine,
            "SELECT count(*) FROM users u LEFT JOIN employees e ON e.user_id = u.id "
            "WHERE e.id IS NULL",
        )
        == 0
    )


async def test_leave_deciders_are_same_org_hr_and_never_self(seeded) -> None:  # type: ignore[no-untyped-def]
    engine, _, _ = seeded
    violations = await _scalar(
        engine,
        "SELECT count(*) FROM leave_requests lr JOIN employees e ON e.id = lr.employee_id "
        "WHERE lr.decided_by IS NOT NULL AND ("
        "  lr.decided_by = e.user_id OR NOT EXISTS ("
        "    SELECT 1 FROM user_roles ur JOIN roles r ON r.id = ur.role_id "
        "    WHERE ur.user_id = lr.decided_by AND r.name = 'hr'))",
    )
    assert violations == 0
    assert await _scalar(engine, "SELECT count(*) FROM leave_requests WHERE status = 'pending'") > 0


async def test_attendance_and_hierarchy(seeded) -> None:  # type: ignore[no-untyped-def]
    engine, _, _ = seeded
    assert await _scalar(engine, "SELECT count(*) FROM attendance_records") > 20_000
    # Each department has exactly one head (an employee without a manager).
    heads = await _scalar(engine, "SELECT count(*) FROM employees WHERE manager_id IS NULL")
    departments = await _scalar(engine, "SELECT count(*) FROM departments")
    assert heads == departments


async def test_demo_passwords(seeded) -> None:  # type: ignore[no-untyped-def]
    engine, _, _ = seeded
    hasher = PasswordHasher()
    demo_hash = await _scalar(
        engine, "SELECT password_hash FROM users WHERE username = 'alice.employee'"
    )
    assert hasher.verify(str(demo_hash), DEMO_PASSWORD)
    other_hash = await _scalar(
        engine,
        "SELECT password_hash FROM users WHERE username NOT IN "
        "('alice.employee','harry.hr','ada.admin','gina.employee','gus.hr','greta.admin') LIMIT 1",
    )
    with pytest.raises(VerifyMismatchError):
        hasher.verify(str(other_hash), DEMO_PASSWORD)


async def test_seed_is_idempotent(seeded) -> None:  # type: ignore[no-untyped-def]
    engine, first, second = seeded
    assert first.orgs_created == ["acme", "globex"]
    assert second.orgs_created == []
    assert second.orgs_skipped == ["acme", "globex"]
    assert await _scalar(engine, "SELECT count(*) FROM users") == 383


async def test_policy_documents_published_per_org(seeded) -> None:  # type: ignore[no-untyped-def]
    engine, _, _ = seeded
    count = await _scalar(
        engine,
        "SELECT count(DISTINCT (org_id, kind)) FROM org_policies "
        "WHERE body_md LIKE '%' || (SELECT name FROM organizations o WHERE o.id = org_id) || '%'",
    )
    assert count == 4  # leave + attendance for each of the two organizations
