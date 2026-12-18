"""Startup catalogue check and the role-change migration helper under forced RLS."""

from __future__ import annotations

import pytest
from sqlalchemy import text
from sqlalchemy.ext.asyncio import AsyncConnection, create_async_engine
from sqlalchemy.pool import NullPool

from app.main import create_app
from core.config import Settings
from database.migration_helpers import bump_token_version_for_role_sql
from database.models import TENANT_TABLES
from domain.policies.catalog import CatalogDriftError
from tests.support.db import PgServer, create_database, run_alembic
from tests.support.factories import make_org, make_user
from tests.support.sql import as_role, scalar

pytestmark = pytest.mark.integration

DRIFT_DB = "hr_catalog_drift"


@pytest.mark.parametrize(
    "drift_sql",
    [
        "INSERT INTO permissions (name, description) VALUES ('payroll:read_all', 'rogue')",
        "INSERT INTO role_permissions (role_id, permission_id) SELECT r.id, p.id FROM roles r, "
        "permissions p WHERE r.name = 'employee' AND p.name = 'audit:read'",
        "INSERT INTO roles (name, description) VALUES ('superuser', 'rogue')",
        "DELETE FROM permissions WHERE name = 'audit:read'",
    ],
)
async def test_app_refuses_to_start_on_catalog_drift(
    pg_server: PgServer, api_settings: Settings, drift_sql: str
) -> None:
    database = f"{DRIFT_DB}_{abs(hash(drift_sql)) % 10_000}"
    await create_database(pg_server, database)
    run_alembic(pg_server.owner_url(database), "upgrade", "head")
    owner = create_async_engine(pg_server.owner_url(database), poolclass=NullPool)
    async with owner.begin() as conn:
        await conn.execute(text(drift_sql))
    await owner.dispose()

    settings = api_settings.model_copy(
        update={
            "database_url": api_settings.database_url.__class__(
                pg_server.app_url(database).render_as_string(hide_password=False)
            )
        }
    )
    app = create_app(settings)
    with pytest.raises(CatalogDriftError):
        async with app.router.lifespan_context(app):
            pass


async def test_bump_helper_works_for_owner_under_forced_rls(db: AsyncConnection) -> None:
    """The helper must work when FORCE RLS binds the migration role (Phase 7)."""
    org_a, org_b = await make_org(db), await make_org(db)
    holder_a, holder_b = await make_user(db, org_a), await make_user(db, org_b)
    other = await make_user(db, org_a)
    await db.execute(
        text(
            "INSERT INTO user_roles (user_id, role_id) SELECT u, (SELECT id FROM roles "
            "WHERE name = 'hr') FROM unnest(CAST(:users AS uuid[])) AS u"
        ),
        {"users": [holder_a, holder_b]},
    )
    for table in TENANT_TABLES:
        await db.execute(text(f"ALTER TABLE {table} ENABLE ROW LEVEL SECURITY"))
        await db.execute(text(f"ALTER TABLE {table} FORCE ROW LEVEL SECURITY"))

    await as_role(db, "hr_owner")
    await db.execute(text(bump_token_version_for_role_sql("hr")))
    await db.execute(text("RESET ROLE"))

    versions = dict(
        (
            await db.execute(
                text("SELECT id, token_version FROM users WHERE id IN (:a, :b, :o)"),
                {"a": holder_a, "b": holder_b, "o": other},
            )
        ).all()
    )
    assert versions == {holder_a: 1, holder_b: 1, other: 0}
    assert await scalar(db, "SELECT current_setting('app.org_id', true)") in ("", None)
