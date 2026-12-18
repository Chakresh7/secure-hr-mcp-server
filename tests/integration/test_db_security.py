"""Database-level security: least-privilege runtime role, append-only audit,
login lookup under FORCE RLS, tenant policies, transaction-local tenant context.
"""

from __future__ import annotations

import uuid

import pytest
from sqlalchemy import text
from sqlalchemy.ext.asyncio import AsyncConnection, AsyncEngine

from database.models import TENANT_TABLES
from database.session import set_tenant_context
from domain.policies.permissions import ROLE_MATRIX, Permission
from tests.support.factories import make_department, make_employee, make_org, make_user
from tests.support.sql import INSUFFICIENT_PRIVILEGE, as_role, expect_sqlstate, scalar

pytestmark = [pytest.mark.integration, pytest.mark.security]


async def test_role_attributes(db: AsyncConnection) -> None:
    rows = (
        await db.execute(
            text(
                "SELECT rolname, rolsuper, rolbypassrls, rolcanlogin, rolcreaterole, rolcreatedb "
                "FROM pg_roles WHERE rolname IN ('hr_app', 'hr_owner', 'hr_auth')"
            )
        )
    ).all()
    roles = {r.rolname: r for r in rows}
    assert set(roles) == {"hr_app", "hr_owner", "hr_auth"}
    for role in roles.values():
        assert not role.rolsuper
        assert not role.rolbypassrls
        assert not role.rolcreaterole
        assert not role.rolcreatedb
    assert not roles["hr_auth"].rolcanlogin
    # The runtime role owns nothing, so RLS will always bind it.
    owned = await scalar(
        db,
        "SELECT count(*) FROM pg_class c JOIN pg_roles r ON r.oid = c.relowner "
        "WHERE r.rolname = 'hr_app'",
    )
    assert owned == 0


async def test_owner_can_assume_but_does_not_inherit_auth_role(db: AsyncConnection) -> None:
    """hr_owner must not inherit hr_auth's cross-tenant users policy (FORCE RLS)."""
    assert await scalar(db, "SELECT pg_has_role('hr_owner', 'hr_auth', 'MEMBER')")
    assert not await scalar(db, "SELECT pg_has_role('hr_owner', 'hr_auth', 'USAGE')")


@pytest.mark.parametrize(
    "statement",
    [
        "CREATE TABLE evil (id int)",
        "UPDATE audit_logs SET action = 'tampered'",
        "DELETE FROM audit_logs",
        "TRUNCATE audit_logs",
        "DELETE FROM employees",
        "DELETE FROM users",
        "UPDATE users SET org_id = gen_random_uuid()",
        "UPDATE employees SET org_id = gen_random_uuid()",
        "UPDATE leave_requests SET employee_id = gen_random_uuid()",
        "INSERT INTO organizations (name, slug) VALUES ('Evil Org', 'evil')",
        "UPDATE role_permissions SET permission_id = permission_id",
        "INSERT INTO permissions (name, description) VALUES ('evil:all', 'x')",
        "UPDATE oauth_clients SET is_active = true",
        "SELECT * FROM pg_authid",
    ],
)
async def test_runtime_role_is_least_privilege(db: AsyncConnection, statement: str) -> None:
    await as_role(db, "hr_app")
    await expect_sqlstate(db, INSUFFICIENT_PRIVILEGE, statement)


@pytest.mark.parametrize("target", ["hr_auth", "hr_owner"])
async def test_runtime_role_cannot_assume_other_roles(
    app_engine: AsyncEngine, db: AsyncConnection, target: str
) -> None:
    # SET ROLE is checked against the *session* user, so this must use a real hr_app login.
    async with app_engine.connect() as conn:
        await expect_sqlstate(conn, INSUFFICIENT_PRIVILEGE, f"SET ROLE {target}")
    assert not await scalar(db, f"SELECT pg_has_role('hr_app', '{target}', 'MEMBER')")


async def test_audit_log_is_append_only_for_runtime_role(db: AsyncConnection) -> None:
    await as_role(db, "hr_app")
    await db.execute(
        text("INSERT INTO audit_logs (action, outcome) VALUES ('test.event', 'allowed')")
    )
    # Unattributed (org_id NULL) events are invisible to the runtime role (RLS).
    assert await scalar(db, "SELECT count(*) FROM audit_logs WHERE action = 'test.event'") == 0
    await expect_sqlstate(db, INSUFFICIENT_PRIVILEGE, "UPDATE audit_logs SET reason = 'x'")
    await expect_sqlstate(db, INSUFFICIENT_PRIVILEGE, "DELETE FROM audit_logs")
    await db.execute(text("RESET ROLE"))
    assert await scalar(db, "SELECT count(*) FROM audit_logs WHERE action = 'test.event'") == 1


async def test_login_lookup_returns_only_login_columns(db: AsyncConnection) -> None:
    org = await make_org(db)
    await make_user(db, org, username="login.person", email="login.person@example.test")
    await as_role(db, "hr_app")

    by_username = (
        (await db.execute(text("SELECT * FROM authn.lookup_login('LOGIN.PERSON')")))
        .mappings()
        .all()
    )
    by_email = (
        (await db.execute(text("SELECT * FROM authn.lookup_login('Login.Person@Example.test')")))
        .mappings()
        .all()
    )
    missing = (await db.execute(text("SELECT * FROM authn.lookup_login('nobody')"))).all()

    assert len(by_username) == 1
    assert by_username == by_email
    assert set(by_username[0]) == {"id", "org_id", "password_hash", "is_active", "token_version"}
    assert missing == []


async def test_login_lookup_works_under_forced_rls_while_tables_stay_hidden(
    db: AsyncConnection,
) -> None:
    """Phase 7 compatibility proof: enable + FORCE RLS (rolled back after the test)."""
    org_a, org_b = await make_org(db), await make_org(db)
    await make_user(db, org_a, username="tenant.a")
    await make_user(db, org_b, username="tenant.b")
    for table in TENANT_TABLES:
        await db.execute(text(f"ALTER TABLE {table} ENABLE ROW LEVEL SECURITY"))
        await db.execute(text(f"ALTER TABLE {table} FORCE ROW LEVEL SECURITY"))

    await as_role(db, "hr_app")
    # No tenant context: fail closed (zero rows, no error).
    assert await scalar(db, "SELECT count(*) FROM users") == 0
    # ...but login still works through the SECURITY DEFINER function.
    assert await scalar(db, "SELECT count(*) FROM authn.lookup_login('tenant.a')") == 1

    await set_tenant_context(db, org_id=org_a)
    usernames = (await db.execute(text("SELECT username FROM users"))).scalars().all()
    assert usernames == ["tenant.a"]

    # Writing a row for another tenant violates the WITH CHECK clause.
    await expect_sqlstate(
        db,
        INSUFFICIENT_PRIVILEGE,
        "INSERT INTO users (org_id, username, email, password_hash) "
        "VALUES (:org, 'sneaky', 'sneaky@example.test', repeat('x', 32))",
        {"org": org_b},
    )

    # Empty tenant value (what a reset custom GUC reads as) also fails closed.
    await db.execute(text("SELECT set_config('app.org_id', '', true)"))
    assert await scalar(db, "SELECT count(*) FROM users") == 0


async def test_tenant_policies_exist_on_all_tenant_tables(db: AsyncConnection) -> None:
    rows = (
        await db.execute(
            text("SELECT tablename, policyname FROM pg_policies WHERE schemaname = 'public'")
        )
    ).all()
    policies = {(r.tablename, r.policyname) for r in rows}
    for table in TENANT_TABLES:
        assert (table, "tenant_isolation") in policies
    assert ("users", "users_auth_lookup") in policies


async def test_tenant_context_does_not_bleed_across_pooled_transactions(
    app_engine: AsyncEngine, pg_server: object
) -> None:
    org = uuid.uuid4()
    async with app_engine.connect() as conn:
        async with conn.begin():
            await set_tenant_context(conn, org_id=org)
            assert await scalar(conn, "SELECT current_setting('app.org_id', true)") == str(org)
        async with conn.begin():
            value = await scalar(conn, "SELECT current_setting('app.org_id', true)")
            assert value in (None, "")


async def test_reference_data_matches_code(db: AsyncConnection) -> None:
    rows = (
        await db.execute(
            text(
                "SELECT r.name AS role, p.name AS permission FROM role_permissions rp "
                "JOIN roles r ON r.id = rp.role_id JOIN permissions p ON p.id = rp.permission_id"
            )
        )
    ).all()
    db_matrix: dict[str, set[str]] = {}
    for row in rows:
        db_matrix.setdefault(row.role, set()).add(row.permission)

    assert db_matrix == {
        role.value: {p.value for p in perms} for role, perms in ROLE_MATRIX.items()
    }
    db_permissions = set((await db.execute(text("SELECT name FROM permissions"))).scalars())
    assert db_permissions == {p.value for p in Permission}


async def test_mcp_cli_client_is_public_pkce_loopback(db: AsyncConnection) -> None:
    row = (
        (await db.execute(text("SELECT * FROM oauth_clients WHERE client_id = 'hr-mcp-cli'")))
        .mappings()
        .one()
    )
    assert row["is_public"] and row["is_active"]
    assert row["redirect_uris"] == ["http://127.0.0.1/callback"]
    assert set(row["allowed_scopes"]) == {p.value for p in Permission}


async def test_runtime_can_update_only_mutable_employee_columns(db: AsyncConnection) -> None:
    org = await make_org(db)
    employee = await make_employee(db, org, await make_department(db, org))
    await as_role(db, "hr_app")
    await db.execute(
        text("UPDATE employees SET designation = 'Lead' WHERE id = :id"), {"id": employee}
    )
    await expect_sqlstate(
        db,
        INSUFFICIENT_PRIVILEGE,
        "UPDATE employees SET id = gen_random_uuid() WHERE id = :id",
        {"id": employee},
    )


async def test_runtime_role_has_a_statement_timeout(app_engine: AsyncEngine) -> None:
    """Phase 9 (T-D2): every hr_app session is capped at 5 s per statement."""
    async with app_engine.connect() as conn:
        assert await conn.scalar(text("SHOW statement_timeout")) == "5s"
