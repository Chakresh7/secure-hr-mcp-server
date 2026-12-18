"""Least-privilege grants, login lookup function, RLS policy scaffold.

* hr_app gets table-level DML only where needed, and column-level UPDATE so that
  id/org_id (and ownership columns) are immutable at the database level.
* audit_logs is append-only for hr_app (INSERT + SELECT).
* authn.lookup_login() is SECURITY DEFINER, owned by NOLOGIN role hr_auth, so
  login works before the tenant is known without giving hr_app BYPASSRLS (ADR-11).
* Tenant isolation policies are CREATED here but stay inert: RLS is ENABLEd and
  FORCEd in Phase 7 (migration 0006). Policies use NULLIF(...) so a missing tenant
  context yields zero rows (fail closed) instead of a cast error.

Revision ID: 0004
Revises: 0003
Create Date: 2026-12-18
"""

from collections.abc import Sequence

from alembic import op

revision: str = "0004"
down_revision: str | None = "0003"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None

APP = "hr_app"
AUTH = "hr_auth"
TENANT = "NULLIF(current_setting('app.org_id', true), '')::uuid"

TENANT_TABLES = ("users", "departments", "employees", "attendance_records", "leave_requests")
REFERENCE_TABLES = ("organizations", "roles", "permissions", "role_permissions", "leave_types")

# Table-level privileges (UPDATE handled separately per column below).
TABLE_GRANTS: dict[str, str] = {
    "users": "SELECT, INSERT",
    "user_roles": "SELECT, INSERT, DELETE",
    "departments": "SELECT, INSERT, DELETE",
    "employees": "SELECT, INSERT",
    "attendance_records": "SELECT, INSERT",
    "leave_requests": "SELECT, INSERT",
    "refresh_tokens": "SELECT, INSERT, UPDATE, DELETE",
    "oauth_clients": "SELECT",
    "oauth_authorization_codes": "SELECT, INSERT, UPDATE, DELETE",
    "audit_logs": "SELECT, INSERT",
}

# Column-level UPDATE: everything mutable; never id, org_id or ownership links.
COLUMN_UPDATE_GRANTS: dict[str, tuple[str, ...]] = {
    "users": (
        "username",
        "email",
        "password_hash",
        "is_active",
        "token_version",
        "last_login_at",
        "updated_at",
    ),
    "departments": ("name", "description", "updated_at"),
    "employees": (
        "user_id",
        "full_name",
        "department_id",
        "designation",
        "manager_id",
        "employment_status",
        "updated_at",
    ),
    "attendance_records": ("check_in", "check_out", "status"),
    "leave_requests": ("status", "decided_by", "decided_at", "decision_note", "updated_at"),
}

LOGIN_COLUMNS = ("id", "org_id", "username", "email", "password_hash", "is_active", "token_version")


def upgrade() -> None:
    op.execute(f"GRANT USAGE ON SCHEMA public TO {APP}")

    for table in REFERENCE_TABLES:
        op.execute(f"GRANT SELECT ON {table} TO {APP}")
    for table, privileges in TABLE_GRANTS.items():
        op.execute(f"GRANT {privileges} ON {table} TO {APP}")
    for table, columns in COLUMN_UPDATE_GRANTS.items():
        op.execute(f"GRANT UPDATE ({', '.join(columns)}) ON {table} TO {APP}")
    op.execute(f"GRANT USAGE ON SEQUENCE audit_logs_id_seq TO {APP}")

    # --- login lookup (SECURITY DEFINER, owned by hr_auth) -------------------
    op.execute(f"GRANT SELECT ({', '.join(LOGIN_COLUMNS)}) ON users TO {AUTH}")
    op.execute(f"CREATE SCHEMA authn AUTHORIZATION {AUTH}")
    # hr_owner does not inherit hr_auth, so everything inside authn is done AS hr_auth.
    op.execute(f"SET LOCAL ROLE {AUTH}")
    op.execute("REVOKE ALL ON SCHEMA authn FROM PUBLIC")
    op.execute(f"GRANT USAGE ON SCHEMA authn TO {APP}")
    op.execute(
        """
        CREATE FUNCTION authn.lookup_login(p_login citext)
        RETURNS TABLE (
            id uuid, org_id uuid, password_hash text, is_active boolean, token_version integer
        )
        LANGUAGE sql STABLE SECURITY DEFINER
        SET search_path = pg_catalog, pg_temp
        AS $$
            SELECT u.id, u.org_id, u.password_hash, u.is_active, u.token_version
            FROM public.users AS u
            WHERE u.username OPERATOR(public.=) p_login
               OR u.email OPERATOR(public.=) p_login
        $$
        """
    )
    op.execute("REVOKE ALL ON FUNCTION authn.lookup_login(citext) FROM PUBLIC")
    op.execute(f"GRANT EXECUTE ON FUNCTION authn.lookup_login(citext) TO {APP}")
    op.execute("RESET ROLE")

    # --- RLS policy scaffold (inert until RLS is enabled in Phase 7) --------
    for table in TENANT_TABLES:
        op.execute(
            f"CREATE POLICY tenant_isolation ON {table} "
            f"USING (org_id = {TENANT}) WITH CHECK (org_id = {TENANT})"
        )
    # The login definer may read users across tenants (columns limited by grant).
    op.execute(f"CREATE POLICY users_auth_lookup ON users FOR SELECT TO {AUTH} USING (true)")


def downgrade() -> None:
    op.execute("DROP POLICY IF EXISTS users_auth_lookup ON users")
    for table in TENANT_TABLES:
        op.execute(f"DROP POLICY IF EXISTS tenant_isolation ON {table}")

    # hr_owner does not inherit hr_auth (INHERIT FALSE), so act as the owner of authn.
    op.execute(f"SET LOCAL ROLE {AUTH}")
    op.execute("DROP SCHEMA IF EXISTS authn CASCADE")
    op.execute("RESET ROLE")
    op.execute(f"REVOKE ALL ON users FROM {AUTH}")

    op.execute(f"REVOKE ALL ON SEQUENCE audit_logs_id_seq FROM {APP}")
    for table in (*REFERENCE_TABLES, *TABLE_GRANTS, *COLUMN_UPDATE_GRANTS):
        op.execute(f"REVOKE ALL ON {table} FROM {APP}")
    op.execute(f"REVOKE USAGE ON SCHEMA public FROM {APP}")
