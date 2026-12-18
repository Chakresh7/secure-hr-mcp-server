"""Enable and FORCE row-level security (Phase 7, layer L5).

* Tenant tables: the `tenant_isolation` policies created (inert) in 0004 now bind
  every non-superuser role, including the table owner (FORCE).
* audit_logs: tenant-scoped reads; inserts may carry org_id NULL only for
  pre-authentication events, which no tenant can ever read back.
* user_roles has no org_id: a row is visible/writable only if its user is visible
  under the users policy (stricter than the plan, which relied on joins only).
* Aborts if the runtime role could bypass RLS.

Background jobs (seed, create_admin, migration helpers) set the tenant context per
organization and therefore keep working under FORCE.

Revision ID: 0007
Revises: 0006
Create Date: 2026-12-18
"""

from collections.abc import Sequence

from alembic import op

revision: str = "0007"
down_revision: str | None = "0006"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None

TENANT = "NULLIF(current_setting('app.org_id', true), '')::uuid"
TENANT_TABLES = ("users", "departments", "employees", "attendance_records", "leave_requests")
ALL_RLS_TABLES = (*TENANT_TABLES, "audit_logs", "user_roles")
USER_VISIBLE = "EXISTS (SELECT 1 FROM users u WHERE u.id = user_roles.user_id)"


def upgrade() -> None:
    op.execute(
        """
        DO $guard$
        BEGIN
            IF EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'hr_app'
                       AND (rolbypassrls OR rolsuper)) THEN
                RAISE EXCEPTION 'runtime role hr_app must not bypass RLS';
            END IF;
        END
        $guard$
        """
    )
    op.execute(f"CREATE POLICY audit_select ON audit_logs FOR SELECT USING (org_id = {TENANT})")
    op.execute(
        "CREATE POLICY audit_insert ON audit_logs FOR INSERT "
        f"WITH CHECK (org_id IS NULL OR org_id = {TENANT})"
    )
    op.execute(
        f"CREATE POLICY tenant_via_user ON user_roles USING ({USER_VISIBLE}) "
        f"WITH CHECK ({USER_VISIBLE})"
    )
    for table in ALL_RLS_TABLES:
        op.execute(f"ALTER TABLE {table} ENABLE ROW LEVEL SECURITY")
        op.execute(f"ALTER TABLE {table} FORCE ROW LEVEL SECURITY")


def downgrade() -> None:
    for table in ALL_RLS_TABLES:
        op.execute(f"ALTER TABLE {table} NO FORCE ROW LEVEL SECURITY")
        op.execute(f"ALTER TABLE {table} DISABLE ROW LEVEL SECURITY")
    op.execute("DROP POLICY IF EXISTS tenant_via_user ON user_roles")
    op.execute("DROP POLICY IF EXISTS audit_insert ON audit_logs")
    op.execute("DROP POLICY IF EXISTS audit_select ON audit_logs")
