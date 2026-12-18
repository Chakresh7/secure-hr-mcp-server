"""Audit hardening: 'attempted' outcome and an append-only trigger.

* ``attempted``: mutating MCP tools write an intent row in its own committed
  transaction BEFORE executing (fail closed when it cannot be written), then a
  final allowed/denied/error row.
* The trigger makes UPDATE and DELETE fail for EVERY role, the owner included
  (grants already deny them to the runtime role). Retention purges are an
  operator procedure (docs/security/hardening-checklist.md); TRUNCATE remains
  owner-only.

Hash chaining and partitioning were evaluated and deferred for v1
(docs/security/threat-model.md, T-AUD-3).

Revision ID: 0009
Revises: 0008
Create Date: 2026-12-18
"""

from collections.abc import Sequence

from alembic import op

revision: str = "0009"
down_revision: str | None = "0008"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None


def upgrade() -> None:
    # PostgreSQL 12+ allows ADD VALUE inside a transaction (the value is usable
    # after commit, which is all the application needs).
    op.execute("ALTER TYPE audit_outcome ADD VALUE IF NOT EXISTS 'attempted'")
    op.execute(
        """
        CREATE FUNCTION audit_logs_append_only() RETURNS trigger
        LANGUAGE plpgsql AS $$
        BEGIN
            RAISE EXCEPTION 'audit_logs is append-only'
                USING ERRCODE = 'insufficient_privilege';
        END;
        $$
        """
    )
    op.execute("REVOKE ALL ON FUNCTION audit_logs_append_only() FROM PUBLIC")
    op.execute(
        """
        CREATE TRIGGER audit_logs_append_only
        BEFORE UPDATE OR DELETE ON audit_logs
        FOR EACH ROW EXECUTE FUNCTION audit_logs_append_only()
        """
    )


def downgrade() -> None:
    op.execute("DROP TRIGGER IF EXISTS audit_logs_append_only ON audit_logs")
    op.execute("DROP FUNCTION IF EXISTS audit_logs_append_only()")
    # Enum values cannot be removed in PostgreSQL; 'attempted' stays (harmless).
