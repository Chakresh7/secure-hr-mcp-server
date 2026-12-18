"""Per-organization policy documents (leave, attendance) under FORCE RLS.

Read-only for the runtime role (v1): documents are published by the seed script
or future admin tooling, never by MCP clients.

Revision ID: 0008
Revises: 0007
Create Date: 2026-12-18
"""

from collections.abc import Sequence

import sqlalchemy as sa
from alembic import op

revision: str = "0008"
down_revision: str | None = "0007"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None

TENANT = "NULLIF(current_setting('app.org_id', true), '')::uuid"


def upgrade() -> None:
    op.create_table(
        "org_policies",
        sa.Column("org_id", sa.Uuid(), nullable=False),
        sa.Column("kind", sa.Text(), nullable=False),
        sa.Column("version", sa.Integer(), nullable=False),
        sa.Column("effective_from", sa.Date(), nullable=False),
        sa.Column("body_md", sa.Text(), nullable=False),
        sa.Column("id", sa.Uuid(), server_default=sa.text("gen_random_uuid()"), nullable=False),
        sa.Column(
            "created_at",
            sa.DateTime(timezone=True),
            server_default=sa.text("now()"),
            nullable=False,
        ),
        sa.CheckConstraint(
            "kind IN ('leave', 'attendance')", name=op.f("ck_org_policies_kind_known")
        ),
        sa.CheckConstraint("version >= 1", name=op.f("ck_org_policies_version_positive")),
        sa.CheckConstraint(
            "length(body_md) BETWEEN 1 AND 20000", name=op.f("ck_org_policies_body_length")
        ),
        sa.ForeignKeyConstraint(
            ["org_id"],
            ["organizations.id"],
            name=op.f("fk_org_policies_org_id_organizations"),
            ondelete="RESTRICT",
        ),
        sa.PrimaryKeyConstraint("id", name=op.f("pk_org_policies")),
        sa.UniqueConstraint(
            "org_id", "kind", "version", name=op.f("uq_org_policies_org_id_kind_version")
        ),
    )
    op.create_index(
        "ix_org_policies_current", "org_policies", ["org_id", "kind", "effective_from"]
    )
    op.execute("GRANT SELECT ON org_policies TO hr_app")
    op.execute(
        f"CREATE POLICY tenant_isolation ON org_policies "
        f"USING (org_id = {TENANT}) WITH CHECK (org_id = {TENANT})"
    )
    op.execute("ALTER TABLE org_policies ENABLE ROW LEVEL SECURITY")
    op.execute("ALTER TABLE org_policies FORCE ROW LEVEL SECURITY")


def downgrade() -> None:
    op.drop_index("ix_org_policies_current", table_name="org_policies")
    op.drop_table("org_policies")
