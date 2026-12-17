"""Bind credential rows to their tenant; narrow runtime UPDATE rights.

Refresh-token rotation and code redemption look a row up by its hash *before* any
tenant context exists. Storing org_id lets the service set the tenant GUC from the
credential row and then load the user under (forced) RLS. A composite FK keeps
(org_id, user_id) consistent with users.

hr_app keeps table-level INSERT/SELECT/DELETE but may only UPDATE the lifecycle
columns (used_at / revoked_at), so a bug cannot re-point a token at another user.

Revision ID: 0006
Revises: 0005
Create Date: 2026-12-18
"""

from collections.abc import Sequence

import sqlalchemy as sa
from alembic import op

revision: str = "0006"
down_revision: str | None = "0005"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None

APP = "hr_app"
TABLES = {
    "refresh_tokens": ("used_at", "revoked_at"),
    "oauth_authorization_codes": ("used_at",),
}


def upgrade() -> None:
    for table, update_columns in TABLES.items():
        op.add_column(table, sa.Column("org_id", sa.Uuid(), nullable=True))
        op.execute(
            f"UPDATE {table} AS t SET org_id = u.org_id FROM users AS u WHERE u.id = t.user_id"
        )
        op.alter_column(table, "org_id", nullable=False)
        op.create_foreign_key(
            op.f(f"fk_{table}_org_id_user_id_users"),
            table,
            "users",
            ["org_id", "user_id"],
            ["org_id", "id"],
            ondelete="CASCADE",
        )
        op.execute(f"REVOKE UPDATE ON {table} FROM {APP}")
        op.execute(f"GRANT UPDATE ({', '.join(update_columns)}) ON {table} TO {APP}")


def downgrade() -> None:
    for table in TABLES:
        op.execute(f"REVOKE UPDATE ON {table} FROM {APP}")
        op.execute(f"GRANT UPDATE ON {table} TO {APP}")
        op.drop_constraint(op.f(f"fk_{table}_org_id_user_id_users"), table, type_="foreignkey")
        op.drop_column(table, "org_id")
