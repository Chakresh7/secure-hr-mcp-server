"""Reference data: permissions, roles, role->permission matrix, leave types, MCP CLI client.

The data below is a FROZEN copy (migrations must not import application code, or
editing the code would silently rewrite history). tests/integration verifies that
the database matches domain.policies.permissions exactly.

Revision ID: 0003
Revises: 0002
Create Date: 2026-12-18
"""

from collections.abc import Sequence

import sqlalchemy as sa
from alembic import op

revision: str = "0003"
down_revision: str | None = "0002"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None

PERMISSIONS: dict[str, str] = {
    "employee:read": "Read own employee profile",
    "employee:read_all": "Read any employee record in the organization",
    "employee:create": "Create employee records",
    "employee:update": "Update employee records",
    "employee:delete": "Deactivate employee records",
    "attendance:read": "Read own attendance",
    "attendance:read_all": "Read any employee's attendance in the organization",
    "leave:read": "Read own leave requests",
    "leave:create": "Submit own leave requests",
    "leave:read_all": "Read all leave requests in the organization",
    "leave:approve": "Approve or reject leave requests",
    "department:read": "Read departments",
    "department:manage": "Create, update and delete departments",
    "audit:read": "Query audit logs",
    "rbac:read": "Read roles, permissions and other users' effective permissions",
    "user:manage": "Create, update and disable user accounts",
    "role:manage": "Assign and revoke roles",
}

ROLES: dict[str, tuple[str, list[str]]] = {
    "employee": (
        "Self-service access to own records",
        ["employee:read", "attendance:read", "leave:read", "leave:create"],
    ),
    "hr": (
        "Organization-wide HR operations",
        [
            "employee:read",
            "employee:read_all",
            "employee:create",
            "employee:update",
            "attendance:read_all",
            "leave:read_all",
            "leave:approve",
            "department:read",
        ],
    ),
    "admin": ("Full administrative access within the organization", list(PERMISSIONS)),
}

LEAVE_TYPES: list[dict[str, object]] = [
    {"code": "annual", "name": "Annual leave", "annual_quota_days": 18, "is_paid": True},
    {"code": "sick", "name": "Sick leave", "annual_quota_days": 10, "is_paid": True},
    {"code": "casual", "name": "Casual leave", "annual_quota_days": 6, "is_paid": True},
    {"code": "unpaid", "name": "Unpaid leave", "annual_quota_days": 0, "is_paid": False},
]

MCP_CLI_CLIENT_ID = "hr-mcp-cli"

_permissions = sa.table("permissions", sa.column("name"), sa.column("description"))
_roles = sa.table("roles", sa.column("name"), sa.column("description"))
_leave_types = sa.table(
    "leave_types",
    sa.column("code"),
    sa.column("name"),
    sa.column("annual_quota_days"),
    sa.column("is_paid"),
)


def upgrade() -> None:
    op.bulk_insert(_permissions, [{"name": n, "description": d} for n, d in PERMISSIONS.items()])
    op.bulk_insert(_roles, [{"name": n, "description": d} for n, (d, _) in ROLES.items()])

    bind = op.get_bind()
    for role, (_, perms) in ROLES.items():
        bind.execute(
            sa.text(
                "INSERT INTO role_permissions (role_id, permission_id) "
                "SELECT r.id, p.id FROM roles r JOIN permissions p ON p.name = ANY(:perms) "
                "WHERE r.name = :role"
            ),
            {"role": role, "perms": perms},
        )

    op.bulk_insert(_leave_types, LEAVE_TYPES)

    # Public CLI client: PKCE only, loopback redirect (port may vary, RFC 8252).
    bind.execute(
        sa.text(
            "INSERT INTO oauth_clients (client_id, name, redirect_uris, allowed_scopes, "
            "is_public, is_active) VALUES (:cid, :name, :uris, :scopes, true, true)"
        ),
        {
            "cid": MCP_CLI_CLIENT_ID,
            "name": "HR MCP command-line client",
            "uris": ["http://127.0.0.1/callback"],
            "scopes": list(PERMISSIONS),
        },
    )


def downgrade() -> None:
    bind = op.get_bind()
    bind.execute(sa.text("DELETE FROM oauth_clients WHERE client_id = :cid"), {"cid": MCP_CLI_CLIENT_ID})
    bind.execute(
        sa.text("DELETE FROM leave_types WHERE code = ANY(:codes)"),
        {"codes": [lt["code"] for lt in LEAVE_TYPES]},
    )
    bind.execute(
        sa.text(
            "DELETE FROM role_permissions WHERE role_id IN "
            "(SELECT id FROM roles WHERE name = ANY(:roles))"
        ),
        {"roles": list(ROLES)},
    )
    bind.execute(sa.text("DELETE FROM roles WHERE name = ANY(:roles)"), {"roles": list(ROLES)})
    bind.execute(
        sa.text("DELETE FROM permissions WHERE name = ANY(:perms)"), {"perms": list(PERMISSIONS)}
    )
