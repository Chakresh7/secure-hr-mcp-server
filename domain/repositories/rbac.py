"""Role/permission queries. All user lookups are filtered by org_id."""

from __future__ import annotations

import uuid
from dataclasses import dataclass

from sqlalchemy import text
from sqlalchemy.ext.asyncio import AsyncSession

from domain.policies.permissions import RoleName


@dataclass(frozen=True)
class UserAccess:
    user_id: uuid.UUID
    roles: tuple[str, ...]
    permissions: tuple[str, ...]


_ACCESS_SQL = text(
    """
    SELECT
        u.id,
        ARRAY(
            SELECT r.name FROM user_roles ur JOIN roles r ON r.id = ur.role_id
            WHERE ur.user_id = u.id ORDER BY r.name
        ) AS roles,
        ARRAY(
            SELECT DISTINCT p.name FROM user_roles ur
            JOIN role_permissions rp ON rp.role_id = ur.role_id
            JOIN permissions p ON p.id = rp.permission_id
            WHERE ur.user_id = u.id ORDER BY p.name
        ) AS permissions
    FROM users u
    WHERE u.id = :user_id AND u.org_id = :org_id
    """
)


async def get_user_access(
    session: AsyncSession, *, org_id: uuid.UUID, user_id: uuid.UUID
) -> UserAccess | None:
    row = (await session.execute(_ACCESS_SQL, {"user_id": user_id, "org_id": org_id})).one_or_none()
    if row is None:
        return None
    return UserAccess(row.id, tuple(row.roles), tuple(row.permissions))


async def lock_user_in_org(session: AsyncSession, *, org_id: uuid.UUID, user_id: uuid.UUID) -> bool:
    """Row-lock the target user (serializes concurrent role changes). False if absent."""
    found = (
        await session.execute(
            text("SELECT 1 FROM users WHERE id = :user_id AND org_id = :org_id FOR UPDATE"),
            {"user_id": user_id, "org_id": org_id},
        )
    ).first()
    return found is not None


async def lock_admin_guard(session: AsyncSession, *, org_id: uuid.UUID) -> None:
    """Serialize every operation that can remove an administrator in one org.

    A transaction-scoped advisory lock, released at commit/rollback. Row locks are
    NOT enough here: under READ COMMITTED, ``SELECT ... JOIN user_roles ... FOR UPDATE``
    re-checks only the locked rows after waiting and reuses its old snapshot of the
    joined user_roles rows, so a concurrent demotion would still look like an admin.
    """
    await session.execute(
        text("SELECT pg_advisory_xact_lock(hashtextextended(:key, 0))"),
        {"key": f"admin-guard:{org_id}"},
    )


async def active_admins(session: AsyncSession, *, org_id: uuid.UUID) -> list[uuid.UUID]:
    """Active administrators of the org. Call AFTER lock_admin_guard: a new statement
    takes a fresh snapshot that includes any removal committed while we waited."""
    rows = await session.execute(
        text(
            "SELECT u.id FROM users u "
            "JOIN user_roles ur ON ur.user_id = u.id "
            "JOIN roles r ON r.id = ur.role_id "
            "WHERE u.org_id = :org_id AND u.is_active AND r.name = :admin"
        ),
        {"org_id": org_id, "admin": RoleName.ADMIN.value},
    )
    return list(rows.scalars())


async def role_id(session: AsyncSession, role: RoleName) -> int:
    return int(
        (
            await session.execute(text("SELECT id FROM roles WHERE name = :name"), {"name": role})
        ).scalar_one()
    )


async def add_role(
    session: AsyncSession, *, user_id: uuid.UUID, role: RoleName, granted_by: uuid.UUID
) -> bool:
    """Idempotent. Returns True when the assignment was created."""
    result = await session.execute(
        text(
            "INSERT INTO user_roles (user_id, role_id, granted_by) "
            "VALUES (:user_id, :role_id, :granted_by) ON CONFLICT DO NOTHING"
        ),
        {"user_id": user_id, "role_id": await role_id(session, role), "granted_by": granted_by},
    )
    return bool(result.rowcount)  # type: ignore[attr-defined]


async def remove_role(session: AsyncSession, *, user_id: uuid.UUID, role: RoleName) -> bool:
    """Idempotent. Returns True when an assignment was removed."""
    result = await session.execute(
        text("DELETE FROM user_roles WHERE user_id = :user_id AND role_id = :role_id"),
        {"user_id": user_id, "role_id": await role_id(session, role)},
    )
    return bool(result.rowcount)  # type: ignore[attr-defined]


async def bump_token_version(
    session: AsyncSession, *, org_id: uuid.UUID, user_id: uuid.UUID
) -> None:
    """Invalidate every outstanding access token of the user (risk R-01)."""
    await session.execute(
        text(
            "UPDATE users SET token_version = token_version + 1 "
            "WHERE id = :user_id AND org_id = :org_id"
        ),
        {"user_id": user_id, "org_id": org_id},
    )


_ROLES_SQL = text(
    """
    SELECT r.name, r.description,
           ARRAY(
               SELECT p.name FROM role_permissions rp JOIN permissions p ON p.id = rp.permission_id
               WHERE rp.role_id = r.id ORDER BY p.name
           ) AS permissions
    FROM roles r ORDER BY r.name
    """
)


async def list_roles(session: AsyncSession) -> list[tuple[str, str, list[str]]]:
    rows = await session.execute(_ROLES_SQL)
    return [(r.name, r.description, list(r.permissions)) for r in rows]


async def list_permissions(session: AsyncSession) -> list[tuple[str, str]]:
    rows = await session.execute(text("SELECT name, description FROM permissions ORDER BY name"))
    return [(r.name, r.description) for r in rows]
