"""Role/permission queries. User lookups go through apply_scope (risk R-02)."""

from __future__ import annotations

import uuid
from dataclasses import dataclass
from typing import Any

from sqlalchemy import distinct, func, select, text, update
from sqlalchemy.ext.asyncio import AsyncSession

from database.models import Permission as PermissionRow
from database.models import Role, RolePermission, User, UserRole
from domain.policies.engine import Scope
from domain.policies.permissions import RoleName
from domain.principal import Principal
from domain.repositories.scoping import apply_scope, require_org


@dataclass(frozen=True)
class UserAccess:
    user_id: uuid.UUID
    roles: tuple[str, ...]
    permissions: tuple[str, ...]


def _access_select() -> Any:
    roles = (
        select(func.array_agg(Role.name))
        .select_from(UserRole)
        .join(Role, Role.id == UserRole.role_id)
        .where(UserRole.user_id == User.id)
        .scalar_subquery()
    )
    permissions = (
        select(func.array_agg(distinct(PermissionRow.name)))
        .select_from(UserRole)
        .join(RolePermission, RolePermission.role_id == UserRole.role_id)
        .join(PermissionRow, PermissionRow.id == RolePermission.permission_id)
        .where(UserRole.user_id == User.id)
        .scalar_subquery()
    )
    return select(User.id, roles.label("roles"), permissions.label("permissions"))


def _to_access(row: Any) -> UserAccess:
    return UserAccess(row.id, tuple(sorted(row.roles or ())), tuple(sorted(row.permissions or ())))


async def get_user_access(
    session: AsyncSession, *, principal: Principal, scope: Scope, user_id: uuid.UUID
) -> UserAccess | None:
    stmt = apply_scope(_access_select(), User, principal, scope).where(User.id == user_id)
    row = (await session.execute(stmt)).one_or_none()
    return None if row is None else _to_access(row)


async def access_for_token_grant(
    session: AsyncSession, *, org_id: uuid.UUID, user_id: uuid.UUID
) -> UserAccess | None:
    """Identity-bootstrap path for the authorization server (no Principal exists yet
    while a token is being issued), like login. Tenant-filtered and RLS-bound;
    never reachable from tool or route arguments."""
    stmt = _access_select().where(User.org_id == org_id, User.id == user_id)
    row = (await session.execute(stmt)).one_or_none()
    return None if row is None else _to_access(row)


async def lock_user(
    session: AsyncSession, *, principal: Principal, scope: Scope, user_id: uuid.UUID
) -> bool:
    """Row-lock the target user (serializes concurrent role changes). False if absent."""
    stmt = apply_scope(select(User.id), User, principal, scope).where(User.id == user_id)
    return (await session.execute(stmt.with_for_update())).first() is not None


async def lock_admin_guard(session: AsyncSession, *, principal: Principal) -> None:
    """Serialize every operation that can remove an administrator in one org.

    A transaction-scoped advisory lock, released at commit/rollback. Row locks are
    NOT enough here: under READ COMMITTED, ``SELECT ... JOIN user_roles ... FOR UPDATE``
    re-checks only the locked rows after waiting and reuses its old snapshot of the
    joined user_roles rows, so a concurrent demotion would still look like an admin.
    """
    await session.execute(
        text("SELECT pg_advisory_xact_lock(hashtextextended(:key, 0))"),
        {"key": f"admin-guard:{principal.org_id}"},
    )


async def active_admins(
    session: AsyncSession, *, principal: Principal, scope: Scope
) -> list[uuid.UUID]:
    """Active administrators of the org. Call AFTER lock_admin_guard: a new statement
    takes a fresh snapshot that includes any removal committed while we waited."""
    require_org(scope)
    stmt = (
        apply_scope(select(User.id), User, principal, scope)
        .join(UserRole, UserRole.user_id == User.id)
        .join(Role, Role.id == UserRole.role_id)
        .where(User.is_active.is_(True), Role.name == RoleName.ADMIN.value)
    )
    return list((await session.execute(stmt)).scalars())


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
    session: AsyncSession, *, principal: Principal, scope: Scope, user_id: uuid.UUID
) -> None:
    """Invalidate every outstanding access token of the user (risk R-01)."""
    require_org(scope)
    stmt = apply_scope(update(User), User, principal, scope).where(User.id == user_id)
    await session.execute(stmt.values(token_version=User.token_version + 1))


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
