"""Employee queries. Every function takes a mandatory record ``scope`` and filters
only through ``apply_scope`` (risk R-02). RLS independently enforces the tenant.
"""

from __future__ import annotations

import uuid
from typing import Any

from sqlalchemy import and_, exists, insert, select, text, tuple_, update
from sqlalchemy.ext.asyncio import AsyncSession

from database.models import Department, Employee, User
from domain.policies.engine import Scope
from domain.principal import Principal
from domain.repositories import AnyRow
from domain.repositories.scoping import apply_scope, require_org

_COLUMNS = (
    select(
        Employee.id,
        Employee.employee_code,
        Employee.full_name,
        Employee.department_id,
        Department.name.label("department_name"),
        Employee.designation,
        Employee.manager_id,
        Employee.joining_date,
        Employee.employment_status,
        Employee.user_id,
        User.username.label("username"),
        User.is_active.label("account_active"),
    )
    .join(
        Department,
        and_(Department.org_id == Employee.org_id, Department.id == Employee.department_id),
    )
    .outerjoin(User, and_(User.org_id == Employee.org_id, User.id == Employee.user_id))
)


def escape_like(term: str) -> str:
    return term.replace("\\", "\\\\").replace("%", "\\%").replace("_", "\\_")


async def get(
    session: AsyncSession,
    *,
    principal: Principal,
    scope: Scope,
    employee_id: uuid.UUID,
    for_update: bool = False,
) -> AnyRow | None:
    stmt = apply_scope(_COLUMNS, Employee, principal, scope).where(Employee.id == employee_id)
    if for_update:
        stmt = stmt.with_for_update(of=Employee)
    return (await session.execute(stmt)).one_or_none()


async def get_own(session: AsyncSession, *, principal: Principal, scope: Scope) -> AnyRow | None:
    """The principal's own record (SELF scope always yields only that row)."""
    stmt = apply_scope(_COLUMNS, Employee, principal, scope).where(
        Employee.user_id == principal.user_id
    )
    return (await session.execute(stmt)).one_or_none()


async def list_page(
    session: AsyncSession,
    *,
    principal: Principal,
    scope: Scope,
    limit: int,
    after: tuple[str, uuid.UUID] | None = None,
    department_id: uuid.UUID | None = None,
    status: str | None = None,
    search: str | None = None,
) -> list[AnyRow]:
    # The cursor predicate is ANDed with the scope filter: a crafted cursor can only
    # move the position, never widen what is visible.
    stmt = apply_scope(_COLUMNS, Employee, principal, scope)
    if department_id is not None:
        stmt = stmt.where(Employee.department_id == department_id)
    if status is not None:
        stmt = stmt.where(Employee.employment_status == status)
    if search:
        stmt = stmt.where(Employee.full_name.ilike(f"%{escape_like(search)}%", escape="\\"))
    if after is not None:
        stmt = stmt.where(tuple_(Employee.full_name, Employee.id) > tuple_(*after))
    stmt = stmt.order_by(Employee.full_name, Employee.id).limit(limit + 1)
    return list((await session.execute(stmt)).all())


async def department_exists(
    session: AsyncSession, *, principal: Principal, scope: Scope, department_id: uuid.UUID
) -> bool:
    stmt = apply_scope(select(Department.id), Department, principal, scope)
    return bool(await session.scalar(select(exists(stmt.where(Department.id == department_id)))))


async def employee_exists(
    session: AsyncSession, *, principal: Principal, scope: Scope, employee_id: uuid.UUID
) -> bool:
    stmt = apply_scope(select(Employee.id), Employee, principal, scope)
    return bool(await session.scalar(select(exists(stmt.where(Employee.id == employee_id)))))


async def code_exists(
    session: AsyncSession, *, principal: Principal, scope: Scope, code: str
) -> bool:
    stmt = apply_scope(select(Employee.id), Employee, principal, scope)
    return bool(await session.scalar(select(exists(stmt.where(Employee.employee_code == code)))))


async def insert_employee(
    session: AsyncSession, *, principal: Principal, scope: Scope, **values: Any
) -> uuid.UUID:
    require_org(scope)
    return (
        await session.execute(
            insert(Employee).values(org_id=principal.org_id, **values).returning(Employee.id)
        )
    ).scalar_one()


async def update_employee(
    session: AsyncSession,
    *,
    principal: Principal,
    scope: Scope,
    employee_id: uuid.UUID,
    values: dict[str, Any],
) -> int:
    require_org(scope)
    stmt = apply_scope(update(Employee), Employee, principal, scope)
    result = await session.execute(stmt.where(Employee.id == employee_id).values(**values))
    return int(result.rowcount)  # type: ignore[attr-defined]


_CHAIN_SQL = text(
    """
    WITH RECURSIVE chain(id, manager_id, depth) AS (
        SELECT id, manager_id, 1 FROM employees WHERE org_id = :org AND id = :start
        UNION ALL
        SELECT e.id, e.manager_id, c.depth + 1
        FROM employees e JOIN chain c ON e.id = c.manager_id
        WHERE e.org_id = :org AND c.depth < 1000
    )
    SELECT EXISTS (SELECT 1 FROM chain WHERE id = :target)
    """
)


async def reports_to(
    session: AsyncSession,
    *,
    principal: Principal,
    scope: Scope,
    manager_id: uuid.UUID,
    employee_id: uuid.UUID,
) -> bool:
    """True if ``employee_id`` appears in ``manager_id``'s management chain (cycle).

    Recursive CTEs cannot be composed with apply_scope; the org filter is bound
    explicitly and the operation requires ORG scope (RLS backs it up).
    """
    require_org(scope)
    params = {"org": principal.org_id, "start": manager_id, "target": employee_id}
    return bool(await session.scalar(_CHAIN_SQL, params))
