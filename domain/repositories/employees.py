"""Employee queries. Every statement is filtered by org_id (ADR-14).

Phase 7 adds a mandatory record scope (SELF/ORG) to these functions.
"""

from __future__ import annotations

import uuid
from typing import Any

from sqlalchemy import and_, exists, insert, select, text, tuple_, update
from sqlalchemy.ext.asyncio import AsyncSession

from database.models import Department, Employee
from domain.repositories import AnyRow

_COLUMNS = select(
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
).join(
    Department,
    and_(Department.org_id == Employee.org_id, Department.id == Employee.department_id),
)


def escape_like(term: str) -> str:
    return term.replace("\\", "\\\\").replace("%", "\\%").replace("_", "\\_")


async def get(
    session: AsyncSession, *, org_id: uuid.UUID, employee_id: uuid.UUID, for_update: bool = False
) -> AnyRow | None:
    stmt = _COLUMNS.where(Employee.org_id == org_id, Employee.id == employee_id)
    if for_update:
        stmt = stmt.with_for_update(of=Employee)
    return (await session.execute(stmt)).one_or_none()


async def get_by_user(
    session: AsyncSession, *, org_id: uuid.UUID, user_id: uuid.UUID
) -> AnyRow | None:
    stmt = _COLUMNS.where(Employee.org_id == org_id, Employee.user_id == user_id)
    return (await session.execute(stmt)).one_or_none()


async def list_page(
    session: AsyncSession,
    *,
    org_id: uuid.UUID,
    limit: int,
    after: tuple[str, uuid.UUID] | None = None,
    department_id: uuid.UUID | None = None,
    status: str | None = None,
    search: str | None = None,
) -> list[AnyRow]:
    stmt = _COLUMNS.where(Employee.org_id == org_id)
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
    session: AsyncSession, *, org_id: uuid.UUID, department_id: uuid.UUID
) -> bool:
    return bool(
        await session.scalar(
            select(exists().where(Department.org_id == org_id, Department.id == department_id))
        )
    )


async def employee_exists(
    session: AsyncSession, *, org_id: uuid.UUID, employee_id: uuid.UUID
) -> bool:
    return bool(
        await session.scalar(
            select(exists().where(Employee.org_id == org_id, Employee.id == employee_id))
        )
    )


async def code_exists(session: AsyncSession, *, org_id: uuid.UUID, code: str) -> bool:
    return bool(
        await session.scalar(
            select(exists().where(Employee.org_id == org_id, Employee.employee_code == code))
        )
    )


async def insert_employee(session: AsyncSession, *, org_id: uuid.UUID, **values: Any) -> uuid.UUID:
    return (
        await session.execute(
            insert(Employee).values(org_id=org_id, **values).returning(Employee.id)
        )
    ).scalar_one()


async def update_employee(
    session: AsyncSession, *, org_id: uuid.UUID, employee_id: uuid.UUID, values: dict[str, Any]
) -> int:
    result = await session.execute(
        update(Employee)
        .where(Employee.org_id == org_id, Employee.id == employee_id)
        .values(**values)
    )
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
    session: AsyncSession, *, org_id: uuid.UUID, manager_id: uuid.UUID, employee_id: uuid.UUID
) -> bool:
    """True if ``employee_id`` appears in ``manager_id``'s management chain (cycle)."""
    return bool(
        await session.scalar(
            _CHAIN_SQL, {"org": org_id, "start": manager_id, "target": employee_id}
        )
    )
