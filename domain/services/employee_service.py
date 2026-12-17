"""Employee records. Coarse permission checks via POLICY + org filtering (Phase 6).

Phase 7 replaces the coarse checks for target-ID operations with record-level
rules (self vs org scope). Until then, every operation on ANOTHER employee's
record requires the corresponding org-wide permission.
"""

from __future__ import annotations

import secrets
import uuid
from datetime import date
from typing import Any

from sqlalchemy import update
from sqlalchemy.ext.asyncio import AsyncSession

from core.security import utc_now
from database.models import EmploymentStatus, User
from domain.dto.views import EmployeeHRView, EmployeeSelfView, Page
from domain.errors import Conflict, Forbidden, InvalidArgument, NotFound
from domain.pagination import decode_cursor, encode_cursor
from domain.policies.permissions import Permission
from domain.policies.registry import POLICY
from domain.principal import Principal
from domain.repositories import AnyRow
from domain.repositories import employees as repo
from domain.repositories import tokens as token_repo
from domain.services.rbac_service import ensure_admin_remains

#: Fields HR may change through update_employee. Never id, org_id, user_id,
#: employee_code or employment_status (deactivation has its own operation).
UPDATABLE_FIELDS = frozenset({"full_name", "department_id", "designation", "manager_id"})


def to_self_view(row: AnyRow) -> EmployeeSelfView:
    return EmployeeSelfView(
        id=row.id,
        employee_code=row.employee_code,
        full_name=row.full_name,
        department_id=row.department_id,
        department_name=row.department_name,
        designation=row.designation,
        manager_id=row.manager_id,
        joining_date=row.joining_date,
        employment_status=str(row.employment_status),
    )


def to_hr_view(row: AnyRow) -> EmployeeHRView:
    return EmployeeHRView(
        id=row.id,
        employee_code=row.employee_code,
        full_name=row.full_name,
        department_id=row.department_id,
        department_name=row.department_name,
        designation=row.designation,
        manager_id=row.manager_id,
        joining_date=row.joining_date,
        employment_status=str(row.employment_status),
        has_user_account=row.user_id is not None,
    )


class EmployeeService:
    async def my_profile(self, session: AsyncSession, principal: Principal) -> EmployeeSelfView:
        POLICY.authorize(principal, Permission.EMPLOYEE_READ)
        row = await repo.get_by_user(session, org_id=principal.org_id, user_id=principal.user_id)
        if row is None:
            raise NotFound("Your account is not linked to an employee record.")
        return to_self_view(row)

    async def get(
        self, session: AsyncSession, principal: Principal, employee_id: uuid.UUID
    ) -> EmployeeHRView:
        POLICY.authorize(principal, Permission.EMPLOYEE_READ_ALL)
        row = await repo.get(session, org_id=principal.org_id, employee_id=employee_id)
        if row is None:
            raise NotFound()
        return to_hr_view(row)

    async def list(
        self,
        session: AsyncSession,
        principal: Principal,
        *,
        limit: int,
        cursor: str | None = None,
        department_id: uuid.UUID | None = None,
        status: str | None = None,
        search: str | None = None,
    ) -> Page[EmployeeHRView]:
        POLICY.authorize(principal, Permission.EMPLOYEE_READ_ALL)
        after_raw = decode_cursor(cursor, size=2)
        after = (after_raw[0], _uuid(after_raw[1])) if after_raw else None
        rows = await repo.list_page(
            session,
            org_id=principal.org_id,
            limit=limit,
            after=after,
            department_id=department_id,
            status=status,
            search=search,
        )
        items = [to_hr_view(r) for r in rows[:limit]]
        next_cursor = (
            encode_cursor([items[-1].full_name, str(items[-1].id)]) if len(rows) > limit else None
        )
        return Page[EmployeeHRView](items=items, next_cursor=next_cursor)

    async def create(
        self,
        session: AsyncSession,
        principal: Principal,
        *,
        full_name: str,
        department_id: uuid.UUID,
        designation: str,
        joining_date: date,
        manager_id: uuid.UUID | None = None,
        employment_status: str = EmploymentStatus.PROBATION.value,
    ) -> EmployeeHRView:
        """Create an employee record in the caller's organization.

        Deliberately no user_id/role inputs: HR can never link an existing account
        or grant roles through this operation (privilege-escalation guard).
        """
        POLICY.authorize(principal, Permission.EMPLOYEE_CREATE)
        if employment_status not in (
            EmploymentStatus.ACTIVE.value,
            EmploymentStatus.PROBATION.value,
        ):
            raise InvalidArgument("New employees must be active or on probation.")
        await self._check_department(session, principal, department_id)
        if manager_id is not None and not await repo.employee_exists(
            session, org_id=principal.org_id, employee_id=manager_id
        ):
            raise InvalidArgument("Unknown manager.")
        code = await self._new_code(session, principal.org_id)
        employee_id = await repo.insert_employee(
            session,
            org_id=principal.org_id,
            employee_code=code,
            full_name=full_name,
            department_id=department_id,
            designation=designation,
            manager_id=manager_id,
            joining_date=joining_date,
            employment_status=employment_status,
        )
        return await self._hr_view(session, principal, employee_id)

    async def update(
        self,
        session: AsyncSession,
        principal: Principal,
        employee_id: uuid.UUID,
        changes: dict[str, Any],
    ) -> EmployeeHRView:
        POLICY.authorize(principal, Permission.EMPLOYEE_UPDATE)
        values = {k: v for k, v in changes.items() if v is not None}
        if not values:
            raise InvalidArgument("Provide at least one field to update.")
        if not values.keys() <= UPDATABLE_FIELDS:
            raise InvalidArgument("One or more fields cannot be updated.")
        current = await repo.get(
            session, org_id=principal.org_id, employee_id=employee_id, for_update=True
        )
        if current is None:
            raise NotFound()
        if "department_id" in values:
            await self._check_department(session, principal, values["department_id"])
        if "manager_id" in values:
            manager_id = values["manager_id"]
            if manager_id == employee_id:
                raise Conflict("An employee cannot be their own manager.")
            if not await repo.employee_exists(
                session, org_id=principal.org_id, employee_id=manager_id
            ):
                raise InvalidArgument("Unknown manager.")
            if await repo.reports_to(
                session, org_id=principal.org_id, manager_id=manager_id, employee_id=employee_id
            ):
                raise Conflict("That change would create a management cycle.")
        await repo.update_employee(
            session, org_id=principal.org_id, employee_id=employee_id, values=values
        )
        return await self._hr_view(session, principal, employee_id)

    async def deactivate(
        self, session: AsyncSession, principal: Principal, employee_id: uuid.UUID
    ) -> EmployeeHRView:
        """Soft-delete: inactive record, disabled account, all tokens invalid (R-01)."""
        POLICY.authorize(principal, Permission.EMPLOYEE_DELETE)
        current = await repo.get(
            session, org_id=principal.org_id, employee_id=employee_id, for_update=True
        )
        if current is None:
            raise NotFound()
        if current.user_id is not None and current.user_id == principal.user_id:
            raise Forbidden("You cannot deactivate your own employee record.", reason="self_target")
        if str(current.employment_status) == EmploymentStatus.INACTIVE.value:
            raise Conflict("The employee is already inactive.")
        if current.user_id is not None:
            await ensure_admin_remains(session, org_id=principal.org_id, removing=current.user_id)
        await repo.update_employee(
            session,
            org_id=principal.org_id,
            employee_id=employee_id,
            values={"employment_status": EmploymentStatus.INACTIVE.value},
        )
        if current.user_id is not None:
            await _disable_account(session, principal.org_id, current.user_id)
        return await self._hr_view(session, principal, employee_id)

    # --- helpers ---------------------------------------------------------------------

    async def _hr_view(
        self, session: AsyncSession, principal: Principal, employee_id: uuid.UUID
    ) -> EmployeeHRView:
        row = await repo.get(session, org_id=principal.org_id, employee_id=employee_id)
        if row is None:
            raise NotFound()
        return to_hr_view(row)

    @staticmethod
    async def _check_department(
        session: AsyncSession, principal: Principal, department_id: uuid.UUID
    ) -> None:
        if not await repo.department_exists(
            session, org_id=principal.org_id, department_id=department_id
        ):
            raise InvalidArgument("Unknown department.")

    @staticmethod
    async def _new_code(session: AsyncSession, org_id: uuid.UUID) -> str:
        for _ in range(5):
            code = f"EMP-{secrets.token_hex(4).upper()}"
            if not await repo.code_exists(session, org_id=org_id, code=code):
                return code
        raise Conflict("Could not allocate an employee code. Try again.")


async def _disable_account(session: AsyncSession, org_id: uuid.UUID, user_id: uuid.UUID) -> None:
    await session.execute(
        update(User)
        .where(User.id == user_id, User.org_id == org_id)
        .values(is_active=False, token_version=User.token_version + 1)
    )
    await token_repo.revoke_all_for_user(session, user_id, utc_now())


def _uuid(value: str) -> uuid.UUID:
    try:
        return uuid.UUID(value)
    except ValueError as exc:
        raise InvalidArgument("Invalid cursor.") from exc
