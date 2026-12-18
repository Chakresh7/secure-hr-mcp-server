"""Employee records with record-level authorization (Phase 7).

Every lookup uses the scope returned by the policy engine (SELF or ORG), and the
repository turns it into SQL. Writes are authorized twice: before the lookup
(permission, ORG scope) and after the target row is locked within that scope
(owner-based constraints such as "not yourself").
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
from domain.dto.views import (
    EmployeeAdminView,
    EmployeeHRView,
    EmployeeSelfView,
    EmployeeView,
    Page,
)
from domain.errors import Conflict, InvalidArgument, NotFound
from domain.pagination import decode_cursor, encode_cursor
from domain.policies.engine import Action, Grant, Scope, TargetRef
from domain.policies.permissions import Permission
from domain.policies.registry import POLICY
from domain.principal import Principal
from domain.repositories import AnyRow
from domain.repositories import employees as repo
from domain.repositories import tokens as token_repo
from domain.repositories.scoping import apply_scope
from domain.services.rbac_service import ensure_admin_remains
from domain.services.scoped import not_in_scope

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


def to_admin_view(row: AnyRow) -> EmployeeAdminView:
    return EmployeeAdminView(
        **to_hr_view(row).model_dump(),
        username=row.username,
        account_active=row.account_active,
    )


def view_for(principal: Principal, scope: Scope, row: AnyRow) -> EmployeeView:
    """View tier (L6): least data that the caller's scope and permissions justify."""
    if scope is Scope.SELF:
        return to_self_view(row)
    if principal.has(Permission.USER_MANAGE):
        return to_admin_view(row)
    return to_hr_view(row)


class EmployeeService:
    async def my_profile(self, session: AsyncSession, principal: Principal) -> EmployeeSelfView:
        grant = POLICY.authorize_action(principal, Action.READ_EMPLOYEE)
        row = await repo.get_own(session, principal=principal, scope=grant.scope)
        if row is None:
            raise NotFound("Your account is not linked to an employee record.")
        return to_self_view(row)

    async def get(
        self, session: AsyncSession, principal: Principal, employee_id: uuid.UUID
    ) -> EmployeeView:
        target = TargetRef(kind="employee", id=employee_id)
        grant = POLICY.authorize_action(principal, Action.READ_EMPLOYEE, target)
        row = await repo.get(
            session, principal=principal, scope=grant.scope, employee_id=employee_id
        )
        if row is None:
            raise not_in_scope(principal, Action.READ_EMPLOYEE, target)
        return view_for(principal, grant.scope, row)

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
    ) -> Page[EmployeeView]:
        grant = POLICY.authorize_action(principal, Action.READ_EMPLOYEE)
        return await self._page(
            session,
            principal,
            grant,
            limit=limit,
            cursor=cursor,
            department_id=department_id,
            status=status,
            search=search,
        )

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
    ) -> EmployeeView:
        """Create an employee record in the caller's organization.

        Deliberately no user_id/role inputs: HR can never link an existing account
        or grant roles through this operation (privilege-escalation guard).
        """
        grant = POLICY.authorize_action(principal, Action.CREATE_EMPLOYEE)
        if employment_status not in (
            EmploymentStatus.ACTIVE.value,
            EmploymentStatus.PROBATION.value,
        ):
            raise InvalidArgument("New employees must be active or on probation.")
        await self._check_department(session, principal, grant, department_id)
        if manager_id is not None and not await repo.employee_exists(
            session, principal=principal, scope=grant.scope, employee_id=manager_id
        ):
            raise InvalidArgument("Unknown manager.")
        code = await self._new_code(session, principal, grant)
        employee_id = await repo.insert_employee(
            session,
            principal=principal,
            scope=grant.scope,
            employee_code=code,
            full_name=full_name,
            department_id=department_id,
            designation=designation,
            manager_id=manager_id,
            joining_date=joining_date,
            employment_status=employment_status,
        )
        return await self._view(session, principal, grant, employee_id)

    async def update(
        self,
        session: AsyncSession,
        principal: Principal,
        employee_id: uuid.UUID,
        changes: dict[str, Any],
    ) -> EmployeeView:
        target = TargetRef(kind="employee", id=employee_id)
        grant = POLICY.authorize_action(principal, Action.UPDATE_EMPLOYEE, target)
        values = {k: v for k, v in changes.items() if v is not None}
        if not values:
            raise InvalidArgument("Provide at least one field to update.")
        if not values.keys() <= UPDATABLE_FIELDS:
            raise InvalidArgument("One or more fields cannot be updated.")
        current = await repo.get(
            session,
            principal=principal,
            scope=grant.scope,
            employee_id=employee_id,
            for_update=True,
        )
        if current is None:
            raise not_in_scope(principal, Action.UPDATE_EMPLOYEE, target)
        # Owner-based constraints, now that the locked row is known (no self-edit).
        POLICY.authorize_action(
            principal,
            Action.UPDATE_EMPLOYEE,
            TargetRef(kind="employee", id=employee_id, owner_user_id=current.user_id),
        )
        if "department_id" in values:
            await self._check_department(session, principal, grant, values["department_id"])
        if "manager_id" in values:
            manager_id = values["manager_id"]
            if manager_id == employee_id:
                raise Conflict("An employee cannot be their own manager.")
            if not await repo.employee_exists(
                session, principal=principal, scope=grant.scope, employee_id=manager_id
            ):
                raise InvalidArgument("Unknown manager.")
            if await repo.reports_to(
                session,
                principal=principal,
                scope=grant.scope,
                manager_id=manager_id,
                employee_id=employee_id,
            ):
                raise Conflict("That change would create a management cycle.")
        await repo.update_employee(
            session, principal=principal, scope=grant.scope, employee_id=employee_id, values=values
        )
        return await self._view(session, principal, grant, employee_id)

    async def deactivate(
        self, session: AsyncSession, principal: Principal, employee_id: uuid.UUID
    ) -> EmployeeView:
        """Soft-delete: inactive record, disabled account, all tokens invalid (R-01)."""
        target = TargetRef(kind="employee", id=employee_id)
        grant = POLICY.authorize_action(principal, Action.DEACTIVATE_EMPLOYEE, target)
        current = await repo.get(
            session,
            principal=principal,
            scope=grant.scope,
            employee_id=employee_id,
            for_update=True,
        )
        if current is None:
            raise not_in_scope(principal, Action.DEACTIVATE_EMPLOYEE, target)
        POLICY.authorize_action(
            principal,
            Action.DEACTIVATE_EMPLOYEE,
            TargetRef(kind="employee", id=employee_id, owner_user_id=current.user_id),
        )
        if str(current.employment_status) == EmploymentStatus.INACTIVE.value:
            raise Conflict("The employee is already inactive.")
        if current.user_id is not None:
            await ensure_admin_remains(session, principal=principal, removing=current.user_id)
        await repo.update_employee(
            session,
            principal=principal,
            scope=grant.scope,
            employee_id=employee_id,
            values={"employment_status": EmploymentStatus.INACTIVE.value},
        )
        if current.user_id is not None:
            await _disable_account(session, principal, grant.scope, current.user_id)
        return await self._view(session, principal, grant, employee_id)

    # --- shared ---------------------------------------------------------------------

    async def _page(
        self,
        session: AsyncSession,
        principal: Principal,
        grant: Grant,
        *,
        limit: int,
        cursor: str | None,
        department_id: uuid.UUID | None = None,
        status: str | None = None,
        search: str | None = None,
    ) -> Page[EmployeeView]:
        after_raw = decode_cursor(cursor, size=2)
        after = (after_raw[0], _uuid(after_raw[1])) if after_raw else None
        rows = await repo.list_page(
            session,
            principal=principal,
            scope=grant.scope,
            limit=limit,
            after=after,
            department_id=department_id,
            status=status,
            search=search,
        )
        items = [view_for(principal, grant.scope, r) for r in rows[:limit]]
        next_cursor = None
        if len(rows) > limit:
            last = rows[limit - 1]
            next_cursor = encode_cursor([last.full_name, str(last.id)])
        return Page[EmployeeView](items=items, next_cursor=next_cursor)

    async def _view(
        self, session: AsyncSession, principal: Principal, grant: Grant, employee_id: uuid.UUID
    ) -> EmployeeView:
        row = await repo.get(
            session, principal=principal, scope=grant.scope, employee_id=employee_id
        )
        if row is None:
            raise NotFound()
        return view_for(principal, grant.scope, row)

    @staticmethod
    async def _check_department(
        session: AsyncSession, principal: Principal, grant: Grant, department_id: uuid.UUID
    ) -> None:
        if not await repo.department_exists(
            session, principal=principal, scope=grant.scope, department_id=department_id
        ):
            raise InvalidArgument("Unknown department.")

    @staticmethod
    async def _new_code(session: AsyncSession, principal: Principal, grant: Grant) -> str:
        for _ in range(5):
            code = f"EMP-{secrets.token_hex(4).upper()}"
            if not await repo.code_exists(
                session, principal=principal, scope=grant.scope, code=code
            ):
                return code
        raise Conflict("Could not allocate an employee code. Try again.")


async def _disable_account(
    session: AsyncSession, principal: Principal, scope: Scope, user_id: uuid.UUID
) -> None:
    stmt = apply_scope(update(User), User, principal, scope).where(User.id == user_id)
    await session.execute(stmt.values(is_active=False, token_version=User.token_version + 1))
    await token_repo.revoke_all_for_user(session, user_id, utc_now())


def _uuid(value: str) -> uuid.UUID:
    try:
        return uuid.UUID(value)
    except ValueError as exc:
        raise InvalidArgument("Invalid cursor.") from exc
