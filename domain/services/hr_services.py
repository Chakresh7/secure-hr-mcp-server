"""Attendance, leave, department and audit-query services.

Coarse permission checks via POLICY plus org filtering (Phase 6). Self-service
operations take NO employee identifier: they act on the principal's own linked
employee record. Phase 7 moves target-ID checks to record-level rules.
"""

from __future__ import annotations

import uuid
from datetime import UTC, date, datetime, timedelta

from sqlalchemy.ext.asyncio import AsyncSession

from core.security import utc_now
from database.models import LeaveStatus
from domain.dto.views import (
    AttendanceReport,
    AttendanceView,
    AuditLogView,
    DepartmentView,
    EmployeeHRView,
    LeaveRequestView,
    Page,
)
from domain.errors import Conflict, Forbidden, InvalidArgument, NotFound
from domain.pagination import decode_cursor, encode_cursor
from domain.policies.permissions import Permission
from domain.policies.registry import POLICY
from domain.principal import Principal
from domain.repositories import AnyRow
from domain.repositories import employees as employee_repo
from domain.repositories import hr_records as repo
from domain.services.employee_service import EmployeeService

MAX_ATTENDANCE_RANGE_DAYS = 92
MAX_LEAVE_DAYS = 30
MAX_BACKDATE_DAYS = 14
MAX_AUDIT_WINDOW = timedelta(days=31)


def _own_employee_id(principal: Principal) -> uuid.UUID:
    if principal.employee_id is None:
        raise NotFound("Your account is not linked to an employee record.")
    return principal.employee_id


def _check_range(start: date, end: date) -> None:
    if end < start:
        raise InvalidArgument("end_date must not be before start_date.")
    if (end - start).days + 1 > MAX_ATTENDANCE_RANGE_DAYS:
        raise InvalidArgument(f"Date range is limited to {MAX_ATTENDANCE_RANGE_DAYS} days.")


def _leave_view(row: AnyRow) -> LeaveRequestView:
    return LeaveRequestView(
        id=row.id,
        employee_id=row.employee_id,
        employee_name=row.employee_name,
        leave_type=row.leave_type,
        start_date=row.start_date,
        end_date=row.end_date,
        days=(row.end_date - row.start_date).days + 1,
        status=str(row.status),
        reason=row.reason,
        decided_at=row.decided_at,
        decision_note=row.decision_note,
    )


# --- attendance ----------------------------------------------------------------------------


class AttendanceService:
    async def mine(
        self, session: AsyncSession, principal: Principal, *, start: date, end: date
    ) -> AttendanceReport:
        POLICY.authorize(principal, Permission.ATTENDANCE_READ)
        _check_range(start, end)
        return await self._report(
            session, principal.org_id, _own_employee_id(principal), start, end
        )

    async def for_employee(
        self,
        session: AsyncSession,
        principal: Principal,
        employee_id: uuid.UUID,
        *,
        start: date,
        end: date,
    ) -> AttendanceReport:
        POLICY.authorize(principal, Permission.ATTENDANCE_READ_ALL)
        _check_range(start, end)
        if not await employee_repo.employee_exists(
            session, org_id=principal.org_id, employee_id=employee_id
        ):
            raise NotFound()
        return await self._report(session, principal.org_id, employee_id, start, end)

    @staticmethod
    async def _report(
        session: AsyncSession, org_id: uuid.UUID, employee_id: uuid.UUID, start: date, end: date
    ) -> AttendanceReport:
        rows = await repo.attendance(
            session, org_id=org_id, employee_id=employee_id, start=start, end=end
        )
        return AttendanceReport(
            employee_id=employee_id,
            start_date=start,
            end_date=end,
            records=[
                AttendanceView(
                    work_date=r.work_date,
                    status=str(r.status),
                    check_in=r.check_in,
                    check_out=r.check_out,
                )
                for r in rows
            ],
        )


# --- leave -------------------------------------------------------------------------------------


class LeaveService:
    async def mine(
        self, session: AsyncSession, principal: Principal, *, status: str | None
    ) -> list[LeaveRequestView]:
        POLICY.authorize(principal, Permission.LEAVE_READ)
        rows = await repo.leaves_for_employee(
            session,
            org_id=principal.org_id,
            employee_id=_own_employee_id(principal),
            status=status,
        )
        return [_leave_view(r) for r in rows]

    async def submit(
        self,
        session: AsyncSession,
        principal: Principal,
        *,
        leave_type: str,
        start: date,
        end: date,
        reason: str | None,
        today: date | None = None,
    ) -> LeaveRequestView:
        POLICY.authorize(principal, Permission.LEAVE_CREATE)
        employee_id = _own_employee_id(principal)  # never from arguments
        today = today or datetime.now(UTC).date()
        if end < start:
            raise InvalidArgument("end_date must not be before start_date.")
        days = (end - start).days + 1
        if days > MAX_LEAVE_DAYS:
            raise InvalidArgument(f"A single request is limited to {MAX_LEAVE_DAYS} days.")
        if start < today - timedelta(days=MAX_BACKDATE_DAYS):
            raise InvalidArgument(f"Leave cannot start more than {MAX_BACKDATE_DAYS} days ago.")
        if start.year != end.year:
            raise InvalidArgument("Split requests that cross a calendar year.")
        kind = await repo.leave_type(session, leave_type)
        if kind is None:
            raise InvalidArgument("Unknown leave type.")
        if await repo.overlapping_leave_exists(
            session, org_id=principal.org_id, employee_id=employee_id, start=start, end=end
        ):
            raise Conflict("You already have a pending or approved request for those dates.")
        if kind.is_paid:
            used = await repo.days_used(
                session,
                org_id=principal.org_id,
                employee_id=employee_id,
                leave_type_id=kind.id,
                year=start.year,
            )
            if used + days > kind.annual_quota_days:
                remaining = max(kind.annual_quota_days - used, 0)
                raise Conflict(f"Not enough {leave_type} leave left ({remaining} days remaining).")
        request_id = await repo.insert_leave(
            session,
            org_id=principal.org_id,
            employee_id=employee_id,
            leave_type_id=kind.id,
            start_date=start,
            end_date=end,
            reason=reason,
        )
        row = await repo.get_leave(session, org_id=principal.org_id, request_id=request_id)
        assert row is not None
        return _leave_view(row)

    async def all(
        self,
        session: AsyncSession,
        principal: Principal,
        *,
        limit: int,
        cursor: str | None = None,
        status: str | None = None,
        employee_id: uuid.UUID | None = None,
    ) -> Page[LeaveRequestView]:
        POLICY.authorize(principal, Permission.LEAVE_READ_ALL)
        raw = decode_cursor(cursor, size=2)
        before = None
        if raw:
            try:
                before = (datetime.fromisoformat(raw[0]), uuid.UUID(raw[1]))
            except ValueError as exc:
                raise InvalidArgument("Invalid cursor.") from exc
        rows = await repo.leave_page(
            session,
            org_id=principal.org_id,
            limit=limit,
            status=status,
            employee_id=employee_id,
            before=before,
        )
        items = [_leave_view(r) for r in rows[:limit]]
        next_cursor = None
        if len(rows) > limit:
            last = rows[limit - 1]
            next_cursor = encode_cursor([last.created_at.isoformat(), str(last.id)])
        return Page[LeaveRequestView](items=items, next_cursor=next_cursor)

    async def decide(
        self,
        session: AsyncSession,
        principal: Principal,
        request_id: uuid.UUID,
        *,
        approve: bool,
        note: str | None,
    ) -> LeaveRequestView:
        POLICY.authorize(principal, Permission.LEAVE_APPROVE)
        row = await repo.get_leave(
            session, org_id=principal.org_id, request_id=request_id, for_update=True
        )
        if row is None:
            raise NotFound()
        if row.requester_user_id is not None and row.requester_user_id == principal.user_id:
            raise Forbidden("You cannot decide your own leave request.", reason="self_approval")
        if str(row.status) != LeaveStatus.PENDING.value:
            raise Conflict(f"Only pending requests can be decided (this one is {row.status}).")
        await repo.decide_leave(
            session,
            org_id=principal.org_id,
            request_id=request_id,
            status=(LeaveStatus.APPROVED if approve else LeaveStatus.REJECTED).value,
            decided_by=principal.user_id,
            decided_at=utc_now(),
            note=note,
        )
        updated = await repo.get_leave(session, org_id=principal.org_id, request_id=request_id)
        assert updated is not None
        return _leave_view(updated)


# --- departments --------------------------------------------------------------------------------


class DepartmentService:
    async def list(self, session: AsyncSession, principal: Principal) -> list[DepartmentView]:
        POLICY.authorize(principal, Permission.DEPARTMENT_READ)
        rows = await repo.departments_with_headcount(session, org_id=principal.org_id)
        return [
            DepartmentView(
                id=r.id,
                name=r.name,
                description=r.description,
                active_headcount=int(r.active_headcount),
            )
            for r in rows
        ]

    async def employees(
        self,
        session: AsyncSession,
        principal: Principal,
        department_id: uuid.UUID,
        *,
        limit: int,
        cursor: str | None,
    ) -> Page[EmployeeHRView]:
        POLICY.authorize(principal, Permission.DEPARTMENT_READ, Permission.EMPLOYEE_READ_ALL)
        if not await employee_repo.department_exists(
            session, org_id=principal.org_id, department_id=department_id
        ):
            raise NotFound()
        return await EmployeeService().list(
            session, principal, limit=limit, cursor=cursor, department_id=department_id
        )


# --- audit (query side; Phase 9 writes the records) -------------------------------------------


class AuditQueryService:
    async def query(
        self,
        session: AsyncSession,
        principal: Principal,
        *,
        since: datetime | None,
        until: datetime | None,
        limit: int,
        cursor: str | None = None,
        user_id: uuid.UUID | None = None,
        action: str | None = None,
        outcome: str | None = None,
    ) -> Page[AuditLogView]:
        POLICY.authorize(principal, Permission.AUDIT_READ)
        until = until or utc_now()
        since = since or until - timedelta(days=1)
        if since.tzinfo is None or until.tzinfo is None:
            raise InvalidArgument("since/until must include a timezone.")
        if since >= until:
            raise InvalidArgument("since must be before until.")
        if until - since > MAX_AUDIT_WINDOW:
            raise InvalidArgument("The audit query window is limited to 31 days.")
        raw = decode_cursor(cursor, size=1)
        before_id = None
        if raw:
            if not raw[0].isdigit():
                raise InvalidArgument("Invalid cursor.")
            before_id = int(raw[0])
        rows = await repo.audit_page(
            session,
            org_id=principal.org_id,
            since=since,
            until=until,
            limit=limit,
            user_id=user_id,
            action=action,
            outcome=outcome,
            before_id=before_id,
        )
        items = [
            AuditLogView(
                id=r.id,
                timestamp=r.timestamp,
                user_id=r.user_id,
                client_id=r.client_id,
                action=r.action,
                resource_type=r.resource_type,
                resource_id=r.resource_id,
                outcome=str(r.outcome),
                reason=r.reason,
            )
            for r in rows[:limit]
        ]
        next_cursor = encode_cursor([str(items[-1].id)]) if len(rows) > limit else None
        return Page[AuditLogView](items=items, next_cursor=next_cursor)
