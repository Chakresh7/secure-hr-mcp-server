"""Attendance, leave, department and audit-query services with record-level
authorization (Phase 7).

Self-service operations take NO employee identifier: they act on the principal's
own linked record. Every lookup uses the scope returned by the policy engine; a
target outside it is reported as not_found and published as a denied decision.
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
    DepartmentDetailView,
    DepartmentView,
    EmployeeView,
    LeaveRequestView,
    LeaveTypeView,
    Page,
    PolicyDocumentView,
    untrusted,
)
from domain.errors import Conflict, InvalidArgument, NotFound
from domain.pagination import decode_cursor, encode_cursor
from domain.policies.engine import Action, Scope, TargetRef
from domain.policies.permissions import Permission
from domain.policies.registry import POLICY
from domain.principal import Principal
from domain.repositories import AnyRow
from domain.repositories import employees as employee_repo
from domain.repositories import hr_records as repo
from domain.services.employee_service import EmployeeService
from domain.services.scoped import not_in_scope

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
        reason=untrusted(row.reason),
        decided_at=row.decided_at,
        decision_note=untrusted(row.decision_note),
    )


# --- attendance ----------------------------------------------------------------------------


class AttendanceService:
    async def mine(
        self, session: AsyncSession, principal: Principal, *, start: date, end: date
    ) -> AttendanceReport:
        employee_id = _own_employee_id(principal)
        target = TargetRef(kind="employee", id=employee_id, owner_user_id=principal.user_id)
        grant = POLICY.authorize_action(principal, Action.READ_ATTENDANCE, target)
        _check_range(start, end)
        return await self._report(
            session,
            principal=principal,
            scope=grant.scope,
            employee_id=employee_id,
            start=start,
            end=end,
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
        target = TargetRef(kind="employee", id=employee_id)
        grant = POLICY.authorize_action(principal, Action.READ_ATTENDANCE, target)
        _check_range(start, end)
        # Resolve the target through the EMPLOYEE scope first: out of scope -> not_found
        # (an empty report would otherwise reveal nothing, but also hide the denial).
        employee_grant = POLICY.authorize_action(principal, Action.READ_EMPLOYEE, target)
        visible = await employee_repo.employee_exists(
            session, principal=principal, scope=employee_grant.scope, employee_id=employee_id
        )
        if not visible or (grant.scope is Scope.SELF and employee_id != principal.employee_id):
            raise not_in_scope(principal, Action.READ_ATTENDANCE, target)
        return await self._report(
            session,
            principal=principal,
            scope=grant.scope,
            employee_id=employee_id,
            start=start,
            end=end,
        )

    @staticmethod
    async def _report(
        session: AsyncSession,
        *,
        principal: Principal,
        scope: Scope,
        employee_id: uuid.UUID,
        start: date,
        end: date,
    ) -> AttendanceReport:
        rows = await repo.attendance(
            session,
            principal=principal,
            scope=scope,
            employee_id=employee_id,
            start=start,
            end=end,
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
        employee_id = _own_employee_id(principal)
        grant = POLICY.authorize_action(principal, Action.READ_LEAVE)
        rows = await repo.leave_page(
            session,
            principal=principal,
            scope=grant.scope,
            limit=200,
            status=status,
            employee_id=employee_id,
        )
        return [_leave_view(r) for r in rows[:200]]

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
        grant = POLICY.authorize_action(principal, Action.SUBMIT_LEAVE)  # always SELF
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
            session,
            principal=principal,
            scope=grant.scope,
            employee_id=employee_id,
            start=start,
            end=end,
        ):
            raise Conflict("You already have a pending or approved request for those dates.")
        if kind.is_paid:
            used = await repo.days_used(
                session,
                principal=principal,
                scope=grant.scope,
                employee_id=employee_id,
                leave_type_id=kind.id,
                year=start.year,
            )
            if used + days > kind.annual_quota_days:
                remaining = max(kind.annual_quota_days - used, 0)
                raise Conflict(f"Not enough {leave_type} leave left ({remaining} days remaining).")
        request_id = await repo.insert_leave(
            session,
            principal=principal,
            scope=grant.scope,
            employee_id=employee_id,
            leave_type_id=kind.id,
            start_date=start,
            end_date=end,
            reason=reason,
        )
        row = await repo.get_leave(
            session, principal=principal, scope=grant.scope, request_id=request_id
        )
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
        grant = POLICY.authorize_action(principal, Action.READ_LEAVE)
        raw = decode_cursor(cursor, size=2)
        before = None
        if raw:
            try:
                before = (datetime.fromisoformat(raw[0]), uuid.UUID(raw[1]))
            except ValueError as exc:
                raise InvalidArgument("Invalid cursor.") from exc
        rows = await repo.leave_page(
            session,
            principal=principal,
            scope=grant.scope,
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
        target = TargetRef(kind="leave_request", id=request_id)
        grant = POLICY.authorize_action(principal, Action.DECIDE_LEAVE, target)
        row = await repo.get_leave(
            session, principal=principal, scope=grant.scope, request_id=request_id, for_update=True
        )
        if row is None:
            raise not_in_scope(principal, Action.DECIDE_LEAVE, target)
        # Owner-based constraint once the requester is known: no self-approval.
        POLICY.authorize_action(
            principal,
            Action.DECIDE_LEAVE,
            TargetRef(kind="leave_request", id=request_id, owner_user_id=row.requester_user_id),
        )
        if str(row.status) != LeaveStatus.PENDING.value:
            raise Conflict(f"Only pending requests can be decided (this one is {row.status}).")
        await repo.decide_leave(
            session,
            principal=principal,
            scope=grant.scope,
            request_id=request_id,
            status=(LeaveStatus.APPROVED if approve else LeaveStatus.REJECTED).value,
            decided_at=utc_now(),
            note=note,
        )
        updated = await repo.get_leave(
            session, principal=principal, scope=grant.scope, request_id=request_id
        )
        assert updated is not None
        return _leave_view(updated)


# --- departments --------------------------------------------------------------------------------


class DepartmentService:
    async def list(self, session: AsyncSession, principal: Principal) -> list[DepartmentView]:
        grant = POLICY.authorize_action(principal, Action.READ_DEPARTMENT)
        rows = await repo.departments_with_headcount(
            session, principal=principal, scope=grant.scope
        )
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
    ) -> Page[EmployeeView]:
        target = TargetRef(kind="department", id=department_id)
        dept_grant = POLICY.authorize_action(principal, Action.READ_DEPARTMENT, target)
        if not await employee_repo.department_exists(
            session, principal=principal, scope=dept_grant.scope, department_id=department_id
        ):
            raise not_in_scope(principal, Action.READ_DEPARTMENT, target)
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
        grant = POLICY.authorize_action(principal, Action.READ_AUDIT)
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
            principal=principal,
            scope=grant.scope,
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


# --- department detail and policy documents (Phase 8 resources) -------------------------------

DEPARTMENT_EMPLOYEE_PREVIEW = 100


class DepartmentDetailService:
    async def get(
        self, session: AsyncSession, principal: Principal, department_id: uuid.UUID
    ) -> DepartmentDetailView:
        target = TargetRef(kind="department", id=department_id)
        grant = POLICY.authorize_action(principal, Action.READ_DEPARTMENT, target)
        rows = await repo.departments_with_headcount(
            session, principal=principal, scope=grant.scope, department_id=department_id
        )
        if not rows:
            raise not_in_scope(principal, Action.READ_DEPARTMENT, target)
        row = rows[0]
        employees: list[EmployeeView] | None = None
        truncated = False
        # The roster is included only when the caller may list employees org-wide.
        if principal.has(Permission.EMPLOYEE_READ_ALL):
            page = await EmployeeService().list(
                session, principal, limit=DEPARTMENT_EMPLOYEE_PREVIEW, department_id=department_id
            )
            employees, truncated = list(page.items), page.next_cursor is not None
        return DepartmentDetailView(
            id=row.id,
            name=row.name,
            description=row.description,
            active_headcount=int(row.active_headcount),
            employees=employees,
            employees_truncated=truncated,
        )


class PolicyDocService:
    async def current(
        self, session: AsyncSession, principal: Principal, kind: str, *, today: date | None = None
    ) -> PolicyDocumentView:
        if kind not in ("leave", "attendance"):
            raise InvalidArgument("Unknown policy.")
        target = TargetRef(kind="org_policy")
        grant = POLICY.authorize_action(principal, Action.READ_ORG_POLICY, target)
        row = await repo.current_policy(
            session,
            principal=principal,
            scope=grant.scope,
            kind=kind,
            as_of=today or datetime.now(UTC).date(),
        )
        if row is None:
            raise NotFound(f"No {kind} policy has been published for your organization.")
        leave_types = None
        if kind == "leave":
            leave_types = [
                LeaveTypeView(
                    code=t.code,
                    name=t.name,
                    annual_quota_days=t.annual_quota_days,
                    is_paid=t.is_paid,
                )
                for t in await repo.leave_types(session)
            ]
        return PolicyDocumentView(
            kind=row.kind,
            version=row.version,
            effective_from=row.effective_from,
            body_md=row.body_md,
            leave_types=leave_types,
        )
