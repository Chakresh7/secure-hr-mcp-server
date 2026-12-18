"""Attendance, leave, department and audit queries. Every tenant-table function
takes a mandatory record ``scope`` and filters only through ``apply_scope``."""

from __future__ import annotations

import uuid
from datetime import date, datetime
from typing import Any

from sqlalchemy import and_, case, extract, func, insert, select, tuple_, update
from sqlalchemy.ext.asyncio import AsyncSession

from database.models import (
    AttendanceRecord,
    AuditLog,
    Department,
    Employee,
    LeaveRequest,
    LeaveStatus,
    LeaveType,
    OrgPolicy,
)
from domain.policies.engine import Scope
from domain.principal import Principal
from domain.repositories import AnyRow
from domain.repositories.scoping import apply_scope, require_org

# --- attendance ------------------------------------------------------------------------


async def attendance(
    session: AsyncSession,
    *,
    principal: Principal,
    scope: Scope,
    employee_id: uuid.UUID,
    start: date,
    end: date,
) -> list[AnyRow]:
    stmt = apply_scope(
        select(
            AttendanceRecord.work_date,
            AttendanceRecord.status,
            AttendanceRecord.check_in,
            AttendanceRecord.check_out,
        ),
        AttendanceRecord,
        principal,
        scope,
    ).where(
        AttendanceRecord.employee_id == employee_id,
        AttendanceRecord.work_date.between(start, end),
    )
    return list((await session.execute(stmt.order_by(AttendanceRecord.work_date))).all())


# --- leave -------------------------------------------------------------------------------

_LEAVE_COLUMNS = (
    select(
        LeaveRequest.id,
        LeaveRequest.employee_id,
        Employee.full_name.label("employee_name"),
        Employee.user_id.label("requester_user_id"),
        LeaveType.code.label("leave_type"),
        LeaveRequest.start_date,
        LeaveRequest.end_date,
        LeaveRequest.status,
        LeaveRequest.reason,
        LeaveRequest.decided_at,
        LeaveRequest.decision_note,
        LeaveRequest.created_at,
    )
    .join(
        Employee,
        and_(Employee.org_id == LeaveRequest.org_id, Employee.id == LeaveRequest.employee_id),
    )
    .join(LeaveType, LeaveType.id == LeaveRequest.leave_type_id)
)

ACTIVE_LEAVE = (LeaveStatus.PENDING.value, LeaveStatus.APPROVED.value)


async def leave_page(
    session: AsyncSession,
    *,
    principal: Principal,
    scope: Scope,
    limit: int,
    status: str | None = None,
    employee_id: uuid.UUID | None = None,
    before: tuple[datetime, uuid.UUID] | None = None,
) -> list[AnyRow]:
    stmt = apply_scope(_LEAVE_COLUMNS, LeaveRequest, principal, scope)
    if status is not None:
        stmt = stmt.where(LeaveRequest.status == status)
    if employee_id is not None:
        stmt = stmt.where(LeaveRequest.employee_id == employee_id)
    if before is not None:
        stmt = stmt.where(tuple_(LeaveRequest.created_at, LeaveRequest.id) < tuple_(*before))
    stmt = stmt.order_by(LeaveRequest.created_at.desc(), LeaveRequest.id.desc()).limit(limit + 1)
    return list((await session.execute(stmt)).all())


async def get_leave(
    session: AsyncSession,
    *,
    principal: Principal,
    scope: Scope,
    request_id: uuid.UUID,
    for_update: bool = False,
) -> AnyRow | None:
    stmt = apply_scope(_LEAVE_COLUMNS, LeaveRequest, principal, scope).where(
        LeaveRequest.id == request_id
    )
    if for_update:
        stmt = stmt.with_for_update(of=LeaveRequest)
    return (await session.execute(stmt)).one_or_none()


async def leave_type(session: AsyncSession, code: str) -> AnyRow | None:
    """Global reference data (not tenant-scoped)."""
    stmt = select(LeaveType.id, LeaveType.code, LeaveType.annual_quota_days, LeaveType.is_paid)
    return (await session.execute(stmt.where(LeaveType.code == code))).one_or_none()


async def overlapping_leave_exists(
    session: AsyncSession,
    *,
    principal: Principal,
    scope: Scope,
    employee_id: uuid.UUID,
    start: date,
    end: date,
) -> bool:
    stmt = apply_scope(select(func.count()), LeaveRequest, principal, scope).where(
        LeaveRequest.employee_id == employee_id,
        LeaveRequest.status.in_(ACTIVE_LEAVE),
        LeaveRequest.start_date <= end,
        LeaveRequest.end_date >= start,
    )
    return bool(await session.scalar(stmt))


async def days_used(
    session: AsyncSession,
    *,
    principal: Principal,
    scope: Scope,
    employee_id: uuid.UUID,
    leave_type_id: int,
    year: int,
) -> int:
    days = LeaveRequest.end_date - LeaveRequest.start_date + 1
    stmt = apply_scope(
        select(func.coalesce(func.sum(days), 0)), LeaveRequest, principal, scope
    ).where(
        LeaveRequest.employee_id == employee_id,
        LeaveRequest.leave_type_id == leave_type_id,
        LeaveRequest.status.in_(ACTIVE_LEAVE),
        extract("year", LeaveRequest.start_date) == year,
    )
    return int(await session.scalar(stmt) or 0)


async def insert_leave(
    session: AsyncSession,
    *,
    principal: Principal,
    scope: Scope,
    employee_id: uuid.UUID,
    **values: Any,
) -> uuid.UUID:
    # At SELF scope a request can only ever be for the principal's own record.
    if scope is Scope.SELF and employee_id != principal.employee_id:
        raise ValueError("SELF-scoped leave must belong to the principal")
    return (
        await session.execute(
            insert(LeaveRequest)
            .values(org_id=principal.org_id, employee_id=employee_id, **values)
            .returning(LeaveRequest.id)
        )
    ).scalar_one()


async def decide_leave(
    session: AsyncSession,
    *,
    principal: Principal,
    scope: Scope,
    request_id: uuid.UUID,
    status: str,
    decided_at: datetime,
    note: str | None,
) -> None:
    require_org(scope)
    stmt = apply_scope(update(LeaveRequest), LeaveRequest, principal, scope)
    await session.execute(
        stmt.where(LeaveRequest.id == request_id).values(
            status=status, decided_by=principal.user_id, decided_at=decided_at, decision_note=note
        )
    )


# --- departments ---------------------------------------------------------------------------


async def departments_with_headcount(
    session: AsyncSession,
    *,
    principal: Principal,
    scope: Scope,
    department_id: uuid.UUID | None = None,
) -> list[AnyRow]:
    active = case((Employee.employment_status != "inactive", 1), else_=None)
    stmt = (
        apply_scope(
            select(
                Department.id,
                Department.name,
                Department.description,
                func.count(active).label("active_headcount"),
            ),
            Department,
            principal,
            scope,
        )
        .outerjoin(
            Employee,
            and_(Employee.org_id == Department.org_id, Employee.department_id == Department.id),
        )
        .group_by(Department.id, Department.name, Department.description)
        .order_by(Department.name)
    )
    if department_id is not None:
        stmt = stmt.where(Department.id == department_id)
    return list((await session.execute(stmt)).all())


# --- policy documents ------------------------------------------------------------------------


async def current_policy(
    session: AsyncSession, *, principal: Principal, scope: Scope, kind: str, as_of: date
) -> AnyRow | None:
    stmt = (
        apply_scope(
            select(OrgPolicy.kind, OrgPolicy.version, OrgPolicy.effective_from, OrgPolicy.body_md),
            OrgPolicy,
            principal,
            scope,
        )
        .where(OrgPolicy.kind == kind, OrgPolicy.effective_from <= as_of)
        .order_by(OrgPolicy.effective_from.desc(), OrgPolicy.version.desc())
        .limit(1)
    )
    return (await session.execute(stmt)).one_or_none()


async def leave_types(session: AsyncSession) -> list[AnyRow]:
    """Global reference data (not tenant-scoped)."""
    stmt = select(
        LeaveType.code, LeaveType.name, LeaveType.annual_quota_days, LeaveType.is_paid
    ).order_by(LeaveType.id)
    return list((await session.execute(stmt)).all())


# --- audit -----------------------------------------------------------------------------------


async def audit_page(
    session: AsyncSession,
    *,
    principal: Principal,
    scope: Scope,
    since: datetime,
    until: datetime,
    limit: int,
    user_id: uuid.UUID | None = None,
    action: str | None = None,
    outcome: str | None = None,
    before_id: int | None = None,
) -> list[AnyRow]:
    stmt = apply_scope(
        select(
            AuditLog.id,
            AuditLog.timestamp,
            AuditLog.user_id,
            AuditLog.client_id,
            AuditLog.action,
            AuditLog.resource_type,
            AuditLog.resource_id,
            AuditLog.outcome,
            AuditLog.reason,
        ),
        AuditLog,
        principal,
        scope,
    ).where(AuditLog.timestamp >= since, AuditLog.timestamp < until)
    if user_id is not None:
        stmt = stmt.where(AuditLog.user_id == user_id)
    if action is not None:
        stmt = stmt.where(AuditLog.action == action)
    if outcome is not None:
        stmt = stmt.where(AuditLog.outcome == outcome)
    if before_id is not None:
        stmt = stmt.where(AuditLog.id < before_id)
    stmt = stmt.order_by(AuditLog.id.desc()).limit(limit + 1)
    return list((await session.execute(stmt)).all())
