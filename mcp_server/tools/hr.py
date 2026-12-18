"""Attendance, leave, department and administration tools: thin adapters."""

from __future__ import annotations

import uuid
from datetime import date, datetime
from typing import Annotated, Any, Literal

from fastmcp import FastMCP
from pydantic import Field

from domain.dto.views import (
    AttendanceReport,
    AuditLogView,
    DepartmentView,
    EmployeeView,
    LeaveRequestView,
    Page,
    UserAccessView,
)
from domain.services.hr_services import (
    AttendanceService,
    AuditQueryService,
    DepartmentService,
    LeaveService,
)
from domain.services.rbac_service import RbacService
from mcp_server.context import current_principal, current_session
from mcp_server.policies.registry import secured_tool
from mcp_server.tools.common import (
    Cursor,
    DepartmentId,
    EmployeeId,
    LeaveRequestId,
    LeaveStatusFilter,
    LeaveTypeCode,
    Note,
    PageSize,
)

_attendance = AttendanceService()
_leave = LeaveService()
_departments = DepartmentService()
_audit = AuditQueryService()
_rbac = RbacService()


def register(mcp: FastMCP[Any]) -> None:
    # --- attendance -------------------------------------------------------------------

    @secured_tool(
        mcp,
        "get_my_attendance",
        description="Return YOUR OWN attendance between two dates (max 92 days).",
        idempotent=True,
    )
    async def get_my_attendance(start_date: date, end_date: date) -> AttendanceReport:
        return await _attendance.mine(
            current_session(), current_principal(), start=start_date, end=end_date
        )

    @secured_tool(
        mcp,
        "get_employee_attendance",
        description="Return an employee's attendance between two dates (HR/admin, max 92 days).",
        idempotent=True,
    )
    async def get_employee_attendance(
        employee_id: EmployeeId, start_date: date, end_date: date
    ) -> AttendanceReport:
        return await _attendance.for_employee(
            current_session(), current_principal(), employee_id, start=start_date, end=end_date
        )

    # --- leave --------------------------------------------------------------------------

    @secured_tool(
        mcp,
        "get_my_leaves",
        description="Return YOUR OWN leave requests, optionally filtered by status.",
        idempotent=True,
    )
    async def get_my_leaves(status: LeaveStatusFilter | None = None) -> list[LeaveRequestView]:
        return await _leave.mine(current_session(), current_principal(), status=status)

    @secured_tool(
        mcp,
        "submit_leave_request",
        description=(
            "Submit a leave request FOR YOURSELF (no employee parameter: it always applies "
            "to the caller). Max 30 days, no overlap with pending/approved leave."
        ),
        read_only=False,
    )
    async def submit_leave_request(
        leave_type: LeaveTypeCode,
        start_date: date,
        end_date: date,
        reason: Annotated[str | None, Field(max_length=1000)] = None,
    ) -> LeaveRequestView:
        return await _leave.submit(
            current_session(),
            current_principal(),
            leave_type=leave_type,
            start=start_date,
            end=end_date,
            reason=reason,
        )

    @secured_tool(
        mcp,
        "get_all_leave_requests",
        description="List leave requests in your organization, newest first (HR/admin).",
        idempotent=True,
    )
    async def get_all_leave_requests(
        limit: PageSize = 20,
        cursor: Cursor = None,
        status: LeaveStatusFilter | None = None,
        employee_id: EmployeeId | None = None,
    ) -> Page[LeaveRequestView]:
        return await _leave.all(
            current_session(),
            current_principal(),
            limit=limit,
            cursor=cursor,
            status=status,
            employee_id=employee_id,
        )

    @secured_tool(
        mcp,
        "approve_leave_request",
        description="Approve a PENDING leave request (HR/admin). You cannot approve your own.",
        read_only=False,
    )
    async def approve_leave_request(
        request_id: LeaveRequestId, note: Note = None
    ) -> LeaveRequestView:
        return await _leave.decide(
            current_session(), current_principal(), request_id, approve=True, note=note
        )

    @secured_tool(
        mcp,
        "reject_leave_request",
        description="Reject a PENDING leave request (HR/admin). You cannot reject your own.",
        read_only=False,
    )
    async def reject_leave_request(
        request_id: LeaveRequestId, note: Note = None
    ) -> LeaveRequestView:
        return await _leave.decide(
            current_session(), current_principal(), request_id, approve=False, note=note
        )

    # --- departments ------------------------------------------------------------------------

    @secured_tool(
        mcp,
        "list_departments",
        description="List departments in your organization with active headcount.",
        idempotent=True,
    )
    async def list_departments() -> list[DepartmentView]:
        return await _departments.list(current_session(), current_principal())

    @secured_tool(
        mcp,
        "get_department_employees",
        description="List the employees of one department (HR/admin).",
        idempotent=True,
    )
    async def get_department_employees(
        department_id: DepartmentId, limit: PageSize = 20, cursor: Cursor = None
    ) -> Page[EmployeeView]:
        return await _departments.employees(
            current_session(), current_principal(), department_id, limit=limit, cursor=cursor
        )

    # --- administration ------------------------------------------------------------------------

    @secured_tool(
        mcp,
        "get_audit_logs",
        description=(
            "Query your organization's audit log (admin). Window defaults to the last 24 h "
            "and is limited to 31 days."
        ),
        idempotent=True,
    )
    async def get_audit_logs(
        *,
        since: datetime | None = None,
        until: datetime | None = None,
        user_id: uuid.UUID | None = None,
        action: Annotated[str | None, Field(max_length=128)] = None,
        outcome: Literal["allowed", "denied", "error", "attempted"] | None = None,
        limit: Annotated[int, Field(ge=1, le=500)] = 100,
        cursor: Cursor = None,
    ) -> Page[AuditLogView]:
        return await _audit.query(
            current_session(),
            current_principal(),
            since=since,
            until=until,
            limit=limit,
            cursor=cursor,
            user_id=user_id,
            action=action,
            outcome=outcome,
        )

    @secured_tool(
        mcp,
        "get_user_permissions",
        description=(
            "Return effective roles and permissions. Without user_id: your own. "
            "Other users require admin rights."
        ),
        idempotent=True,
    )
    async def get_user_permissions(user_id: uuid.UUID | None = None) -> UserAccessView:
        principal = current_principal()
        access = await _rbac.effective_permissions(
            current_session(), principal, user_id or principal.user_id
        )
        return UserAccessView(
            user_id=access.user_id, roles=list(access.roles), permissions=list(access.permissions)
        )
