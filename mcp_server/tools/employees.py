"""Employee tools: thin adapters. Identity comes from the token, never arguments."""

from __future__ import annotations

from datetime import date
from typing import Annotated, Any, Literal

from fastmcp import FastMCP
from pydantic import Field

from domain.dto.views import EmployeeSelfView, EmployeeView, Page
from domain.services.employee_service import EmployeeService
from mcp_server.context import current_principal, current_session
from mcp_server.policies.registry import secured_tool
from mcp_server.tools.common import (
    Cursor,
    DepartmentId,
    EmployeeId,
    EmploymentStatusFilter,
    PageSize,
)

Name = Annotated[str, Field(min_length=1, max_length=200)]
Designation = Annotated[str, Field(min_length=1, max_length=120)]

_service = EmployeeService()


def register(mcp: FastMCP[Any]) -> None:
    @secured_tool(
        mcp,
        "get_my_profile",
        description="Return YOUR OWN employee profile. Takes no arguments.",
        idempotent=True,
    )
    async def get_my_profile() -> EmployeeSelfView:
        return await _service.my_profile(current_session(), current_principal())

    @secured_tool(
        mcp,
        "get_employee",
        description=(
            "Return one employee record. Employees may only read their own record; "
            "HR/admin may read any record in their organization."
        ),
        idempotent=True,
    )
    async def get_employee(employee_id: EmployeeId) -> EmployeeView:
        return await _service.get(current_session(), current_principal(), employee_id)

    @secured_tool(
        mcp,
        "list_employees",
        description=(
            "List employees in your organization (HR/admin), ordered by name. "
            "Optional filters: department, employment status, name search."
        ),
        idempotent=True,
    )
    async def list_employees(
        limit: PageSize = 20,
        cursor: Cursor = None,
        department_id: DepartmentId | None = None,
        status: EmploymentStatusFilter | None = None,
        search: Annotated[str | None, Field(max_length=100)] = None,
    ) -> Page[EmployeeView]:
        return await _service.list(
            current_session(),
            current_principal(),
            limit=limit,
            cursor=cursor,
            department_id=department_id,
            status=status,
            search=search,
        )

    @secured_tool(
        mcp,
        "create_employee",
        description=(
            "Create an employee record in your organization (HR/admin). Does not create "
            "or link a user account and cannot assign roles."
        ),
        read_only=False,
    )
    async def create_employee(
        *,
        full_name: Name,
        department_id: DepartmentId,
        designation: Designation,
        joining_date: date,
        manager_id: EmployeeId | None = None,
        employment_status: Literal["active", "probation"] = "probation",
    ) -> EmployeeView:
        return await _service.create(
            current_session(),
            current_principal(),
            full_name=full_name,
            department_id=department_id,
            designation=designation,
            joining_date=joining_date,
            manager_id=manager_id,
            employment_status=employment_status,
        )

    @secured_tool(
        mcp,
        "update_employee",
        description=(
            "Update name, department, designation or manager of an employee (HR/admin). "
            "Employment status changes are not possible here."
        ),
        read_only=False,
        idempotent=True,
    )
    async def update_employee(
        employee_id: EmployeeId,
        full_name: Name | None = None,
        department_id: DepartmentId | None = None,
        designation: Designation | None = None,
        manager_id: EmployeeId | None = None,
    ) -> EmployeeView:
        return await _service.update(
            current_session(),
            current_principal(),
            employee_id,
            {
                "full_name": full_name,
                "department_id": department_id,
                "designation": designation,
                "manager_id": manager_id,
            },
        )

    @secured_tool(
        mcp,
        "deactivate_employee",
        description=(
            "Deactivate an employee (admin). Marks the record inactive, disables the linked "
            "account and invalidates its sessions. Cannot target yourself."
        ),
        read_only=False,
        destructive=True,
    )
    async def deactivate_employee(
        employee_id: EmployeeId,
        reason: Annotated[str, Field(min_length=3, max_length=500)],
    ) -> EmployeeView:
        del reason  # recorded by the audit log (Phase 9); never stored on the record
        return await _service.deactivate(current_session(), current_principal(), employee_id)
