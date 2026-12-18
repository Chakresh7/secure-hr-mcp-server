"""MCP resources: read-only context served through the SAME scoped domain services
as the tools, so record-level authorization is inherited, never re-implemented.

URI template parameters are untrusted input exactly like tool arguments: they are
validated here (FastMCP's resource_security already rejects traversal sequences).
"""

from __future__ import annotations

import uuid
from typing import Any

from fastmcp import FastMCP

from domain.dto.views import PolicyDocumentView
from domain.errors import InvalidArgument
from domain.services.employee_service import EmployeeService
from domain.services.hr_services import DepartmentDetailService, PolicyDocService
from mcp_server.context import current_principal, current_session
from mcp_server.policies.registry import secured_resource

JSON = "application/json"
MARKDOWN = "text/markdown"

_employees = EmployeeService()
_departments = DepartmentDetailService()
_policies = PolicyDocService()


def _uuid(value: str, what: str) -> uuid.UUID:
    try:
        return uuid.UUID(value)
    except ValueError as exc:
        raise InvalidArgument(f"Invalid {what}.") from exc


def render_policy(doc: PolicyDocumentView) -> str:
    text = doc.body_md.rstrip()
    if doc.leave_types:
        rows = "\n".join(
            f"| {t.code} | {t.name} | {t.annual_quota_days} | {'yes' if t.is_paid else 'no'} |"
            for t in doc.leave_types
        )
        text += (
            "\n\n## Leave types (system reference data)\n\n"
            "| code | name | annual quota (days) | paid |\n|---|---|---|---|\n" + rows
        )
    return f"{text}\n\n_Policy version {doc.version}, effective {doc.effective_from}._\n"


def register(mcp: FastMCP[Any]) -> None:
    @secured_resource(
        mcp,
        "hr://me/profile",
        name="my_profile",
        description="Your own employee profile (JSON).",
        mime_type=JSON,
    )
    async def my_profile() -> str:
        view = await _employees.my_profile(current_session(), current_principal())
        return view.model_dump_json()

    @secured_resource(
        mcp,
        "hr://employees/{employee_id}",
        name="employee",
        description=(
            "One employee record (JSON). Employees can read only their own record; "
            "HR/admin can read any record in their organization."
        ),
        mime_type=JSON,
    )
    async def employee(employee_id: str) -> str:
        view = await _employees.get(
            current_session(), current_principal(), _uuid(employee_id, "employee id")
        )
        return view.model_dump_json()

    @secured_resource(
        mcp,
        "hr://departments/{department_id}",
        name="department",
        description=(
            "Department details and headcount (JSON). The employee roster is included "
            "only for callers allowed to list employees organization-wide."
        ),
        mime_type=JSON,
    )
    async def department(department_id: str) -> str:
        view = await _departments.get(
            current_session(), current_principal(), _uuid(department_id, "department id")
        )
        return view.model_dump_json()

    @secured_resource(
        mcp,
        "hr://policies/leave",
        name="leave_policy",
        description="Your organization's current leave policy and leave types (markdown).",
        mime_type=MARKDOWN,
    )
    async def leave_policy() -> str:
        return render_policy(
            await _policies.current(current_session(), current_principal(), "leave")
        )

    @secured_resource(
        mcp,
        "hr://policies/attendance",
        name="attendance_policy",
        description="Your organization's current attendance policy (markdown).",
        mime_type=MARKDOWN,
    )
    async def attendance_policy() -> str:
        return render_policy(
            await _policies.current(current_session(), current_principal(), "attendance")
        )
