"""Declarative access expectations (single source for discovery and, from Phase 7,
record-level matrix tests). Roles are additive, as seeded: everyone holds
`employee`, HR users also hold `hr`, admins also hold `admin`."""

from __future__ import annotations

from collections.abc import Mapping
from types import MappingProxyType

EMPLOYEE_TOOLS = frozenset(
    {
        "whoami",
        "get_my_profile",
        "get_my_attendance",
        "get_my_leaves",
        "submit_leave_request",
        "get_user_permissions",
    }
)

HR_TOOLS = EMPLOYEE_TOOLS | {
    # Phase 6: get_employee requires employee:read_all (interim). Phase 7 moves it
    # into EMPLOYEE_TOOLS once the self-or-read_all record rule exists.
    "get_employee",
    "list_employees",
    "create_employee",
    "update_employee",
    "get_employee_attendance",
    "get_all_leave_requests",
    "approve_leave_request",
    "reject_leave_request",
    "list_departments",
    "get_department_employees",
}

ADMIN_TOOLS = HR_TOOLS | {"deactivate_employee", "get_audit_logs"}

#: role set -> exact tools/list result when the client was granted every scope.
DISCOVERY: Mapping[tuple[str, ...], frozenset[str]] = MappingProxyType(
    {
        ("employee",): EMPLOYEE_TOOLS,
        ("employee", "hr"): HR_TOOLS,
        ("employee", "admin"): ADMIN_TOOLS,
    }
)
