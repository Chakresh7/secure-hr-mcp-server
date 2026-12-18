"""Declarative access expectations: the single source for discovery tests, the
record-level access matrix and the completeness test (risk R-02).

Roles are additive, as seeded: everyone holds `employee`, HR users also hold `hr`,
admins also hold `admin`.

Targets:  self    = the actor's own record
          peer    = another employee in the actor's organization
          foreign = an employee in another organization (tenant boundary)

Outcomes: ok | empty (ok, but zero items) | not_found | forbidden | conflict
          | hidden (MCP tool not granted by the token: "Unknown tool")
"""

from __future__ import annotations

from collections.abc import Mapping
from types import MappingProxyType
from typing import Literal

Outcome = Literal["ok", "empty", "not_found", "forbidden", "conflict", "hidden"]
Actor = Literal["employee", "hr", "admin"]
Target = Literal["self", "peer", "foreign"]

ROLES: Mapping[Actor, tuple[str, ...]] = MappingProxyType(
    {"employee": ("employee",), "hr": ("employee", "hr"), "admin": ("employee", "admin")}
)

# --- discovery ----------------------------------------------------------------------------

EMPLOYEE_TOOLS = frozenset(
    {
        "whoami",
        # Phase 7: gate employee:read; the READ_EMPLOYEE rule limits it to SELF.
        "get_employee",
        "get_my_profile",
        "get_my_attendance",
        "get_my_leaves",
        "submit_leave_request",
        "get_user_permissions",
    }
)

HR_TOOLS = EMPLOYEE_TOOLS | {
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

#: role set -> exact tools/list result for a realistically scoped token.
DISCOVERY: Mapping[tuple[str, ...], frozenset[str]] = MappingProxyType(
    {
        ROLES["employee"]: EMPLOYEE_TOOLS,
        ROLES["hr"]: HR_TOOLS,
        ROLES["admin"]: ADMIN_TOOLS,
    }
)


def _row(
    employee: tuple[Outcome, Outcome, Outcome],
    hr: tuple[Outcome, Outcome, Outcome],
    admin: tuple[Outcome, Outcome, Outcome],
) -> Mapping[Actor, Mapping[Target, Outcome]]:
    def expand(o: tuple[Outcome, Outcome, Outcome]) -> Mapping[Target, Outcome]:
        return MappingProxyType({"self": o[0], "peer": o[1], "foreign": o[2]})

    return MappingProxyType(
        {"employee": expand(employee), "hr": expand(hr), "admin": expand(admin)}
    )


HIDDEN3: tuple[Outcome, Outcome, Outcome] = ("hidden", "hidden", "hidden")

# --- MCP tools that take a target ------------------------------------------------------------

TOOL_MATRIX: Mapping[str, Mapping[Actor, Mapping[Target, Outcome]]] = MappingProxyType(
    {
        "get_employee": _row(
            ("ok", "not_found", "not_found"),
            ("ok", "ok", "not_found"),
            ("ok", "ok", "not_found"),
        ),
        "get_employee_attendance": _row(
            HIDDEN3, ("ok", "ok", "not_found"), ("ok", "ok", "not_found")
        ),
        "update_employee": _row(
            HIDDEN3, ("forbidden", "ok", "not_found"), ("forbidden", "ok", "not_found")
        ),
        "deactivate_employee": _row(HIDDEN3, HIDDEN3, ("forbidden", "ok", "not_found")),
        "approve_leave_request": _row(
            HIDDEN3, ("forbidden", "ok", "not_found"), ("forbidden", "ok", "not_found")
        ),
        "reject_leave_request": _row(
            HIDDEN3, ("forbidden", "ok", "not_found"), ("forbidden", "ok", "not_found")
        ),
        "get_all_leave_requests": _row(HIDDEN3, ("ok", "ok", "empty"), ("ok", "ok", "empty")),
        "get_department_employees": _row(
            HIDDEN3, ("ok", "ok", "not_found"), ("ok", "ok", "not_found")
        ),
        "get_user_permissions": _row(
            ("ok", "forbidden", "forbidden"),
            ("ok", "forbidden", "forbidden"),
            ("ok", "ok", "not_found"),
        ),
    }
)

_LISTING_TEST = "tests/mcp/test_tools.py::test_hr_listing_and_pagination_stay_in_tenant"

#: Tools without a target parameter: they can only act on the caller or the caller's
#: own organization. Each entry names the test that covers it.
TARGETLESS_TOOLS: Mapping[str, str] = MappingProxyType(
    {
        "whoami": "tests/mcp/test_mcp_auth.py",
        "get_my_profile": "tests/mcp/test_tools.py::test_self_service_flow",
        "get_my_attendance": "tests/mcp/test_tools.py::test_self_service_flow",
        "get_my_leaves": "tests/mcp/test_tools.py::test_self_service_flow",
        "submit_leave_request": "tests/mcp/test_tools.py::test_self_service_flow",
        "list_employees": _LISTING_TEST,
        "create_employee": "tests/mcp/test_tools.py::test_hr_employee_lifecycle",
        "list_departments": _LISTING_TEST,
        "get_audit_logs": "tests/security/test_isolation.py::test_unattributed_audit_rows",
    }
)

# --- FastAPI routes that take a target user --------------------------------------------------

API_MATRIX: Mapping[tuple[str, str], Mapping[Actor, Mapping[Target, Outcome]]] = MappingProxyType(
    {
        ("GET", "/api/v1/admin/users/{user_id}"): _row(
            ("forbidden",) * 3, ("forbidden",) * 3, ("ok", "ok", "not_found")
        ),
        ("PATCH", "/api/v1/admin/users/{user_id}"): _row(
            ("forbidden",) * 3, ("forbidden",) * 3, ("ok", "ok", "not_found")
        ),
        ("POST", "/api/v1/admin/users/{user_id}/disable"): _row(
            ("forbidden",) * 3, ("forbidden",) * 3, ("conflict", "ok", "not_found")
        ),
        ("GET", "/api/v1/admin/users/{user_id}/permissions"): _row(
            ("ok", "forbidden", "forbidden"),
            ("ok", "forbidden", "forbidden"),
            ("ok", "ok", "not_found"),
        ),
        ("PUT", "/api/v1/admin/users/{user_id}/roles/{role}"): _row(
            ("forbidden",) * 3, ("forbidden",) * 3, ("ok", "ok", "not_found")
        ),
        ("DELETE", "/api/v1/admin/users/{user_id}/roles/{role}"): _row(
            ("forbidden",) * 3, ("forbidden",) * 3, ("ok", "ok", "not_found")
        ),
    }
)

#: Authenticated routes without a target: they act on the caller or the caller's
#: organization only. Each entry names the test that covers it.
API_TARGETLESS: Mapping[tuple[str, str], str] = MappingProxyType(
    {
        ("POST", "/api/v1/auth/logout"): "tests/api/test_login.py",
        ("POST", "/api/v1/auth/logout-all"): "tests/api/test_login.py",
        ("GET", "/api/v1/auth/me"): "tests/api/test_login.py",
        ("POST", "/api/v1/auth/change-password"): "tests/api/test_login.py",
        ("POST", "/api/v1/admin/users"): "tests/api/test_admin_users.py",
        ("GET", "/api/v1/admin/users"): "tests/api/test_admin_users.py",
        ("GET", "/api/v1/admin/roles"): "tests/api/test_rbac.py",
        ("GET", "/api/v1/admin/permissions"): "tests/api/test_rbac.py",
        ("GET", "/api/v1/admin/audit-logs"): "tests/security/test_audit.py",
    }
)


# --- resources & prompts (Phase 8) ---------------------------------------------------------------

_ALL_ROLES_RESOURCES = frozenset(
    {
        "hr://me/profile",
        "hr://policies/leave",
        "hr://policies/attendance",
        "hr://employees/{employee_id}",
    }
)

#: actor -> exact union of resources/list and resources/templates/list.
RESOURCE_DISCOVERY: Mapping[str, frozenset[str]] = MappingProxyType(
    {
        "employee": _ALL_ROLES_RESOURCES,
        "hr": _ALL_ROLES_RESOURCES | {"hr://departments/{department_id}"},
        "admin": _ALL_ROLES_RESOURCES | {"hr://departments/{department_id}"},
    }
)

PROMPT_DISCOVERY: Mapping[str, frozenset[str]] = MappingProxyType(
    {
        "employee": frozenset({"employee_self_service", "leave_policy_assistant"}),
        "hr": frozenset({"employee_self_service", "leave_policy_assistant", "hr_assistant"}),
        "admin": frozenset({"employee_self_service", "leave_policy_assistant", "hr_assistant"}),
    }
)

#: Resource templates that take a target (exercised by test_access_matrix.py).
#: `hidden` = the component gate denies (indistinguishable from a missing resource).
RESOURCE_MATRIX: Mapping[str, Mapping[Actor, Mapping[Target, Outcome]]] = MappingProxyType(
    {
        "hr://employees/{employee_id}": _row(
            ("ok", "not_found", "not_found"),
            ("ok", "ok", "not_found"),
            ("ok", "ok", "not_found"),
        ),
        "hr://departments/{department_id}": _row(
            HIDDEN3, ("ok", "ok", "not_found"), ("ok", "ok", "not_found")
        ),
    }
)

_RP = "tests/mcp/test_resources_prompts.py"

TARGETLESS_RESOURCES: Mapping[str, str] = MappingProxyType(
    {
        "hr://me/profile": f"{_RP}::test_my_profile_resource_is_own_self_view",
        "hr://policies/leave": f"{_RP}::test_policies_are_tenant_isolated",
        "hr://policies/attendance": f"{_RP}::test_policies_are_tenant_isolated",
    }
)

PROMPT_TESTS: Mapping[str, str] = MappingProxyType(
    {
        "employee_self_service": f"{_RP}::test_self_service_prompt_has_preamble",
        "leave_policy_assistant": f"{_RP}::test_leave_policy_prompt_escapes_user_text",
        "hr_assistant": f"{_RP}::test_hr_prompt_validates_task_and_escapes_details",
    }
)
