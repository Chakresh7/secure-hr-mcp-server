"""Tool -> required token scopes: the ONE table that defines the L2 gate.

* Tools are registered only through ``secured_tool``, which applies FastMCP's
  ``require_scopes`` from this table (G5: hidden from discovery AND uncallable).
* ``assert_policy_coverage`` runs at startup and refuses to serve if any tool is
  missing here, any entry has no tool, or a tool's gate differs from its entry.
* L2 checks TOKEN scopes (what the client was granted). Services re-check the
  principal's EFFECTIVE permissions (DB AND token, L3) through the policy engine.
"""

from __future__ import annotations

import functools
from collections.abc import Awaitable, Callable, Mapping
from dataclasses import dataclass
from types import MappingProxyType
from typing import Any

from fastmcp import FastMCP
from fastmcp.exceptions import ToolError
from fastmcp.server.auth import AuthContext, require_scopes

from domain.errors import DomainError
from domain.policies.permissions import Permission
from mcp_server import context as request_ctx
from mcp_server.middleware.request_context import domain_error_message

P = Permission


@dataclass(frozen=True)
class ToolPolicy:
    scopes: frozenset[Permission]
    #: Why an entry needs no scope (record-level rule decides in the service).
    note: str = ""


def _p(*permissions: Permission, note: str = "") -> ToolPolicy:
    return ToolPolicy(frozenset(permissions), note)


TOOL_POLICIES: Mapping[str, ToolPolicy] = MappingProxyType(
    {
        "whoami": _p(note="authenticated: returns only the caller's own identity"),
        # employees
        "get_my_profile": _p(P.EMPLOYEE_READ),
        # Phase 6 interim: employee:read_all. Phase 7 relaxes to employee:read once
        # the record-level rule (self OR read_all) exists.
        "get_employee": _p(P.EMPLOYEE_READ_ALL),
        "list_employees": _p(P.EMPLOYEE_READ_ALL),
        "create_employee": _p(P.EMPLOYEE_CREATE),
        "update_employee": _p(P.EMPLOYEE_UPDATE),
        "deactivate_employee": _p(P.EMPLOYEE_DELETE),
        # attendance
        "get_my_attendance": _p(P.ATTENDANCE_READ),
        "get_employee_attendance": _p(P.ATTENDANCE_READ_ALL),
        # leave
        "get_my_leaves": _p(P.LEAVE_READ),
        "submit_leave_request": _p(P.LEAVE_CREATE),
        "get_all_leave_requests": _p(P.LEAVE_READ_ALL),
        "approve_leave_request": _p(P.LEAVE_APPROVE),
        "reject_leave_request": _p(P.LEAVE_APPROVE),
        # departments
        "list_departments": _p(P.DEPARTMENT_READ),
        "get_department_employees": _p(P.DEPARTMENT_READ, P.EMPLOYEE_READ_ALL),
        # administration
        "get_audit_logs": _p(P.AUDIT_READ),
        "get_user_permissions": _p(
            note="custom: self always allowed, others need rbac:read (policy rule)"
        ),
    }
)


async def _rollback() -> None:
    session = request_ctx._session.get()
    if session is not None:
        await session.rollback()


def require_authenticated(ctx: AuthContext) -> bool:
    return ctx.token is not None


def tool_auth(name: str) -> Callable[[AuthContext], Any]:
    policy = TOOL_POLICIES.get(name)
    if policy is None:
        raise RuntimeError(f"tool '{name}' has no entry in TOOL_POLICIES (deny by default)")
    if policy.scopes:
        return require_scopes(*sorted(p.value for p in policy.scopes))
    return require_authenticated


def secured_tool(
    mcp: FastMCP[Any],
    name: str,
    *,
    description: str,
    read_only: bool = True,
    destructive: bool = False,
    idempotent: bool | None = None,
) -> Callable[[Callable[..., Any]], Any]:
    """The only way tools are registered: the gate comes from TOOL_POLICIES."""
    annotations: dict[str, Any] = {"readOnlyHint": read_only, "destructiveHint": destructive}
    if idempotent is not None:
        annotations["idempotentHint"] = idempotent
    register = mcp.tool(
        name=name, description=description, auth=tool_auth(name), annotations=annotations
    )

    def decorator(fn: Callable[..., Awaitable[Any]]) -> Any:
        # FastMCP 4.2.10 wraps any exception raised in a tool into a MASKED ToolError
        # before middleware sees it (pinned by the G5 contract tests), so domain
        # errors are translated here, at the tool boundary, into safe messages.
        # functools.wraps keeps the signature for schema generation. The rollback is
        # defense in depth: RequestContextMiddleware also rolls back on the ToolError.
        @functools.wraps(fn)
        async def wrapper(*args: Any, **kwargs: Any) -> Any:
            try:
                return await fn(*args, **kwargs)
            except DomainError as exc:
                await _rollback()
                raise ToolError(domain_error_message(exc)) from None
            except BaseException:
                await _rollback()
                raise

        return register(wrapper)

    return decorator


async def assert_policy_coverage(mcp: FastMCP[Any]) -> None:
    """Startup check: registered tools and TOOL_POLICIES must match exactly."""
    tools = {tool.name: tool for tool in await mcp.local_provider.list_tools()}
    problems: list[str] = []
    if missing := sorted(set(tools) - set(TOOL_POLICIES)):
        problems.append(f"tools without a policy: {missing}")
    if orphans := sorted(set(TOOL_POLICIES) - set(tools)):
        problems.append(f"policies without a tool: {orphans}")
    for name in sorted(set(tools) & set(TOOL_POLICIES)):
        expected = {p.value for p in TOOL_POLICIES[name].scopes}
        check = tools[name].auth
        if check is None:
            problems.append(f"tool '{name}' has no auth check")
        elif expected and set(getattr(check, "required_scopes", ())) != expected:
            problems.append(f"tool '{name}' gate differs from its policy")
        elif not expected and check is not require_authenticated:
            problems.append(f"tool '{name}' should require authentication only")
    if lower := [n for n in tools if n != n.lower()]:
        problems.append(f"tool names must be lowercase: {lower}")
    if problems:
        raise RuntimeError("MCP tool policy coverage failed: " + "; ".join(problems))
