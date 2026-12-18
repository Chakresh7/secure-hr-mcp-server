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
import logging
from collections.abc import Awaitable, Callable, Mapping
from dataclasses import dataclass
from types import MappingProxyType
from typing import Any

from fastmcp import FastMCP
from fastmcp.exceptions import PromptError, ResourceError, ToolError
from fastmcp.server.auth import AuthContext, require_scopes

from domain import audit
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
    #: Changes data: audited with an intent row first, stricter rate limit, and
    #: must be registered with read_only=False (checked at registration).
    mutating: bool = False


def _p(*permissions: Permission, note: str = "", mutating: bool = False) -> ToolPolicy:
    return ToolPolicy(frozenset(permissions), note, mutating)


TOOL_POLICIES: Mapping[str, ToolPolicy] = MappingProxyType(
    {
        "whoami": _p(note="authenticated: returns only the caller's own identity"),
        # employees
        "get_my_profile": _p(P.EMPLOYEE_READ),
        # Record rule READ_EMPLOYEE decides SELF (employee:read) vs ORG (read_all).
        "get_employee": _p(P.EMPLOYEE_READ),
        "list_employees": _p(P.EMPLOYEE_READ_ALL),
        "create_employee": _p(P.EMPLOYEE_CREATE, mutating=True),
        "update_employee": _p(P.EMPLOYEE_UPDATE, mutating=True),
        "deactivate_employee": _p(P.EMPLOYEE_DELETE, mutating=True),
        # attendance
        "get_my_attendance": _p(P.ATTENDANCE_READ),
        "get_employee_attendance": _p(P.ATTENDANCE_READ_ALL),
        # leave
        "get_my_leaves": _p(P.LEAVE_READ),
        "submit_leave_request": _p(P.LEAVE_CREATE, mutating=True),
        "get_all_leave_requests": _p(P.LEAVE_READ_ALL),
        "approve_leave_request": _p(P.LEAVE_APPROVE, mutating=True),
        "reject_leave_request": _p(P.LEAVE_APPROVE, mutating=True),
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


#: Resources and resource templates (key: URI or URI template). Phase 8.
RESOURCE_POLICIES: Mapping[str, ToolPolicy] = MappingProxyType(
    {
        "hr://me/profile": _p(P.EMPLOYEE_READ),
        # Same record rule as get_employee: SELF with employee:read, ORG with read_all.
        "hr://employees/{employee_id}": _p(P.EMPLOYEE_READ),
        "hr://departments/{department_id}": _p(P.DEPARTMENT_READ),
        "hr://policies/leave": _p(note="authenticated: organization policy, no personal data"),
        "hr://policies/attendance": _p(note="authenticated: organization policy, no personal data"),
    }
)

#: Prompts (key: prompt name). Phase 8.
PROMPT_POLICIES: Mapping[str, ToolPolicy] = MappingProxyType(
    {
        "employee_self_service": _p(note="authenticated: steers to self-service tools only"),
        "leave_policy_assistant": _p(P.LEAVE_READ),
        "hr_assistant": _p(P.EMPLOYEE_READ_ALL),
    }
)


async def _rollback() -> None:
    session = request_ctx._session.get()
    if session is not None:
        await session.rollback()


def require_authenticated(ctx: AuthContext) -> bool:
    return ctx.token is not None


def _gate(table: Mapping[str, ToolPolicy], kind: str, key: str) -> Callable[[AuthContext], Any]:
    policy = table.get(key)
    if policy is None:
        raise RuntimeError(f"{kind} '{key}' has no policy entry (deny by default)")
    if policy.scopes:
        return require_scopes(*sorted(p.value for p in policy.scopes))
    return require_authenticated


def tool_auth(name: str) -> Callable[[AuthContext], Any]:
    return _gate(TOOL_POLICIES, "tool", name)


def _guarded(
    fn: Callable[..., Awaitable[Any]], error: type[ToolError | ResourceError | PromptError]
) -> Callable[..., Awaitable[Any]]:
    """Translate domain errors at the component boundary (FastMCP 4.2.10 masks every
    other exception before middleware sees it; pinned by the G5 contract tests) and
    roll back on any failure (defense in depth). functools.wraps keeps the signature
    for schema generation."""

    @functools.wraps(fn)
    async def wrapper(*args: Any, **kwargs: Any) -> Any:
        try:
            return await fn(*args, **kwargs)
        except DomainError as exc:
            await _rollback()
            if (context := audit.current()) is not None:
                context.fail(exc.code, exc.reason)
            # An expected, coded refusal: logged by FastMCP at INFO, not as an ERROR
            # with a traceback (Phase 8 finding F8-3).
            raise error(domain_error_message(exc), log_level=logging.INFO) from None
        except BaseException as exc:
            await _rollback()
            if (context := audit.current()) is not None:
                context.fail("internal", type(exc).__name__)
            raise

    return wrapper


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
    policy = TOOL_POLICIES.get(name)
    if policy is not None and policy.mutating == read_only:
        raise RuntimeError(f"tool '{name}': read_only disagrees with its policy's mutating flag")
    annotations: dict[str, Any] = {"readOnlyHint": read_only, "destructiveHint": destructive}
    if idempotent is not None:
        annotations["idempotentHint"] = idempotent
    register = mcp.tool(
        name=name, description=description, auth=tool_auth(name), annotations=annotations
    )

    def decorator(fn: Callable[..., Awaitable[Any]]) -> Any:
        return register(_guarded(fn, ToolError))

    return decorator


def secured_resource(
    mcp: FastMCP[Any], uri: str, *, name: str, description: str, mime_type: str
) -> Callable[[Callable[..., Any]], Any]:
    """The only way resources/templates are registered: gate from RESOURCE_POLICIES."""
    register = mcp.resource(
        uri,
        name=name,
        description=description,
        mime_type=mime_type,
        auth=_gate(RESOURCE_POLICIES, "resource", uri),
    )

    def decorator(fn: Callable[..., Awaitable[Any]]) -> Any:
        return register(_guarded(fn, ResourceError))

    return decorator


def secured_prompt(
    mcp: FastMCP[Any], name: str, *, description: str
) -> Callable[[Callable[..., Any]], Any]:
    """The only way prompts are registered: gate from PROMPT_POLICIES."""
    register = mcp.prompt(
        name=name, description=description, auth=_gate(PROMPT_POLICIES, "prompt", name)
    )

    def decorator(fn: Callable[..., Awaitable[Any]]) -> Any:
        return register(_guarded(fn, PromptError))

    return decorator


def _check(kind: str, components: Mapping[str, Any], table: Mapping[str, ToolPolicy]) -> list[str]:
    problems: list[str] = []
    if missing := sorted(set(components) - set(table)):
        problems.append(f"{kind}s without a policy: {missing}")
    if orphans := sorted(set(table) - set(components)):
        problems.append(f"policies without a {kind}: {orphans}")
    for key in sorted(set(components) & set(table)):
        expected = {p.value for p in table[key].scopes}
        check = components[key].auth
        if check is None:
            problems.append(f"{kind} '{key}' has no auth check")
        elif expected and set(getattr(check, "required_scopes", ())) != expected:
            problems.append(f"{kind} '{key}' gate differs from its policy")
        elif not expected and check is not require_authenticated:
            problems.append(f"{kind} '{key}' should require authentication only")
    return problems


async def assert_policy_coverage(mcp: FastMCP[Any]) -> None:
    """Startup check: every registered tool, resource, resource template and prompt
    matches its policy table exactly (deny by default, made mechanical)."""
    provider = mcp.local_provider
    tools = {tool.name: tool for tool in await provider.list_tools()}
    resources = {str(r.uri): r for r in await provider.list_resources()}
    templates = {t.uri_template: t for t in await provider.list_resource_templates()}
    prompts = {p.name: p for p in await provider.list_prompts()}
    problems = [
        *_check("tool", tools, TOOL_POLICIES),
        *_check("resource", {**resources, **templates}, RESOURCE_POLICIES),
        *_check("prompt", prompts, PROMPT_POLICIES),
    ]
    if lower := [n for n in [*tools, *prompts] if n != n.lower()]:
        problems.append(f"tool and prompt names must be lowercase: {lower}")
    if problems:
        raise RuntimeError("MCP policy coverage failed: " + "; ".join(problems))
