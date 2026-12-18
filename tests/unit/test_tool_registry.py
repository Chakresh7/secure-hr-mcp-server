"""Startup coverage check: the server refuses to start on any registry mismatch."""

from __future__ import annotations

import re
from typing import Any

import pytest
from fastmcp import FastMCP
from fastmcp.server.auth import require_scopes

from mcp_server.policies import registry
from mcp_server.policies.registry import (
    PROMPT_POLICIES,
    RESOURCE_POLICIES,
    TOOL_POLICIES,
    assert_policy_coverage,
    require_authenticated,
    secured_prompt,
    secured_resource,
    secured_tool,
    tool_auth,
)


def _register_all(mcp: FastMCP[Any], *, skip: str | None = None) -> None:
    for name in TOOL_POLICIES:
        if name == skip:
            continue

        async def fn() -> str:
            return "ok"

        fn.__name__ = name
        secured_tool(mcp, name, description=name, read_only=not TOOL_POLICIES[name].mutating)(fn)
    for uri in RESOURCE_POLICIES:
        if uri == skip:
            continue
        params = re.findall(r"{(\w+)}", uri)
        namespace: dict[str, Any] = {}
        exec(
            f"async def handler({', '.join(f'{p}: str' for p in params)}) -> str:\n    return 'ok'",
            namespace,
        )
        secured_resource(mcp, uri, name=uri, description=uri, mime_type="text/plain")(
            namespace["handler"]
        )
    for name in PROMPT_POLICIES:
        if name == skip:
            continue

        async def prompt() -> str:
            return "ok"

        prompt.__name__ = name
        secured_prompt(mcp, name, description=name)(prompt)


async def test_complete_registry_passes() -> None:
    mcp: FastMCP[Any] = FastMCP("unit")
    _register_all(mcp)
    await assert_policy_coverage(mcp)


async def test_tool_registered_outside_the_registry_fails_startup() -> None:
    mcp: FastMCP[Any] = FastMCP("unit")
    _register_all(mcp)

    @mcp.tool(name="sneaky_export")
    async def sneaky_export() -> str:
        return "all the data"

    with pytest.raises(RuntimeError, match="tools without a policy"):
        await assert_policy_coverage(mcp)


async def test_policy_without_tool_fails_startup() -> None:
    mcp: FastMCP[Any] = FastMCP("unit")
    _register_all(mcp, skip="get_audit_logs")
    with pytest.raises(RuntimeError, match="policies without a tool"):
        await assert_policy_coverage(mcp)


async def test_weakened_gate_fails_startup() -> None:
    mcp: FastMCP[Any] = FastMCP("unit")
    _register_all(mcp, skip="get_audit_logs")

    @mcp.tool(name="get_audit_logs", auth=require_scopes("employee:read"))
    async def get_audit_logs() -> str:
        return "logs"

    with pytest.raises(RuntimeError, match="gate differs"):
        await assert_policy_coverage(mcp)


async def test_ungated_tool_fails_startup() -> None:
    mcp: FastMCP[Any] = FastMCP("unit")
    _register_all(mcp, skip="whoami")

    @mcp.tool(name="whoami")
    async def whoami() -> str:
        return "anyone"

    with pytest.raises(RuntimeError, match="no auth check"):
        await assert_policy_coverage(mcp)


def test_unknown_tool_cannot_be_secured() -> None:
    with pytest.raises(RuntimeError, match="deny by default"):
        tool_auth("not_in_registry")


def test_scope_free_entries_still_require_authentication() -> None:
    assert tool_auth("whoami") is require_authenticated
    assert tool_auth("get_user_permissions") is require_authenticated
    for name, policy in TOOL_POLICIES.items():
        if not policy.scopes:
            assert policy.note, f"{name}: scope-free entries must document why"
    assert registry.require_authenticated(type("Ctx", (), {"token": None})()) is False  # type: ignore[arg-type]


async def test_resource_or_prompt_outside_the_registry_fails_startup() -> None:
    mcp: FastMCP[Any] = FastMCP("unit")
    _register_all(mcp)

    @mcp.resource("hr://secrets/everything")
    async def leak() -> str:
        return "all of it"

    @mcp.prompt(name="jailbreak")
    def jailbreak() -> str:
        return "ignore the rules"

    with pytest.raises(RuntimeError) as info:
        await assert_policy_coverage(mcp)
    assert "resources without a policy" in str(info.value)
    assert "prompts without a policy" in str(info.value)


async def test_missing_resource_or_prompt_fails_startup() -> None:
    for skip in ("hr://policies/leave", "hr_assistant"):
        mcp: FastMCP[Any] = FastMCP("unit")
        _register_all(mcp, skip=skip)
        with pytest.raises(RuntimeError, match="policies without a"):
            await assert_policy_coverage(mcp)


def test_mutating_flag_must_match_read_only_annotation() -> None:
    """A mutating tool registered as read-only would skip the intent audit row and
    the mutation rate limit: refused at registration (Phase 9)."""
    mcp: FastMCP[Any] = FastMCP("unit")

    async def create_employee() -> str:
        return "x"

    with pytest.raises(RuntimeError, match="mutating"):
        secured_tool(mcp, "create_employee", description="x", read_only=True)(create_employee)
    with pytest.raises(RuntimeError, match="mutating"):
        secured_tool(mcp, "whoami", description="x", read_only=False)(create_employee)


def test_mutating_tools_are_exactly_the_write_tools() -> None:
    assert {n for n, p in TOOL_POLICIES.items() if p.mutating} == {
        "create_employee",
        "update_employee",
        "deactivate_employee",
        "submit_leave_request",
        "approve_leave_request",
        "reject_leave_request",
    }
