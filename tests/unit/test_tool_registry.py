"""Startup coverage check: the server refuses to start on any registry mismatch."""

from __future__ import annotations

from typing import Any

import pytest
from fastmcp import FastMCP
from fastmcp.server.auth import require_scopes

from mcp_server.policies import registry
from mcp_server.policies.registry import (
    TOOL_POLICIES,
    assert_policy_coverage,
    require_authenticated,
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
        secured_tool(mcp, name, description=name)(fn)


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
