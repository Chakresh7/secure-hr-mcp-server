"""Publish FastMCP tool-gate (L2) denials as policy decisions.

G5 finding: a tool filtered by ``require_scopes`` reaches our middleware as
``NotFoundError`` (identical to an unknown tool, by design). This middleware
classifies it using the policy registry and the caller's token scopes and
publishes a Decision, the event Phase 9's audit log consumes. The client-facing
error is unchanged (no existence oracle).
"""

from __future__ import annotations

from typing import Any

from fastmcp.exceptions import NotFoundError
from fastmcp.server.middleware import Middleware, MiddlewareContext

from domain.policies.engine import TargetRef
from domain.policies.registry import POLICY
from mcp_server import context as ctx
from mcp_server.policies.registry import TOOL_POLICIES


class ToolGateDecisionMiddleware(Middleware):
    async def on_call_tool(self, context: MiddlewareContext[Any], call_next: Any) -> Any:
        name = str(getattr(context.message, "name", ""))
        try:
            result = await call_next(context)
        except NotFoundError:
            principal = ctx._principal.get()
            if principal is not None:
                policy = TOOL_POLICIES.get(name)
                if policy is None:
                    reason = "unknown_tool"
                else:
                    granted = principal.token_scopes or frozenset()
                    missing = sorted(p.value for p in policy.scopes if p.value not in granted)
                    reason = "missing_scope:" + ",".join(missing) if missing else "tool_gate"
                POLICY.record(
                    principal,
                    f"mcp.tool:{name[:64]}",
                    TargetRef(kind="tool"),
                    allowed=False,
                    reason=reason,
                )
            raise
        return result
