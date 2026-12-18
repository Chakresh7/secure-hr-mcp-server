"""Publish FastMCP component-gate (L2) denials as policy decisions.

G5 finding: a tool, resource or prompt filtered by its auth check reaches our
middleware as ``NotFoundError`` (identical to an unknown component, by design).
This middleware classifies it using the policy registry and the caller's token
scopes and publishes a Decision, which the audit log records as ``denied``. The
client-facing error is unchanged (no existence oracle).
"""

from __future__ import annotations

import re
from collections.abc import Mapping
from typing import Any

from fastmcp.exceptions import NotFoundError
from fastmcp.server.middleware import Middleware, MiddlewareContext

from domain.policies.engine import TargetRef
from domain.policies.registry import POLICY
from mcp_server import context as ctx
from mcp_server.policies.registry import (
    PROMPT_POLICIES,
    RESOURCE_POLICIES,
    TOOL_POLICIES,
    ToolPolicy,
)

_TEMPLATE_PARAM = re.compile(r"\\\{[A-Za-z_][A-Za-z0-9_]*\\\}")


def _template_regex(template: str) -> re.Pattern[str]:
    return re.compile("^" + _TEMPLATE_PARAM.sub("[^/]+", re.escape(template)) + "$")


_RESOURCE_PATTERNS: list[tuple[re.Pattern[str], str]] = [
    (_template_regex(key), key) for key in RESOURCE_POLICIES
]


def resource_policy_key(uri: str) -> str | None:
    """The RESOURCE_POLICIES key (URI or template) that ``uri`` addresses."""
    for pattern, key in _RESOURCE_PATTERNS:
        if pattern.match(uri):
            return key
    return None


class ToolGateDecisionMiddleware(Middleware):
    async def on_call_tool(self, context: MiddlewareContext[Any], call_next: Any) -> Any:
        name = str(getattr(context.message, "name", ""))
        return await self._classified(
            context, call_next, kind="tool", key=name, table=TOOL_POLICIES
        )

    async def on_read_resource(self, context: MiddlewareContext[Any], call_next: Any) -> Any:
        uri = str(getattr(context.message, "uri", ""))
        return await self._classified(
            context,
            call_next,
            kind="resource",
            key=resource_policy_key(uri),
            table=RESOURCE_POLICIES,
        )

    async def on_get_prompt(self, context: MiddlewareContext[Any], call_next: Any) -> Any:
        name = str(getattr(context.message, "name", ""))
        return await self._classified(
            context, call_next, kind="prompt", key=name, table=PROMPT_POLICIES
        )

    @staticmethod
    async def _classified(
        context: MiddlewareContext[Any],
        call_next: Any,
        *,
        kind: str,
        key: str | None,
        table: Mapping[str, ToolPolicy],
    ) -> Any:
        try:
            return await call_next(context)
        except NotFoundError:
            principal = ctx._principal.get()
            if principal is not None:
                policy = table.get(key) if key is not None else None
                if policy is None:
                    reason = f"unknown_{kind}"
                else:
                    granted = principal.token_scopes or frozenset()
                    missing = sorted(p.value for p in policy.scopes if p.value not in granted)
                    reason = "missing_scope:" + ",".join(missing) if missing else f"{kind}_gate"
                POLICY.record(
                    principal,
                    f"mcp.{kind}:{(key or 'unknown')[:64]}",
                    TargetRef(kind=kind),
                    allowed=False,
                    reason=reason,
                )
            raise
