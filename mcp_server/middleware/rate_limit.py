"""Per-principal MCP rate limits (Phase 9; in-process backend, risk register R-03).

Applied to tool calls, resource reads and prompt renders, keyed by the verified
user id (never by anything the client sends). Mutating tools and the audit query
tool have stricter, additional budgets. A refusal is an ordinary MCP error with
the stable code ``rate_limited`` and a ``retry_after`` hint, audited as denied.
"""

from __future__ import annotations

import logging
from typing import Any

from fastmcp.exceptions import PromptError, ResourceError, ToolError
from fastmcp.server.dependencies import get_access_token
from fastmcp.server.middleware import Middleware, MiddlewareContext

from core.config import Settings
from core.rate_limit import RateLimiter
from domain import audit
from mcp_server.auth.verifier import HrAccessToken
from mcp_server.policies.registry import TOOL_POLICIES

AUDIT_QUERY_TOOLS = frozenset({"get_audit_logs"})


class McpRateLimitMiddleware(Middleware):
    def __init__(self, limiter: RateLimiter, settings: Settings) -> None:
        self._limiter = limiter
        self._settings = settings

    async def on_call_tool(self, context: MiddlewareContext[Any], call_next: Any) -> Any:
        name = str(getattr(context.message, "name", ""))
        buckets = [("mcp", self._settings.mcp_rate_limit_per_principal)]
        policy = TOOL_POLICIES.get(name)
        if policy is not None and policy.mutating:
            buckets.append(("mcp_mutation", self._settings.mcp_mutation_rate_limit_per_principal))
        if name in AUDIT_QUERY_TOOLS:
            buckets.append(
                ("mcp_audit_query", self._settings.mcp_audit_query_rate_limit_per_principal)
            )
        await self._check(buckets, ToolError)
        return await call_next(context)

    async def on_read_resource(self, context: MiddlewareContext[Any], call_next: Any) -> Any:
        await self._check([("mcp", self._settings.mcp_rate_limit_per_principal)], ResourceError)
        return await call_next(context)

    async def on_get_prompt(self, context: MiddlewareContext[Any], call_next: Any) -> Any:
        await self._check([("mcp", self._settings.mcp_rate_limit_per_principal)], PromptError)
        return await call_next(context)

    async def _check(
        self,
        buckets: list[tuple[str, int]],
        error: type[ToolError | ResourceError | PromptError],
    ) -> None:
        token = get_access_token()
        if not isinstance(token, HrAccessToken):
            return  # RequestContextMiddleware rejects unauthenticated requests next.
        user = token.principal.user_id
        for bucket, limit in buckets:
            decision = await self._limiter.hit(
                f"{bucket}:{user}", limit=limit, window_s=self._settings.rate_limit_window_s
            )
            if not decision.allowed:
                record = audit.current()
                if record is not None:
                    record.fail("rate_limited", bucket)
                request_id = record.request_id if record is not None else None
                raise error(
                    "rate_limited: Too many requests. Try again later. "
                    f"(request_id={request_id}, retry_after={decision.retry_after_s})",
                    log_level=logging.INFO,
                )
