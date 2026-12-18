"""One audit row per MCP tool call, resource read and prompt render (Phase 9).

Outermost FastMCP middleware: it runs before the request transaction opens and
writes after it has committed or rolled back, in its own transaction, so a row
never claims success for a change that failed to commit, and denied or failed
requests are recorded although their business transaction rolled back.

Mutating tools first write an ``attempted`` row. If that row cannot be written,
the tool does not run (fail closed). Final rows are fail-open with a CRITICAL log:
reads keep working while the audit store is degraded.
"""

from __future__ import annotations

import logging
import re
import uuid
from collections.abc import Mapping
from typing import Any

from fastmcp.exceptions import (
    FastMCPError,
    NotFoundError,
    PromptError,
    ResourceError,
    ToolError,
)
from fastmcp.server.dependencies import get_access_token, get_http_request
from fastmcp.server.middleware import Middleware, MiddlewareContext

from domain import audit
from domain.services.audit_writer import AuditWriteError, AuditWriter
from mcp_server.auth.verifier import HrAccessToken
from mcp_server.policies.registry import TOOL_POLICIES

logger = logging.getLogger("hr.mcp.audit")

_SAFE_URI = re.compile(r"^hr://[A-Za-z0-9/_.-]{1,200}$")


def _request_details() -> tuple[str | None, str | None]:
    try:
        request = get_http_request()
    except RuntimeError:
        return None, None
    ip = request.client.host if request.client else None
    return ip, request.headers.get("user-agent")


def safe_uri(uri: str) -> str:
    return uri if _SAFE_URI.match(uri) else audit.REDACTED


class McpAuditMiddleware(Middleware):
    def __init__(self, writer: AuditWriter) -> None:
        self._writer = writer

    async def on_call_tool(self, context: MiddlewareContext[Any], call_next: Any) -> Any:
        name = str(getattr(context.message, "name", ""))[:64]
        arguments = getattr(context.message, "arguments", None)
        policy = TOOL_POLICIES.get(name)
        return await self._audited(
            context,
            call_next,
            action=f"mcp.tool.{name}",
            metadata={"arguments": audit.safe_arguments(arguments)},
            mutating=bool(policy and policy.mutating),
            error=ToolError,
        )

    async def on_read_resource(self, context: MiddlewareContext[Any], call_next: Any) -> Any:
        uri = str(getattr(context.message, "uri", ""))
        return await self._audited(
            context,
            call_next,
            action="mcp.resource.read",
            metadata={"uri": safe_uri(uri)},
            mutating=False,
            error=ResourceError,
        )

    async def on_get_prompt(self, context: MiddlewareContext[Any], call_next: Any) -> Any:
        name = str(getattr(context.message, "name", ""))[:64]
        arguments = getattr(context.message, "arguments", None)
        return await self._audited(
            context,
            call_next,
            action=f"mcp.prompt.{name}",
            metadata={"arguments": audit.safe_arguments(arguments)},
            mutating=False,
            error=PromptError,
        )

    async def _audited(
        self,
        context: MiddlewareContext[Any],
        call_next: Any,
        *,
        action: str,
        metadata: Mapping[str, Any],
        mutating: bool,
        error: type[ToolError | ResourceError | PromptError],
    ) -> Any:
        ip, user_agent = _request_details()
        record = audit.AuditContext(
            action=action,
            request_id=uuid.uuid4().hex,
            client_ip=ip,
            user_agent=user_agent,
            metadata=dict(metadata),
        )
        token = get_access_token()
        if isinstance(token, HrAccessToken):
            principal = token.principal
            record.identify(
                user_id=principal.user_id, org_id=principal.org_id, client_id=principal.client_id
            )
        with audit.audit_scope(record):
            if mutating:
                try:
                    await self._writer.write(record, outcome="attempted", reason=None)
                except AuditWriteError:
                    logger.critical(
                        "AUDIT WRITE FAILED: mutation refused", extra={"action": action}
                    )
                    raise error(
                        "unavailable: The change was not made because it could not be "
                        f"audited. (request_id={record.request_id})"
                    ) from None
            try:
                result = await call_next(context)
            except NotFoundError:
                if record.error_code is None:
                    record.fail("not_found", "component_unavailable")
                await self._finish(record, failed=True)
                raise
            except FastMCPError as exc:
                if record.error_code is None:
                    record.fail(audit.error_code_of(str(exc)) or "error", type(exc).__name__)
                await self._finish(record, failed=True)
                raise
            except BaseException as exc:
                if record.error_code is None:
                    record.fail("internal", type(exc).__name__)
                await self._finish(record, failed=True)
                raise
            await self._finish(record, failed=False)
            return result

    async def _finish(self, record: audit.AuditContext, *, failed: bool) -> None:
        outcome, reason = record.outcome(failed=failed)
        await self._writer.write_or_log(record, outcome=outcome, reason=reason)
