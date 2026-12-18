"""Per-request principal + tenant-bound DB session, and safe error mapping."""

from __future__ import annotations

import dataclasses
import logging
import uuid
from typing import Any

from fastmcp.exceptions import AuthorizationError
from fastmcp.server.dependencies import get_access_token
from fastmcp.server.middleware import Middleware, MiddlewareContext
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker

from database.session import set_tenant_context
from domain import audit
from domain.errors import DomainError
from mcp_server import context as ctx
from mcp_server.auth.verifier import HrAccessToken

logger = logging.getLogger("hr.mcp")


class RequestContextMiddleware(Middleware):
    """Bind the verified principal and a tenant-scoped transaction to ONE request.

    The principal comes only from the HrAccessToken built by HrTokenVerifier for
    this HTTP request, never from the MCP session or from request arguments. The
    transaction commits before the response is returned and rolls back on error.
    """

    def __init__(self, session_factory: async_sessionmaker[AsyncSession]) -> None:
        self._session_factory = session_factory

    async def on_request(self, context: MiddlewareContext[Any], call_next: Any) -> Any:
        token = get_access_token()
        if not isinstance(token, HrAccessToken):
            # Unreachable over HTTP (the bearer middleware rejects first), but fail
            # closed for any transport where no verified token exists (e.g. STDIO).
            raise AuthorizationError("Authentication required.")
        # One request id per request, shared with its audit row.
        record = audit.current()
        request_id = record.request_id if record and record.request_id else uuid.uuid4().hex
        principal = dataclasses.replace(token.principal, request_id=request_id)

        async with self._session_factory() as session:
            principal_token = ctx._principal.set(principal)
            session_token = ctx._session.set(session)
            try:
                await set_tenant_context(
                    session, org_id=principal.org_id, user_id=principal.user_id
                )
                result = await call_next(context)
                await session.commit()
                return result
            except BaseException:
                await session.rollback()
                raise
            finally:
                ctx._session.reset(session_token)
                ctx._principal.reset(principal_token)


def domain_error_message(exc: DomainError) -> str:
    """Safe client message: stable code + safe text + request id. Never the reason."""
    principal = ctx._principal.get()
    request_id = principal.request_id if principal else None
    logger.info("MCP request rejected", extra={"code": exc.code, "reason": exc.reason})
    return f"{exc.code}: {exc.message} (request_id={request_id})"
