"""Request-scoped principal and DB session for MCP handlers.

Set by RequestContextMiddleware for exactly one JSON-RPC request and always reset
afterwards (ADR-12). Handlers must use these accessors, never tool arguments, to
learn who is calling.
"""

from __future__ import annotations

from contextvars import ContextVar

from sqlalchemy.ext.asyncio import AsyncSession

from domain.errors import Unauthenticated
from domain.principal import Principal

_principal: ContextVar[Principal | None] = ContextVar("hr_mcp_principal", default=None)
_session: ContextVar[AsyncSession | None] = ContextVar("hr_mcp_session", default=None)


def current_principal() -> Principal:
    principal = _principal.get()
    if principal is None:
        raise Unauthenticated(reason="no_principal_in_context")
    return principal


def current_session() -> AsyncSession:
    session = _session.get()
    if session is None:
        raise RuntimeError("no database session bound to this MCP request")
    return session
