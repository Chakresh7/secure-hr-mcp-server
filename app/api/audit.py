"""One audit row per API call under /api/ and per OAuth POST (Phase 9).

Pure ASGI, just inside RequestIdMiddleware: it opens the request's AuditContext
(collecting policy decisions, identity and the error code/reason that the
exception handlers record), lets the request run, and writes the row in its own
transaction after the response was sent. The action is the matched route
template (never the raw path), so IDs from URLs do not end up in action names.

Fail-open with a CRITICAL log: API mutations commit before the response, so the
row cannot gate them (MCP mutations, which an LLM drives, are gated instead).
"""

from __future__ import annotations

from typing import Any

from starlette.types import ASGIApp, Message, Receive, Scope, Send

from domain import audit
from domain.services.audit_writer import AuditWriter

_ERROR_CODES = {
    400: "bad_request",
    401: "unauthenticated",
    403: "forbidden",
    404: "not_found",
    405: "method_not_allowed",
    409: "conflict",
    413: "payload_too_large",
    422: "invalid_argument",
    429: "rate_limited",
}


def _audited(scope: Scope) -> bool:
    path: str = scope.get("path", "")
    method: str = scope.get("method", "")
    if method in ("OPTIONS", "HEAD"):
        return False
    return path.startswith("/api/") or (path.startswith("/oauth/") and method == "POST")


def _header(scope: Scope, name: bytes) -> str | None:
    for key, value in scope.get("headers") or []:
        if key == name:
            return str(value.decode("latin-1"))
    return None


class ApiAuditMiddleware:
    def __init__(self, app: ASGIApp, *, writer: AuditWriter) -> None:
        self.app = app
        self.writer = writer

    async def __call__(self, scope: Scope, receive: Receive, send: Send) -> None:
        if scope["type"] != "http" or not _audited(scope):
            await self.app(scope, receive, send)
            return
        client = scope.get("client")
        record = audit.AuditContext(
            action="api",
            request_id=(scope.get("state") or {}).get("request_id"),
            client_ip=client[0] if client else None,
            user_agent=_header(scope, b"user-agent"),
        )
        status = 500

        async def capture(message: Message) -> None:
            nonlocal status
            if message["type"] == "http.response.start":
                status = int(message["status"])
            await send(message)

        with audit.audit_scope(record):
            try:
                await self.app(scope, receive, capture)
            except BaseException:
                status = 500
                if record.error_code is None:
                    record.fail("internal", "unhandled_exception")
                raise
            finally:
                record.action = _action(scope)
                failed = status >= 400
                if failed and record.error_code is None:
                    record.fail(_ERROR_CODES.get(status, "internal" if status >= 500 else "error"))
                record.metadata["status"] = status
                outcome, reason = record.outcome(failed=failed)
                await self.writer.write_or_log(record, outcome=outcome, reason=reason)


def _action(scope: Scope) -> str:
    """``api.<METHOD> <full path template>``: path parameter VALUES are replaced by
    their names, so identifiers never end up in action names. (FastAPI 0.168's
    nested routers expose only the relative route path, hence the rebuild.)"""
    method = scope.get("method", "")
    if scope.get("route") is None:
        return f"api.{method} unmatched"
    params: dict[str, Any] = scope.get("path_params") or {}
    by_value = {str(value): name for name, value in params.items()}
    segments = [
        "{" + by_value[segment] + "}" if segment in by_value else segment
        for segment in str(scope.get("path", "")).split("/")
    ]
    return f"api.{method} {'/'.join(segments)}"[:128]
