"""Audit MCP requests refused at the HTTP layer, before any MCP handler runs.

Outermost ASGI middleware of the MCP app. Records 401 (missing/invalid token),
403 (foreign Origin), 413 (body too large) and 421 (Host not allowed) with
org_id NULL: the caller is not authenticated, so no tenant can see these rows;
operators query them directly. Rows are capped per client IP and window so an
unauthenticated flood cannot fill the audit table (the excess is counted in logs).
"""

from __future__ import annotations

import logging
import uuid

from core.asgi import ASGIApp, Message, Receive, Scope, Send
from core.rate_limit import RateLimiter
from domain import audit
from domain.services.audit_writer import AuditWriter

logger = logging.getLogger("hr.mcp.audit")

_REFUSALS = {
    401: "invalid_token",
    403: "origin_rejected",
    413: "payload_too_large",
    421: "host_rejected",
}


def _header(scope: Scope, name: bytes) -> str | None:
    for key, value in scope.get("headers") or []:
        if key == name:
            return str(value.decode("latin-1"))
    return None


class PreAuthAuditMiddleware:
    def __init__(
        self,
        app: ASGIApp,
        *,
        writer: AuditWriter,
        limiter: RateLimiter,
        per_ip: int,
        window_s: int,
    ) -> None:
        self.app = app
        self.writer = writer
        self.limiter = limiter
        self.per_ip = per_ip
        self.window_s = window_s

    async def __call__(self, scope: Scope, receive: Receive, send: Send) -> None:
        if scope["type"] != "http":
            await self.app(scope, receive, send)
            return
        status = 0

        async def capture(message: Message) -> None:
            nonlocal status
            if message["type"] == "http.response.start":
                status = int(message["status"])
            await send(message)

        await self.app(scope, receive, capture)
        code = _REFUSALS.get(status)
        if code is not None:
            await self._record(scope, status, code)

    async def _record(self, scope: Scope, status: int, code: str) -> None:
        client = scope.get("client")
        ip = client[0] if client else None
        decision = await self.limiter.hit(
            f"preauth_audit:{ip}", limit=self.per_ip, window_s=self.window_s
        )
        if not decision.allowed:
            logger.warning("pre-auth audit sampling active", extra={"client_ip": ip})
            return
        reason = code
        if status == 401 and _header(scope, b"authorization") is None:
            reason = "missing_token"
        record = audit.AuditContext(
            action="mcp.auth.rejected",
            request_id=uuid.uuid4().hex,
            client_ip=ip,
            user_agent=_header(scope, b"user-agent"),
            metadata={
                "status": status,
                "method": str(scope.get("method", ""))[:16],
                "path": str(scope.get("path", ""))[:128],
            },
        )
        record.fail(code, reason)
        outcome, why = record.outcome(failed=True)
        await self.writer.write_or_log(record, outcome=outcome, reason=why)
