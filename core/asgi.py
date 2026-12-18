"""Framework-free ASGI middleware shared by the API and the MCP server (Phase 9).

Plain ASGI (no Starlette/FastAPI import) so ``core`` stays framework-independent
(import-linter contract 1).
"""

from __future__ import annotations

import contextlib
import json
from collections.abc import Awaitable, Callable, MutableMapping
from typing import Any

Scope = MutableMapping[str, Any]
Message = MutableMapping[str, Any]
Receive = Callable[[], Awaitable[Message]]
Send = Callable[[Message], Awaitable[None]]
ASGIApp = Callable[[Scope, Receive, Send], Awaitable[None]]

#: For HTML pages (the OAuth login/consent pages): no scripts at all, styles and
#: forms only from this origin, never framed.
HTML_CSP = (
    "default-src 'none'; style-src 'self' 'unsafe-inline'; img-src 'self'; "
    "form-action 'self'; frame-ancestors 'none'; base-uri 'none'"
)
HSTS = "max-age=31536000; includeSubDomains"


def _header(headers: list[tuple[bytes, bytes]], name: bytes) -> bytes | None:
    for key, value in headers:
        if key.lower() == name:
            return value
    return None


def _set_default(headers: list[tuple[bytes, bytes]], name: bytes, value: bytes) -> None:
    if _header(headers, name) is None:
        headers.append((name, value))


class SecurityHeadersMiddleware:
    """nosniff, no-referrer, DENY framing, not cacheable unless a route opts in;
    HSTS when served over https; a strict CSP on HTML responses."""

    def __init__(self, app: ASGIApp, *, hsts: bool) -> None:
        self.app = app
        self.hsts = hsts

    async def __call__(self, scope: Scope, receive: Receive, send: Send) -> None:
        if scope["type"] != "http":
            await self.app(scope, receive, send)
            return

        async def send_with_headers(message: Message) -> None:
            if message["type"] == "http.response.start":
                headers = list(message.get("headers") or [])
                _set_default(headers, b"x-content-type-options", b"nosniff")
                _set_default(headers, b"cache-control", b"no-store")
                _set_default(headers, b"referrer-policy", b"no-referrer")
                _set_default(headers, b"x-frame-options", b"DENY")
                if self.hsts:
                    _set_default(headers, b"strict-transport-security", HSTS.encode())
                content_type = _header(headers, b"content-type") or b""
                if content_type.startswith(b"text/html"):
                    _set_default(headers, b"content-security-policy", HTML_CSP.encode())
                message["headers"] = headers
            await send(message)

        await self.app(scope, receive, send_with_headers)


class _BodyTooLarge(Exception):
    pass


class BodySizeLimitMiddleware:
    """Refuse request bodies over ``max_bytes`` with 413, whether announced by
    Content-Length or streamed (chunked). The app never sees more than the cap."""

    def __init__(self, app: ASGIApp, *, max_bytes: int) -> None:
        self.app = app
        self.max_bytes = max_bytes

    async def __call__(self, scope: Scope, receive: Receive, send: Send) -> None:
        if scope["type"] != "http":
            await self.app(scope, receive, send)
            return
        length = _header(list(scope.get("headers") or []), b"content-length")
        if length is not None:
            try:
                declared = int(length)
            except ValueError:
                declared = -1
            if declared < 0 or declared > self.max_bytes:
                await _send_413(send)
                return

        received = 0
        exceeded = False
        started = False

        async def limited_receive() -> Message:
            nonlocal received, exceeded
            message = await receive()
            if message["type"] == "http.request":
                received += len(message.get("body", b""))
                if received > self.max_bytes:
                    exceeded = True
                    raise _BodyTooLarge
            return message

        async def guarded_send(message: Message) -> None:
            nonlocal started
            if exceeded:
                return  # whatever the app answers, the client gets the 413 below
            if message["type"] == "http.response.start":
                started = True
            await send(message)

        with contextlib.suppress(_BodyTooLarge):
            await self.app(scope, limited_receive, guarded_send)
        if exceeded and not started:
            await _send_413(send)


async def _send_413(send: Send) -> None:
    body = json.dumps(
        {
            "type": "urn:hr-mcp:problem:payload_too_large",
            "title": "Payload too large",
            "status": 413,
            "code": "payload_too_large",
            "detail": "The request body is too large.",
        }
    ).encode()
    await send(
        {
            "type": "http.response.start",
            "status": 413,
            "headers": [
                (b"content-type", b"application/problem+json"),
                (b"content-length", str(len(body)).encode()),
                (b"connection", b"close"),
            ],
        }
    )
    await send({"type": "http.response.body", "body": body})
