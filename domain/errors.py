"""Transport-agnostic error hierarchy.

``message`` is safe to show to clients. ``reason`` is internal detail for audit and
logs (e.g. "expired", "token_version_mismatch") and must never be returned.
"""

from __future__ import annotations

from typing import ClassVar


class DomainError(Exception):
    code: ClassVar[str] = "internal"
    default_message: ClassVar[str] = "Internal error."

    def __init__(self, message: str | None = None, *, reason: str | None = None) -> None:
        self.message = message or self.default_message
        self.reason = reason
        super().__init__(self.message)


class Unauthenticated(DomainError):
    code = "unauthenticated"
    default_message = "Authentication required."


class InvalidToken(Unauthenticated):
    code = "invalid_token"
    default_message = "The access token is invalid or expired."


class InvalidCredentials(Unauthenticated):
    code = "invalid_credentials"
    default_message = "Invalid credentials."


class Forbidden(DomainError):
    code = "forbidden"
    default_message = "You are not allowed to perform this action."


class NotFound(DomainError):
    code = "not_found"
    default_message = "Resource not found."


class Conflict(DomainError):
    code = "conflict"
    default_message = "The request conflicts with the current state."


class InvalidArgument(DomainError):
    code = "invalid_argument"
    default_message = "Invalid argument."


class RateLimited(DomainError):
    code = "rate_limited"
    default_message = "Too many requests. Try again later."

    def __init__(self, retry_after_s: int, *, reason: str | None = None) -> None:
        super().__init__(reason=reason)
        self.retry_after_s = retry_after_s
