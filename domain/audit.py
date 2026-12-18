"""Request-scoped audit context and policy-decision collection (Phase 9).

Each audited request (MCP tool/resource/prompt, API call, transport rejection)
opens an ``AuditContext``. Every policy decision made while it is active (coarse
checks, record-level rules, tool-gate denials, not_in_scope) is appended to it by
a single engine listener. At the end, the transport writes ONE audit row whose
outcome is derived from those decisions and the result.

Metadata is allow-listed: identifiers, enums and dates are kept; anything else
(free text such as leave reasons, prompt questions, passwords) is recorded only as
the key with a ``[redacted]`` marker.
"""

from __future__ import annotations

import hashlib
import hmac
import re
import uuid
from collections.abc import Iterator, Mapping
from contextlib import contextmanager
from contextvars import ContextVar
from dataclasses import dataclass, field
from typing import Any

from domain.policies.engine import Decision
from domain.policies.registry import POLICY

#: Argument keys whose VALUES are safe and useful to record.
SAFE_ARG_KEYS = frozenset(
    {
        "employee_id",
        "request_id",
        "department_id",
        "user_id",
        "status",
        "leave_type",
        "start_date",
        "end_date",
        "joining_date",
        "employment_status",
        "manager_id",
        "limit",
        "task",
        "since",
        "until",
        "outcome",
        "action",
        "role",
        "uri",
        "name",
    }
)
REDACTED = "[redacted]"
_MAX_VALUE_LENGTH = 128
_MAX_DECISIONS = 20
#: Error codes that mean "the caller was refused", not "something failed".
DENIAL_CODES = frozenset(
    {
        "forbidden",
        "unauthenticated",
        "invalid_token",
        "invalid_credentials",
        "rate_limited",
        "origin_rejected",
        "host_rejected",
        # OAuth 2.1 token/authorize refusals
        "invalid_grant",
        "invalid_client",
        "invalid_scope",
        "invalid_target",
        "slow_down",
        "access_denied",
    }
)
_CODE = re.compile(r"^([a-z_]+):")


@dataclass
class AuditContext:
    action: str
    request_id: str | None = None
    user_id: uuid.UUID | None = None
    org_id: uuid.UUID | None = None
    client_id: str | None = None
    client_ip: str | None = None
    user_agent: str | None = None
    resource_type: str | None = None
    resource_id: str | None = None
    metadata: dict[str, Any] = field(default_factory=dict)
    decisions: list[dict[str, Any]] = field(default_factory=list)
    error_code: str | None = None
    error_reason: str | None = None

    def identify(
        self, *, user_id: uuid.UUID, org_id: uuid.UUID, client_id: str | None = None
    ) -> None:
        self.user_id, self.org_id = user_id, org_id
        if client_id is not None:
            self.client_id = client_id

    def fail(self, code: str | None, reason: str | None = None) -> None:
        self.error_code, self.error_reason = code, reason

    def outcome(self, *, failed: bool) -> tuple[str, str | None]:
        """(outcome, reason). A request that succeeded is ``allowed``. A failed one is
        ``denied`` when a policy decision refused it or it failed with a refusal code
        (authentication, authorization, rate limit), else ``error``."""
        if not failed:
            return "allowed", None
        denied = [d for d in self.decisions if not d["allowed"]]
        if denied:
            return "denied", str(denied[0]["reason"])
        if self.error_code in DENIAL_CODES:
            return "denied", self.error_reason or self.error_code
        return "error", self.error_reason or self.error_code or "error"


_current: ContextVar[AuditContext | None] = ContextVar("hr_audit_context", default=None)


def current() -> AuditContext | None:
    return _current.get()


@contextmanager
def audit_scope(context: AuditContext) -> Iterator[AuditContext]:
    token = _current.set(context)
    try:
        yield context
    finally:
        _current.reset(token)


def _on_decision(decision: Decision) -> None:
    context = _current.get()
    if context is None:
        return
    if len(context.decisions) < _MAX_DECISIONS:
        context.decisions.append(
            {"subject": decision.subject, "allowed": decision.allowed, "reason": decision.reason}
        )
    target = decision.target
    if target is not None and target.id is not None and context.resource_id is None:
        context.resource_type, context.resource_id = target.kind, str(target.id)
    if context.user_id is None:
        context.user_id, context.org_id = decision.user_id, decision.org_id


_install_state = {"installed": False}


def install() -> None:
    """Subscribe the collector to the policy engine (idempotent, once per process)."""
    if not _install_state["installed"]:
        POLICY.subscribe(_on_decision)
        _install_state["installed"] = True


def safe_arguments(arguments: Mapping[str, Any] | None) -> dict[str, Any]:
    """Allow-list serializer for request arguments (fail safe as tools evolve)."""
    result: dict[str, Any] = {}
    for raw_key, value in (arguments or {}).items():
        key = str(raw_key)[:64]
        if key in SAFE_ARG_KEYS and isinstance(value, str | int | float | bool | type(None)):
            result[key] = value if not isinstance(value, str) else value[:_MAX_VALUE_LENGTH]
        else:
            result[key] = REDACTED
    return result


def error_code_of(message: str) -> str | None:
    """Extract the stable code from a 'code: message (request_id=...)' string."""
    match = _CODE.match(message)
    return match.group(1) if match else None


def login_fingerprint(key: bytes, login: str) -> str:
    """HMAC of a submitted login name: correlates failures without storing what was
    typed (users sometimes paste passwords into the username field)."""
    return hmac.new(key, login.strip().lower().encode("utf-8"), hashlib.sha256).hexdigest()[:32]


def identify(*, user_id: uuid.UUID, org_id: uuid.UUID, client_id: str | None = None) -> None:
    """Attribute the current audited request to a user (no-op outside a request)."""
    if (context := _current.get()) is not None:
        context.identify(user_id=user_id, org_id=org_id, client_id=client_id)


def annotate(**metadata: Any) -> None:
    """Add allow-listed, non-secret facts to the current audit row (no-op outside)."""
    if (context := _current.get()) is not None:
        context.metadata.update(metadata)
