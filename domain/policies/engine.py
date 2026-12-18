"""Central policy engine: the single place where authorization decisions are made.

Two entry points (interface fixed in Phase 1 section 6):

* ``authorize(principal, *permissions)``: coarse check. Every listed permission
  must be in the principal's *effective* permissions. Raises ``Forbidden``.
* ``authorize_action(principal, action, target)``: record-level check through a
  registered rule. Returns a ``Grant`` whose ``scope`` (SELF or ORG) repositories
  turn into query filters (Phase 7). Raises ``Forbidden``, or ``PolicyNotDefined``
  when no rule exists (deny by default).

Every decision, allowed or denied, is published to subscribed listeners. Phase 9's
audit log is one of them.
"""

from __future__ import annotations

import logging
import uuid
from collections.abc import Callable
from dataclasses import dataclass
from enum import StrEnum

from domain.errors import DomainError, Forbidden
from domain.policies.permissions import Permission
from domain.principal import Principal

logger = logging.getLogger("hr.policy")


class Scope(StrEnum):
    #: Only records owned by the principal.
    SELF = "self"
    #: Any record within the principal's organization.
    ORG = "org"


class Action(StrEnum):
    """Record-level actions. Every member must have a registered rule (startup check)."""

    # employees
    READ_EMPLOYEE = "employee.read"
    CREATE_EMPLOYEE = "employee.create"
    UPDATE_EMPLOYEE = "employee.update"
    DEACTIVATE_EMPLOYEE = "employee.deactivate"
    # attendance / leave
    READ_ATTENDANCE = "attendance.read"
    READ_LEAVE = "leave.read"
    SUBMIT_LEAVE = "leave.submit"
    DECIDE_LEAVE = "leave.decide"
    # departments / audit
    READ_DEPARTMENT = "department.read"
    READ_ORG_POLICY = "org_policy.read"
    READ_AUDIT = "audit.read"
    # user accounts and access
    READ_OWN_ACCOUNT = "user.read_own"
    MANAGE_USERS = "user.manage"
    MANAGE_ROLES = "role.manage"
    READ_USER_PERMISSIONS = "user.read_permissions"


@dataclass(frozen=True, slots=True)
class TargetRef:
    """What an action is aimed at. IDs come from requests and are untrusted: rules
    may compare them with the principal but never treat them as identity."""

    kind: str
    id: uuid.UUID | None = None
    owner_user_id: uuid.UUID | None = None


@dataclass(frozen=True, slots=True)
class Grant:
    scope: Scope
    reason: str


@dataclass(frozen=True, slots=True)
class Decision:
    user_id: uuid.UUID
    org_id: uuid.UUID
    client_id: str | None
    request_id: str | None
    subject: str
    target: TargetRef | None
    allowed: bool
    reason: str


Rule = Callable[[Principal, TargetRef | None], Grant]
Listener = Callable[[Decision], None]


class PolicyNotDefined(DomainError):
    """A programming error: an action was used without a registered rule."""

    code = "internal"
    default_message = "Internal error."


class PolicyEngine:
    def __init__(self) -> None:
        self._rules: dict[Action, Rule] = {}
        self._listeners: list[Listener] = []

    # --- configuration --------------------------------------------------------------

    def register(self, action: Action, rule: Rule) -> None:
        if action in self._rules:
            raise ValueError(f"rule already registered for {action}")
        self._rules[action] = rule

    def subscribe(self, listener: Listener) -> Callable[[], None]:
        """Add a decision listener; returns a function that removes it."""
        self._listeners.append(listener)
        return lambda: self._listeners.remove(listener)

    def assert_complete(self) -> None:
        """Startup check: every Action has a rule (deny-by-default made mechanical)."""
        missing = sorted(a.value for a in Action if a not in self._rules)
        if missing:
            raise RuntimeError(f"no policy rule registered for: {', '.join(missing)}")

    # --- decisions ------------------------------------------------------------------

    def authorize(self, principal: Principal, *permissions: Permission) -> None:
        if not permissions:
            raise ValueError("authorize() requires at least one permission")
        subject = "+".join(sorted(p.value for p in permissions))
        missing = sorted(p.value for p in permissions if p not in principal.permissions)
        if missing:
            reason = "missing_permission:" + ",".join(missing)
            self.record(principal, subject, None, allowed=False, reason=reason)
            raise Forbidden(reason=reason)
        self.record(principal, subject, None, allowed=True, reason="has_permission")

    def authorize_action(
        self, principal: Principal, action: Action, target: TargetRef | None = None
    ) -> Grant:
        rule = self._rules.get(action)
        if rule is None:
            self.record(principal, action.value, target, allowed=False, reason="policy_not_defined")
            raise PolicyNotDefined(reason=f"policy_not_defined:{action.value}")
        try:
            grant = rule(principal, target)
        except Forbidden as exc:
            self.record(
                principal, action.value, target, allowed=False, reason=exc.reason or "forbidden"
            )
            raise
        self.record(principal, action.value, target, allowed=True, reason=grant.reason)
        return grant

    def record(
        self,
        principal: Principal,
        subject: str,
        target: TargetRef | None,
        *,
        allowed: bool,
        reason: str,
    ) -> None:
        """Publish a decision made elsewhere (e.g. FastMCP's tool gate, L2)."""
        decision = Decision(
            user_id=principal.user_id,
            org_id=principal.org_id,
            client_id=principal.client_id,
            request_id=principal.request_id,
            subject=subject,
            target=target,
            allowed=allowed,
            reason=reason,
        )
        for listener in tuple(self._listeners):
            try:
                listener(decision)
            except Exception:  # a broken listener must never change the decision
                logger.exception("policy decision listener failed")
