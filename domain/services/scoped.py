"""Shared helpers for scope-enforcing services."""

from __future__ import annotations

from domain.errors import NotFound
from domain.policies.engine import Action, TargetRef
from domain.policies.registry import POLICY
from domain.principal import Principal


def not_in_scope(principal: Principal, action: Action, target: TargetRef) -> NotFound:
    """A scoped lookup found nothing: the target is missing OR outside the caller's
    scope. The client cannot tell which (no existence oracle); the decision log can
    (Phase 9 audit records it as `denied: not_in_scope`)."""
    POLICY.record(principal, action.value, target, allowed=False, reason="not_in_scope")
    return NotFound()
